//! POST /fetch — fast wreq+BoringSSL fetch without headless browser.

use std::collections::HashMap;
use std::time::Instant;

use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::{Json, extract::State};
use ox_http::deadline::{CallOutcome, bounded_phased, resolve_timeout};
use ox_http::detect_cloudflare;
use ox_http::metrics::{classify_fetch_outcome, record_fetch_outcome};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::inbound_auth::InboundAuth;

/// Request body for `POST /fetch`.
///
/// `method` defaults to GET when absent and no `body` is supplied (byte-
/// identical to pre-#114 callers). When a `body` is supplied with no
/// `method`, the method defaults to POST (curl `--data` convention).
///
/// A `body` supplied with `method: "GET"` (explicit) is rejected with 400 —
/// a body on a GET is a caller mistake, and silently dropping or sending it
/// is surprising.
///
/// `content_type` defaults to `application/json` when a body is present and
/// neither `content_type` nor a `Content-Type` header is supplied. Override
/// by setting either `content_type` or a `Content-Type` entry in `headers`.
#[derive(Deserialize)]
#[allow(dead_code)]
pub struct FetchRequest {
    pub url: String,
    /// HTTP method. Defaults to GET (or POST when a body is supplied).
    /// Supported: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE.
    pub method: Option<String>,
    /// Request body (raw bytes). Implies POST when `method` is unset.
    /// Rejected with 400 when `method` is explicitly GET.
    pub body: Option<String>,
    /// Content-Type for the body. Defaults to `application/json` when a
    /// body is present and no Content-Type is set via this field or
    /// `headers`. Ignored when no body is present.
    pub content_type: Option<String>,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    /// Per-call deadline in seconds. `None` → the configured endpoint
    /// default (`fetch.default_timeout_secs`); `Some(s)` → clamped to
    /// `[1, deadline::MAX_CALL_TIMEOUT_SECS]`. Bounds the WHOLE call
    /// (retry loop + solver escalation + rate-limit wait), not one
    /// attempt — issue #139. Same field/name/units/ceiling as `/read`'s
    /// `timeout`, the MCP `fetch`/`read` tools, and the CLI
    /// `--timeout` flag. The legacy `timeout_secs` spelling is accepted
    /// via a serde alias but is not the canonical name.
    #[serde(default, alias = "timeout_secs")]
    pub timeout: Option<u64>,
    /// `true` disables the public-read TLS fallback for this call. By default
    /// a credential-free GET/HEAD whose server certificate fails verification
    /// (unknown or removed root, expired, hostname mismatch, self-signed) is
    /// retried ONCE without verification and the response carries
    /// `tls_verified: false` plus `tls_unverified_reason`. Requests with a
    /// body, a non-read method, a Cookie/Authorization header, or any caller
    /// header outside a small public set (accept*, user-agent, referer,
    /// cache-control, range, if-*) are always strict.
    #[serde(default)]
    pub tls_strict: bool,
}

#[derive(Serialize)]
pub struct FetchResponse {
    /// `tls_verified: false` + `tls_unverified_reason` when the public-read TLS
    /// fallback served this over an unverified connection; absent otherwise.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ox_http::TlsUnverified>,

    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
    pub cf_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cf_type: Option<String>,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Content-quality verdict for HTML responses (report-only; `body` is
    /// never altered). Absent for non-HTML bodies and failed fetches.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quality: Option<ox_http::content_quality::ContentQuality>,
}

/// Classify the Cloudflare fields of a FAILED fetch from the error itself
/// (issue #16). A genuine Cloudflare challenge carries its challenge type,
/// so `cf_detected`/`cf_type` are derivable in the error arm — the arm that
/// fires precisely when a challenge blocked the fetch. `CloudflareInferred`
/// is a bare-status fallback, NOT a genuine Cloudflare marker, and stays
/// `false` like every other error. Shared by `/fetch` and `/fetch-smart`.
pub(crate) fn cf_flags_from_error(e: &ox_http::HttpError) -> (bool, Option<String>) {
    match e {
        ox_http::HttpError::Cloudflare(ty, ..) => (true, Some(ty.to_string())),
        _ => (false, None),
    }
}

/// `POST /fetch`. A local rate-limit refusal answers 429 with a real
/// `Retry-After` header; every other outcome carries no extra headers.
pub async fn fetch(
    state: State<AppState>,
    auth: InboundAuth,
    req: Json<FetchRequest>,
) -> (StatusCode, HeaderMap, Json<FetchResponse>) {
    let (status, Json(body)) = fetch_inner(state, auth, req).await;
    let mut headers = HeaderMap::new();
    if status == StatusCode::TOO_MANY_REQUESTS
        && let Some(v) = body
            .headers
            .get("retry-after")
            .and_then(|v| HeaderValue::from_str(v).ok())
    {
        headers.insert(header::RETRY_AFTER, v);
    }
    (status, headers, Json(body))
}

async fn fetch_inner(
    State(state): State<AppState>,
    auth: InboundAuth,
    Json(req): Json<FetchRequest>,
) -> (StatusCode, Json<FetchResponse>) {
    let start = Instant::now();
    // ox-browser#177: the outbound client stamps the gate's `ok_secret`
    // decision carried by `auth` — a CF solve on behalf of an authenticated
    // caller relays the go-wowa secret, an anonymous/bearer caller's never
    // does. `client_for` is the only stamp site (SEC-CR-018).
    // Public-read TLS fallback is an explicit opt-in on the stamped client; a
    // caller header that could be a credential keeps the call strict.
    let http = state.client_for(auth).with_tls_fallback(
        !req.tls_strict
            && ox_http::tls_fallback::caller_headers_are_public(
                req.headers.keys().map(String::as_str),
            ),
    );

    // Resolve method: default to POST when a body is supplied (curl --data
    // convention), GET otherwise. Existing callers with no method and no
    // body are byte-identical.
    let body_bytes = req.body.as_deref().map(|b| b.as_bytes().to_vec());
    let method = req
        .method
        .as_deref()
        .map(|m| m.to_string())
        .unwrap_or_else(|| {
            if body_bytes.is_some() {
                "POST".into()
            } else {
                "GET".into()
            }
        });

    // Reject body with explicit GET — a body on a GET is a caller mistake.
    if body_bytes.is_some() && method.eq_ignore_ascii_case("GET") {
        return (
            StatusCode::BAD_REQUEST,
            Json(FetchResponse {
                status: 0,
                headers: HashMap::new(),
                body: String::new(),
                cf_detected: false,
                cf_type: None,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some("body is not allowed with method GET".into()),
                quality: None,
                tls: None,
            }),
        );
    }

    // Determine content type: explicit content_type field > Content-Type
    // header > default application/json (when body present). Strip any
    // Content-Type from the caller's headers to avoid a duplicate.
    let mut content_type = req.content_type.clone();
    let mut extra_headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len());
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-type") {
            if content_type.is_none() {
                content_type = Some(v.clone());
            }
        } else {
            extra_headers.push((k.clone(), v.clone()));
        }
    }
    if content_type.is_none() && body_bytes.is_some() {
        content_type = Some("application/json".to_string());
    }

    let extra_refs: Vec<(&str, &str)> = extra_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    // Bound the WHOLE call (retry loop + solver escalation + rate-limit
    // wait), not one attempt — issue #139. The deadline is caller-supplied
    // and therefore attacker-influenced, so resolve_timeout clamps it to
    // the ceiling. On elapsed the inner future is dropped, cancelling the
    // in-flight request; the in-flight gauge (managed by `bounded`)
    // decrements with it.
    // `None` → the configured endpoint default (`fetch.default_timeout_secs`
    // → `EndpointDefaults::fetch_timeout_secs`), not the hard-coded seam
    // default — the configured default only wins when the caller gave no
    // timeout (issue #156).
    // A .onion target gets a longer default (circuit build) unless the caller
    // set a timeout.
    let deadline = resolve_timeout(req.timeout.or(ox_http::tor::default_timeout_for_url(
        &req.url,
        Some(state.defaults.fetch_timeout_secs),
    )));
    let (outcome, phase) = bounded_phased(
        deadline,
        http.request(
            &method,
            &req.url,
            body_bytes,
            content_type.as_deref(),
            &extra_refs,
        ),
    )
    .await;

    // /fetch outcome counter (issue #128) — incremented in the handler,
    // NOT in the read pipeline. The classifier is the single source of
    // truth for which label fires on which branch.
    record_fetch_outcome(classify_fetch_outcome(&outcome));

    // A local rate-limit refusal (the permit would arrive after this call's
    // deadline; nothing was sent): 429 at once, with `Retry-After` mirrored
    // into `headers` (`fetch` lifts it to a real HTTP header).
    if let CallOutcome::Ok(Err(e)) = &outcome
        && let Some(refusal) = e.rate_limit_refusal()
    {
        return (
            crate::rate_limited::STATUS,
            Json(FetchResponse {
                status: 0,
                headers: HashMap::from([(
                    "retry-after".to_string(),
                    refusal.retry_after_s.to_string(),
                )]),
                body: String::new(),
                cf_detected: false,
                cf_type: None,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some(refusal.message()),
                quality: None,
                tls: None,
            }),
        );
    }

    match outcome {
        CallOutcome::Ok(Ok(resp)) => {
            let cf = detect_cloudflare(&resp);
            let cf_detected = cf.is_some();
            let cf_type = cf.map(|c| c.challenge_type.to_string());
            let (resp, quality) = ox_http::content_quality::assess_response_blocking(resp).await;

            let headers: HashMap<String, String> = resp
                .headers
                .iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.to_string(), val.to_owned())))
                .collect();

            (
                StatusCode::OK,
                Json(FetchResponse {
                    tls: resp.tls_unverified(),
                    status: resp.status,
                    headers,
                    body: resp.body,
                    cf_detected,
                    cf_type,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    error: None,
                    quality,
                }),
            )
        }
        // The local rate limiter refused: the permit would have arrived after
        // this call's deadline. Nothing was sent upstream. Answer 429 at once
        // with `Retry-After` (also mirrored into `headers` here; `fetch` lifts
        // it to a real HTTP header) instead of sleeping into a 504.
        CallOutcome::Ok(Err(e)) => {
            let (cf_detected, cf_type) = cf_flags_from_error(&e);
            (
                StatusCode::BAD_GATEWAY,
                Json(FetchResponse {
                    status: 0,
                    headers: HashMap::new(),
                    body: String::new(),
                    cf_detected,
                    cf_type,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    error: Some(e.to_string()),
                    quality: None,
                    tls: None,
                }),
            )
        }
        // The per-call bound fired — distinct from an upstream failure
        // (502): 504 Gateway Timeout, with an error string naming the
        // bound so a caller can tell "I bounded this" from "the site
        // failed" (issue #139).
        CallOutcome::DeadlineExceeded { secs } => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(FetchResponse {
                status: 0,
                headers: HashMap::new(),
                body: String::new(),
                cf_detected: false,
                cf_type: None,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some(format!(
                    "deadline exceeded ({secs}s per-call bound, phase: {})",
                    phase.as_str()
                )),
                quality: None,
                tls: None,
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gobrowser_proxy::GoBrowserProxy;
    use crate::{AppState, EndpointDefaults};
    use async_trait::async_trait;
    use ox_http::{
        CookieCache, Handler, HttpClient, HttpConfig, HttpResponse, Request, RetryConfig,
    };
    use std::sync::Arc;
    use std::time::Duration;

    /// Mock terminal handler that always returns a 500 with a body.
    /// Used by the /fetch wrapper-contract tests below.
    struct ServerErrorMock;

    #[async_trait]
    impl Handler for ServerErrorMock {
        async fn handle(&self, req: Request) -> ox_http::Result<HttpResponse> {
            Ok(HttpResponse {
                status: 500,
                url: req.url,
                headers: Default::default(),
                body: r#"{"error":"internal","trace":"abc-123"}"#.into(),
                tls_unverified_reason: None,
            })
        }
    }

    fn fast_retry() -> RetryConfig {
        RetryConfig {
            max_retries: 3,
            initial_wait: Duration::from_millis(1),
            max_wait: Duration::from_millis(10),
            jitter_pct: 0.0,
            ..Default::default()
        }
    }

    /// Build an AppState whose http_client uses a mock base handler that
    /// always returns 500, wired through the real config→middleware chain
    /// (retry + quality_check, no cloudflare_detect — the default pair).
    fn state_with_500_handler() -> AppState {
        let config = HttpConfig {
            retry: Some(fast_retry()),
            cloudflare_detect: false,
            quality_check: true,
            ..HttpConfig::default()
        };
        let client = HttpClient::with_chain(Arc::new(ServerErrorMock), config);
        let proxy = Arc::new(GoBrowserProxy::new("http://127.0.0.1:8906".to_string(), ""));
        AppState::new(
            Arc::new(crate::tests::MockProvider),
            Arc::new(CookieCache::new(Duration::from_secs(300))),
            Arc::new(client),
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            proxy,
        )
    }

    /// SEC-CR-016 / ox-browser#177 at the middleware seam: POST /fetch in
    /// soft mode reaches the solver middleware; the real GoBrowserSolver
    /// must relay ox-browser's go-wowa secret only when the inbound request
    /// carried the internal secret (the gate's `ok_secret` marker) — the
    /// same rule the read chrome fallback and GoBrowserProxy already use.
    ///
    /// Falsification: stamp `with_authenticated(true)` unconditionally (or
    /// attach the secret unconditionally in GoBrowserSolver::solve) and the
    /// anonymous row carries the secret → RED; stamp `false` and the
    /// authenticated row loses it → RED.
    #[tokio::test]
    async fn fetch_relays_solver_secret_only_when_authenticated() {
        use crate::inbound_auth::{AuthConfig, Gate, Mode, SECRET_HEADER, protect};
        use tower::ServiceExt;

        /// Every request hits a genuine CF challenge — the solver middleware
        /// then calls the CookieProvider.
        struct AlwaysCfHandler;
        #[async_trait]
        impl Handler for AlwaysCfHandler {
            async fn handle(&self, _req: Request) -> ox_http::Result<HttpResponse> {
                Err(ox_http::HttpError::Cloudflare(
                    ox_http::ChallengeType::JsChallenge,
                    403,
                    "ray".into(),
                ))
            }
        }

        for (inbound, want_secret) in [(Some("s"), true), (None, false)] {
            let (wowa, captured) = ox_http::wowa_auth::capture_one(
                r#"{"status":"ok","cookies":{"cf_clearance":"t"}}"#,
            )
            .await;
            let solver = ox_http::solver_gobrowser::GoBrowserSolver::new(
                ox_http::solver_gobrowser::GoBrowserConfig {
                    base_url: wowa,
                    timeout: Duration::from_secs(5),
                    internal_secret: "wowa-secret".into(),
                },
            );
            let mut state = state_with_500_handler();
            state.http_client = Arc::new(HttpClient::with_chain(
                Arc::new(AlwaysCfHandler),
                HttpConfig {
                    cookie_provider: Some(Arc::new(solver)),
                    cookie_cache: Some(Arc::new(CookieCache::new(Duration::from_secs(60)))),
                    ..HttpConfig::default()
                },
            ));
            let app = protect(
                crate::router(state),
                Gate::new(AuthConfig {
                    internal_secret: "s".into(),
                    mcp_token: String::new(),
                    mode: Mode::Soft,
                    allow_insecure: false,
                }),
            );
            let mut b =
                axum::http::Request::post("/fetch").header("content-type", "application/json");
            if let Some(s) = inbound {
                b = b.header(SECRET_HEADER, s);
            }
            let resp = app
                .oneshot(
                    b.body(axum::body::Body::from(r#"{"url":"http://1.1.1.1/p"}"#))
                        .unwrap(),
                )
                .await
                .unwrap();
            // The challenge is never cleared (the mock keeps answering CF),
            // so /fetch 502s either way — what matters is the head the
            // go-wowa capture server received on /solve.
            assert_eq!(
                resp.status(),
                StatusCode::BAD_GATEWAY,
                "inbound={inbound:?}"
            );
            let head = captured.await.expect("capture");
            assert_eq!(
                head.contains("x-internal-secret: wowa-secret"),
                want_secret,
                "inbound={inbound:?}: {head}"
            );
        }
    }

    // ── F-B: /fetch wrapper contract for 500 responses ───────────────────
    //
    // The retry middleware's idempotency gate creates a deliberate asymmetry
    // (see `is_idempotent` in middleware_retry.rs): a non-idempotent method
    // (POST) returns its response after a single attempt, while an idempotent
    // method (GET) exhausts retries and surfaces `Err(RetryableStatus)`. The
    // /fetch wrapper maps `Ok(resp)` → HTTP 200 with the real status/body,
    // and `Err(e)` → HTTP 502 with `status: 0` and `error` set. These two
    // tests pin both shapes at the handler level so a future change to the
    // wrapper or the retry gate cannot silently move the contract.

    /// #156: `fetch.default_timeout_secs` is the real /fetch default —
    /// a hanging upstream must trip at the configured bound (1 s), not
    /// the hard-coded 8 s seam default. Deleting the
    /// `.or(Some(state.defaults.fetch_timeout_secs))` arm makes the
    /// error string report `(8s` and this test fails.
    #[tokio::test]
    async fn fetch_uses_configured_default_timeout() {
        struct HangingHandler;
        #[async_trait]
        impl ox_http::Handler for HangingHandler {
            async fn handle(
                &self,
                req: ox_http::Request,
            ) -> ox_http::Result<ox_http::HttpResponse> {
                let _ = req;
                std::future::pending::<()>().await;
                unreachable!()
            }
        }

        let mut state = state_with_500_handler();
        state.http_client = Arc::new(ox_http::HttpClient::with_chain(
            Arc::new(HangingHandler),
            ox_http::HttpConfig::default(),
        ));
        state.defaults.fetch_timeout_secs = 1;
        let req = FetchRequest {
            url: "http://1.1.1.1".into(),
            method: None,
            body: None,
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: None,
            tls_strict: false,
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(
            json.error.as_deref(),
            Some("deadline exceeded (1s per-call bound, phase: upstream)"),
            "configured default bound, not the 8s seam default"
        );
    }

    /// The configured default only fills the `None` case — a caller
    /// `timeout` still wins.
    #[tokio::test]
    async fn fetch_caller_timeout_beats_configured_default() {
        let mut state = state_with_500_handler();
        state.defaults.fetch_timeout_secs = 1;
        let req = FetchRequest {
            url: "http://1.1.1.1".into(),
            method: Some("POST".into()),
            body: Some("x".into()),
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: Some(120),
            tls_strict: false,
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::OK, "caller timeout → no 1s bound");
        assert_eq!(json.status, 500);
    }

    /// The 504 incident end to end: the limiter's next permit is 60 s away
    /// and the call has 2 s. `/fetch` must answer 429 with a real
    /// `Retry-After` header at once, not hold the call to its deadline and
    /// answer 504. Reverting the middleware to a blind wait (or dropping the
    /// `RateLimited` arm) turns the 429 into a 504 / 502 and this goes RED.
    #[tokio::test(start_paused = true)]
    async fn fetch_answers_429_with_retry_after_when_limiter_wait_exceeds_deadline() {
        use ox_http::{DomainConfig, DomainLimiter};
        let limiter = Arc::new(DomainLimiter::new(vec![DomainConfig {
            domain: String::new(),
            requests_per_window: 1,
            window_duration: Duration::from_secs(60),
            min_delay: Duration::ZERO,
            random_delay: Duration::ZERO,
        }]));
        let config = HttpConfig {
            retry: None,
            cloudflare_detect: false,
            quality_check: false,
            rate_limiter: Some(limiter),
            ..HttpConfig::default()
        };
        let mut state = state_with_500_handler();
        state.http_client = Arc::new(HttpClient::with_chain(Arc::new(ServerErrorMock), config));
        let req = || FetchRequest {
            url: "http://1.1.1.1/x".into(),
            method: Some("POST".into()), // non-idempotent: no retry noise
            body: Some("{}".into()),
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: Some(2),
            tls_strict: false,
        };

        let (first, _, _) = fetch(
            State(state.clone()),
            InboundAuth::from_marker(None),
            Json(req()),
        )
        .await;
        assert_eq!(first, StatusCode::OK, "first call takes the only permit");

        let started = tokio::time::Instant::now();
        let (status, headers, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req())).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "refusal must be immediate, took {:?}",
            started.elapsed()
        );
        assert_eq!(
            headers.get("retry-after").and_then(|v| v.to_str().ok()),
            Some("60")
        );
        assert!(
            json.error
                .as_deref()
                .unwrap_or_default()
                .contains("limiter"),
            "body names the phase: {:?}",
            json.error
        );
    }

    /// POST on 500 → HTTP 200, `status: 500`, `error: None`, body present.
    /// POST is non-idempotent: retry returns the response as-is (no retry
    /// to trigger), so the wrapper answers 200 with the origin's status and
    /// body intact.
    #[tokio::test]
    async fn fetch_post_on_500_returns_200_with_body() {
        let state = state_with_500_handler();
        let req = FetchRequest {
            url: "http://1.1.1.1".into(),
            method: Some("POST".into()),
            body: Some(r#"{"x":1}"#.into()),
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: None,
            tls_strict: false,
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::OK, "POST on 500 → HTTP 200");
        assert_eq!(json.status, 500, "status field carries the origin 500");
        assert!(json.error.is_none(), "error must be None for POST on 500");
        assert!(
            json.body.contains("trace"),
            "body must be preserved, got: {}",
            json.body
        );
    }

    /// GET on 500 → HTTP 502, `status: 0`, `error` set, empty body.
    /// GET is idempotent: retry exhausts its attempts, each returning 500,
    /// and surfaces `Err(RetryableStatus(500))`. The wrapper maps that to
    /// 502 with `status: 0` and the error string.
    #[tokio::test]
    async fn fetch_get_on_500_returns_502_with_error() {
        let state = state_with_500_handler();
        let req = FetchRequest {
            url: "http://1.1.1.1".into(),
            method: Some("GET".into()),
            body: None,
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: None,
            tls_strict: false,
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "GET on 500 → HTTP 502");
        assert_eq!(json.status, 0, "status field is 0 for an error");
        assert!(json.error.is_some(), "error must be set for GET on 500");
        assert!(json.body.is_empty(), "body must be empty for an error");
    }

    /// The additive `quality` field: a login page answered with HTTP 200 is
    /// labelled `login_required`, and the body the caller gets is untouched.
    #[tokio::test]
    async fn fetch_reports_quality_without_altering_body() {
        const LOGIN: &str = "<html><head><title>Sign in</title></head><body><form><input name=u><input type=\"password\" name=p></form></body></html>";
        struct LoginMock;
        #[async_trait]
        impl Handler for LoginMock {
            async fn handle(&self, req: Request) -> ox_http::Result<HttpResponse> {
                Ok(HttpResponse {
                    status: 200,
                    url: req.url,
                    headers: Default::default(),
                    body: LOGIN.into(),
                    tls_unverified_reason: None,
                })
            }
        }
        let mut state = state_with_500_handler();
        state.http_client = Arc::new(HttpClient::with_chain(
            Arc::new(LoginMock),
            HttpConfig {
                quality_check: true,
                cloudflare_detect: false,
                ..HttpConfig::default()
            },
        ));
        let req = FetchRequest {
            url: "http://1.1.1.1".into(),
            method: Some("GET".into()),
            body: None,
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: None,
            tls_strict: false,
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json.body, LOGIN,
            "quality reporting must not alter the body"
        );
        let v = serde_json::to_value(&json.0).unwrap();
        assert_eq!(v["quality"]["verdict"], "login_required", "{v}");
        assert_eq!(v["cf_detected"], false, "existing fields unchanged");
    }

    #[test]
    fn fetch_request_defaults() {
        let json = r#"{"url": "https://example.com"}"#;
        let req: FetchRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.url, "https://example.com");
        assert!(req.timeout.is_none());
        assert!(req.headers.is_empty());
        assert!(req.method.is_none());
        assert!(req.body.is_none());
        assert!(req.content_type.is_none());
    }

    // ── WIRE-NAME PARITY (issue #139 follow-up) ───────────────────────────
    //
    // `timeout` is the canonical per-call deadline field on every surface.
    // `timeout_secs` is accepted via a serde alias so a caller guessing the
    // go-wowa-style spelling does not silently get the 8 s default. These
    // assert the RESOLVED deadline (resolve_timeout), not merely Ok(_) — an
    // unknown field deserializes fine and is dropped, so an Ok(_) assertion
    // would pass on the pre-alias code.

    /// `/fetch` accepts the canonical `{"timeout": 1}` and resolves to 1 s
    /// (not the 8 s default). GREEN before and after the alias was added.
    #[test]
    fn fetch_request_timeout_canonical_name_resolves() {
        use ox_http::deadline::resolve_timeout;
        let req: FetchRequest =
            serde_json::from_str(r#"{"url":"https://x.com","timeout":1}"#).unwrap();
        assert_eq!(
            resolve_timeout(req.timeout),
            std::time::Duration::from_secs(1),
            "canonical `timeout` must resolve to 1s"
        );
    }

    /// `/fetch` accepts the legacy `{"timeout_secs": 1}` via the alias and
    /// resolves to 1 s. RED on the pre-alias code: `timeout_secs` is an
    /// unknown field on `FetchRequest` → dropped → `req.timeout` is `None`
    /// → `resolve_timeout(None)` = 8 s ≠ 1 s.
    #[test]
    fn fetch_request_timeout_secs_alias_resolves() {
        use ox_http::deadline::resolve_timeout;
        let req: FetchRequest =
            serde_json::from_str(r#"{"url":"https://x.com","timeout_secs":1}"#).unwrap();
        assert_eq!(
            resolve_timeout(req.timeout),
            std::time::Duration::from_secs(1),
            "alias `timeout_secs` must resolve to 1s, not the 8s default"
        );
    }

    #[test]
    fn fetch_request_with_method_and_body() {
        let json = r#"{"url": "https://example.com", "method": "POST", "body": "{\"a\":1}"}"#;
        let req: FetchRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.method.as_deref(), Some("POST"));
        assert_eq!(req.body.as_deref(), Some("{\"a\":1}"));
    }

    #[test]
    fn fetch_request_body_without_method_defaults_to_post() {
        // curl --data convention: body with no method implies POST.
        let json = r#"{"url": "https://example.com", "body": "hello"}"#;
        let req: FetchRequest = serde_json::from_str(json).unwrap();
        assert!(req.method.is_none());
        assert!(req.body.is_some());
        // The handler resolves the default; here we just confirm the field
        // is absent (the handler tests cover the resolution).
    }

    #[test]
    fn fetch_response_serializes() {
        let resp = FetchResponse {
            status: 200,
            headers: HashMap::new(),
            body: "<html>ok</html>".into(),
            cf_detected: false,
            cf_type: None,
            elapsed_ms: 150,
            error: None,
            quality: None,
            tls: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["status"], 200);
        assert_eq!(json["cf_detected"], false);
        assert!(!json.as_object().unwrap().contains_key("cf_type"));
        assert!(!json.as_object().unwrap().contains_key("error"));
    }

    #[test]
    fn fetch_response_with_cf() {
        let resp = FetchResponse {
            status: 200,
            headers: HashMap::new(),
            body: String::new(),
            cf_detected: true,
            cf_type: Some("managed_challenge_200".into()),
            elapsed_ms: 300,
            error: None,
            quality: None,
            tls: None,
        };
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(json["cf_detected"], true);
        assert_eq!(json["cf_type"], "managed_challenge_200");
    }

    // ── Issue #16: cf classification in the error arm ────────────────────

    /// The shared mapping: a genuine `HttpError::Cloudflare` carries its
    /// challenge type; `CloudflareInferred` (a bare-status fallback) and
    /// every unrelated error stay `false`/`None`.
    #[test]
    fn cf_flags_from_error_maps_only_genuine_cloudflare() {
        use ox_http::{ChallengeType, HttpError};
        for (ty, want) in [
            (ChallengeType::JsChallenge, "js_challenge"),
            (ChallengeType::Turnstile, "managed_challenge"),
            (ChallengeType::ManagedChallenge, "managed_challenge_200"),
            (ChallengeType::Block, "block"),
        ] {
            let e = HttpError::Cloudflare(ty, 403, "ray".into());
            assert_eq!(
                cf_flags_from_error(&e),
                (true, Some(want.into())),
                "genuine {ty:?} classifies"
            );
        }

        let inferred = HttpError::CloudflareInferred(
            403,
            Box::new(HttpResponse {
                status: 403,
                url: "https://example.com".into(),
                headers: Default::default(),
                body: String::new(),
                tls_unverified_reason: None,
            }),
        );
        assert_eq!(
            cf_flags_from_error(&inferred),
            (false, None),
            "inferred is not a genuine Cloudflare marker"
        );
        let unrelated = HttpError::ProxyPool("x".into());
        assert_eq!(cf_flags_from_error(&unrelated), (false, None));
    }

    /// Build an AppState whose base handler fails every call with `err`.
    fn state_with_error_handler(err: ox_http::HttpError) -> AppState {
        use std::sync::Mutex;
        struct FailingHandler(Mutex<Option<ox_http::HttpError>>);
        #[async_trait]
        impl Handler for FailingHandler {
            async fn handle(&self, req: Request) -> ox_http::Result<HttpResponse> {
                let _ = req;
                // Clone-by-construction: the error kinds used here are all
                // reconstructible; take() would starve a second attempt, so
                // rebuild the same shape on every call.
                Err(match self.0.lock().unwrap().as_ref().unwrap() {
                    ox_http::HttpError::Cloudflare(ty, status, ray) => {
                        ox_http::HttpError::Cloudflare(*ty, *status, ray.clone())
                    }
                    ox_http::HttpError::CloudflareInferred(status, resp) => {
                        ox_http::HttpError::CloudflareInferred(
                            *status,
                            Box::new(HttpResponse {
                                status: resp.status,
                                url: resp.url.clone(),
                                headers: resp.headers.clone(),
                                body: resp.body.clone(),
                                tls_unverified_reason: resp.tls_unverified_reason.clone(),
                            }),
                        )
                    }
                    ox_http::HttpError::ProxyPool(m) => ox_http::HttpError::ProxyPool(m.clone()),
                    other => panic!("test handler does not model {other:?}"),
                })
            }
        }
        let config = HttpConfig {
            retry: Some(fast_retry()),
            cloudflare_detect: false,
            quality_check: true,
            ..HttpConfig::default()
        };
        let client =
            HttpClient::with_chain(Arc::new(FailingHandler(Mutex::new(Some(err)))), config);
        let proxy = Arc::new(GoBrowserProxy::new("http://127.0.0.1:8906".to_string(), ""));
        AppState::new(
            Arc::new(crate::tests::MockProvider),
            Arc::new(CookieCache::new(Duration::from_secs(300))),
            Arc::new(client),
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            proxy,
        )
    }

    fn post_req() -> FetchRequest {
        FetchRequest {
            url: "http://1.1.1.1".into(),
            method: Some("POST".into()),
            body: Some("{}".into()),
            content_type: None,
            headers: std::collections::HashMap::new(),
            timeout: None,
            tls_strict: false,
        }
    }

    /// Issue #16: when the HTTP layer fails with `HttpError::Cloudflare`,
    /// /fetch must report `cf_detected: true` and the challenge type — the
    /// error arm is the one that fires precisely when a challenge blocked
    /// the fetch. Reverting the arm to hardcoded `false`/`None` turns this
    /// RED.
    #[tokio::test]
    async fn fetch_error_arm_reports_cf_for_genuine_challenge() {
        let state = state_with_error_handler(ox_http::HttpError::Cloudflare(
            ox_http::ChallengeType::JsChallenge,
            403,
            "ray".into(),
        ));
        let (status, _, json) = fetch(
            State(state),
            InboundAuth::from_marker(None),
            Json(post_req()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(json.cf_detected, "genuine CF error must classify");
        assert_eq!(json.cf_type.as_deref(), Some("js_challenge"));
    }

    /// `CloudflareInferred` is a bare-status fallback, not a genuine
    /// Cloudflare marker: the error arm stays `false`/`null`. The request
    /// is a GET because the retry middleware deliberately passes an
    /// inferred challenge on a NON-idempotent method back as the original
    /// response (`middleware_retry.rs`) — that passthrough never reaches
    /// the error arm at all.
    #[tokio::test]
    async fn fetch_error_arm_stays_false_for_inferred() {
        let state = state_with_error_handler(ox_http::HttpError::CloudflareInferred(
            403,
            Box::new(HttpResponse {
                status: 403,
                url: "https://example.com".into(),
                headers: Default::default(),
                body: "blocked".into(),
                tls_unverified_reason: None,
            }),
        ));
        let req = FetchRequest {
            method: Some("GET".into()),
            body: None,
            ..post_req()
        };
        let (status, _, json) =
            fetch(State(state), InboundAuth::from_marker(None), Json(req)).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!json.cf_detected, "inferred must not classify as CF");
        assert_eq!(json.cf_type, None);
    }

    /// An unrelated upstream error keeps `cf_detected: false`/`cf_type: null`.
    #[tokio::test]
    async fn fetch_error_arm_stays_false_for_unrelated_error() {
        let state = state_with_error_handler(ox_http::HttpError::ProxyPool("down".into()));
        let (status, _, json) = fetch(
            State(state),
            InboundAuth::from_marker(None),
            Json(post_req()),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!json.cf_detected);
        assert_eq!(json.cf_type, None);
    }
}
