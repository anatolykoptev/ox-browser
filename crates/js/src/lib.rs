//! HTTP API server exposing CF solver via POST /solve for go-stealth.

mod analyze;
pub mod analyze_types;
mod chrome_interact;
pub use chrome_interact::vet_caller_proxy;
mod crawl;
mod deadline_layer;
mod fetch;
mod fetch_smart;
pub mod gobrowser_proxy;
pub mod host_guard;
mod image_search;
pub mod inbound_auth;
mod media_download;
mod rate_limited;
mod read;
mod readability;
mod reverse_search;
mod security;
mod site_audit;
pub mod site_twitter;
mod solve;

pub use solve::SolveResponse;

use std::sync::Arc;

use axum::Router;
use axum::routing::{get, post};
use ox_http::read_pipeline::SiteHandler;
use ox_http::{CookieCache, CookieProvider, HttpClient};

/// Runtime defaults configurable via config.toml.
#[derive(Clone, Debug)]
pub struct EndpointDefaults {
    pub fetch_timeout_secs: u64,
    pub smart_timeout_secs: u64,
    pub image_max_results: usize,
    pub image_min_width: u32,
    pub reverse_max_results: usize,
}

impl Default for EndpointDefaults {
    fn default() -> Self {
        Self {
            fetch_timeout_secs: 15,
            smart_timeout_secs: 30,
            image_max_results: 10,
            image_min_width: 400,
            reverse_max_results: 20,
        }
    }
}

/// Shared application state for all HTTP endpoints.
#[derive(Clone)]
pub struct AppState {
    pub provider: Arc<dyn CookieProvider>,
    pub cache: Arc<CookieCache>,
    pub http_client: Arc<HttpClient>,
    pub defaults: EndpointDefaults,
    pub media_config: ox_media::MediaConfig,
    /// Injected site-specific handlers for the read pipeline.
    pub site_handlers: Arc<Vec<SiteHandler>>,
    pub gobrowser_proxy: Arc<gobrowser_proxy::GoBrowserProxy>,
}

/// The default set of site-specific handlers for the read pipeline.
///
/// Single source of truth — used by `AppState` (REST `/read`), `OxMcpServer`
/// (MCP `read` tool), and the CLI `read` subcommand. Adding a handler here
/// surfaces it on all three; previously each construction site duplicated
/// `vec![site_twitter::make_twitter_handler()]` and silently drifted.
pub fn default_site_handlers() -> Vec<SiteHandler> {
    vec![site_twitter::make_twitter_handler()]
}

impl AppState {
    /// Build AppState with the default set of site handlers (including Twitter).
    #[allow(clippy::too_many_arguments)] // DI ctor wiring the shared dep set
    pub fn new(
        provider: Arc<dyn CookieProvider>,
        cache: Arc<CookieCache>,
        http_client: Arc<HttpClient>,
        defaults: EndpointDefaults,
        media_config: ox_media::MediaConfig,
        gobrowser_proxy: Arc<gobrowser_proxy::GoBrowserProxy>,
    ) -> Self {
        let handlers = default_site_handlers();
        Self {
            provider,
            cache,
            http_client,
            defaults,
            media_config,
            site_handlers: Arc::new(handlers),
            gobrowser_proxy,
        }
    }

    /// The one way REST handlers obtain the shared HTTP client: a
    /// per-request view that stamps `auth`'s gate decision on every outgoing
    /// [`ox_http::Request`], so the solver middleware relays ox-browser's
    /// go-wowa secret only for an `ok_secret` caller (ox-browser#177).
    ///
    /// `auth` is an [`inbound_auth::InboundAuth`] — extractable only from the
    /// inbound gate's `Authenticated` marker — so a handler cannot stamp a
    /// literal `true` the way `with_authenticated(true)` allowed
    /// (SEC-CR-018). The single `with_authenticated` call on this surface
    /// lives here.
    pub fn client_for(&self, auth: inbound_auth::InboundAuth) -> HttpClient {
        self.http_client.with_authenticated(auth.is_authenticated())
    }
}

/// Builds the Axum router with all REST endpoints.
pub fn router(state: AppState) -> Router {
    // Outbound surfaces without a handler-level bound (issue #147): the
    // layer pulls `timeout`/`timeout_secs` out of the JSON body and bounds
    // the whole handler future — retry loops, solver escalation,
    // multi-engine fan-out — as a unit. `/fetch` bounds itself at the
    // handler and `/read` inside `read_pipeline::read_page`; both keep
    // their typed deadline bodies, so they stay outside the layer.
    let guarded = Router::new()
        .route("/solve", post(solve::solve))
        .route("/fetch-smart", post(fetch_smart::fetch_smart))
        .route("/analyze", post(analyze::analyze))
        .route("/security", post(security::security_scan))
        .route("/images/search", post(image_search::image_search))
        .route("/images/reverse", post(reverse_search::reverse_search))
        .route("/media/download", post(media_download::media_download))
        .route("/readability", post(readability::readability))
        .route("/site-audit", post(site_audit::site_audit))
        .route(
            "/chrome/interact",
            post(chrome_interact::chrome_interact_handler),
        )
        .route(
            "/chrome/session/{id}",
            axum::routing::delete(chrome_interact::destroy_session_handler),
        )
        .layer(axum::middleware::from_fn(deadline_layer::deadline_guard));

    Router::new()
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/fetch", post(fetch::fetch))
        // `/read` may carry caller-supplied HTML (JSON-escaped, so up to ~2x
        // the cap plus the envelope): lift axum's 2 MiB default for this route
        // only. The handler enforces the exact byte cap and answers 413.
        .route(
            "/read",
            post(read::read).layer(axum::extract::DefaultBodyLimit::max(
                ox_http::read_pipeline::supplied_html_max_bytes()
                    .saturating_mul(2)
                    .saturating_add(64 * 1024),
            )),
        )
        // /crawl answers SSE — the request resolves when the stream is
        // produced, so a request-level bound would cover only discovery
        // while looking like it covers the crawl. The discovery await is
        // bounded inside the handler; the page stream is bounded by the
        // crawler's own max_pages and per-page timeouts.
        .route("/crawl", post(crawl::crawl))
        .merge(guarded)
        .with_state(state)
}

async fn health() -> &'static str {
    "ok"
}

/// Prometheus text-format metrics for the fetch/proxy/solver counters.
async fn metrics() -> ([(axum::http::header::HeaderName, &'static str); 1], String) {
    (
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        ox_http::render_metrics(),
    )
}

#[cfg(test)]
mod auth_relay_tests;

#[cfg(test)]
mod onion_refusal_tests;

#[cfg(test)]
mod tls_stamp_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use axum::body::Body;
    use axum::http::StatusCode;
    use http_body_util::BodyExt;
    use ox_http::{ChallengeType, HttpConfig, SolvedChallenge};
    use std::collections::HashMap;
    use std::time::Duration;
    use tower::ServiceExt;

    pub struct MockProvider;

    #[async_trait]
    impl CookieProvider for MockProvider {
        async fn solve(
            &self,
            _url: &str,
            _ct: ChallengeType,
            _authenticated: bool,
        ) -> Result<SolvedChallenge, String> {
            let mut cookies = HashMap::new();
            cookies.insert("cf_clearance".into(), "test-token".into());
            Ok(SolvedChallenge {
                cookies,
                user_agent: "TestUA/1.0".into(),
                body: None,
            })
        }
    }

    pub(crate) fn test_state() -> AppState {
        let proxy = Arc::new(gobrowser_proxy::GoBrowserProxy::new(
            "http://127.0.0.1:8906".to_string(),
            "",
        ));
        AppState::new(
            Arc::new(MockProvider),
            Arc::new(CookieCache::new(Duration::from_secs(300))),
            Arc::new(HttpClient::new(HttpConfig::default()).unwrap()),
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            proxy,
        )
    }

    #[tokio::test]
    async fn health_returns_ok() {
        let app = router(test_state());
        let req = axum::http::Request::builder()
            .uri("/health")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    #[tokio::test]
    async fn metrics_returns_prometheus_text() {
        let app = router(test_state());
        let req = axum::http::Request::builder()
            .uri("/metrics")
            .body(Body::empty())
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let ct = resp
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        assert!(ct.starts_with("text/plain"), "content-type was {ct}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("# TYPE oxbrowser_read_total counter"));
        assert!(body.contains("oxbrowser_proxy_dial_fallback_total"));
    }

    #[tokio::test]
    async fn solve_returns_cookies() {
        let app = router(test_state());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/solve")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "url": "https://example.com/page",
                    "challenge_type": "js_challenge"
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: SolveResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed.status, "ok");
        let cookies = parsed.cookies.unwrap();
        assert_eq!(cookies.get("cf_clearance").unwrap(), "test-token");
    }

    #[tokio::test]
    async fn solve_block_rejected() {
        let app = router(test_state());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/solve")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "url": "https://example.com",
                    "challenge_type": "block"
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: SolveResponse = serde_json::from_slice(&body).unwrap();
        assert!(parsed.error.unwrap().contains("not solvable"));
    }

    #[tokio::test]
    async fn solve_caches_result() {
        let state = test_state();
        let app = router(state.clone());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri("/solve")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&serde_json::json!({
                    "url": "https://cached.example.com/test"
                }))
                .unwrap(),
            ))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(state.cache.get("cached.example.com").is_some());
    }

    /// Issue #147 wiring check through the REAL router: a `/chrome/interact`
    /// call whose upstream (go-browser proxy) accepts the connection but
    /// never responds must be cut by the guard at the caller's `timeout`,
    /// not run to the proxy client's 60 s ceiling. Without the layer this
    /// test fails by timeout, not assertion.
    #[tokio::test]
    async fn guarded_route_bounds_hanging_outbound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Accept and hold — dropping the socket would answer with RST, not
        // a hang; held sockets keep the client's request in flight forever.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let mut state = test_state();
        state.gobrowser_proxy = Arc::new(gobrowser_proxy::GoBrowserProxy::new(
            format!("http://127.0.0.1:{port}"),
            "",
        ));
        let app = router(state);

        let resp = tokio::time::timeout(
            Duration::from_secs(15),
            app.oneshot(
                axum::http::Request::post("/chrome/interact")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"timeout": 1, "action": "noop"}"#))
                    .unwrap(),
            ),
        )
        .await
        .expect("guard must bound the hanging outbound call")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    }

    /// Partition pin for issue #147: `/fetch` must keep its typed
    /// `FetchResponse` deadline body — i.e. stay OUTSIDE the layer. If it
    /// were moved into the guarded router, the outer bound (armed on the
    /// same `timeout` field) would fire first and answer the generic
    /// `{"error": ...}` shape instead.
    #[tokio::test]
    async fn fetch_route_keeps_typed_deadline_body() {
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

        let mut state = test_state();
        state.http_client = Arc::new(HttpClient::with_chain(
            Arc::new(HangingHandler),
            HttpConfig::default(),
        ));
        let app = router(state);
        let resp = tokio::time::timeout(
            Duration::from_secs(10),
            app.oneshot(
                axum::http::Request::post("/fetch")
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"url": "https://example.com", "timeout": 1}"#,
                    ))
                    .unwrap(),
            ),
        )
        .await
        .expect("typed deadline must fire")
        .unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        // Typed FetchResponse shape — the layer's generic body has only
        // {"error"}; `cf_detected`/`elapsed_ms` exist only on the typed path.
        assert_eq!(v["cf_detected"], false);
        assert!(v.get("elapsed_ms").is_some());
        assert!(
            v["error"]
                .as_str()
                .unwrap()
                .contains("deadline exceeded (1s")
        );
    }
}
