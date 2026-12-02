//! MCP tool implementations for fetch and fetch_smart.

use std::collections::HashMap;
use std::time::Instant;

use ox_http::deadline::{CallOutcome, bounded, resolve_timeout};
use ox_http::detect_cloudflare;
use ox_http::metrics::{classify_fetch_outcome, record_fetch_outcome};
use rmcp::ErrorData as McpError;
use rmcp::model::*;
use rmcp::schemars;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use ox_js::inbound_auth::InboundAuth;

use super::OxMcpServer;

/// Input parameters for the `fetch` tool.
///
/// Parity with the REST `/fetch` endpoint and the CLI `fetch` subcommand:
/// `method` defaults to GET (or POST when a `body` is supplied, curl
/// `--data` convention). A `body` with an explicit `method: "GET"` is
/// rejected. `content_type` defaults to `application/json` when a body is
/// present. `timeout` is the per-call deadline in seconds (issue #139).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FetchInput {
    /// The URL to fetch.
    pub url: String,
    /// HTTP method. Defaults to GET (or POST when a body is supplied).
    /// Supported: GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE.
    #[serde(default)]
    pub method: Option<String>,
    /// Request body (raw text). Implies POST when `method` is unset.
    /// Rejected when `method` is explicitly GET.
    #[serde(default)]
    pub body: Option<String>,
    /// Content-Type for the body. Defaults to `application/json` when a
    /// body is present. Ignored when no body.
    #[serde(default)]
    pub content_type: Option<String>,
    /// Per-call deadline in seconds. `None` → the configured endpoint
    /// default (`fetch.default_timeout_secs`); `Some(s)` →
    /// clamped to `[1, MAX_CALL_TIMEOUT_SECS]`. Bounds the whole call,
    /// not one attempt. Same field/units/ceiling as `/fetch`, `/read`,
    /// MCP `read`, and the CLI `--timeout` flag (issue #139). The legacy
    /// `timeout_secs` spelling is accepted via a serde alias but is not
    /// the canonical name.
    #[serde(default, alias = "timeout_secs")]
    pub timeout: Option<u64>,
    /// Set true to refuse a page whose TLS certificate fails verification
    /// (unknown or removed root, expired, hostname mismatch, self-signed).
    /// Default false: a credential-free GET/HEAD is retried once without
    /// verification and the result carries `tls_verified: false` plus
    /// `tls_unverified_reason`. A call with a body or a non-read method is
    /// always strict.
    #[serde(default)]
    pub tls_strict: bool,
}

/// Input parameters for the `fetch_smart` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct FetchSmartInput {
    /// The URL to fetch with automatic CF bypass.
    pub url: String,
    /// Save response body to file instead of returning inline. Default: true.
    #[serde(default = "default_true")]
    pub save_to_file: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
struct FetchResult {
    /// `tls_verified: false` + `tls_unverified_reason` when the public-read TLS
    /// fallback served this over an unverified connection; absent otherwise.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    tls: Option<ox_http::TlsUnverified>,
    status: u16,
    headers: HashMap<String, String>,
    body: String,
    cf_detected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    cf_type: Option<String>,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// Content-quality verdict for HTML responses (report-only).
    #[serde(skip_serializing_if = "Option::is_none")]
    quality: Option<ox_http::content_quality::ContentQuality>,
    /// Set when the local rate limiter refused the call (nothing was sent):
    /// `retry_after_s` is when a permit is expected.
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limited: Option<ox_http::RateLimitRefusal>,
}

#[derive(Serialize)]
struct FetchSmartResult {
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    body: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_path: Option<String>,
    method: String,
    cf_detected: bool,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rate_limited: Option<ox_http::RateLimitRefusal>,
}

impl OxMcpServer {
    /// Stealth HTTP fetch via wreq+BoringSSL.
    ///
    /// Parity with the REST `/fetch` endpoint: method defaults to GET (or
    /// POST when a body is supplied), body with explicit GET is rejected,
    /// content_type defaults to `application/json` when a body is present.
    pub(crate) async fn do_fetch(
        &self,
        input: FetchInput,
        auth: InboundAuth,
    ) -> Result<CallToolResult, McpError> {
        let start = Instant::now();
        let elapsed = || start.elapsed().as_millis() as u64;
        // ox-browser#177 / SEC-CR-018: `client_for` stamps the gate's
        // `ok_secret` decision — `auth` is marker-derived, not a bool.
        // Public-read TLS fallback: explicit opt-in on the stamped client unless
        // the caller set `tls_strict` (MCP `fetch` sends no custom headers).
        let http = self.client_for(auth).with_tls_fallback(!input.tls_strict);

        // Resolve method: default to POST when a body is supplied (curl
        // --data convention), GET otherwise.
        let body_bytes = input.body.as_deref().map(|b| b.as_bytes().to_vec());
        let method = input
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
            let result = FetchResult {
                status: 0,
                headers: HashMap::new(),
                body: String::new(),
                cf_detected: false,
                cf_type: None,
                elapsed_ms: elapsed(),
                error: Some("body is not allowed with method GET".into()),
                quality: None,
                rate_limited: None,
                tls: None,
            };
            let json =
                serde_json::to_string(&result).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
            return Ok(CallToolResult::error(vec![ContentBlock::text(json)]));
        }

        // Content type: explicit > default application/json (when body present).
        let content_type = if body_bytes.is_some() {
            Some(
                input
                    .content_type
                    .unwrap_or_else(|| "application/json".to_string()),
            )
        } else {
            None
        };

        // Bound the whole call (retry loop + solver escalation + rate-limit
        // wait), not one attempt — issue #139. Same seam as /fetch, and the
        // same `None` → configured endpoint default
        // (`fetch.default_timeout_secs`) — parity, not divergence (issue
        // #156).
        // A .onion target gets a longer default (circuit build) unless the
        // caller set a timeout.
        let deadline = resolve_timeout(input.timeout.or(ox_http::tor::default_timeout_for_url(
            &input.url,
            Some(self.defaults.fetch_timeout_secs),
        )));
        let outcome = bounded(
            deadline,
            http.request(
                &method,
                &input.url,
                body_bytes,
                content_type.as_deref(),
                &[],
            ),
        )
        .await;

        // /fetch outcome counter — same classifier/counter as the REST
        // /fetch handler, so the two surfaces cannot drift.
        record_fetch_outcome(classify_fetch_outcome(&outcome));

        match outcome {
            CallOutcome::Ok(Ok(resp)) => {
                let cf = detect_cloudflare(&resp);
                let (resp, quality) =
                    ox_http::content_quality::assess_response_blocking(resp).await;
                let headers: HashMap<String, String> = resp
                    .headers
                    .iter()
                    .filter_map(|(k, v)| v.to_str().ok().map(|val| (k.to_string(), val.to_owned())))
                    .collect();
                let result = FetchResult {
                    tls: resp.tls_unverified(),
                    status: resp.status,
                    headers,
                    body: resp.body,
                    cf_detected: cf.is_some(),
                    cf_type: cf.map(|c| c.challenge_type.to_string()),
                    elapsed_ms: elapsed(),
                    error: None,
                    quality,
                    rate_limited: None,
                };
                let json = serde_json::to_string(&result)
                    .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
            }
            CallOutcome::Ok(Err(e)) => {
                // A local limiter refusal is a typed result (`rate_limited`
                // with `retry_after_s`), not a bare error string.
                let refusal = e.rate_limit_refusal();
                let result = FetchResult {
                    status: 0,
                    headers: HashMap::new(),
                    body: String::new(),
                    cf_detected: false,
                    cf_type: None,
                    elapsed_ms: elapsed(),
                    error: Some(
                        refusal
                            .as_ref()
                            .map_or_else(|| e.to_string(), |r| r.message()),
                    ),
                    quality: None,
                    rate_limited: refusal,
                    tls: None,
                };
                let json = serde_json::to_string(&result)
                    .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
                Ok(CallToolResult::error(vec![ContentBlock::text(json)]))
            }
            // The per-call bound fired — distinct error string so a caller
            // can tell "I bounded this" from "the site failed" (issue #139).
            CallOutcome::DeadlineExceeded { secs } => {
                let result = FetchResult {
                    status: 0,
                    headers: HashMap::new(),
                    body: String::new(),
                    cf_detected: false,
                    cf_type: None,
                    elapsed_ms: elapsed(),
                    error: Some(format!("deadline exceeded ({secs}s per-call bound)")),
                    quality: None,
                    rate_limited: None,
                    tls: None,
                };
                let json = serde_json::to_string(&result)
                    .unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"));
                Ok(CallToolResult::error(vec![ContentBlock::text(json)]))
            }
        }
    }

    /// Fetch with automatic CF bypass via middleware chain.
    /// DEPRECATED: Use the `read` MCP tool instead.
    pub(crate) async fn do_fetch_smart(
        &self,
        input: FetchSmartInput,
        auth: InboundAuth,
    ) -> Result<CallToolResult, McpError> {
        let start = Instant::now();
        let save = input.save_to_file;
        let url = input.url.clone();
        // ox-browser#177 / SEC-CR-018: `client_for` stamps the gate's
        // `ok_secret` decision — see do_fetch.
        let http = self.client_for(auth);

        // Middleware chain handles CF detect + solve + retry automatically.
        match http.get(&input.url).await {
            Ok(resp) => Ok(smart_ok(
                resp.status,
                resp.body,
                "auto",
                false,
                start,
                save,
                &url,
            )),
            Err(e) => Ok(smart_error(start, &e)),
        }
    }
}
#[allow(clippy::too_many_arguments)] // assembles an OK result from independent fields
fn smart_ok(
    status: u16,
    body: String,
    method: &str,
    cf: bool,
    start: Instant,
    save: bool,
    url: &str,
) -> CallToolResult {
    let (body_field, file_path) = if save {
        match ox_core::save::save_response(url, &body) {
            Ok(path) => (None, Some(path.display().to_string())),
            Err(e) => {
                tracing::warn!(error = %e, "failed to save response, returning inline");
                (Some(body), None)
            }
        }
    } else {
        (Some(body), None)
    };
    let r = FetchSmartResult {
        status,
        body: body_field,
        file_path,
        method: method.into(),
        cf_detected: cf,
        elapsed_ms: start.elapsed().as_millis() as u64,
        error: None,
        rate_limited: None,
    };
    let json = serde_json::to_string(&r).unwrap_or_default();
    CallToolResult::success(vec![ContentBlock::text(json)])
}

fn smart_error(start: Instant, e: &ox_http::HttpError) -> CallToolResult {
    let refusal = e.rate_limit_refusal();
    let msg = refusal
        .as_ref()
        .map_or_else(|| e.to_string(), |r| r.message());
    let r = FetchSmartResult {
        status: 0,
        body: None,
        file_path: None,
        method: "direct".into(),
        cf_detected: false,
        elapsed_ms: start.elapsed().as_millis() as u64,
        error: Some(msg),
        rate_limited: refusal,
    };
    let json = serde_json::to_string(&r).unwrap_or_default();
    CallToolResult::error(vec![ContentBlock::text(json)])
}

#[cfg(test)]
#[path = "fetch_tests.rs"]
mod tests;
