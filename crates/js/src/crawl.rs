//! POST /crawl — site crawling with SSE streaming results.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;

use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::{Json, extract::State};
use ox_crawler::{CrawlConfig, CrawlScope, Crawler};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::inbound_auth::InboundAuth;

/// Crawl request body.
#[derive(Deserialize)]
pub struct CrawlRequest {
    pub url: String,
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub include_markdown: Option<bool>,
    #[serde(default)]
    pub budget: Option<HashMap<String, usize>>,
    /// "bfs", "sitemap" or "hybrid"; omitted means "hybrid".
    #[serde(default)]
    pub discovery: Option<String>,
    #[serde(default)]
    pub sitemap_url: Option<String>,
    #[serde(default)]
    pub sitemap_filter: Option<Vec<String>>,
    #[serde(default)]
    pub sitemap_since: Option<String>,
    #[serde(default)]
    pub sitemap_max_depth: Option<u32>,
    #[serde(default)]
    pub sitemap_max_files: Option<usize>,
    #[serde(default)]
    pub save_to_file: Option<bool>,
    /// Per-call deadline in seconds for the discovery phase (seed/sitemap
    /// fetch). `None` → the designed bound; `Some(s)` → clamped to
    /// `[1, bound]`. The page stream itself is bounded by `max_pages` and
    /// the crawler's per-page timeouts — an SSE body cannot be
    /// deadline-wrapped once produced (issue #147).
    #[serde(default, alias = "timeout_secs")]
    pub timeout: Option<u64>,
    /// `true` refuses pages whose TLS certificate fails verification. Default
    /// `false`: such a public page is retried once without verification and its
    /// result carries `tls_verified: false` plus `tls_unverified_reason`.
    #[serde(default)]
    pub tls_strict: bool,
}

fn default_max_depth() -> u32 {
    3
}
fn default_max_pages() -> usize {
    100
}

/// Summary sent as the final SSE event.
#[derive(Serialize)]
pub struct CrawlSummary {
    pub pages_crawled: usize,
    pub errors: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sitemaps_found: Option<usize>,
    /// Set when hybrid discovery was skipped (e.g. "timeout") and the crawl
    /// ran on link-following alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovery_skipped: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
}

/// Validate a request and build its crawl config. `bound` is the call's
/// overall deadline; hybrid discovery gets at most half of it.
fn crawl_config(
    req: &CrawlRequest,
    bound: std::time::Duration,
) -> Result<CrawlConfig, (StatusCode, String)> {
    let scope = match req.scope.as_deref() {
        Some("same_host") => CrawlScope::SameHost,
        Some("same_domain") | None => CrawlScope::SameDomain,
        Some(other) => {
            return Err((StatusCode::BAD_REQUEST, format!("unknown scope: {other}")));
        }
    };
    let config = CrawlConfig {
        max_depth: req.max_depth,
        max_pages: req.max_pages,
        scope,
        include_markdown: req.include_markdown.unwrap_or(true),
        budget: req.budget.clone().unwrap_or_default(),
        discovery: CrawlConfig::resolve_discovery(req.discovery.clone()),
        discovery_timeout: CrawlConfig::discovery_timeout_for(bound),
        sitemap_url: req.sitemap_url.clone(),
        sitemap_filter: req.sitemap_filter.clone().unwrap_or_default(),
        sitemap_since: req.sitemap_since.clone(),
        sitemap_max_depth: req.sitemap_max_depth.unwrap_or(3),
        sitemap_max_files: req.sitemap_max_files.unwrap_or(50),
        save_to_file: req.save_to_file.unwrap_or(false),
        ..Default::default()
    };
    match config.discovery.as_str() {
        "bfs" | "sitemap" | "hybrid" => Ok(config),
        other => Err((
            StatusCode::BAD_REQUEST,
            format!("unknown discovery mode: {other}, expected bfs/sitemap/hybrid"),
        )),
    }
}

pub async fn crawl(
    State(state): State<AppState>,
    auth: InboundAuth,
    Json(req): Json<CrawlRequest>,
) -> impl IntoResponse {
    let bound =
        ox_http::deadline::resolve_timeout_for(req.timeout, ox_http::deadline::CRAWL_BOUND_SECS);
    let config = crawl_config(&req, bound)?;
    let discovery_mode = config.discovery.clone();
    // ox-browser#177 / SEC-CR-018: `client_for` stamps the gate's
    // `ok_secret` decision — see `fetch`.
    // Crawl is a public read: opt in to the TLS fallback unless `tls_strict`.
    let http = Arc::new(state.client_for(auth).with_tls_fallback(!req.tls_strict));
    let crawler = Crawler::new(http, config);
    // The SSE stream leaves this handler before the crawl finishes, so only
    // the discovery await can be request-bounded here (issue #147).
    let (mut rx, discovery, output_dir) =
        match ox_http::deadline::bounded(bound, crawler.crawl(&req.url)).await {
            ox_http::deadline::CallOutcome::Ok(v) => v,
            ox_http::deadline::CallOutcome::DeadlineExceeded { secs } => {
                return Err((
                    StatusCode::GATEWAY_TIMEOUT,
                    format!("deadline exceeded ({secs}s per-call bound)"),
                ));
            }
        };
    let start = std::time::Instant::now();

    let stream = async_stream::stream! {
        // Emit sitemap discovery event if applicable
        if discovery.sitemaps_found > 0 {
            let sitemap_json = serde_json::json!({
                "phase": "discover",
                "sitemaps_found": discovery.sitemaps_found,
                "urls_found": discovery.urls_total,
                "urls_filtered": discovery.urls_filtered,
            });
            yield Ok::<_, Infallible>(Event::default().event("sitemap").data(sitemap_json.to_string()));
        }

        let mut pages = 0usize;
        let mut errors = 0usize;

        while let Some(result) = rx.recv().await {
            if result.error.is_some() {
                errors += 1;
            } else {
                pages += 1;
            }
            if let Ok(json) = serde_json::to_string(&result) {
                yield Ok::<_, Infallible>(Event::default().event("page").data(json));
            }
        }

        let summary = CrawlSummary {
            pages_crawled: pages,
            errors,
            elapsed_ms: start.elapsed().as_millis() as u64,
            discovery: if discovery_mode != "bfs" { Some(discovery_mode.clone()) } else { None },
            sitemaps_found: if discovery.sitemaps_found > 0 { Some(discovery.sitemaps_found) } else { None },
            discovery_skipped: discovery.skipped.clone(),
            output_dir,
        };
        if let Ok(json) = serde_json::to_string(&summary) {
            yield Ok(Event::default().event("done").data(json));
        }
    };

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crawl_request_defaults() {
        let json = r#"{"url": "https://example.com"}"#;
        let req: CrawlRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.url, "https://example.com");
        assert_eq!(req.max_depth, 3);
        assert_eq!(req.max_pages, 100);
        assert!(req.scope.is_none());
        assert!(req.include_markdown.is_none());
        assert!(req.budget.is_none());
    }

    #[test]
    fn crawl_request_with_options() {
        let json = r#"{
            "url": "https://example.com",
            "max_depth": 5,
            "max_pages": 50,
            "scope": "same_host",
            "include_markdown": false,
            "budget": {"*": 200, "/blog": 10}
        }"#;
        let req: CrawlRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.max_depth, 5);
        assert_eq!(req.max_pages, 50);
        assert_eq!(req.scope.as_deref(), Some("same_host"));
        assert_eq!(req.include_markdown, Some(false));
        let budget = req.budget.unwrap();
        assert_eq!(budget["*"], 200);
        assert_eq!(budget["/blog"], 10);
    }

    #[test]
    fn crawl_summary_serializes() {
        let summary = CrawlSummary {
            pages_crawled: 42,
            errors: 3,
            elapsed_ms: 5000,
            discovery: None,
            sitemaps_found: None,
            discovery_skipped: None,
            output_dir: None,
        };
        let json = serde_json::to_value(&summary).unwrap();
        assert_eq!(json["pages_crawled"], 42);
        assert_eq!(json["errors"], 3);
        assert_eq!(json["elapsed_ms"], 5000);
        // Optional fields omitted when None
        assert!(json.get("discovery").is_none());
        assert!(json.get("sitemaps_found").is_none());
    }

    fn request(json: &str) -> CrawlRequest {
        serde_json::from_str(json).expect("valid request")
    }

    const BOUND: std::time::Duration = std::time::Duration::from_secs(120);

    #[test]
    fn omitted_discovery_in_a_rest_request_means_hybrid() {
        let config = crawl_config(&request(r#"{"url":"https://example.com"}"#), BOUND)
            .expect("valid config");
        assert_eq!(config.discovery, "hybrid");
    }

    #[test]
    fn explicit_discovery_in_a_rest_request_is_kept() {
        for mode in ["bfs", "sitemap", "hybrid"] {
            let json = format!(r#"{{"url":"https://example.com","discovery":"{mode}"}}"#);
            let config = crawl_config(&request(&json), BOUND).expect("valid config");
            assert_eq!(config.discovery, mode);
        }
    }

    #[test]
    fn unknown_discovery_in_a_rest_request_is_rejected() {
        let json = r#"{"url":"https://example.com","discovery":"nope"}"#;
        let err = crawl_config(&request(json), BOUND).expect_err("must be rejected");
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn rest_discovery_budget_is_half_of_a_short_caller_timeout() {
        let config = crawl_config(
            &request(r#"{"url":"https://example.com"}"#),
            std::time::Duration::from_secs(8),
        )
        .expect("valid config");
        assert_eq!(config.discovery_timeout, std::time::Duration::from_secs(4));
    }

    #[test]
    fn crawl_request_invalid_discovery_rejected() {
        let json = r#"{"url":"https://example.com","discovery":"invalid"}"#;
        let req: CrawlRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.discovery.as_deref(), Some("invalid"));
    }

    #[test]
    fn crawl_request_sitemap_params() {
        let json = r#"{
            "url": "https://example.com",
            "discovery": "sitemap",
            "sitemap_filter": ["posts"],
            "sitemap_since": "2026-01-01",
            "save_to_file": true
        }"#;
        let req: CrawlRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.discovery.as_deref(), Some("sitemap"));
        assert_eq!(req.sitemap_filter.as_ref().unwrap()[0], "posts");
        assert_eq!(req.save_to_file, Some(true));
    }
}
