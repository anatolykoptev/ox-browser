//! MCP tool: crawl — BFS site crawling with streaming results.

use std::sync::Arc;
use std::time::Instant;

use ox_crawler::{CrawlConfig, CrawlResult, CrawlScope, Crawler};
use rmcp::ErrorData as McpError;
use rmcp::model::*;
use serde::{Deserialize, Serialize};

use rmcp::schemars;
use schemars::JsonSchema;

use ox_js::inbound_auth::InboundAuth;

use super::OxMcpServer;

/// Input parameters for the `crawl` tool.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct CrawlInput {
    /// Seed URL to start crawling from.
    pub url: String,
    /// Maximum crawl depth. Default: 3.
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    /// Maximum number of pages to crawl. Default: 50.
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    /// Scope: "same_domain" (default) or "same_host".
    #[serde(default)]
    pub scope: Option<String>,
    /// Include markdown content in results. Default: true.
    #[serde(default)]
    pub include_markdown: Option<bool>,
    /// Discovery mode: "bfs", "sitemap", or "hybrid" (default).
    #[serde(default)]
    pub discovery: Option<String>,
    /// Explicit sitemap URL. Auto-discovers if not set.
    #[serde(default)]
    pub sitemap_url: Option<String>,
    /// Filter sitemap index entries by name substring.
    #[serde(default)]
    pub sitemap_filter: Option<Vec<String>>,
    /// Only URLs with lastmod >= this ISO date.
    #[serde(default)]
    pub sitemap_since: Option<String>,
    /// Save page markdown to files. Default: false.
    #[serde(default)]
    pub save_to_file: Option<bool>,
    /// Set true to refuse pages whose TLS certificate fails verification.
    /// Default false: such a public page is retried once without verification
    /// and its entry carries `tls_verified: false` plus `tls_unverified_reason`.
    #[serde(default)]
    pub tls_strict: bool,
}

fn default_max_depth() -> u32 {
    3
}
fn default_max_pages() -> usize {
    50
}

#[derive(Serialize)]
struct CrawlToolResult {
    pages_crawled: usize,
    errors: usize,
    elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sitemaps_found: Option<usize>,
    /// Set when hybrid discovery was skipped (e.g. "timeout") and the crawl
    /// ran on link-following alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery_skipped: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    output_dir: Option<String>,
    pages: Vec<PageSummary>,
}

#[derive(Serialize)]
struct PageSummary {
    /// `tls_verified: false` + reason when fetched over an unverified connection.
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    tls: Option<ox_http::TlsUnverified>,
    url: String,
    status: u16,
    depth: u32,
    title: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    markdown: String,
    content_length: usize,
    links_found: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_path: Option<String>,
}

impl From<CrawlResult> for PageSummary {
    fn from(r: CrawlResult) -> Self {
        Self {
            tls: r.tls,
            url: r.url,
            status: r.status,
            depth: r.depth,
            title: r.title,
            markdown: r.markdown,
            content_length: r.content_length,
            links_found: r.links_found,
            error: r.error,
            source: r.source,
            file_path: r.file_path,
        }
    }
}

/// Validate the tool input and build its crawl config. `bound` is the call's
/// overall deadline; hybrid discovery gets at most half of it.
fn crawl_config(input: &CrawlInput, bound: std::time::Duration) -> Result<CrawlConfig, McpError> {
    let scope = match input.scope.as_deref() {
        Some("same_host") => CrawlScope::SameHost,
        Some("same_domain") | None => CrawlScope::SameDomain,
        Some(other) => {
            return Err(McpError::invalid_params(
                format!("unknown scope: {other}"),
                None,
            ));
        }
    };
    let config = CrawlConfig {
        max_depth: input.max_depth,
        max_pages: input.max_pages,
        scope,
        include_markdown: input.include_markdown.unwrap_or(true),
        discovery: CrawlConfig::resolve_discovery(input.discovery.clone()),
        discovery_timeout: CrawlConfig::discovery_timeout_for(bound),
        sitemap_url: input.sitemap_url.clone(),
        sitemap_filter: input.sitemap_filter.clone().unwrap_or_default(),
        sitemap_since: input.sitemap_since.clone(),
        save_to_file: input.save_to_file.unwrap_or(false),
        ..Default::default()
    };
    match config.discovery.as_str() {
        "bfs" | "sitemap" | "hybrid" => Ok(config),
        other => Err(McpError::invalid_params(
            format!("unknown discovery mode: {other}, expected bfs/sitemap/hybrid"),
            None,
        )),
    }
}

impl OxMcpServer {
    pub(crate) async fn do_crawl(
        &self,
        input: CrawlInput,
        auth: InboundAuth,
    ) -> Result<CallToolResult, McpError> {
        let start = Instant::now();

        let config = crawl_config(
            &input,
            std::time::Duration::from_secs(ox_http::deadline::CRAWL_BOUND_SECS),
        )?;
        let discovery_mode = config.discovery.clone();
        // ox-browser#177 / SEC-CR-018: `client_for` stamps the gate's
        // `ok_secret` decision — see do_fetch.
        // Crawl is a public read: opt in to the TLS fallback unless `tls_strict`.
        let http = Arc::new(self.client_for(auth).with_tls_fallback(!input.tls_strict));
        let crawler = Crawler::new(http, config);
        let (mut rx, discovery, output_dir) = crawler.crawl(&input.url).await;

        let mut pages = Vec::new();
        let mut error_count = 0usize;

        while let Some(result) = rx.recv().await {
            if result.error.is_some() {
                error_count += 1;
            }
            pages.push(PageSummary::from(result));
        }

        let result = CrawlToolResult {
            pages_crawled: pages.len() - error_count,
            errors: error_count,
            elapsed_ms: start.elapsed().as_millis() as u64,
            discovery: if discovery_mode != "bfs" {
                Some(discovery_mode)
            } else {
                None
            },
            sitemaps_found: if discovery.sitemaps_found > 0 {
                Some(discovery.sitemaps_found)
            } else {
                None
            },
            discovery_skipped: discovery.skipped.clone(),
            output_dir,
            pages,
        };

        let json =
            serde_json::to_string(&result).unwrap_or_else(|e| format!(r#"{{"error":"{}"}}"#, e));
        Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOUND: std::time::Duration = std::time::Duration::from_secs(120);

    fn input(json: &str) -> CrawlInput {
        serde_json::from_str(json).expect("valid input")
    }

    #[test]
    fn omitted_discovery_in_an_mcp_call_means_hybrid() {
        let config =
            crawl_config(&input(r#"{"url":"https://example.com"}"#), BOUND).expect("valid config");
        assert_eq!(config.discovery, "hybrid");
    }

    #[test]
    fn explicit_discovery_in_an_mcp_call_is_kept() {
        for mode in ["bfs", "sitemap", "hybrid"] {
            let json = format!(r#"{{"url":"https://example.com","discovery":"{mode}"}}"#);
            let config = crawl_config(&input(&json), BOUND).expect("valid config");
            assert_eq!(config.discovery, mode);
        }
    }

    #[test]
    fn unknown_discovery_in_an_mcp_call_is_rejected() {
        let json = r#"{"url":"https://example.com","discovery":"nope"}"#;
        assert!(crawl_config(&input(json), BOUND).is_err());
    }
}
