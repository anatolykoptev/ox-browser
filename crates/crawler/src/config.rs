//! Crawler configuration.

use std::collections::HashMap;
use std::time::Duration;

use serde::Deserialize;

use crate::scope::CrawlScope;

/// Discovery mode of a crawl whose request does not name one. The single
/// definition: [`CrawlConfig::default`] and the REST and MCP handlers all
/// resolve an omitted `discovery` through it.
const DEFAULT_DISCOVERY: &str = "hybrid";

/// How long a hybrid crawl waits for sitemap discovery before it continues
/// with link-following alone.
const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// Runtime configuration for a single crawl job.
#[derive(Debug, Clone)]
pub struct CrawlConfig {
    /// Maximum link-follow depth from the seed URL.
    pub max_depth: u32,
    /// Maximum number of pages to crawl.
    pub max_pages: usize,
    /// Number of concurrent fetches.
    pub concurrency: usize,
    /// URL scope filter.
    pub scope: CrawlScope,
    /// Per-domain page budget (domain → max pages).
    pub budget: HashMap<String, usize>,
    /// Whether to honour robots.txt directives.
    pub respect_robots: bool,
    /// Whether to convert HTML to Markdown in results.
    pub include_markdown: bool,
    /// Polite delay between requests in milliseconds.
    pub delay_ms: u64,
    /// Discovery mode: "bfs", "sitemap", or "hybrid" (default: "hybrid").
    pub discovery: String,
    /// Hybrid mode only: give up on sitemap discovery after this long and
    /// crawl from the seed by following links.
    pub discovery_timeout: Duration,
    /// Explicit sitemap URL. None = auto-discover.
    pub sitemap_url: Option<String>,
    /// Filter sitemap index entries by name (contains match).
    pub sitemap_filter: Vec<String>,
    /// Only include URLs with lastmod >= this ISO date.
    pub sitemap_since: Option<String>,
    /// Max recursion depth for sitemap index (default 3, 0 = unlimited).
    pub sitemap_max_depth: u32,
    /// Max number of sitemap files to process (default 50).
    pub sitemap_max_files: usize,
    /// Save page content to files instead of inline.
    pub save_to_file: bool,
}

impl CrawlConfig {
    /// Discovery time budget for a caller that gives the whole call
    /// `caller_bound`: at most the default, and at most half the bound, so a
    /// hybrid crawl whose discovery is skipped still has time to run.
    pub fn discovery_timeout_for(caller_bound: Duration) -> Duration {
        DEFAULT_DISCOVERY_TIMEOUT.min(caller_bound / 2)
    }

    /// Resolve a request's optional `discovery` mode: an explicit value is
    /// kept as is, an omitted one becomes the default mode.
    pub fn resolve_discovery(requested: Option<String>) -> String {
        requested.unwrap_or_else(|| DEFAULT_DISCOVERY.into())
    }
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            max_depth: 3,
            max_pages: 100,
            concurrency: 5,
            scope: CrawlScope::default(),
            budget: HashMap::new(),
            respect_robots: true,
            include_markdown: true,
            delay_ms: 200,
            discovery: DEFAULT_DISCOVERY.into(),
            discovery_timeout: DEFAULT_DISCOVERY_TIMEOUT,
            sitemap_url: None,
            sitemap_filter: Vec::new(),
            sitemap_since: None,
            sitemap_max_depth: 3,
            sitemap_max_files: 50,
            save_to_file: false,
        }
    }
}

/// TOML-friendly section for deserializing crawler defaults from a config
/// file.  Fields use `serde(default)` so partial configs are accepted.
#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct CrawlerSection {
    pub default_max_depth: u32,
    pub default_max_pages: usize,
    pub default_concurrency: usize,
    pub default_delay_ms: u64,
    pub respect_robots: bool,
    pub include_markdown: bool,
}

impl Default for CrawlerSection {
    fn default() -> Self {
        Self {
            default_max_depth: 3,
            default_max_pages: 100,
            default_concurrency: 5,
            default_delay_ms: 200,
            respect_robots: true,
            include_markdown: true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_values() {
        let cfg = CrawlConfig::default();
        assert_eq!(cfg.max_depth, 3);
        assert_eq!(cfg.max_pages, 100);
        assert_eq!(cfg.concurrency, 5);
        assert_eq!(cfg.delay_ms, 200);
        assert!(cfg.respect_robots);
        assert!(cfg.include_markdown);
        assert!(cfg.budget.is_empty());
    }

    #[test]
    fn discovery_timeout_is_capped_by_half_the_caller_bound() {
        assert_eq!(
            CrawlConfig::discovery_timeout_for(Duration::from_secs(120)),
            Duration::from_secs(10)
        );
        assert_eq!(
            CrawlConfig::discovery_timeout_for(Duration::from_secs(8)),
            Duration::from_secs(4)
        );
    }

    #[test]
    fn default_discovery_is_hybrid() {
        assert_eq!(CrawlConfig::default().discovery, "hybrid");
    }

    #[test]
    fn omitted_discovery_resolves_to_hybrid() {
        assert_eq!(CrawlConfig::resolve_discovery(None), "hybrid");
    }

    #[test]
    fn explicit_discovery_is_kept() {
        for mode in ["bfs", "sitemap", "hybrid"] {
            assert_eq!(CrawlConfig::resolve_discovery(Some(mode.into())), mode);
        }
    }

    #[test]
    fn crawler_section_deserializes() {
        let toml_str = r#"
            default_max_depth = 5
            default_concurrency = 10
        "#;
        let section: CrawlerSection = toml::from_str(toml_str).expect("valid TOML");
        assert_eq!(section.default_max_depth, 5);
        assert_eq!(section.default_concurrency, 10);
        // defaults for omitted fields
        assert_eq!(section.default_max_pages, 100);
        assert_eq!(section.default_delay_ms, 200);
        assert!(section.respect_robots);
        assert!(section.include_markdown);
    }
}
