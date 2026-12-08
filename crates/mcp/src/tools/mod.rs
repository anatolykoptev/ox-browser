//! MCP tool definitions and routing for ox-browser.

mod analyze;
mod chrome_interact;
mod crawl;
mod fetch;
mod image_search;
mod media_download;
mod read;
mod readability;
mod reverse_search;
mod security;
mod site_audit;
mod solve;

use std::sync::Arc;

use ox_http::read_pipeline::SiteHandler;
use ox_http::{CookieCache, CookieProvider, HttpClient};
use ox_js::EndpointDefaults;
use ox_js::gobrowser_proxy::GoBrowserProxy;
use rmcp::ErrorData as McpError;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::{tool, tool_router};

pub use analyze::AnalyzeInput;
pub use chrome_interact::ChromeInteractInput;
pub use crawl::CrawlInput;
pub use fetch::{FetchInput, FetchSmartInput};
pub use image_search::ImageSearchInput;
pub use media_download::MediaDownloadInput;
pub use read::ReadInput;
pub use readability::ReadabilityInput;
pub use reverse_search::ReverseSearchInput;
pub use security::SecurityScanInput;
pub use site_audit::SiteAuditInput;
pub use solve::SolveCfInput;

/// MCP server exposing ox-browser capabilities as tools.
#[derive(Clone)]
pub struct OxMcpServer {
    pub(crate) provider: Arc<dyn CookieProvider>,
    pub(crate) cache: Arc<CookieCache>,
    pub(crate) http_client: Arc<HttpClient>,
    pub(crate) defaults: EndpointDefaults,
    pub(crate) media_config: ox_media::MediaConfig,
    pub(crate) site_handlers: Arc<Vec<SiteHandler>>,
    pub(crate) gobrowser_proxy: Arc<GoBrowserProxy>,
    pub(crate) tool_router: ToolRouter<Self>,
}

impl OxMcpServer {
    #[allow(clippy::too_many_arguments)] // DI ctor wiring the shared dep set
    pub fn new(
        provider: Arc<dyn CookieProvider>,
        cache: Arc<CookieCache>,
        http_client: Arc<HttpClient>,
        defaults: EndpointDefaults,
        media_config: ox_media::MediaConfig,
        gobrowser_proxy: Arc<GoBrowserProxy>,
    ) -> Self {
        let handlers: Vec<SiteHandler> = ox_js::default_site_handlers();
        Self {
            provider,
            cache,
            http_client,
            defaults,
            media_config,
            site_handlers: Arc::new(handlers),
            gobrowser_proxy,
            tool_router: Self::tool_router(),
        }
    }

    /// The one way tools obtain the shared HTTP client: a per-request view
    /// stamping `auth`'s gate decision on every outgoing Request, so a CF
    /// solve relays ox-browser's go-wowa secret only for an `ok_secret`
    /// caller (ox-browser#177). `auth` arrives as `InboundAuth` — built only
    /// from the gate marker in `chrome_interact::inbound_auth` — so no tool
    /// body can stamp a literal `true` (SEC-CR-018).
    pub(crate) fn client_for(&self, auth: ox_js::inbound_auth::InboundAuth) -> HttpClient {
        self.http_client.with_authenticated(auth.is_authenticated())
    }
}

#[cfg(test)]
#[path = "auth_relay_tests.rs"]
mod auth_relay_tests;

#[cfg(test)]
#[path = "onion_refusal_tests.rs"]
mod onion_refusal_tests;

#[cfg(test)]
#[path = "rate_limited_tests.rs"]
mod rate_limited_tests;

#[cfg(test)]
#[path = "tls_stamp_tests.rs"]
mod tls_stamp_tests;

#[tool_router]
impl OxMcpServer {
    #[tool(
        name = "fetch",
        description = "Stealth HTTP fetch via wreq+BoringSSL with TLS fingerprint impersonation. Supports GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE. Method defaults to GET (or POST when a body is supplied). Returns status, headers, body, and Cloudflare detection info. A public GET/HEAD whose server certificate fails verification (unknown or removed root, expired, hostname mismatch, self-signed) is retried once without verification and returned with tls_verified:false and tls_unverified_reason; pass tls_strict:true to refuse such a page instead."
    )]
    async fn fetch(
        &self,
        Parameters(input): Parameters<FetchInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_fetch(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "fetch_smart",
        description = "DEPRECATED: Use 'read' instead. Returns raw HTML with CF bypass. The 'read' tool provides the same plus automatic content extraction."
    )]
    async fn fetch_smart(
        &self,
        Parameters(input): Parameters<FetchSmartInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_fetch_smart(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "analyze",
        description = "Full site intelligence analysis. Detects 7,000+ technologies via Wappalyzer fingerprinting (with categories and versions). Runs 8 intelligence modules: SEO (OG tags, JSON-LD, hreflang, score), performance (resource hints, preload, lazy loading), accessibility (alt text, ARIA, headings), content (iframes, embeds, structure), media (video/audio sources), fonts (Google/Adobe/custom), PWA (manifest, service worker), and API discovery (endpoints, GraphQL). Returns comprehensive site profile."
    )]
    async fn analyze(
        &self,
        Parameters(input): Parameters<AnalyzeInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_analyze(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "solve_cf",
        description = "Solve a Cloudflare challenge (JS challenge, turnstile, managed) using a headless browser. Returns clearance cookies and user agent for subsequent requests."
    )]
    async fn solve_cf(
        &self,
        Parameters(input): Parameters<SolveCfInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_solve_cf(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "security_scan",
        description = "Passive security audit of a URL. Checks 15+ HTTP security headers, CSP (with bypass detection and A-F grading), cookies (flags, session, tracker detection), CORS, SRI coverage, third-party supply chain risk, and mixed content. Returns Mozilla Observatory-compatible score (0-135) and grade (F to A+) with detailed findings and severity levels."
    )]
    async fn security_scan(
        &self,
        Parameters(input): Parameters<SecurityScanInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_security_scan(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "readability",
        description = "DEPRECATED: Use 'read' instead. The 'read' tool provides the same extraction plus markdown output and anti-bot detection."
    )]
    async fn readability(
        &self,
        Parameters(input): Parameters<ReadabilityInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_readability(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "read",
        description = "Read and extract content from any URL. Returns clean text, markdown, or HTML. Automatically handles Cloudflare bypass, anti-bot detection, retries, and content extraction. Use this as the default tool for reading web pages, articles, blog posts, documentation. A page whose server certificate fails verification (unknown or removed root, expired, hostname mismatch, self-signed) is still returned after one unverified retry, marked tls_verified:false with tls_unverified_reason; pass tls_strict:true to refuse such pages instead."
    )]
    async fn read(
        &self,
        Parameters(input): Parameters<ReadInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_read(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "image_search",
        description = "Search for images across multiple engines with stealth TLS fingerprinting and proxy rotation. Default: bing+ddg+openverse. Opt-in: pexels (needs PEXELS_API_KEY), brave. Returns image URLs, thumbnails, and source pages. Results are fused and deduplicated."
    )]
    async fn image_search(
        &self,
        Parameters(input): Parameters<ImageSearchInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_image_search(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "crawl",
        description = "Site crawler with hybrid (default), sitemap, or BFS discovery. Starts from seed URL, discovers pages via sitemap.xml and links (hybrid), sitemap.xml only, or links only (discovery: bfs). Respects robots.txt, deduplicates URLs and content, converts HTML to markdown. Supports sitemap filtering, date-based filtering, and file output. A page whose server certificate fails verification (unknown or removed root, expired, hostname mismatch, self-signed) is still crawled after one unverified retry, marked tls_verified:false with tls_unverified_reason; pass tls_strict:true to refuse such pages instead."
    )]
    async fn crawl(
        &self,
        Parameters(input): Parameters<CrawlInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_crawl(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "media_download",
        description = "Download video or extract images from any URL. Fetches the page, finds media (video tags, og:video, og:image, img tags, JSON-LD, inline JS), downloads files. For YouTube: parses player data for direct video URLs. Returns file paths and metadata."
    )]
    async fn media_download(
        &self,
        Parameters(input): Parameters<MediaDownloadInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_media_download(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "reverse_image_search",
        description = "Reverse image search — find where an image appears on the web. Submit image URL, get matching pages. Detects stock photo sources. Engines: google_lens, yandex."
    )]
    async fn reverse_image_search(
        &self,
        Parameters(input): Parameters<ReverseSearchInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_reverse_search(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "site_audit",
        description = "Comprehensive site audit with scores and actionable recommendations. Analyzes SEO (meta tags, OG, structured data), performance (compression, caching, lazy loading), accessibility (lang, alt text, headings, ARIA), and security (headers, CSP, cookies, CORS). Returns overall score (0-100), per-category grades (A+ to F), prioritized findings with fix instructions. Use focus parameter to narrow: \"seo\", \"performance\", \"accessibility\", \"security\", or \"all\" (default)."
    )]
    async fn site_audit(
        &self,
        Parameters(input): Parameters<SiteAuditInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_site_audit(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }

    #[tool(
        name = "chrome_interact",
        description = "Headless Chrome page interaction. Navigate to URL, then execute sequential actions: click elements, type text (React-safe), wait for selectors, take screenshots, evaluate JavaScript, press keys. Use for SPA rendering, form filling, JS-dependent content extraction."
    )]
    async fn chrome_interact(
        &self,
        Parameters(input): Parameters<ChromeInteractInput>,
        ctx: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        self.do_chrome_interact(input, chrome_interact::inbound_auth(&ctx.extensions))
            .await
    }
}

/// Test helper: the exact property-name set the MCP server advertises for a
/// registered tool — read from the tool router (the same object `tools/list`
/// serializes), not from `schema_for!` on the input struct, so a drift
/// between the struct and the registered schema cannot stay green.
#[cfg(test)]
pub(crate) fn advertised_properties(tool_name: &str) -> std::collections::BTreeSet<String> {
    let router = OxMcpServer::tool_router();
    let tool = router
        .get(tool_name)
        .unwrap_or_else(|| panic!("tool `{tool_name}` is not registered"));
    tool.input_schema
        .get("properties")
        .and_then(serde_json::Value::as_object)
        .expect("registered input_schema must have a properties object")
        .keys()
        .cloned()
        .collect()
}
