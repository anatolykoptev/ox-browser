use std::sync::Arc;
use std::time::Duration;

use crate::cookie_cache::CookieCache;
use crate::cookie_provider::CookieProvider;
use crate::profile::BrowserProfile;
use crate::proxy_pool::ProxyPool;
use crate::ratelimit_domain::DomainLimiter;
use crate::retry::RetryConfig;
use crate::solver_negcache::SolverNegCache;

/// HTTP client configuration.
///
/// New Phase 1.5 fields all default to `None`/`false`, so existing code
/// using `HttpConfig { timeout, user_agent, proxy_url, max_redirects,
/// ..Default::default() }` continues to work unchanged.
pub struct HttpConfig {
    // --- v0.1.0 fields ---
    pub timeout: Duration,
    pub user_agent: String,
    pub proxy_url: Option<String>,
    pub max_redirects: usize,

    // --- Phase 1.5 fields (all optional for backward compat) ---
    /// Browser profile for realistic headers and client hints.
    pub profile: Option<&'static BrowserProfile>,
    /// Rotating proxy pool (overrides `proxy_url` when set).
    pub proxy_pool: Option<Arc<dyn ProxyPool>>,
    /// Retry configuration for transient failures.
    pub retry: Option<RetryConfig>,
    /// Per-domain rate limiter.
    pub rate_limiter: Option<Arc<DomainLimiter>>,
    /// Enable Cloudflare challenge detection (converts CF responses to errors).
    /// Works best with retry middleware — retries use a different proxy.
    pub cloudflare_detect: bool,
    /// Enable debug logging middleware.
    pub debug: bool,
    /// Browser emulation for TLS/HTTP2 fingerprinting (wreq BoringSSL).
    /// Uses wreq::Emulation (the struct) not wreq_util::Emulation (the enum)
    /// so we can build custom emulations from scratch (tls.rs) for Chrome/Edge
    /// while still using wreq-util presets for Firefox/Safari.
    pub emulation: Option<wreq::Emulation>,
    /// External CF challenge solver. When set with `cloudflare_detect`, solver middleware auto-solves challenges.
    pub cookie_provider: Option<Arc<dyn CookieProvider>>,
    /// Cookie cache for solved CF challenges. Shared across sessions.
    pub cookie_cache: Option<Arc<CookieCache>>,
    /// Residential proxy URL for CF bypass retry.
    ///
    /// When set, the residential proxy middleware retries CF-blocked requests
    /// (except Block) through this proxy before falling back to the headless solver.
    pub residential_proxy: Option<String>,
    /// Enable quality-check middleware (converts 401/403/429/503 to CF challenge errors).
    /// Default: true. Disable for APIs where 403 is a real auth error (e.g., Twitter).
    pub quality_check: bool,
    /// Chrome render endpoint for JS-heavy fallback (e.g. "http://go-wowa:8906/api/v1/chrome/interact").
    pub chrome_render_url: Option<String>,
    /// Sent as `X-Internal-Secret` on chrome-render calls (see
    /// [`crate::wowa_auth`]); empty = none.
    pub chrome_render_secret: String,
    /// Lightpanda CDP endpoint (`ws://host:9222`, or an `http(s)` service base
    /// URL normalised to WebSocket). `None` or an empty configured value means
    /// the escalation hop is disabled; this is the default and causes no
    /// behaviour change.
    ///
    /// The Lightpanda sidecar MUST run with isolated egress: its own
    /// network, with private/reserved ranges rejected at that network
    /// (firewall or egress proxy). ox-browser's landing-URL check only
    /// sees the main frame, and only AFTER Lightpanda has already followed
    /// redirects and fetched subresources — it is defence in depth, not
    /// the egress boundary.
    pub lightpanda_url: Option<String>,
    /// Whole per-page Lightpanda budget: connect, navigation, network-idle
    /// wait, HTML evaluation and target cleanup. Default: 10 seconds.
    pub lightpanda_timeout: Duration,
    /// Per-domain render mode cache (shared, thread-safe).
    pub render_cache: Option<Arc<crate::render_cache::RenderModeCache>>,
    /// Solver negative cache — shared with the solver middleware so read_pipeline
    /// can check `is_blocked` and set `RenderMode::GiveUp` instead of
    /// `RenderMode::Chrome` when the domain is on cooldown.
    pub solver_negcache: Option<Arc<SolverNegCache>>,
    /// Maximum response body size in bytes for the page-fetch surface
    /// (`/fetch`, `/read`, CLI, crawler). Responses whose body exceeds this
    /// are rejected with `HttpError::BodyTooLarge` before the body is fully
    /// buffered, preventing unbounded allocation from attacker-chosen URLs
    /// (issue #117, resource_exhaustion). The media-download surface has its
    /// own per-call cap (`download_to_file::max_size_bytes`) because a media
    /// download legitimately wants a far higher ceiling than a page fetch.
    /// Default: 50 MB (matches webclaw prior art; the largest legitimate
    /// pages are a few MB).
    pub max_body_bytes: u64,
    /// Tor HTTP-tunnel proxy (`OX_TOR_PROXY=http://host:port`). The one place
    /// a private/internal proxy address is accepted, and used ONLY for
    /// `.onion` targets, which are never routed any other way. `None` →
    /// `.onion` targets are refused (`onion_requires_tor`). Validated by
    /// `TorProxy::parse` when the client is built.
    pub tor_proxy: Option<String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(20),
            user_agent: format!("ox-browser/{}", env!("CARGO_PKG_VERSION")),
            proxy_url: None,
            max_redirects: 10,
            profile: None,
            proxy_pool: None,
            retry: None,
            rate_limiter: None,
            cloudflare_detect: false,
            debug: false,
            emulation: None,
            cookie_provider: None,
            cookie_cache: None,
            residential_proxy: None,
            quality_check: true,
            chrome_render_url: None,
            chrome_render_secret: String::new(),
            lightpanda_url: None,
            lightpanda_timeout: Duration::from_secs(10),
            render_cache: None,
            solver_negcache: None,
            max_body_bytes: 50 * 1024 * 1024, // 50 MB — see field doc
            tor_proxy: None,
        }
    }
}
