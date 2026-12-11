pub mod body_cap;
mod client;
pub mod cloudflare;
mod config;
pub mod content;
pub mod content_detect;
pub mod content_quality;
pub mod cookie_cache;
pub mod cookie_provider;
#[cfg(all(feature = "quickjs", not(target_arch = "wasm32")))]
pub mod data_island;
pub mod deadline;
mod dom_prepass;
mod error;
pub mod extractor;
pub mod fingerprint;
pub mod handler_reqwest;
pub mod interstitial;
#[cfg(all(feature = "quickjs", not(target_arch = "wasm32")))]
pub mod js_eval;
pub mod json_ld;
mod lightpanda;
pub mod llm;
pub mod metrics;
pub mod metrics_lightpanda;
pub mod metrics_ratelimit;
pub mod middleware;
pub mod middleware_cloudflare;
pub mod middleware_hints;
pub mod middleware_logging;
pub mod middleware_quality;
pub mod middleware_ratelimit;
pub mod middleware_residential;
pub mod middleware_retry;
pub mod middleware_solver;
pub mod middleware_ssrf;
pub mod noise;
mod plain_text;
pub mod profile;
pub mod profile_hints;
pub mod proxy_fallback;
pub mod proxy_health;
pub mod proxy_pool;
pub mod proxy_webshare;
pub mod ratelimit;
pub mod ratelimit_domain;
pub mod read_pipeline;
pub mod render_cache;
mod response;
pub mod retry;
pub mod retry_parse;
pub mod site_reddit;
pub mod solver_byparr;
pub mod solver_gobrowser;
pub mod solver_negcache;
pub mod ssrf_connect;
pub mod tls;
pub mod tls_fallback;
pub mod tor;
#[cfg(test)]
mod tor_e2e_tests;
pub mod url_util;
pub mod wowa_auth;

pub use client::{HttpClient, build_profiled_wreq_client};
pub use cloudflare::{ChallengeType, CloudflareChallenge, detect_cloudflare};
pub use config::HttpConfig;
pub use cookie_cache::CookieCache;
pub use cookie_provider::{CookieProvider, SolvedChallenge};
pub use error::{HttpError, RateLimitRefusal, Result};
pub use handler_reqwest::WreqHandler;
pub use metrics::render as render_metrics;
pub use middleware::{Handler, MiddlewareFn, Request, chain};
pub use middleware_cloudflare::cloudflare_detect_middleware;
pub use middleware_hints::client_hints_middleware;
pub use middleware_logging::logging_middleware;
pub use middleware_quality::quality_check_middleware;
pub use middleware_ratelimit::rate_limit_middleware;
pub use middleware_residential::residential_proxy_middleware;
pub use middleware_retry::retry_middleware;
pub use middleware_solver::{solver_middleware, solver_middleware_with_negcache};
pub use middleware_ssrf::{
    is_private_ip, ssrf_middleware, validate_allowlist, validate_configured_proxy,
    validate_proxy_url, validate_url,
};
pub use profile::{
    BUILTIN_PROFILES, BrowserProfile, ProfileFilter, platform_matched_profile,
    profile_to_emulation, random_profile,
};
pub use profile_hints::{DEFAULT_HEADER_ORDER, browser_headers, client_hints_headers};
pub use proxy_fallback::PROXY_DIAL_FALLBACK_TOTAL;
pub use proxy_health::{HealthConfig, HealthyPool, ProxyHealth};
pub use proxy_pool::{ProxyPool, StaticPool};
pub use proxy_webshare::WebsharePool;
pub use ratelimit::{Limiter, RateLimitConfig};
pub use ratelimit_domain::{DomainConfig, DomainLimiter};
pub use response::HttpResponse;
pub use retry::{RetryConfig, backoff_duration, is_retryable_status, retry_do};
pub use retry_parse::parse_retry_after;
pub use solver_byparr::{ByparrConfig, ByparrSolver};
pub use solver_negcache::{SOLVER_GIVEUP_TOTAL, SolverNegCache, record_solver_giveup};
pub use ssrf_connect::{SsrfBlockedError, SsrfGuardedResolver, ssrf_redirect_policy};
pub use tls_fallback::TlsUnverified;
pub use tor::{TOR_PROXY_ENV, TorProxy, is_onion_host, is_onion_url};
pub use url_util::{extract_domain, extract_host};
pub use wreq::Emulation;
