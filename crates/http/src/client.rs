use std::sync::Arc;
use std::time::Duration;

use wreq::Client;

use crate::handler_reqwest::WreqHandler;
use crate::middleware::{Handler, MiddlewareFn, Request, chain};
use crate::middleware_cloudflare::cloudflare_detect_middleware;
use crate::middleware_hints::client_hints_middleware;
use crate::middleware_logging::logging_middleware;
use crate::middleware_ratelimit::rate_limit_middleware;
use crate::middleware_residential::residential_proxy_middleware;
use crate::middleware_retry::retry_middleware;
use crate::middleware_solver::{solver_middleware, solver_middleware_with_negcache};
use crate::middleware_ssrf::{LookupHost, ssrf_middleware_with, system_lookup};
use crate::profile::{BrowserProfile, profile_to_emulation};
use crate::profile_hints::browser_headers;
use crate::ssrf_connect::{SsrfGuardedResolver, ssrf_redirect_policy, tor_redirect_policy};
use crate::tor::TorProxy;
use crate::{HttpConfig, HttpResponse, Result};

/// The TLS/HTTP2 emulation for `profile`, or an error when the profile's
/// User-Agent claims a Chromium newer than the handshake this build produces.
/// Every client construction from a profile goes through here.
fn checked_emulation(profile: &BrowserProfile) -> Result<Option<wreq::Emulation>> {
    crate::tls::ensure_tls_matches_profile(profile)
        .map_err(crate::HttpError::UnsupportedProfile)?;
    Ok(profile_to_emulation(profile))
}

/// HTTP client that routes requests through a middleware chain.
///
/// When no Phase 1.5 options are set, behavior is identical to v0.1.0:
/// direct wreq calls with timeout, user-agent, redirects, and cookies.
pub struct HttpClient {
    handler: Arc<dyn Handler>,
    config: Arc<HttpConfig>,
    /// Stamped onto every [`Request`] this client builds — see
    /// [`Request::authenticated`]. False unless the caller went through
    /// [`HttpClient::with_authenticated`] with the gate's decision.
    authenticated: bool,
    /// Opt-in to the public-read TLS fallback, stamped onto every [`Request`]
    /// this client builds — see [`Request::tls_fallback`] and
    /// [`HttpClient::with_tls_fallback`]. `false` (strict) unless a public-read
    /// entry point asked for it.
    tls_fallback: bool,
}

impl HttpClient {
    /// Build the client and its middleware chain from config.
    ///
    /// Chain order (outermost first):
    /// `[logging?] -> [rate_limit?] -> [solver?] -> [retry?] -> [residential?] -> [cloudflare?] -> [quality_check] -> [client_hints] -> wreq`
    pub fn new(config: HttpConfig) -> Result<Self> {
        Self::build(config, system_lookup())
    }

    /// [`HttpClient::new`] with the pre-resolve DNS lookup injected, so a test
    /// can drive the REAL chain and handler and count lookups.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_lookup(config: HttpConfig, lookup: LookupHost) -> Result<Self> {
        Self::build(config, lookup)
    }

    fn build(config: HttpConfig, lookup: LookupHost) -> Result<Self> {
        // ONE identity source of truth: when `profile` is set, derive the
        // TLS/HTTP2 Emulation from it via `profile_to_emulation`. The
        // `config.emulation` field is IGNORED when a profile is set — a
        // config naming one browser must not be able to produce another
        // browser's TLS fingerprint. When no profile is set (non-browser
        // clients like the Twitter API client), `config.emulation` is used
        // as-is for TLS fingerprinting without browser identity headers.
        let emulation = if let Some(profile) = config.profile {
            checked_emulation(profile)?
        } else {
            config.emulation.clone()
        };

        let client = Self::build_wreq_client(&config, emulation.as_ref())?;
        // A sibling client with no proxy, used as a direct-connection fallback
        // when the upstream proxy cannot be dialled (a provable proxy-dial
        // failure — the proxy host is dead). The previous 402-triggered
        // degradation has been removed (issue #90).
        let direct_client = Self::build_direct_wreq_client(&config, emulation.as_ref())?;
        // Whether to attach the direct (no-proxy) fallback used on a provable
        // proxy-dial failure. Must cover EVERY path that can route a request
        // through an upstream proxy: the static `proxy_url`, the rotating
        // `proxy_pool`, AND the residential proxy injected per-request by the
        // residential middleware on a CF retry (`middleware_residential.rs:60`
        // sets `retry_req.proxy = Some(self.proxy_url)`). Omitting
        // `residential_proxy` left a residential-only config with no direct
        // sibling, so a dial failure during a residential CF-retry hard-failed
        // the read into a 502 instead of degrading — the May-outage gap.
        let needs_fallback = config.proxy_url.is_some()
            || config.proxy_pool.is_some()
            || config.residential_proxy.is_some();
        let client_has_static_proxy = config.proxy_url.is_some();
        // Tor client for `.onion` targets (ox-browser#188): own proxy, own
        // resolver, own redirect policy — shares nothing with the clients above.
        let tor_client = Self::build_tor_client(&config, emulation.as_ref())?;
        // Public-read TLS fallback pair: no proxy, no cookie jar, same SSRF
        // resolver, and NO redirect following — the handler walks the redirect
        // chain hop by hop, so only the hop that fails verification is retried
        // without it. Only ever used for a request that opted in and carries no
        // credentials.
        let replay = crate::handler_reqwest::ReplayClients {
            strict: wreq_transport_core(
                config.timeout,
                config.max_redirects,
                emulation.as_ref(),
                Upstream::Direct,
                Posture::REPLAY_STRICT,
            )?,
            unverified: wreq_transport_core(
                config.timeout,
                config.max_redirects,
                emulation.as_ref(),
                Upstream::Direct,
                Posture::REPLAY_UNVERIFIED,
            )?,
        };
        let max_redirects = config.max_redirects;
        let max_body_bytes = config.max_body_bytes;
        let base: Arc<dyn Handler> = if let Some(ref pool) = config.proxy_pool {
            Arc::new(
                WreqHandler::with_proxy_pool(
                    client,
                    Arc::clone(pool),
                    client_has_static_proxy,
                    max_redirects,
                    max_body_bytes,
                )
                .with_direct_fallback(direct_client)
                .with_replay_clients(replay.clone())
                .with_tor_opt(tor_client.clone())
                .with_lookup(Arc::clone(&lookup)),
            )
        } else if needs_fallback {
            Arc::new(
                WreqHandler::new(
                    client,
                    client_has_static_proxy,
                    max_redirects,
                    max_body_bytes,
                )
                .with_direct_fallback(direct_client)
                .with_replay_clients(replay.clone())
                .with_tor_opt(tor_client.clone())
                .with_lookup(Arc::clone(&lookup)),
            )
        } else {
            Arc::new(
                WreqHandler::new(
                    client,
                    client_has_static_proxy,
                    max_redirects,
                    max_body_bytes,
                )
                .with_replay_clients(replay)
                .with_tor_opt(tor_client.clone())
                .with_lookup(Arc::clone(&lookup)),
            )
        };

        let middlewares = build_middlewares(&config, lookup);
        let handler = chain(middlewares, base);
        Ok(Self {
            handler,
            config: Arc::new(config),
            authenticated: false,
            tls_fallback: false,
        })
    }

    /// Return a per-inbound-request view whose outgoing [`Request`]s carry
    /// `authenticated` — the gate's `ok_secret` decision (`inbound_auth::
    /// Authenticated`), the same marker `GoBrowserProxy` and
    /// `read_pipeline::chrome_fallback` gate on. The CF solver middleware
    /// reads the flag to decide whether `CookieProvider::solve` may relay
    /// ox-browser's go-wowa secret (ox-browser#177). Cheap: handler and
    /// config are shared `Arc`s.
    #[must_use]
    pub fn with_authenticated(&self, authenticated: bool) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            config: Arc::clone(&self.config),
            authenticated,
            tls_fallback: self.tls_fallback,
        }
    }
    /// Return a view whose outgoing [`Request`]s opt in (`enabled`) to the
    /// public-read TLS fallback ([`crate::tls_fallback`]): on a certificate
    /// verification failure the handler retries ONCE with verification off and
    /// marks the response. Strict (`false`) is the default of every client, so
    /// only an entry point that reads public pages and carries none of our
    /// credentials calls this; the handler still refuses the fallback for a
    /// request with a cookie/authorization header, a body or a proxy.
    #[must_use]
    pub fn with_tls_fallback(&self, enabled: bool) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            config: Arc::clone(&self.config),
            authenticated: self.authenticated,
            tls_fallback: enabled,
        }
    }

    /// The gate decision this client stamps on outgoing [`Request`]s —
    /// `false` unless stamped via [`with_authenticated`](Self::with_authenticated).
    /// `read_pipeline` reads it back so the caller hands over one stamped
    /// client instead of a parallel bool it could desynchronise (SEC-CR-018,
    /// ox-browser#177).
    pub fn is_authenticated(&self) -> bool {
        self.authenticated
    }

    /// Execute a GET request.
    pub async fn get(&self, url: &str) -> Result<HttpResponse> {
        self.request("GET", url, None, None, &[]).await
    }

    /// Execute a GET request with extra headers appended after the defaults.
    pub async fn get_with_headers(
        &self,
        url: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse> {
        self.request("GET", url, None, None, extra_headers).await
    }

    /// Execute a pre-built Request through the middleware chain.
    ///
    /// Use this when you need full control over headers (e.g., Twitter header ordering).
    /// The request's own `authenticated` field is authoritative — it is NOT
    /// overridden by this client's stamp (fail closed).
    pub async fn execute(&self, req: Request) -> Result<HttpResponse> {
        self.handler.handle(req).await
    }

    /// Execute a POST request with a text body and content type.
    pub async fn post(&self, url: &str, body: &str, content_type: &str) -> Result<HttpResponse> {
        self.request(
            "POST",
            url,
            Some(body.as_bytes().to_vec()),
            Some(content_type),
            &[],
        )
        .await
    }

    /// Execute a request with a custom method, optional body, optional
    /// content type, and extra headers appended after the profile defaults.
    ///
    /// This is the general seam — [`get`](Self::get),
    /// [`get_with_headers`](Self::get_with_headers), and
    /// [`post`](Self::post) all delegate here. Callers that need a method
    /// other than GET or POST (PUT, DELETE, PATCH, HEAD, OPTIONS, TRACE)
    /// use this directly.
    ///
    /// `content_type` is added as a `content-type` header ONLY when `body`
    /// is `Some`. If the caller also passes a `content-type` in
    /// `extra_headers`, the caller's value wins and exactly one
    /// `content-type` reaches the handler — `request` resolves the conflict
    /// itself (F6).
    #[allow(clippy::too_many_arguments)]
    pub async fn request(
        &self,
        method: &str,
        url: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse> {
        let mut req = self.build_request(method, url, body, content_type);
        for &(k, v) in extra_headers {
            req.headers.push((k.to_owned(), v.to_owned()));
        }
        // F6: resolve duplicate content-type. `build_request` may have added
        // one from `content_type`; `extra_headers` may append another. Keep
        // exactly one, with the caller's `extra_headers` value winning (the
        // explicit override). Preserves the position of the first entry.
        dedup_content_type(&mut req.headers);
        self.handler.handle(req).await
    }

    /// Build a [`Request`] with profile-based or fallback headers.
    fn build_request(
        &self,
        method: &str,
        url: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> Request {
        let mut headers = if let Some(profile) = self.config.profile {
            browser_headers(profile)
        } else {
            vec![("user-agent".to_owned(), self.config.user_agent.clone())]
        };

        if let Some(ct) = content_type {
            headers.push(("content-type".to_owned(), ct.to_owned()));
        }

        Request {
            method: method.to_owned(),
            url: url.to_owned(),
            headers,
            body,
            proxy: None,
            authenticated: self.authenticated,
            tls_fallback: self.tls_fallback,
            // A fresh fallback budget per logical request.
            tls_fallback_spent: Default::default(),
        }
    }

    /// Expose config for pipeline consumers (e.g. Chrome fallback).
    pub fn config(&self) -> &HttpConfig {
        &self.config
    }

    /// Build the underlying wreq client from config.
    /// `emulation` is the derived Emulation (from profile or config.emulation).
    fn build_wreq_client(
        config: &HttpConfig,
        emulation: Option<&wreq::Emulation>,
    ) -> Result<Client> {
        // C: wreq's `ClientBuilder` defaults `auto_sys_proxy: true`,
        // which installs a `ProxyMatcher::system()` that reads
        // `HTTP_PROXY` / `http_proxy` (and the macOS dynamic store) at
        // build time. Without `.no_proxy()`, an ambient `HTTP_PROXY` —
        // routine in Docker images and CI runners — silently proxies the
        // base client while `client_has_static_proxy` reads false. That
        // breaks the iff the `WreqHandler::new` docstring asserts: every
        // proxy counter under-reports, and the dial fallback is skipped
        // (used_proxy is false), so a dead ambient proxy hard-fails every
        // read instead of degrading. The `.no_proxy()` call inside
        // `wreq_transport_core` (when `proxy` is `None`) clears
        // `auto_sys_proxy`, making the flag a true iff and preventing
        // unlogged ambient-proxy attribution.
        wreq_transport_core(
            config.timeout,
            config.max_redirects,
            emulation,
            Upstream::from_opt(config.proxy_url.as_deref()),
            Posture::VERIFIED_JAR,
        )
    }

    /// Build a wreq client identical to [`build_wreq_client`] but with no
    /// proxy. Used as the direct-connection fallback when the upstream proxy
    /// cannot be dialled (a provable proxy-dial failure).
    fn build_direct_wreq_client(
        config: &HttpConfig,
        emulation: Option<&wreq::Emulation>,
    ) -> Result<Client> {
        wreq_transport_core(
            config.timeout,
            config.max_redirects,
            emulation,
            Upstream::Direct,
            Posture::VERIFIED_JAR,
        )
    }

    /// Build the Tor client for `.onion` targets from `config.tor_proxy`
    /// (`None` → no Tor). Its resolver admits only the proxy host and its
    /// redirect policy stops at the onion boundary; it shares nothing with the
    /// clients above, so a pool, per-request proxy or direct fallback can
    /// never carry an onion name.
    pub(crate) fn build_tor_client(
        config: &HttpConfig,
        emulation: Option<&wreq::Emulation>,
    ) -> Result<Option<Client>> {
        let Some(raw) = config.tor_proxy.as_deref() else {
            return Ok(None);
        };
        let tor = TorProxy::parse(raw)?;
        wreq_transport_core(
            Duration::from_secs(crate::tor::TOR_CLIENT_TIMEOUT_SECS),
            config.max_redirects,
            emulation,
            Upstream::Tor(&tor),
            Posture::VERIFIED_JAR,
        )
        .map(Some)
    }

    /// Test-only constructor: inject a pre-built handler and config directly,
    /// bypassing the wreq client setup. Lets integration tests drive
    /// `read_page_inner` with a mock [`Handler`] without network calls.
    #[cfg(test)]
    pub fn with_handler(handler: Arc<dyn Handler>, config: HttpConfig) -> Self {
        Self {
            handler,
            config: Arc::new(config),
            authenticated: false,
            tls_fallback: false,
        }
    }

    /// Test-only constructor: build the middleware chain from `config` (same
    /// [`build_middlewares`] path as [`HttpClient::new`]) but with a custom
    /// base handler instead of a real wreq client. This lets tests prove the
    /// config→chain wiring is correct without network calls — e.g. that
    /// `cloudflare_detect: false, quality_check: true` raises a genuine CF
    /// challenge as an error, not as content (F-A).
    #[cfg(any(test, feature = "test-utils"))]
    pub fn with_chain(base: Arc<dyn Handler>, config: HttpConfig) -> Self {
        let middlewares = build_middlewares(&config, system_lookup());
        let handler = chain(middlewares, base);
        Self {
            handler,
            config: Arc::new(config),
            authenticated: false,
            tls_fallback: false,
        }
    }
}

/// Build the middleware stack from config, in chain order (outermost first):
/// `[ssrf] -> [logging?] -> [rate_limit?] -> [solver?] -> [retry?] ->
/// [residential?] -> [cloudflare_detect?] -> [quality_check?] ->
/// [client_hints?]`.
///
/// The solver is deliberately OUTSIDE retry (issue #125): one challenged
/// request costs at most one `provider.solve()` call; the solver's resend
/// still traverses the retry subtree.
///
/// Extracted from [`HttpClient::new`] so test constructors can build the
/// real config→chain wiring with a mock base handler (`with_chain`).
fn build_middlewares(config: &HttpConfig, lookup: LookupHost) -> Vec<MiddlewareFn> {
    let mut middlewares: Vec<MiddlewareFn> = Vec::new();

    // Outermost: SSRF protection (before any other processing).
    middlewares.push(ssrf_middleware_with(config.tor_proxy.is_some(), lookup));

    // Logging (only when debug enabled).
    if config.debug {
        middlewares.push(logging_middleware());
    }

    // Rate limiting (before retry, so retries also respect limits).
    if let Some(ref limiter) = config.rate_limiter {
        middlewares.push(rate_limit_middleware(Arc::clone(limiter)));
    }

    // CF solver — OUTSIDE the retry middleware (issue #125): a solve can take
    // 15-25 s, so letting the retry loop re-enter the solver would multiply
    // that cost per request (and burn a go-wowa session per pass). Placing the
    // solver outermost gives one challenged request at most one
    // provider.solve() call structurally; the solver's own post-solve resend
    // still traverses the retry subtree, so transient failures after cookie
    // injection keep their retry budget. The negcache fast-fail check at the
    // top of SolverHandler::handle preserves the storm guard across requests.
    //
    // Use the shared negcache when available so read_pipeline can check
    // is_blocked() and set RenderMode::GiveUp instead of retrying doomed
    // solve attempts.
    if let (Some(provider), Some(cache)) = (&config.cookie_provider, &config.cookie_cache) {
        if let Some(ref nc) = config.solver_negcache {
            middlewares.push(solver_middleware_with_negcache(
                Arc::clone(provider),
                Arc::clone(cache),
                Arc::clone(nc),
            ));
        } else {
            middlewares.push(solver_middleware(Arc::clone(provider), Arc::clone(cache)));
        }
    }

    // Retry with exponential backoff (inside the solver — see above).
    if let Some(ref retry_cfg) = config.retry {
        middlewares.push(retry_middleware(retry_cfg.clone()));
    }

    // Residential proxy retry (between solver and cloudflare_detect).
    // On CF error, retries once with residential IP before falling back to solver.
    if let Some(ref proxy) = config.residential_proxy {
        middlewares.push(residential_proxy_middleware(proxy.clone()));
    }

    // Cloudflare detection — classify blocked responses into CF errors for
    // the solver (CF errors are non-retryable; solver owns re-sends).
    if config.cloudflare_detect {
        middlewares.push(cloudflare_detect_middleware());
    }

    // Quality check: convert anti-bot 200s and non-CF errors (401/403/429/503)
    // to CF challenge errors so the solver middleware can handle them.
    if config.quality_check {
        middlewares.push(crate::middleware_quality::quality_check_middleware());
    }

    // Innermost middleware: auto-inject client hints.
    // ONLY when no profile is set — when a profile is set, `browser_headers()`
    // in `build_request()` provides the complete, coherent header set
    // (including sec-ch-ua). The middleware must not add headers the
    // profile didn't include (e.g. sec-ch-ua-full-version-list, which
    // real Chrome doesn't send on top-level navigation).
    if config.profile.is_none() {
        middlewares.push(client_hints_middleware());
    }

    middlewares
}

/// Ensure exactly one `content-type` header in the vector, with the last
/// value (the caller's `extra_headers` override) winning. Preserves the
/// position of the first `content-type` entry so header ordering for
/// fingerprinting is not disrupted (F6).
fn dedup_content_type(headers: &mut Vec<(String, String)>) {
    // Find the last content-type value (extra_headers wins over build_request's).
    let last_ct = headers
        .iter()
        .rev()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let Some(value) = last_ct else {
        return;
    };
    // Keep the first content-type position, drop the rest, set the winner's value.
    let mut seen = false;
    headers.retain(|(k, _)| {
        if k.eq_ignore_ascii_case("content-type") {
            if !seen {
                seen = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    });
    if let Some(entry) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        entry.1 = value;
    }
}

// ── Shared wreq-client construction seam ────────────────────────────────
//
// Issue #101: the media-download path (`ox-media`) built a bare `wreq::Client`
// with no browser identity, so a WAF that saw a byte-perfect Chrome fetch the
// page then saw a bare Rust client fetch the images/video from the same origin
// — a one-visitor-two-clients correlation signal. This seam is the ONE place
// the transport + identity layer is constructed, shared by `HttpClient`'s own
// builders above and by the public [`build_profiled_wreq_client`] the media
// path adopts. Duplication is what created the gap; this closes it.

/// Shared wreq client construction core: timeout, SSRF connect-time +
/// redirect-hop guards, proxy (or `.no_proxy()` to clear wreq's ambient
/// `HTTP_PROXY` default), cookie store, and TLS/HTTP2 emulation.
///
/// `proxy = None` means "no proxy" and calls `.no_proxy()` (clearing
/// `auto_sys_proxy`). `proxy = Some(url)` attaches a static proxy. Per-request
/// proxy pools / residential proxies are handled by `WreqHandler`, not here.
///
/// The Emulation controls TLS + HTTP/2 ONLY — identity headers are set
/// per-request by the caller via `browser_headers(profile)` (mirroring PR #97:
/// the emulation owns the transport fingerprint, the profile owns the headers,
/// and the two cannot diverge because there is no `.headers(...)` on the
/// Emulation). This function does NOT set `.user_agent()` on the builder.
/// What a wreq client built by [`wreq_transport_core`] sends its traffic to.
#[derive(Clone, Copy)]
enum Upstream<'a> {
    /// No proxy (`.no_proxy()` clears wreq's ambient `HTTP_PROXY`).
    Direct,
    /// A static, canonicalised-on-use proxy URL.
    Proxy(&'a str),
    /// The Tor HTTP tunnel (its own resolver and redirect policy).
    Tor(&'a TorProxy),
}

impl<'a> Upstream<'a> {
    fn from_opt(proxy: Option<&'a str>) -> Self {
        proxy.map_or(Self::Direct, Self::Proxy)
    }
}

/// Cookie jar and certificate-verification choice of a wreq client built by
/// [`wreq_transport_core`]. Every client is `VERIFIED_*` except the one
/// public-read fallback sibling.
#[derive(Clone, Copy)]
struct Posture {
    cookie_store: bool,
    verify_tls: bool,
    /// `false` → the client returns 3xx responses instead of following them.
    follow_redirects: bool,
}
impl Posture {
    /// The normal clients: certificate verification on, in-memory cookie jar.
    const VERIFIED_JAR: Self = Self {
        cookie_store: true,
        verify_tls: true,
        follow_redirects: true,
    };
    /// Verification on, no jar (the media client).
    const VERIFIED_NO_JAR: Self = Self {
        cookie_store: false,
        verify_tls: true,
        follow_redirects: true,
    };
    /// Public-read fallback replay, verified half: re-fetches a hop strictly.
    /// No jar, no redirect following.
    const REPLAY_STRICT: Self = Self {
        cookie_store: false,
        verify_tls: true,
        follow_redirects: false,
    };
    /// Public-read fallback replay, unverified half: verification off for the
    /// ONE hop that failed it; no jar (it can never replay a cookie a verified
    /// attempt stored), no redirect following (every new hop starts strict).
    const REPLAY_UNVERIFIED: Self = Self {
        cookie_store: false,
        verify_tls: false,
        follow_redirects: false,
    };
}
fn wreq_transport_core(
    timeout: Duration,
    max_redirects: usize,
    emulation: Option<&wreq::Emulation>,
    upstream: Upstream<'_>,
    posture: Posture,
) -> Result<Client> {
    let builder = Client::builder().timeout(timeout);
    let mut builder = match upstream {
        // The Tor client: resolves only the
        // proxy host and hands redirects that leave `.onion` back to routing.
        // The shared guarded resolver cannot serve it — it would drop the
        // private answer for `tor`.
        Upstream::Tor(tor) => builder
            .dns_resolver(tor.resolver())
            .redirect(tor_redirect_policy(max_redirects)),
        Upstream::Direct | Upstream::Proxy(_) => builder
            // Connect-time, rebind-resistant IP guard (see crate::ssrf_connect
            // module doc) — filters DNS resolution results, not just the
            // pre-resolve middleware_ssrf check.
            .dns_resolver(SsrfGuardedResolver)
            // Refuses a redirect hop whose target is already a blocked literal
            // IP (the resolver above never sees those — wreq skips DNS
            // resolution entirely for IP-literal hosts) and hands a hop into
            // `.onion` back to routing.
            .redirect(ssrf_redirect_policy(max_redirects)),
    };

    if !posture.follow_redirects {
        builder = builder.redirect(wreq::redirect::Policy::none());
    }
    if posture.cookie_store {
        builder = builder.cookie_store(true);
    }
    if !posture.verify_tls {
        // Certificate AND hostname verification off — public-read fallback
        // only; see `crate::tls_fallback`.
        // `tls_info` hands the handler the peer's leaf certificate so the
        // response can say WHY verification failed.
        builder = builder
            .tls_cert_verification(false)
            .tls_verify_hostname(false)
            .tls_info(true);
    }

    let proxy_url = match upstream {
        Upstream::Direct => None,
        Upstream::Proxy(url) => Some(url),
        Upstream::Tor(tor) => Some(tor.url()),
    };
    if let Some(url) = proxy_url {
        // Same canonicalising builder as the pool and per-request paths: a
        // scheme wreq has no intercept for (any `socks*` — wreq dials it as
        // an HTTP proxy, fails `ProxyConnect`, and issue #179's direct
        // fallback then re-sent from the real IP) or a non-canonical value
        // must be refused, and the wreq error would echo the credentials.
        // `.proxy()` also clears `auto_sys_proxy` (wreq client.rs:1001) —
        // ambient `HTTP(S)_PROXY`/`ALL_PROXY` never applies.
        let proxy = crate::handler_reqwest::build_proxy(url)?;
        builder = builder.proxy(proxy);
    } else {
        // Clear `auto_sys_proxy` so an ambient `HTTP_PROXY` cannot silently
        // proxy a client whose caller believes is direct (see the comment in
        // `build_wreq_client` for the full invariant).
        builder = builder.no_proxy();
    }

    // Browser emulation for TLS/HTTP2 fingerprints.
    if let Some(emu) = emulation {
        builder = builder.emulation(emu.clone());
    }

    // Note: we do NOT set .user_agent() on the builder — headers are
    // managed per-request (profile headers or fallback UA).
    Ok(builder.build()?)
}

/// Build a wreq client carrying the same browser TLS/HTTP2 identity as
/// [`HttpClient`] does for a given [`BrowserProfile`].
///
/// This is the shared seam the media-download path (`ox-media`) adopts instead
/// of building a bare `wreq::Client` (issue #101). It applies
/// [`profile_to_emulation`] (TLS + HTTP/2 fingerprint) plus the SSRF
/// connect-time and redirect-hop guards, and a static proxy when `proxy_url`
/// is non-empty. It does NOT set a User-Agent or client hints on the builder —
/// the caller sets headers per-request via [`browser_headers`] (for browser
/// identity) or its own protocol UA (for the Innertube ANDROID_VR client,
/// whose Android-app identity legitimately differs from a browser's).
///
/// `max_redirects` should match the originating `HttpClient`'s config so the
/// media path behaves identically to the page-fetch path.
pub fn build_profiled_wreq_client(
    profile: &BrowserProfile,
    proxy_url: &str,
    timeout: Duration,
    max_redirects: usize,
) -> Result<Client> {
    let emulation = checked_emulation(profile)?;
    let proxy = if proxy_url.is_empty() {
        None
    } else {
        Some(proxy_url)
    };
    wreq_transport_core(
        timeout,
        max_redirects,
        emulation.as_ref(),
        Upstream::from_opt(proxy),
        Posture::VERIFIED_NO_JAR,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::Request;
    use std::sync::Mutex;

    /// What the handler received: method, body, content-type.
    struct Captured {
        method: String,
        body: Option<Vec<u8>>,
        content_type: Option<String>,
    }

    /// Captures the method, body, and content-type of the request that
    /// reaches the handler, then returns a 200.
    struct CapturingHandler {
        captured: Mutex<Option<Captured>>,
    }

    #[async_trait::async_trait]
    impl Handler for CapturingHandler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            let ct = req
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                .map(|(_, v)| v.clone());
            *self.captured.lock().unwrap() = Some(Captured {
                method: req.method,
                body: req.body,
                content_type: ct,
            });
            Ok(HttpResponse {
                status: 200,
                url: req.url,
                headers: wreq::header::HeaderMap::new(),
                body: String::new(),
                tls_unverified_reason: None,
            })
        }
    }

    fn capture_client() -> (HttpClient, std::sync::Arc<CapturingHandler>) {
        let h = std::sync::Arc::new(CapturingHandler {
            captured: Mutex::new(None),
        });
        let client = HttpClient::with_handler(h.clone(), HttpConfig::default());
        (client, h)
    }

    /// A POST with a body reaches the handler with the correct method,
    /// body bytes, and content-type (issue #114).
    #[tokio::test]
    async fn post_with_body_reaches_handler() {
        let (client, handler) = capture_client();
        let body = br#"{"a":1}"#.to_vec();
        client
            .request(
                "POST",
                "https://example.com/api",
                Some(body.clone()),
                Some("application/json"),
                &[],
            )
            .await
            .unwrap();

        let captured = handler.captured.lock().unwrap().take().unwrap();
        assert_eq!(captured.method, "POST");
        assert_eq!(captured.body.as_deref(), Some(body.as_slice()));
        assert_eq!(captured.content_type.as_deref(), Some("application/json"));
    }

    /// A GET with no method/body is byte-identical to the pre-#114 path —
    /// method is GET, body is None, no content-type header.
    #[tokio::test]
    async fn get_default_is_byte_identical() {
        let (client, handler) = capture_client();
        client.get("https://example.com").await.unwrap();

        let captured = handler.captured.lock().unwrap().take().unwrap();
        assert_eq!(captured.method, "GET");
        assert!(captured.body.is_none(), "no body on default GET");
        assert!(
            captured.content_type.is_none(),
            "no content-type on default GET"
        );
    }

    /// `request` with extra headers appends them after the profile defaults.
    #[tokio::test]
    async fn request_appends_extra_headers() {
        struct HeaderCheckHandler;
        #[async_trait::async_trait]
        impl Handler for HeaderCheckHandler {
            async fn handle(&self, req: Request) -> Result<HttpResponse> {
                assert!(req.header("x-custom").is_some());
                assert_eq!(req.header("x-custom"), Some("val"));
                Ok(HttpResponse {
                    status: 200,
                    url: req.url,
                    headers: wreq::header::HeaderMap::new(),
                    body: String::new(),
                    tls_unverified_reason: None,
                })
            }
        }
        let client = HttpClient::with_handler(
            std::sync::Arc::new(HeaderCheckHandler),
            HttpConfig::default(),
        );
        let resp = client
            .request(
                "GET",
                "https://example.com",
                None,
                None,
                &[("x-custom", "val")],
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
    }

    /// `post` delegates to `request` — same body and content-type arrive.
    #[tokio::test]
    async fn post_delegates_to_request() {
        let (client, handler) = capture_client();
        client
            .post("https://example.com", "{\"x\":42}", "text/plain")
            .await
            .unwrap();

        let captured = handler.captured.lock().unwrap().take().unwrap();
        assert_eq!(captured.method, "POST");
        assert_eq!(captured.body.as_deref(), Some(b"{\"x\":42}".as_slice()));
        assert_eq!(captured.content_type.as_deref(), Some("text/plain"));
    }

    /// F6: when both `content_type` and a `content-type` in `extra_headers`
    /// are supplied, exactly one reaches the handler and the `extra_headers`
    /// value wins. A warning is not a mechanism — `request` resolves the
    /// conflict itself.
    #[tokio::test]
    async fn duplicate_content_type_extra_headers_wins() {
        let (client, handler) = capture_client();
        client
            .request(
                "POST",
                "https://example.com/api",
                Some(b"{}".to_vec()),
                Some("application/json"),
                &[("content-type", "text/xml")],
            )
            .await
            .unwrap();

        let captured = handler.captured.lock().unwrap().take().unwrap();
        assert_eq!(
            captured.content_type.as_deref(),
            Some("text/xml"),
            "extra_headers content-type must win over content_type arg"
        );
    }

    /// F6: when only `content_type` is supplied (no override in
    /// `extra_headers`), exactly one content-type reaches the handler.
    #[tokio::test]
    async fn single_content_type_no_duplicate() {
        let (client, handler) = capture_client();
        client
            .request(
                "POST",
                "https://example.com/api",
                Some(b"{}".to_vec()),
                Some("application/json"),
                &[],
            )
            .await
            .unwrap();

        let captured = handler.captured.lock().unwrap().take().unwrap();
        assert_eq!(
            captured.content_type.as_deref(),
            Some("application/json"),
            "content_type arg must reach the handler when no extra_headers override"
        );
    }
}
