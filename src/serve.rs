//! HTTP API server startup logic, extracted to keep main.rs small.

use std::sync::Arc;
use std::time::Duration;

use ox_http::metrics::SSRF_ALLOWLIST_ENTRIES;
use ox_http::metrics::set_gauge;
use ox_http::validate_allowlist;
use ox_http::{DomainLimiter, HttpClient, cookie_cache, ratelimit_domain, solver_negcache};
use ox_js::EndpointDefaults;

use crate::config::{self, ServerConfig};

/// Start the HTTP API server with the given configuration.
pub async fn run(config: ServerConfig) -> anyhow::Result<()> {
    // SSRF allowlist startup validation (issue #28): fail fast before binding
    // any port if the operator allowlisted a private/loopback/link-local/
    // metadata IP or an unparseable entry. A security guard that silently
    // drops a bad entry gives a false sense of safety — refuse to start.
    let allowlist_count = validate_allowlist()?;
    set_gauge(&SSRF_ALLOWLIST_ENTRIES, allowlist_count as u64);
    if allowlist_count > 0 {
        tracing::info!(
            entries = allowlist_count,
            "SSRF allowlist validated: {} entries passed",
            allowlist_count
        );
    }

    let cache = config::build_cookie_cache(&config);
    let provider = config::build_cookie_provider(&config);

    let (mut http_config, media_config) = prepare_proxy_config(&config, config::proxy_disabled())?;

    // Tor HTTP tunnel for .onion targets (ox-browser#188): malformed config
    // fails startup like the SSRF allowlist above. Independent of
    // PROXY_DISABLED — it never carries clearnet traffic.
    if let Some(tor) = ox_http::TorProxy::from_env()? {
        tracing::info!(proxy = tor.url(), "Tor tunnel enabled for .onion targets");
        http_config.tor_proxy = Some(tor.url().to_owned());
    } else {
        tracing::info!("OX_TOR_PROXY unset: .onion targets are refused (onion_requires_tor)");
    }
    http_config.cookie_provider = Some(Arc::clone(&provider));
    http_config.cookie_cache = Some(Arc::clone(&cache));

    // Cookie cache TTL-based eviction (issue #17): without a periodic sweep,
    // entries accumulate per domain forever. Mirror the negcache spawn below.
    cookie_cache::spawn_eviction_task(Arc::clone(&cache), Duration::from_secs(60));

    // Chrome fallback for JS-rendered pages
    if let Ok(url) = std::env::var("GO_BROWSER_URL") {
        http_config.chrome_render_url = Some(format!("{url}/api/v1/chrome/interact"));
        http_config.chrome_render_secret = ox_http::wowa_auth::secret_from_env();
    }
    let render_cache = Arc::new(ox_http::render_cache::RenderModeCache::default());
    // Render cache TTL-based eviction (issue #18): without a periodic sweep,
    // entries accumulate per domain forever. Mirror the cookie cache spawn above.
    ox_http::render_cache::spawn_eviction_task(Arc::clone(&render_cache), Duration::from_secs(60));
    http_config.render_cache = Some(render_cache);

    // Solver negative cache — shared between the solver middleware and read_pipeline
    // so both can check is_blocked() and the pipeline can set RenderMode::GiveUp.
    let negcache = Arc::new(solver_negcache::SolverNegCache::default());
    http_config.solver_negcache = Some(Arc::clone(&negcache));
    solver_negcache::spawn_eviction_task(Arc::clone(&negcache), solver_negcache::DEFAULT_COOLDOWN);

    // Per-domain rate limits.
    let domain_configs = config.ratelimit.to_domain_configs();
    if !domain_configs.is_empty() {
        let rate_limiter = Arc::new(DomainLimiter::new(domain_configs));
        // Periodic eviction of stale per-domain entries so a long-running
        // server doesn't accumulate them forever (issue #20,
        // resource_exhaustion). Mirrors the negcache/cookie-cache spawns.
        ratelimit_domain::spawn_eviction_task(Arc::clone(&rate_limiter), Duration::from_secs(60));
        http_config.rate_limiter = Some(rate_limiter);
        tracing::info!(
            "initialized domain rate limiter with {} rules",
            config.ratelimit.rules.len()
        );
    }

    // Initialize proxy pool from Webshare API if key is available.
    // Skipped entirely when PROXY_DISABLED is set to avoid contacting the Webshare API.
    if !config::proxy_disabled()
        && let Ok(api_key) = std::env::var("WEBSHARE_API_KEY")
        && !api_key.is_empty()
    {
        match ox_http::WebsharePool::new(&api_key).await {
            Ok(pool) => {
                let health_cfg = config.proxy.health.to_health_config();
                let cooldown = health_cfg.cooldown;
                let healthy = Arc::new(ox_http::HealthyPool::new(Arc::new(pool), health_cfg));
                // Periodic eviction of stale deactivated proxy entries so a
                // long-running server doesn't accumulate rotated-out Webshare
                // proxies forever (issue #21, resource_exhaustion). Mirrors the
                // negcache/cookie-cache spawns.
                ox_http::proxy_health::spawn_eviction_task(Arc::clone(&healthy), cooldown);
                http_config.proxy_pool = Some(healthy);
                tracing::info!("initialized Webshare proxy pool with health tracking");
            }
            Err(e) => {
                tracing::warn!(error = %e, "failed to init Webshare pool, continuing without proxies");
            }
        }
    }

    let _crawler_defaults = &config.crawler;
    tracing::info!(
        "crawler defaults: depth={}, pages={}, concurrency={}",
        _crawler_defaults.default_max_depth,
        _crawler_defaults.default_max_pages,
        _crawler_defaults.default_concurrency,
    );

    let defaults = EndpointDefaults {
        fetch_timeout_secs: config.fetch.default_timeout_secs,
        smart_timeout_secs: config.fetch.smart_timeout_secs,
        image_max_results: config.images.default_max_results,
        image_min_width: config.images.default_min_width,
        reverse_max_results: 20,
    };

    let gobrowser_url = config
        .solver
        .go_browser_url
        .clone()
        .or_else(|| std::env::var("GO_BROWSER_URL").ok())
        .filter(|u| !u.is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8906".to_string());

    tracing::info!(url = %gobrowser_url, "go-browser proxy for /chrome/interact");
    let gobrowser_proxy = Arc::new(ox_js::gobrowser_proxy::GoBrowserProxy::new(
        gobrowser_url,
        &ox_http::wowa_auth::secret_from_env(),
    ));

    let http_client = Arc::new(HttpClient::new(http_config)?);
    let state = ox_js::AppState::new(
        provider,
        cache,
        http_client,
        defaults.clone(),
        media_config.clone(),
        Arc::clone(&gobrowser_proxy),
    );
    let gate = ox_js::inbound_auth::Gate::new(ox_js::inbound_auth::AuthConfig::from_env());
    let hosts = ox_js::host_guard::HostAllowlist::new(&config.server.allowed_hosts_from_env())
        .with_mode(ox_js::host_guard::Mode::from_env_value(
            std::env::var(ox_js::host_guard::MODE_ENV).ok().as_deref(),
        ));
    hosts.log_effective();
    let app = build_app(state, defaults, media_config, gobrowser_proxy, gate, hosts);

    // Background task: clean up media files older than 7 days (runs every 24h)
    ox_media::cleanup::spawn_cleanup_task();

    let addr = format!("{}:{}", config.server.bind, config.server.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("ox-browser server listening on {addr} (REST + MCP)");
    // ConnectInfo gives the auth gate the caller IP for its first-sighting log.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;

    Ok(())
}

/// Build the http and media configs `run` serves with, with every
/// operator-configured proxy validated (issue #189). `proxy_disabled`
/// (`PROXY_DISABLED`) clears the http-side proxies; the media proxy is
/// validated regardless because the media path dials it either way.
fn prepare_proxy_config(
    config: &ServerConfig,
    proxy_disabled: bool,
) -> anyhow::Result<(ox_http::HttpConfig, ox_media::MediaConfig)> {
    let mut http_config = config::build_http_config(config);
    if proxy_disabled {
        tracing::warn!("PROXY_DISABLED set — all outbound proxy disabled, fetching direct");
        ox_http::metrics::set_gauge(&ox_http::metrics::PROXY_DISABLED, 1);
        http_config.proxy_url = None;
        http_config.residential_proxy = None;
        http_config.proxy_pool = None;
    } else {
        ox_http::metrics::set_gauge(&ox_http::metrics::PROXY_DISABLED, 0);
        apply_configured_proxies(config, &mut http_config)?;
    }
    let media_config = config.media.to_media_config();
    validate_media_proxy(&media_config)?;
    Ok((http_config, media_config))
}

/// Issue #189: every operator-configured proxy URL goes through the same
/// gate `build_proxy` applies at client-build — here at startup, so a bad
/// value (every `socks*` scheme included) refuses startup with its SOURCE
/// named and the URL's userinfo never echoed. Fills `http_config.proxy_url`
/// and the `RESIDENTIAL_PROXY_URL` env fallback while it validates. A blank
/// (empty / whitespace-only) value is unset. Called only when
/// `PROXY_DISABLED` is unset; the one-shot CLI `--proxy` is gated at its own
/// call sites (`cli.rs`, `fetch.rs`).
///
/// The residential proxy is dialled as a per-request `req.proxy`, so at
/// runtime it also meets the caller-grade private-host veto
/// (`validate_proxy_url`). Applying that same rule here refuses a private
/// residential proxy missing from `OX_PROXY_ALLOWLIST` at startup instead of
/// failing every Cloudflare retry. `[proxy].url` is not dialled that way and
/// keeps accepting private operator proxies (sidecars, tor-privoxy).
fn apply_configured_proxies(
    config: &ServerConfig,
    http_config: &mut ox_http::HttpConfig,
) -> anyhow::Result<()> {
    if let Some(proxy) = config::non_blank(config.proxy.url.clone()) {
        ox_http::validate_configured_proxy("[proxy].url / PROXY_URL", &proxy)?;
        http_config.proxy_url = Some(proxy);
    }
    // Env fallback for residential proxy (e.g. RESIDENTIAL_PROXY_URL=http://host:port).
    let (residential, source) = match config::non_blank(http_config.residential_proxy.take()) {
        Some(v) => (Some(v), "[proxy].residential_url"),
        None => (
            config::non_blank(std::env::var("RESIDENTIAL_PROXY_URL").ok()),
            "RESIDENTIAL_PROXY_URL",
        ),
    };
    if let Some(ref proxy) = residential {
        ox_http::validate_configured_proxy(source, proxy)?;
        ox_http::validate_proxy_url(proxy).map_err(|e| {
            anyhow::anyhow!(
                "{source}: {e} (the residential proxy is dialled per request, so a private \
                 address must be listed in {})",
                ox_http::middleware_ssrf::PROXY_ALLOWLIST_ENV
            )
        })?;
    }
    http_config.residential_proxy = residential;
    Ok(())
}

/// The media-download proxy (`[media].proxy_url`, overridden by the
/// `MEDIA_PROXY_URL` env) gets the same startup gate (issue #189).
fn validate_media_proxy(media_config: &ox_media::MediaConfig) -> anyhow::Result<()> {
    if media_config.proxy_url.is_empty() {
        return Ok(());
    }
    let source = if std::env::var_os("MEDIA_PROXY_URL").is_some() {
        "MEDIA_PROXY_URL"
    } else {
        "[media].proxy_url"
    };
    ox_http::validate_configured_proxy(source, &media_config.proxy_url)?;
    Ok(())
}

/// Assemble the served app: the REST router merged with the MCP router,
/// wrapped by the inbound auth gate (ox_js::inbound_auth) and then, outermost,
/// by the `Host` allowlist (ox_js::host_guard), so every route and every
/// unmatched path goes through both and a foreign `Host` is refused before any
/// credential is looked at. `run` and the tests below both call this, so
/// removing either layer here turns a test RED.
#[allow(clippy::too_many_arguments)] // DI ctor wiring the shared dep set
pub(crate) fn build_app(
    state: ox_js::AppState,
    defaults: EndpointDefaults,
    media_config: ox_media::MediaConfig,
    gobrowser_proxy: Arc<ox_js::gobrowser_proxy::GoBrowserProxy>,
    gate: ox_js::inbound_auth::Gate,
    hosts: ox_js::host_guard::HostAllowlist,
) -> axum::Router {
    let rest_router = ox_js::router(state.clone());
    let mcp_router = ox_mcp::build_mcp_router(
        state.provider.clone(),
        state.cache.clone(),
        state.http_client.clone(),
        defaults,
        media_config,
        gobrowser_proxy,
    );
    let gated = ox_js::inbound_auth::protect(rest_router.merge(mcp_router), gate);
    ox_js::host_guard::protect_hosts(gated, hosts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ox_js::inbound_auth::{AuthConfig, Gate, Mode};
    use tower::ServiceExt;

    struct NoSolver;

    #[async_trait::async_trait]
    impl ox_http::CookieProvider for NoSolver {
        async fn solve(
            &self,
            _url: &str,
            _ct: ox_http::ChallengeType,
            _authenticated: bool,
        ) -> Result<ox_http::SolvedChallenge, String> {
            Err("none".into())
        }
    }

    fn app() -> axum::Router {
        app_with("http://127.0.0.1:1".into(), "", Mode::Enforce)
    }

    /// The served app with go-wowa at `wowa_url`, ox-browser's outbound go-wowa
    /// secret `wowa_secret`, and the inbound gate in `mode` (inbound secret "s").
    fn app_with(wowa_url: String, wowa_secret: &str, mode: Mode) -> axum::Router {
        app_with_http(wowa_url, wowa_secret, mode, ox_http::HttpConfig::default())
    }

    /// `app_with` plus a custom HttpConfig for the shared HttpClient (used to
    /// point the /read chrome fallback at a capture server).
    fn app_with_http(
        wowa_url: String,
        wowa_secret: &str,
        mode: Mode,
        http_cfg: ox_http::HttpConfig,
    ) -> axum::Router {
        app_with_hosts(wowa_url, wowa_secret, mode, http_cfg, &[])
    }

    /// `app_with_http` plus extra `Host` allowlist entries.
    fn app_with_hosts(
        wowa_url: String,
        wowa_secret: &str,
        mode: Mode,
        http_cfg: ox_http::HttpConfig,
        extra_hosts: &[String],
    ) -> axum::Router {
        app_with_guard(
            wowa_url,
            wowa_secret,
            mode,
            http_cfg,
            ox_js::host_guard::HostAllowlist::new(extra_hosts),
        )
    }

    /// `app_with_hosts` with a ready-made `Host` allowlist (carries its mode).
    fn app_with_guard(
        wowa_url: String,
        wowa_secret: &str,
        mode: Mode,
        http_cfg: ox_http::HttpConfig,
        allow: ox_js::host_guard::HostAllowlist,
    ) -> axum::Router {
        let proxy = Arc::new(ox_js::gobrowser_proxy::GoBrowserProxy::new(
            wowa_url,
            wowa_secret,
        ));
        let state = ox_js::AppState::new(
            Arc::new(NoSolver),
            Arc::new(cookie_cache::CookieCache::new(Duration::from_secs(60))),
            Arc::new(HttpClient::new(http_cfg).unwrap()),
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            Arc::clone(&proxy),
        );
        let gate = Gate::new(AuthConfig {
            internal_secret: "s".into(),
            mcp_token: String::new(),
            mode,
            allow_insecure: false,
        });
        build_app(
            state,
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            proxy,
            gate,
            allow,
        )
    }

    async fn status(a: &axum::Router, method: &str, path: &str, secret: Option<&str>) -> u16 {
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(s) = secret {
            b = b.header("x-internal-secret", s);
        }
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
        a.clone()
            .oneshot(b.body(axum::body::Body::from(body)).unwrap())
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// The real served app (REST + MCP, as `run` builds it) is gated.
    ///
    /// Falsification: drop `ox_js::inbound_auth::protect(..)` in `build_app`
    /// (return the bare merge) and the unauthenticated rows return the
    /// handlers' statuses → RED. The `/mcp` row is the MCP router itself:
    /// with the right secret it answers the initialize call (not 404),
    /// proving the merged MCP route is what the gate is in front of.
    #[tokio::test]
    async fn served_app_is_gated_including_mcp() {
        let a = app();
        for (m, p) in [
            ("POST", "/mcp"),
            ("POST", "/fetch"),
            ("GET", "/metrics"),
            ("POST", "/nope"),
        ] {
            assert_eq!(
                status(&a, m, p, None).await,
                401,
                "{m} {p} without credential"
            );
        }
        assert_eq!(status(&a, "GET", "/health", None).await, 200);
        let mcp = status(&a, "POST", "/mcp", Some("s")).await;
        assert!(
            mcp != 401 && mcp != 404,
            "authenticated POST /mcp = {mcp}, want the MCP router"
        );
    }

    /// POST /mcp initialize (authenticated) with an explicit `Host`.
    async fn mcp_status_with_host(a: &axum::Router, host: &str) -> u16 {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
        a.clone()
            .oneshot(
                axum::http::Request::post("/mcp")
                    .header("host", host)
                    .header("x-internal-secret", "s")
                    .header("content-type", "application/json")
                    .header("accept", "application/json, text/event-stream")
                    .body(axum::body::Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// RUSTSEC-2026-0189 (DNS rebinding): the MCP endpoint answers 403 to a
    /// foreign `Host` even with valid credentials, admits loopback, and
    /// admits an operator-listed authority only when it is configured.
    ///
    /// Falsification: in `build_app` return `gated` instead of
    /// `ox_js::host_guard::protect_hosts(gated, hosts)` and the foreign-host
    /// rows return the MCP handler's status instead of 403 -> RED.
    #[tokio::test]
    async fn mcp_rejects_foreign_host_and_admits_configured_ones() {
        let build = |hosts: &[String]| {
            app_with_hosts(
                "http://127.0.0.1:1".into(),
                "",
                Mode::Enforce,
                ox_http::HttpConfig::default(),
                hosts,
            )
        };
        let default = build(&[]);
        assert_eq!(mcp_status_with_host(&default, "attacker.test").await, 403);
        assert_eq!(
            mcp_status_with_host(&default, "attacker.test:8901").await,
            403
        );
        assert_eq!(mcp_status_with_host(&default, "mesh.test:8901").await, 403);
        for ok in [
            "localhost",
            "localhost:8901",
            "127.0.0.1:8901",
            "[::1]:8901",
        ] {
            assert_eq!(mcp_status_with_host(&default, ok).await, 200, "{ok}");
        }
        let extra = build(&["mesh.test:8901".to_string()]);
        assert_eq!(mcp_status_with_host(&extra, "mesh.test:8901").await, 200);
        assert_eq!(mcp_status_with_host(&extra, "mesh.test:9999").await, 403);
        assert_eq!(mcp_status_with_host(&extra, "attacker.test").await, 403);
        assert_eq!(mcp_status_with_host(&extra, "localhost").await, 200);
    }

    /// The MCP transport caps the POST body at `MCP_MAX_REQUEST_BODY_BYTES`:
    /// an authenticated request one byte over is refused with 413, one at the
    /// cap is not (it fails JSON-RPC parsing instead, never 413).
    ///
    /// Falsification: drop `.with_max_request_body_bytes(..)` in
    /// `build_mcp_router` (rmcp's own default is 4 MiB) and the over-cap row
    /// is no longer 413 -> RED.
    #[tokio::test]
    async fn mcp_rejects_oversized_body() {
        let a = app();
        let post = |len: usize| {
            let a = a.clone();
            async move {
                a.oneshot(
                    axum::http::Request::post("/mcp")
                        .header("host", "localhost")
                        .header("x-internal-secret", "s")
                        .header("content-type", "application/json")
                        .header("accept", "application/json, text/event-stream")
                        .body(axum::body::Body::from(vec![b'x'; len]))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status()
                .as_u16()
            }
        };
        assert_eq!(post(ox_mcp::MCP_MAX_REQUEST_BODY_BYTES + 1).await, 413);
        assert_ne!(post(ox_mcp::MCP_MAX_REQUEST_BODY_BYTES).await, 413);
    }
    fn host_app(extra: &[&str]) -> axum::Router {
        let extra: Vec<String> = extra.iter().map(|h| (*h).to_owned()).collect();
        app_with_hosts(
            "http://127.0.0.1:1".into(),
            "",
            Mode::Enforce,
            ox_http::HttpConfig::default(),
            &extra,
        )
    }

    /// `method path` with a valid credential and an explicit (or absent) `Host`.
    async fn host_status(a: &axum::Router, method: &str, path: &str, host: Option<&str>) -> u16 {
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("x-internal-secret", "s")
            .header("content-type", "application/json");
        if let Some(h) = host {
            b = b.header("host", h);
        }
        a.clone()
            .oneshot(b.body(axum::body::Body::from("{}")).unwrap())
            .await
            .unwrap()
            .status()
            .as_u16()
    }

    /// DNS rebinding on the REST surface: a foreign `Host` is 403 on the
    /// fetching routes even with a valid credential; loopback (any port) and
    /// an operator-listed name reach the handlers.
    ///
    /// Falsification: in `build_app` return `gated` instead of
    /// `ox_js::host_guard::protect_hosts(gated, hosts)` -> the foreign-host
    /// rows reach the handlers (not 403) -> RED.
    #[tokio::test]
    async fn rest_rejects_foreign_host_and_admits_loopback_and_listed() {
        let a = host_app(&["svc.test"]);
        for path in ["/read", "/fetch", "/solve", "/crawl", "/chrome/interact"] {
            for host in ["attacker.test", "attacker.test:8901", "svc.test.evil.test"] {
                assert_eq!(
                    host_status(&a, "POST", path, Some(host)).await,
                    403,
                    "{path} {host}"
                );
            }
            for host in [
                "localhost:8901",
                "127.0.0.1:8901",
                "[::1]:8901",
                "svc.test:8901",
            ] {
                assert_ne!(
                    host_status(&a, "POST", path, Some(host)).await,
                    403,
                    "{path} {host}"
                );
            }
        }
        for host in [
            "localhost",
            "localhost:8901",
            "127.0.0.1:8901",
            "[::1]:8901",
            "svc.test",
        ] {
            assert_eq!(
                host_status(&a, "GET", "/health", Some(host)).await,
                200,
                "{host}"
            );
        }
        assert_eq!(
            host_status(&a, "GET", "/health", Some("attacker.test")).await,
            403
        );
    }

    /// A request with no `Host` (and no URI authority) is refused.
    ///
    /// Falsification: in `HostAllowlist::admits_request`
    /// (crates/js/src/host_guard.rs) return `true` instead of `seen` -> RED.
    #[tokio::test]
    async fn missing_host_is_forbidden() {
        let a = host_app(&[]);
        for (m, p) in [("GET", "/health"), ("POST", "/read"), ("POST", "/mcp")] {
            assert_eq!(host_status(&a, m, p, None).await, 403, "{m} {p}");
        }
    }

    /// Case-insensitive names, bracketed IPv6, port-specific entries.
    ///
    /// Falsification: drop `.to_ascii_lowercase()` in `parse_authority`
    /// (crates/js/src/host_guard.rs) -> the upper-case rows are 403 -> RED.
    /// Compare `e.port == a.port` unconditionally in `HostAllowlist::admits`
    /// (never treat a portless entry as any-port) -> the any-port rows -> RED.
    #[tokio::test]
    async fn host_matching_is_case_insensitive_port_aware_and_ipv6_safe() {
        let a = host_app(&["Mesh.Test", "pinned.test:8901"]);
        for ok in [
            "MESH.test",
            "mesh.test:1",
            "mesh.test:8901",
            "pinned.test:8901",
            "PINNED.TEST:8901",
            "[::1]:9",
            "[0:0:0:0:0:0:0:1]",
            "LOCALHOST:8901",
        ] {
            assert_eq!(
                host_status(&a, "GET", "/health", Some(ok)).await,
                200,
                "{ok}"
            );
        }
        for bad in [
            "pinned.test:9999",
            "pinned.test",
            "::1",
            "[::2]:8901",
            "mesh.test:x",
        ] {
            assert_eq!(
                host_status(&a, "GET", "/health", Some(bad)).await,
                403,
                "{bad}"
            );
        }
    }

    /// Absolute-form request line and `Host` disagree: both must be admitted.
    #[tokio::test]
    async fn host_header_and_uri_authority_must_both_be_admitted() {
        let a = host_app(&[]);
        let status = |uri: &'static str, host: &'static str| {
            let a = a.clone();
            async move {
                let r = axum::http::Request::get(uri)
                    .header("host", host)
                    .body(axum::body::Body::empty())
                    .unwrap();
                a.oneshot(r).await.unwrap().status().as_u16()
            }
        };
        assert_eq!(status("http://localhost/health", "localhost").await, 200);
        assert_eq!(
            status("http://attacker.test/health", "localhost").await,
            403
        );
        assert_eq!(
            status("http://localhost/health", "attacker.test").await,
            403
        );
    }

    /// A repeated `Host` header is refused (request-smuggling shape).
    #[tokio::test]
    async fn repeated_host_header_is_forbidden() {
        let a = host_app(&[]);
        let r = axum::http::Request::get("/health")
            .header("host", "localhost")
            .header("host", "localhost")
            .body(axum::body::Body::empty())
            .unwrap();
        assert_eq!(a.oneshot(r).await.unwrap().status().as_u16(), 403);
    }

    /// A rejection is visible on `/metrics` as `oxbrowser_host_rejected_total`.
    ///
    /// Falsification: delete the `record_host_rejected(route)` call in
    /// `host_guard::middleware` (crates/js/src/host_guard.rs) -> RED.
    #[tokio::test]
    async fn rejection_is_counted_by_route_class() {
        use std::sync::atomic::Ordering::Relaxed;
        let a = host_app(&[]);
        let mcp = ox_http::metrics::HOST_REJECTED_MCP.load(Relaxed);
        let rest = ox_http::metrics::HOST_REJECTED_REST.load(Relaxed);
        assert_eq!(
            host_status(&a, "POST", "/mcp", Some("attacker.test")).await,
            403
        );
        assert_eq!(
            host_status(&a, "POST", "/read", Some("attacker.test")).await,
            403
        );
        assert!(ox_http::metrics::HOST_REJECTED_MCP.load(Relaxed) > mcp);
        assert!(ox_http::metrics::HOST_REJECTED_REST.load(Relaxed) > rest);
        assert!(
            ox_http::metrics::render().contains("oxbrowser_host_rejected_total{route=\"mcp\"}")
        );
    }

    /// Paths the served router mounts, read from the router itself (axum
    /// exposes no route list; its `Debug` output carries each route's path
    /// template). Parameter segments are replaced by a literal.
    fn mounted_paths(app: &axum::Router) -> std::collections::BTreeSet<String> {
        let dump = format!("{app:?}");
        let mut out = std::collections::BTreeSet::new();
        let mut rest = dump.as_str();
        while let Some(i) = rest.find("\"/") {
            rest = &rest[i + 1..];
            let Some(end) = rest.find('"') else { break };
            let tmpl = &rest[..end];
            rest = &rest[end..];
            if tmpl.contains(char::is_whitespace) {
                continue;
            }
            let mut path = String::new();
            let mut chars = tmpl.chars();
            while let Some(c) = chars.next() {
                if c == '{' {
                    for c in chars.by_ref() {
                        if c == '}' {
                            break;
                        }
                    }
                    path.push('x');
                } else {
                    path.push(c);
                }
            }
            out.insert(path);
        }
        out
    }

    /// `method path` with a valid credential and `host`; returns status and body.
    async fn host_response(
        a: &axum::Router,
        method: &str,
        path: &str,
        host: &str,
    ) -> (u16, String) {
        let r = axum::http::Request::builder()
            .method(method)
            .uri(path)
            .header("x-internal-secret", "s")
            .header("host", host)
            .header("content-type", "application/json")
            .body(axum::body::Body::from("{}"))
            .unwrap();
        let resp = a.clone().oneshot(r).await.unwrap();
        let status = resp.status().as_u16();
        let body = axum::body::to_bytes(resp.into_body(), 1 << 16)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// Path templates in the served router today: 17 declared routes plus 4
    /// axum-internal ones (the fallback catch-all, `/`, `/mcp/` and the `/mcp`
    /// nest tail). Pinned on purpose: adding a route fails this test until the
    /// number is bumped, so the new route gets looked at against the guard. The
    /// loop below, not this number, proves coverage.
    const MOUNTED_ROUTE_COUNT: usize = 21;

    /// Every route the served app mounts, plus an unmatched path, answers 403
    /// FROM THE HOST GUARD (its own body, not a handler's or the auth gate's
    /// 403) to a foreign `Host` for any method. The route list is read from the
    /// router that `build_app` returns, so a route added outside the layer, or
    /// a layer taken off, turns this RED without a list to update.
    ///
    /// Falsification: in `build_app` return `gated` instead of
    /// `ox_js::host_guard::protect_hosts(gated, hosts)` -> every row -> RED.
    #[tokio::test]
    async fn every_mounted_route_is_behind_the_host_guard() {
        let a = host_app(&[]);
        let mut paths = mounted_paths(&a);
        // The parse must have found the router, or the loop below is vacuous.
        for must in ["/health", "/metrics", "/read", "/fetch", "/mcp"] {
            assert!(paths.contains(must), "route dump lacks {must}: {paths:?}");
        }
        assert_eq!(
            paths.len(),
            MOUNTED_ROUTE_COUNT,
            "mounted route count changed: check the new route is covered by the \
             guard, then update MOUNTED_ROUTE_COUNT. Routes: {paths:?}"
        );
        paths.insert("/definitely-not-a-route".into());
        for path in &paths {
            for method in ["GET", "POST", "DELETE"] {
                let (status, body) = host_response(&a, method, path, "attacker.test").await;
                assert_eq!(
                    (status, body.as_str()),
                    (403, ox_js::host_guard::REJECTION_BODY),
                    "{method} {path}"
                );
            }
        }
    }

    /// Report mode lets a disallowed `Host` through (and counts it); enforce
    /// mode, the default, blocks it.
    ///
    /// Falsification: in `host_guard::middleware` delete the
    /// `if guard.allow.mode == Mode::Report { return next.run(req).await; }`
    /// early return (crates/js/src/host_guard.rs) -> the report rows get 403 -> RED.
    #[tokio::test]
    async fn report_mode_admits_and_counts_enforce_mode_blocks() {
        use std::sync::atomic::Ordering::Relaxed;
        let report = app_with_guard(
            "http://127.0.0.1:1".into(),
            "",
            Mode::Enforce,
            ox_http::HttpConfig::default(),
            ox_js::host_guard::HostAllowlist::default().with_mode(ox_js::host_guard::Mode::Report),
        );
        let before = ox_http::metrics::HOST_REJECTED_HEALTH.load(Relaxed);
        let (status, body) = host_response(&report, "GET", "/health", "attacker.test").await;
        assert_eq!((status, body.as_str()), (200, "ok"));
        assert!(ox_http::metrics::HOST_REJECTED_HEALTH.load(Relaxed) > before);
        let (status, _) = host_response(&report, "POST", "/read", "attacker.test").await;
        assert_ne!(status, 403, "report mode must not block /read");
        let (status, _) = host_response(&report, "POST", "/mcp", "attacker.test").await;
        assert_ne!(status, 403, "report mode must not block /mcp");

        let enforce = host_app(&[]);
        let (status, body) = host_response(&enforce, "GET", "/health", "attacker.test").await;
        assert_eq!(
            (status, body.as_str()),
            (403, ox_js::host_guard::REJECTION_BODY)
        );
    }

    async fn mcp_post(
        a: &axum::Router,
        inbound_secret: Option<&str>,
        session: Option<&str>,
        body: &str,
    ) -> axum::http::Response<axum::body::Body> {
        let mut b = axum::http::Request::post("/mcp")
            .header("host", "localhost")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", "2025-06-18");
        if let Some(s) = inbound_secret {
            b = b.header("x-internal-secret", s);
        }
        if let Some(id) = session {
            b = b.header("mcp-session-id", id);
        }
        a.clone()
            .oneshot(b.body(axum::body::Body::from(body.to_owned())).unwrap())
            .await
            .unwrap()
    }

    /// Drive the MCP `chrome_interact` tool through the real served app in
    /// SOFT mode and return the request head go-wowa (a capture server)
    /// received.
    async fn mcp_chrome_interact_head(inbound_secret: Option<&str>) -> String {
        let (url, captured) = ox_http::wowa_auth::capture_one(r#"{"status":"ok"}"#).await;
        let a = app_with(url, "wowa-secret", Mode::Soft);
        let init = mcp_post(
            &a,
            inbound_secret,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        )
        .await;
        let session = init
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let _ = axum::body::to_bytes(init.into_body(), 1 << 16).await;
        let _ = mcp_post(
            &a,
            inbound_secret,
            session.as_deref(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        let call = mcp_post(
            &a,
            inbound_secret,
            session.as_deref(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"chrome_interact","arguments":{"url":"https://example.com","actions":[]}}}"#,
        )
        .await;
        // Read the (SSE) response so the tool call runs to completion.
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(call.into_body(), 1 << 20),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(10), captured)
            .await
            .expect("go-wowa capture server was never called")
            .expect("capture")
    }

    /// SEC-CR-009 at the MCP call site: in soft mode an anonymous MCP
    /// `chrome_interact` reaches go-wowa WITHOUT ox-browser's secret; an
    /// authenticated one carries it.
    ///
    /// Falsification: make `chrome_interact::inbound_auth` (the single
    /// derivation point, crates/mcp/src/tools/chrome_interact.rs) return an
    /// authenticated token unconditionally and the anonymous call is relayed
    /// with the secret → RED.
    #[tokio::test]
    async fn mcp_chrome_interact_relays_secret_only_when_authenticated() {
        let head = mcp_chrome_interact_head(Some("s")).await;
        assert!(
            head.contains("x-internal-secret: wowa-secret"),
            "authenticated: {head}"
        );
        let head = mcp_chrome_interact_head(None).await;
        assert!(
            !head.contains("x-internal-secret"),
            "anonymous relayed with the secret: {head}"
        );
    }

    /// HttpConfig whose /read chrome fallback goes to `wowa` (a capture
    /// server) with ox-browser's go-wowa secret "wowa-secret", and whose render
    /// cache already says example.com needs Chrome, so /read goes straight to
    /// the fallback.
    fn read_fallback_cfg(wowa: &str) -> ox_http::HttpConfig {
        let rc = Arc::new(ox_http::render_cache::RenderModeCache::default());
        rc.set("example.com", ox_http::render_cache::RenderMode::Chrome);
        ox_http::HttpConfig {
            chrome_render_url: Some(format!("{wowa}/api/v1/chrome/interact")),
            chrome_render_secret: "wowa-secret".into(),
            render_cache: Some(rc),
            ..Default::default()
        }
    }

    const FALLBACK_BODY: &str = r#"{"actions":[{"action":"evaluate","data":"<html><body><p>hello world</p></body></html>"}]}"#;

    async fn rest_read_fallback_head(inbound_secret: Option<&str>) -> String {
        let (wowa, captured) = ox_http::wowa_auth::capture_one(FALLBACK_BODY).await;
        let a = app_with_http(
            "http://127.0.0.1:1".into(),
            "",
            Mode::Soft,
            read_fallback_cfg(&wowa),
        );
        let mut b = axum::http::Request::post("/read")
            .header("host", "localhost")
            .header("content-type", "application/json");
        if let Some(s) = inbound_secret {
            b = b.header("x-internal-secret", s);
        }
        let _ = a
            .oneshot(
                b.body(axum::body::Body::from(r#"{"url":"https://example.com/p"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), captured)
            .await
            .expect("the /read chrome fallback never called go-wowa")
            .expect("capture")
    }

    /// The served app whose CF `CookieProvider` is the REAL GoBrowserSolver
    /// pointed at `wowa_url` (a capture server) with ox-browser's go-wowa
    /// secret "wowa-secret".
    fn app_with_solver(wowa_url: &str) -> axum::Router {
        let provider: Arc<dyn ox_http::CookieProvider> =
            Arc::new(ox_http::solver_gobrowser::GoBrowserSolver::new(
                ox_http::solver_gobrowser::GoBrowserConfig {
                    base_url: wowa_url.into(),
                    timeout: Duration::from_secs(5),
                    internal_secret: "wowa-secret".into(),
                },
            ));
        let proxy = Arc::new(ox_js::gobrowser_proxy::GoBrowserProxy::new(
            "http://127.0.0.1:1".into(),
            "",
        ));
        let state = ox_js::AppState::new(
            provider,
            Arc::new(cookie_cache::CookieCache::new(Duration::from_secs(60))),
            Arc::new(HttpClient::new(ox_http::HttpConfig::default()).unwrap()),
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            Arc::clone(&proxy),
        );
        let gate = Gate::new(AuthConfig {
            internal_secret: "s".into(),
            mcp_token: String::new(),
            mode: Mode::Soft,
            allow_insecure: false,
        });
        build_app(
            state,
            EndpointDefaults::default(),
            ox_media::MediaConfig::default(),
            proxy,
            gate,
            ox_js::host_guard::HostAllowlist::default(),
        )
    }

    /// SEC-CR-016 / ox-browser#177, REST call site: in soft mode POST /solve
    /// reaches the real GoBrowserSolver — go-wowa gets ox-browser's secret
    /// only when the inbound request carried the internal secret (the
    /// `ok_secret` marker). Anonymous and bearer-free requests get a
    /// credential-free solve.
    ///
    /// Falsification: replace `auth.is_authenticated()` with `true` in
    /// crates/js/src/solve.rs and the anonymous /solve is relayed with the
    /// secret → RED; with `false` the authenticated row loses it → RED.
    #[tokio::test]
    async fn rest_solve_relays_secret_only_when_authenticated() {
        for (inbound, want_secret) in [(Some("s"), true), (None, false)] {
            let (wowa, captured) = ox_http::wowa_auth::capture_one(
                r#"{"status":"ok","cookies":{"cf_clearance":"t"},"user_agent":"UA"}"#,
            )
            .await;
            let a = app_with_solver(&wowa);
            let mut b = axum::http::Request::post("/solve")
                .header("host", "localhost")
                .header("content-type", "application/json");
            if let Some(s) = inbound {
                b = b.header("x-internal-secret", s);
            }
            let resp = a
                .oneshot(
                    b.body(axum::body::Body::from(
                        r#"{"url":"https://example.com/p","challenge_type":"js_challenge"}"#,
                    ))
                    .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), 200, "inbound={inbound:?}");
            let head = captured.await.expect("capture");
            assert_eq!(
                head.contains("x-internal-secret: wowa-secret"),
                want_secret,
                "inbound={inbound:?}: {head}"
            );
        }
    }

    /// SEC-CR-014, REST call site: in soft mode, POST /read reaches the chrome
    /// fallback; go-wowa gets ox-browser's secret only when the inbound
    /// request carried the internal secret.
    ///
    /// Falsification: replace `client_for`'s `auth.is_authenticated()` with
    /// `true` (crates/js/src/lib.rs) and the anonymous /read is relayed with
    /// the secret → RED.
    #[tokio::test]
    async fn rest_read_fallback_relays_secret_only_when_authenticated() {
        let head = rest_read_fallback_head(Some("s")).await;
        assert!(
            head.contains("x-internal-secret: wowa-secret"),
            "authenticated: {head}"
        );
        let head = rest_read_fallback_head(None).await;
        assert!(
            !head.contains("x-internal-secret"),
            "anonymous /read relayed with the secret: {head}"
        );
    }

    async fn mcp_read_fallback_head(inbound_secret: Option<&str>) -> String {
        let (wowa, captured) = ox_http::wowa_auth::capture_one(FALLBACK_BODY).await;
        let a = app_with_http(
            "http://127.0.0.1:1".into(),
            "",
            Mode::Soft,
            read_fallback_cfg(&wowa),
        );
        let init = mcp_post(
            &a,
            inbound_secret,
            None,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#,
        )
        .await;
        let session = init
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let _ = axum::body::to_bytes(init.into_body(), 1 << 16).await;
        let _ = mcp_post(
            &a,
            inbound_secret,
            session.as_deref(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        )
        .await;
        let call = mcp_post(
            &a,
            inbound_secret,
            session.as_deref(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read","arguments":{"url":"https://example.com/p"}}}"#,
        )
        .await;
        let _ = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(call.into_body(), 1 << 20),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(10), captured)
            .await
            .expect("the MCP read chrome fallback never called go-wowa")
            .expect("capture")
    }

    /// SEC-CR-014, MCP call site: the MCP `read` tool relays the secret to
    /// the chrome fallback only when the inbound request carried it.
    ///
    /// Falsification: make `chrome_interact::inbound_auth` return an
    /// authenticated token unconditionally and the anonymous MCP read is
    /// relayed with the secret → RED.
    #[tokio::test]
    async fn mcp_read_fallback_relays_secret_only_when_authenticated() {
        let head = mcp_read_fallback_head(Some("s")).await;
        assert!(
            head.contains("x-internal-secret: wowa-secret"),
            "authenticated: {head}"
        );
        let head = mcp_read_fallback_head(None).await;
        assert!(
            !head.contains("x-internal-secret"),
            "anonymous MCP read relayed with the secret: {head}"
        );
    }

    /// Serialises every test that touches a proxy env var: they run on
    /// parallel threads in one process. Declare it BEFORE any `EnvGuard` so
    /// the guards restore their variables while the lock is still held.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sets/unsets an env var for the test and restores its previous value
    /// on drop, so a panicking assertion cannot leak it into sibling tests.
    struct EnvGuard {
        name: &'static str,
        saved: Option<std::ffi::OsString>,
    }

    impl EnvGuard {
        fn set(name: &'static str, value: impl AsRef<std::ffi::OsStr>) -> Self {
            let saved = std::env::var_os(name);
            // SAFETY: RESIDENTIAL_PROXY_URL / MEDIA_PROXY_URL are read only
            // by the helpers under test — `run` itself is never called in
            // tests — so no sibling test observes the override.
            unsafe { std::env::set_var(name, value) };
            Self { name, saved }
        }

        fn unset(name: &'static str) -> Self {
            let saved = std::env::var_os(name);
            // SAFETY: as above.
            unsafe { std::env::remove_var(name) };
            Self { name, saved }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: paired with `set`/`unset`.
            unsafe {
                match &self.saved {
                    Some(v) => std::env::set_var(self.name, v),
                    None => std::env::remove_var(self.name),
                }
            }
        }
    }

    /// #189: every operator proxy input gets the same gate `build_proxy`
    /// applies at client-build, run at STARTUP — refusal names the source
    /// and never echoes userinfo. Driven through `apply_configured_proxies`,
    /// the helper `run` calls when `PROXY_DISABLED` is unset.
    ///
    /// Falsification: delete the `validate_configured_proxy` call on the
    /// residential value → the socks5 URL just fills the config → RED.
    #[test]
    fn configured_proxies_are_validated_at_startup() {
        let _lock = env_lock();
        // The env-sourced residential proxy names its env var and never
        // leaks userinfo.
        let _env = EnvGuard::set("RESIDENTIAL_PROXY_URL", "socks5://user7:pw9@127.0.0.1:1080");
        let mut http_config = ox_http::HttpConfig::default();
        let err = apply_configured_proxies(&ServerConfig::default(), &mut http_config)
            .expect_err("a socks5 RESIDENTIAL_PROXY_URL must refuse startup");
        let msg = err.to_string();
        assert!(
            msg.contains("RESIDENTIAL_PROXY_URL"),
            "source unnamed: {msg}"
        );
        assert!(
            !msg.contains("user7") && !msg.contains("pw9"),
            "userinfo leaked into the startup error: {msg}"
        );

        // Config-file sources name their keys; a private proxy address is
        // legitimate here and must still pass.
        let _env = EnvGuard::unset("RESIDENTIAL_PROXY_URL");
        let mut config = ServerConfig::default();
        config.proxy.url = Some("socks5://8.8.8.8:1080".into());
        let mut http_config = ox_http::HttpConfig::default();
        let err = apply_configured_proxies(&config, &mut http_config)
            .expect_err("a socks5 [proxy].url must refuse startup");
        assert!(
            err.to_string().contains("[proxy].url / PROXY_URL"),
            "source unnamed: {err}"
        );

        let mut config = ServerConfig::default();
        config.proxy.residential_url = Some("socks5://8.8.8.8:1080".into());
        let mut http_config = config::build_http_config(&config);
        let err = apply_configured_proxies(&config, &mut http_config)
            .expect_err("a socks5 [proxy].residential_url must refuse startup");
        assert!(
            err.to_string().contains("[proxy].residential_url"),
            "source unnamed: {err}"
        );

        // A legitimately private operator proxy (sidecar/tor-privoxy) is
        // accepted: the host veto is for caller-supplied values only.
        let mut config = ServerConfig::default();
        config.proxy.url = Some("http://10.0.0.5:3128".into());
        let mut http_config = ox_http::HttpConfig::default();
        apply_configured_proxies(&config, &mut http_config)
            .expect("a private-address configured proxy must be accepted");
        assert_eq!(
            http_config.proxy_url.as_deref(),
            Some("http://10.0.0.5:3128")
        );
    }

    /// #189: `[media].proxy_url` / `MEDIA_PROXY_URL` get the same startup
    /// gate — the media path dials this proxy regardless of PROXY_DISABLED,
    /// so it is validated unconditionally.
    ///
    /// Falsification: delete the `validate_configured_proxy` call in
    /// `validate_media_proxy` → the socks5 rows pass → RED.
    #[test]
    fn media_proxy_is_validated_at_startup() {
        let _lock = env_lock();
        let _env = EnvGuard::unset("MEDIA_PROXY_URL");
        let bad = ox_media::MediaConfig {
            proxy_url: "socks5://user7:pw9@127.0.0.1:1080".into(),
            ..Default::default()
        };
        let msg = validate_media_proxy(&bad)
            .expect_err("a socks5 [media].proxy_url must refuse startup")
            .to_string();
        assert!(msg.contains("[media].proxy_url"), "source unnamed: {msg}");
        assert!(
            !msg.contains("user7") && !msg.contains("pw9"),
            "userinfo leaked into the startup error: {msg}"
        );

        // The env override names its env var.
        let _env = EnvGuard::set("MEDIA_PROXY_URL", "socks5://127.0.0.1:1080");
        let cfg = ServerConfig::default().media.to_media_config();
        let msg = validate_media_proxy(&cfg)
            .expect_err("a socks5 MEDIA_PROXY_URL must refuse startup")
            .to_string();
        assert!(msg.contains("MEDIA_PROXY_URL"), "env source unnamed: {msg}");

        // Empty means direct — nothing to vet.
        let _env = EnvGuard::unset("MEDIA_PROXY_URL");
        assert!(validate_media_proxy(&ox_media::MediaConfig::default()).is_ok());
    }

    /// A blank (empty / whitespace-only) proxy setting is unset, not an
    /// unparsable URL that refuses startup — `PROXY_URL=` in a compose file,
    /// `residential_url = ""`, an empty `RESIDENTIAL_PROXY_URL`.
    ///
    /// Falsification: drop the `config::non_blank` filter on
    /// `config.proxy.url` in `apply_configured_proxies` → `"  "` reaches
    /// `validate_configured_proxy` and refuses startup → RED.
    #[test]
    fn blank_proxy_values_mean_unset() {
        let _lock = env_lock();
        for blank in ["", "   ", "\t\n"] {
            let _env = EnvGuard::set("RESIDENTIAL_PROXY_URL", blank);
            let mut config = ServerConfig::default();
            config.proxy.url = Some(blank.into());
            config.proxy.residential_url = Some(blank.into());
            let mut http_config = config::build_http_config(&config);
            apply_configured_proxies(&config, &mut http_config)
                .unwrap_or_else(|e| panic!("blank {blank:?} must mean unset, got: {e}"));
            assert_eq!(http_config.proxy_url, None, "blank {blank:?}");
            assert_eq!(http_config.residential_proxy, None, "blank {blank:?}");
        }
        // A blank [proxy].residential_url falls through to the env value.
        let _env = EnvGuard::set("RESIDENTIAL_PROXY_URL", "http://8.8.8.8:3128");
        let mut config = ServerConfig::default();
        config.proxy.residential_url = Some("  ".into());
        let mut http_config = config::build_http_config(&config);
        apply_configured_proxies(&config, &mut http_config).expect("env fallback");
        assert_eq!(
            http_config.residential_proxy.as_deref(),
            Some("http://8.8.8.8:3128")
        );
    }

    /// The residential proxy is dialled as a per-request proxy, so startup
    /// applies the same private-host veto the runtime does: a private
    /// residential proxy is refused unless `OX_PROXY_ALLOWLIST` lists it,
    /// while the static `[proxy].url` keeps accepting private operator proxies.
    ///
    /// Falsification: delete the `validate_proxy_url` call on the residential
    /// value in `apply_configured_proxies` → the private rows are accepted → RED.
    #[test]
    fn private_residential_proxy_is_refused_at_startup_unless_allowlisted() {
        let _lock = env_lock();
        let allow = ox_http::middleware_ssrf::PROXY_ALLOWLIST_ENV;
        let _allow = EnvGuard::unset(allow);

        // Config-file source.
        let _env = EnvGuard::unset("RESIDENTIAL_PROXY_URL");
        let mut config = ServerConfig::default();
        config.proxy.residential_url = Some("http://10.0.0.9:3128".into());
        let mut http_config = config::build_http_config(&config);
        let msg = apply_configured_proxies(&config, &mut http_config)
            .expect_err("a private residential_url must refuse startup")
            .to_string();
        assert!(msg.contains("[proxy].residential_url"), "source: {msg}");
        assert!(msg.contains(allow), "must point at the allowlist: {msg}");

        // Env source (loopback).
        let _env = EnvGuard::set("RESIDENTIAL_PROXY_URL", "http://127.0.0.1:3128");
        let mut http_config = ox_http::HttpConfig::default();
        let msg = apply_configured_proxies(&ServerConfig::default(), &mut http_config)
            .expect_err("a loopback RESIDENTIAL_PROXY_URL must refuse startup")
            .to_string();
        assert!(msg.contains("RESIDENTIAL_PROXY_URL"), "source: {msg}");

        // Allowlisted: accepted and kept.
        let _allow = EnvGuard::set(allow, "127.0.0.1:3128");
        let mut http_config = ox_http::HttpConfig::default();
        apply_configured_proxies(&ServerConfig::default(), &mut http_config)
            .expect("an allowlisted residential proxy must be accepted");
        assert_eq!(
            http_config.residential_proxy.as_deref(),
            Some("http://127.0.0.1:3128")
        );

        // The static [proxy].url stays exempt from the host veto.
        let _allow = EnvGuard::unset(allow);
        let _env = EnvGuard::unset("RESIDENTIAL_PROXY_URL");
        let mut config = ServerConfig::default();
        config.proxy.url = Some("http://127.0.0.1:8118".into());
        let mut http_config = ox_http::HttpConfig::default();
        apply_configured_proxies(&config, &mut http_config)
            .expect("a private [proxy].url (sidecar) must stay accepted");
    }

    /// `prepare_proxy_config` is the function `run` builds its http/media
    /// config with: it applies and validates the http proxies and the media
    /// proxy, and `PROXY_DISABLED` clears the former but not the latter.
    ///
    /// Falsification: remove the `apply_configured_proxies` call in
    /// `prepare_proxy_config` → the socks5 rows are accepted / the proxy is
    /// not filled → RED; remove its `validate_media_proxy` call → the media
    /// row is accepted → RED.
    #[test]
    fn prepare_proxy_config_applies_and_validates_every_proxy() {
        let _lock = env_lock();
        let _env = EnvGuard::unset("RESIDENTIAL_PROXY_URL");
        let _media = EnvGuard::unset("MEDIA_PROXY_URL");

        let mut config = ServerConfig::default();
        config.proxy.url = Some("http://10.0.0.5:3128".into());
        let (http, _) = prepare_proxy_config(&config, false).expect("valid config");
        assert_eq!(http.proxy_url.as_deref(), Some("http://10.0.0.5:3128"));

        config.proxy.url = Some("socks5://8.8.8.8:1080".into());
        let err = prepare_proxy_config(&config, false)
            .err()
            .expect("a socks5 [proxy].url must refuse startup");
        assert!(err.to_string().contains("[proxy].url"), "{err}");

        // PROXY_DISABLED: http proxies are dropped, not validated.
        let (http, _) = prepare_proxy_config(&config, true).expect("disabled skips http proxies");
        assert_eq!(http.proxy_url, None);
        assert_eq!(http.residential_proxy, None);

        // The media proxy is validated even with PROXY_DISABLED.
        let mut config = ServerConfig::default();
        config.media.proxy_url = "socks5://127.0.0.1:1080".into();
        for disabled in [false, true] {
            let err = prepare_proxy_config(&config, disabled)
                .err()
                .expect("a socks5 [media].proxy_url must refuse startup");
            assert!(err.to_string().contains("[media].proxy_url"), "{err}");
        }
    }
}
