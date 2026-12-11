//! Shared read pipeline — async fetch + extract via middleware chain.
//!
//! Called by both MCP and REST layers.
//!
//! The read pipeline always fetches with GET — the extraction stage
//! assumes a document retrieved by a navigation-style GET. Method/body
//! support lives on `/fetch` and the CLI `fetch` subcommand only (issue
//! #114); it is intentionally NOT inherited here.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use crate::HttpClient;
use crate::content::{self, ContentFormat, ReadOutput, ReadParams};
use crate::deadline::{CallOutcome, bounded, resolve_timeout};
use crate::render_cache::RenderMode;

/// Maximum chrome-render response body (50 MB — a rendered page DOM is the
/// same class as the main fetch path's 50 MB cap). The chrome-render service
/// is our own, but "it is our own service" is the assumption that stops
/// holding the day something upstream breaks (issue #119).
const CHROME_RENDER_MAX_BODY_BYTES: u64 = 50 * 1024 * 1024;

/// The Chrome fallback's own client budget (`chrome_fallback`'s reqwest
/// timeout, above its 15 s `timeout_secs` render request). One source: the
/// Lightpanda budget derivation reserves against this same constant, so
/// the reserve cannot drift from what Chrome actually allows itself.
const CHROME_FALLBACK_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

/// A site-specific handler: takes (params, format, start) → Option<ReadOutput>.
/// Injected from outside ox-http to avoid circular dependencies.
pub type SiteHandler = Arc<
    dyn Fn(
            ReadParams,
            ContentFormat,
            Instant,
        ) -> Pin<Box<dyn Future<Output = Option<ReadOutput>> + Send>>
        + Send
        + Sync,
>;

/// Execute the full read pipeline bounded by the caller-supplied per-call
/// deadline (`params.timeout`, resolved via [`resolve_timeout`]). The
/// bound wraps the WHOLE pipeline — fetch + extract + solver escalation +
/// rate-limit wait — not one attempt, so the retry loop's
/// `retries × per-attempt` multiplication (issue #133's ~83 s) is bounded
/// as a unit (issue #139). On elapsed the inner future is dropped,
/// cancelling the in-flight request; the in-flight gauge (managed by
/// [`bounded`]) decrements with it.
/// `http` must already carry the caller's gate decision — obtain it via the
/// caller's `client_for(...)` ([`HttpClient::with_authenticated`] stamped
/// from the inbound `ok_secret` marker), never a default client plus a
/// separate flag (SEC-CR-018, ox-browser#177). The pipeline reads the stamp
/// back via [`HttpClient::is_authenticated`] for the chrome-secret and
/// negcache-cohort gates.
pub async fn read_page(
    http: &HttpClient,
    params: &ReadParams,
    site_handlers: &[SiteHandler],
) -> ReadOutput {
    // Fail closed: supplied HTML belongs to `read_supplied` (no client, no
    // fetch). Never let this entry point fall through to a fetch of `url`
    // when the caller meant "no network".
    if params.html.is_some() {
        return build_error_output(
            params,
            "direct",
            0,
            "request carries supplied html: route it through read_supplied",
        );
    }
    // A .onion target gets a longer default (circuit build) unless the caller
    // set a timeout.
    let deadline = resolve_timeout(
        params
            .timeout
            .or(crate::tor::default_timeout_for_url(&params.url, None)),
    );
    let secs = deadline.as_secs();
    match bounded(deadline, read_page_inner(http, params, site_handlers)).await {
        CallOutcome::Ok(output) => output,
        CallOutcome::DeadlineExceeded { .. } => build_error_output(
            params,
            "direct",
            secs * 1000,
            &format!("read pipeline deadline exceeded ({secs}s per-call bound)"),
        ),
    }
}

async fn read_page_inner(
    http: &HttpClient,
    params: &ReadParams,
    site_handlers: &[SiteHandler],
) -> ReadOutput {
    // #177: the inbound gate decision arrives stamped on `http` — the caller
    // obtained it from `client_for(...)`, so every Request this pipeline
    // sends already carries `authenticated`, and a CF solve relays
    // ox-browser's go-wowa secret only when the stamp is true. Read it back
    // (rather than taking a separate bool a caller could desynchronise) for
    // the chrome-secret and solver-negcache cohort gates (SEC-CR-018).
    let authenticated = http.is_authenticated();
    // `read` is a public read: opt this call's requests in to the TLS fallback
    // unless the caller set `tls_strict`. Every Request built from here on
    // carries the stamp; the handler still refuses it for a request with a
    // cookie/authorization header, a body or a proxy (the solver / residential
    // re-sends), and the chrome/solver paths use their own strict clients.
    let public_http = http.with_tls_fallback(!params.tls_strict);
    let http = &public_http;
    let start = Instant::now();
    crate::metrics::record_read();
    let format = ContentFormat::from_param(&params.format);

    // External site-specific handlers (injected to avoid circular deps).
    for handler in site_handlers {
        if let Some(output) = handler(params.clone(), format, start).await {
            if output.error.is_none() {
                crate::metrics::record_fetch_success();
            }
            return output;
        }
    }

    // Site-specific handlers (rewrite URL, still go through middleware chain)
    if let Some(output) = crate::site_reddit::try_reddit_json(http, params, format, start).await {
        if output.error.is_none() {
            crate::metrics::record_fetch_success();
        }
        return output;
    }

    let config = http.config();
    let chrome_url = config.chrome_render_url.clone();
    // SEC-CR-002: the chrome fallback relays to go-wowa, which renders in
    // mode=private — a single incognito jar shared by every private session.
    // Attaching ox-browser's go-wowa secret for an UNauthenticated caller
    // would let an anonymous /read retrieve pages rendered with other
    // callers' state. Send the secret only when the inbound caller was
    // authenticated (the same rule GoBrowserProxy uses); an anonymous
    // fallback goes with no credential, which go-wowa refuses under enforce.
    let chrome_secret = if authenticated {
        config.chrome_render_secret.clone()
    } else {
        String::new()
    };
    let render_cache = config.render_cache.clone();

    // Check render cache: if domain is known to need Chrome or has given up, act accordingly.
    let domain = extract_domain(&params.url);
    if let (Some(cache), Some(url)) = (&render_cache, &chrome_url) {
        match cache.get(&domain) {
            Some(RenderMode::GiveUp) => {
                // BUG A fix: re-check the negcache. If the cooldown has lifted (is_blocked
                // now returns false), remove the GiveUp entry and fall through to a normal
                // fetch. If still blocked, fast-fail as before.
                // This makes the 300s negcache cooldown authoritative over the 3600s
                // RenderModeCache TTL — a domain whose solver recovers at t=300s is no
                // longer black-holed until t=3600s.
                // SEC-CR-017: the re-check is scoped to THIS caller's cohort —
                // a GiveUp an anonymous solve storm wrote never fast-fails an
                // authenticated read (its negcache entry lives under the other
                // cohort key), and vice versa.
                let still_blocked = http
                    .config()
                    .solver_negcache
                    .as_ref()
                    .is_some_and(|nc| nc.is_blocked(&domain, authenticated));
                if still_blocked {
                    tracing::debug!(domain = %domain, "render cache hit: GiveUp (negcache still blocked) — fast-failing");
                    return build_error_output(
                        params,
                        "direct",
                        elapsed(start),
                        "solver negcache: domain on cooldown (GiveUp)",
                    );
                } else {
                    // Cooldown lifted — remove stale GiveUp and proceed normally.
                    tracing::info!(domain = %domain, "render cache GiveUp evicted: negcache cooldown lifted — retrying fetch");
                    cache.remove(&domain);
                    // Fall through to the http.get() path below.
                }
            }
            Some(RenderMode::Chrome) => {
                tracing::debug!(domain = %domain, "render cache hit: Chrome");
                if let Some(output) =
                    chrome_fallback(url, &chrome_secret, params, format, start).await
                {
                    return output;
                }
                // Chrome fallback failed — fall through to HTTP as last resort
            }
            _ => {}
        }
    } else if let Some(cache) = &render_cache
        && cache.get(&domain) == Some(RenderMode::GiveUp)
    {
        // Cohort-scoped for the same SEC-CR-017 reason as the branch above.
        let still_blocked = http
            .config()
            .solver_negcache
            .as_ref()
            .is_some_and(|nc| nc.is_blocked(&domain, authenticated));
        if still_blocked {
            tracing::debug!(domain = %domain, "render cache hit: GiveUp (no chrome_url) — fast-failing");
            return build_error_output(
                params,
                "direct",
                elapsed(start),
                "solver negcache: domain on cooldown (GiveUp)",
            );
        } else {
            tracing::info!(domain = %domain, "render cache GiveUp evicted (no chrome_url): negcache cooldown lifted");
            cache.remove(&domain);
        }
    }

    // All requests go through middleware chain:
    // CF detect → quality check → residential retry → solver (with body passthrough)
    let resp = match http.get(&params.url).await {
        Ok(r) => r,
        Err(e) => {
            // Insertion point B (issue #266): a provider-level solver failure
            // currently means giving up without any render attempt, and an
            // inferred bare 403/429 is the same anti-bot shape one middleware
            // layer earlier. Give Lightpanda exactly one chance before the
            // existing failure/Chrome logic below. Only an accepted render
            // returns here; a rejection or error falls through unchanged.
            let solver_failed = matches!(&e, crate::HttpError::ProxyPool(message) if message.starts_with(crate::middleware_solver::SOLVER_FAILED_PREFIX));
            let inferred_403_429 = matches!(&e, crate::HttpError::CloudflareInferred(403 | 429, _));
            if solver_failed || inferred_403_429 {
                // Chrome is eligible for the budget reserve when the same
                // (render cache, chrome URL) pair the Cloudflare branch
                // below requires is present and this caller's cohort is
                // not on solver-negcache cooldown.
                let negcache_blocked = http
                    .config()
                    .solver_negcache
                    .as_ref()
                    .is_some_and(|nc| nc.is_blocked(&domain, authenticated));
                let chrome_eligible =
                    render_cache.is_some() && chrome_url.is_some() && !negcache_blocked;
                if let Some(output) =
                    lightpanda_fallback(config, params, format, start, chrome_eligible).await
                {
                    return output;
                }
                // Solver/provider failure: a Lightpanda attempt that timed
                // out or was rejected must fall through to the eligible
                // Chrome fallback exactly as the Cloudflare branches below
                // do — before this, `ProxyPool("solver failed: …")` matched
                // neither CF arm and the read simply gave up. Gated on
                // Lightpanda being ENABLED: with the hop disabled the
                // pre-Lightpanda behaviour (direct error, no Chrome) is
                // unchanged. (Inferred 403/429 fall through via the CF
                // branch below, unchanged.)
                if solver_failed
                    && lightpanda_enabled(config)
                    && let (Some(cache), Some(url)) = (&render_cache, &chrome_url)
                {
                    let negcache_blocked = http
                        .config()
                        .solver_negcache
                        .as_ref()
                        .is_some_and(|nc| nc.is_blocked(&domain, authenticated));
                    if negcache_blocked {
                        tracing::info!(domain = %domain, "solver failed + negcache blocked → marking GiveUp, fast-failing");
                        cache.set(&domain, RenderMode::GiveUp);
                    } else {
                        tracing::info!(domain = %domain, "solver failed → marking Chrome, retrying via Chrome fallback");
                        cache.set(&domain, RenderMode::Chrome);
                        if let Some(output) =
                            chrome_fallback(url, &chrome_secret, params, format, start).await
                        {
                            return output;
                        }
                    }
                }
            }

            // On Cloudflare error (genuine or inferred) → check negcache; if
            // domain is on cooldown set GiveUp so the next request fast-fails
            // before reaching chrome_fallback.
            if matches!(
                e,
                crate::HttpError::Cloudflare(_, _, _) | crate::HttpError::CloudflareInferred(_, _)
            ) && let (Some(cache), Some(url)) = (&render_cache, &chrome_url)
            {
                // Cohort-scoped: this caller's own streak decides whether a
                // GiveUp is worth writing — an anonymous storm's blocked entry
                // must not stamp GiveUp on an authenticated read's behalf
                // (SEC-CR-017). The entry itself stays domain-keyed (a GiveUp
                // written by one cohort is re-validated on read, so it only
                // ever fast-fails a caller whose OWN cohort is blocked).
                let negcache_blocked = http
                    .config()
                    .solver_negcache
                    .as_ref()
                    .is_some_and(|nc| nc.is_blocked(&domain, authenticated));
                if negcache_blocked {
                    tracing::info!(domain = %domain, "CF error + negcache blocked → marking GiveUp, fast-failing");
                    cache.set(&domain, RenderMode::GiveUp);
                } else {
                    tracing::info!(domain = %domain, "CF error on HTTP fetch → marking Chrome, retrying via Chrome fallback");
                    cache.set(&domain, RenderMode::Chrome);
                    if let Some(output) =
                        chrome_fallback(url, &chrome_secret, params, format, start).await
                    {
                        return output;
                    }
                }
            }
            let mut output = build_error_output(params, "direct", elapsed(start), &e.to_string());
            // A local limiter refusal stays typed so every surface can answer
            // 429 + Retry-After instead of a generic upstream failure.
            if let Some(refusal) = e.rate_limit_refusal() {
                output.error = Some(refusal.message());
                output.rate_limited = Some(refusal);
            }
            return output;
        }
    };

    if resp.status != 200 {
        return build_error_output(
            params,
            "direct",
            elapsed(start),
            &format!("HTTP {}", resp.status),
        );
    }

    // Detect JS-only shells after a successful HTTP fetch. Insertion point A
    // (issue #266): Lightpanda is the first render escalation because it is
    // much cheaper than Chrome; only an accepted render returns here. On any
    // rejection/error the Chrome escalation below is exactly the pre-Lightpanda
    // behaviour.
    if crate::content_detect::needs_js_rendering(&resp.body) {
        let chrome_eligible = render_cache.is_some() && chrome_url.is_some();
        if let Some(output) =
            lightpanda_fallback(config, params, format, start, chrome_eligible).await
        {
            return output;
        }
        if let (Some(cache), Some(url)) = (&render_cache, &chrome_url) {
            tracing::info!(domain = %domain, "JS shell detected → marking Chrome, retrying via Chrome fallback");
            cache.set(&domain, RenderMode::Chrome);
            if let Some(output) = chrome_fallback(url, &chrome_secret, params, format, start).await
            {
                return output;
            }
        }
    }

    let extracted = content::extract_content(&resp.body, &params.url, format);
    let interstitial = crate::interstitial::classify(&resp);
    let quality = quality_of(
        &extracted,
        format,
        PageMeta {
            status: resp.status,
            url: &resp.url,
            html: &resp.body,
            interstitial: interstitial.as_ref(),
        },
    );
    // Issue #265: the same shared verdict the chrome hop is judged by. A
    // challenge or shell page is a failure with a typed reason, never a
    // successful read — even when no chrome fallback is configured to
    // escalate to.
    if let Some(rejection) = hop_content_rejection(&resp.body, &quality) {
        tracing::warn!(
            url = %params.url,
            reason = rejection.as_str(),
            "direct hop rejected: fetched page is a {}, not content",
            rejection.as_str()
        );
        crate::metrics::record_hop_rejected(rejection);
        return build_error_output(
            params,
            "direct",
            elapsed(start),
            &hop_rejection_error("direct", rejection),
        );
    }
    crate::metrics::record_fetch_success();
    let mut output = build_output(extracted, params, "direct", elapsed(start));
    output.quality = Some(quality);
    output.tls = resp.tls_unverified();
    output
}

/// Default cap on caller-supplied HTML (bytes).
pub const DEFAULT_SUPPLIED_HTML_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Env var overriding [`DEFAULT_SUPPLIED_HTML_MAX_BYTES`].
pub const SUPPLIED_HTML_MAX_ENV: &str = "OX_READ_HTML_MAX_BYTES";

/// The effective cap on caller-supplied HTML: the env override when it parses
/// to a positive integer, else the default.
pub fn supplied_html_max_bytes() -> usize {
    std::env::var(SUPPLIED_HTML_MAX_ENV)
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_SUPPLIED_HTML_MAX_BYTES)
}

/// A supplied-HTML request rejected before any extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuppliedError {
    /// No `html` on the request.
    MissingHtml,
    /// `url` is not an absolute URL (it is the base URL and is required).
    InvalidUrl,
    /// The HTML is over the cap.
    TooLarge { len: usize, cap: usize },
    /// Every extraction permit is taken: shed load instead of queueing.
    Busy,
    /// The per-call deadline fired.
    DeadlineExceeded { secs: u64 },
    /// The extraction task failed to join (panic or cancellation).
    Internal,
}

impl SuppliedError {
    /// HTTP status for the REST surface.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::MissingHtml | Self::InvalidUrl => 400,
            Self::TooLarge { .. } => 413,
            Self::Busy => 503,
            Self::DeadlineExceeded { .. } => 504,
            Self::Internal => 500,
        }
    }
}

impl std::fmt::Display for SuppliedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingHtml => f.write_str("html is required"),
            Self::InvalidUrl => f.write_str("url must be an absolute URL when html is supplied"),
            Self::TooLarge { len, cap } => {
                write!(f, "supplied html is {len} bytes, over the {cap}-byte cap")
            }
            Self::Busy => f.write_str("supplied-html extraction is at capacity, retry later"),
            Self::DeadlineExceeded { secs } => {
                write!(f, "read deadline exceeded ({secs}s per-call bound)")
            }
            Self::Internal => f.write_str("extraction task failed"),
        }
    }
}

/// Env var for the number of supplied-HTML extractions allowed at once.
pub const SUPPLIED_CONCURRENCY_ENV: &str = "OX_READ_SUPPLIED_CONCURRENCY";

/// Default concurrent supplied-HTML extractions.
pub const DEFAULT_SUPPLIED_CONCURRENCY: usize = 4;

/// Process-wide admission limiter for supplied extraction. A permit is taken
/// before the HTML is cloned and the blocking task is spawned, and is moved
/// into that task, so it is held until the work really finishes: a deadline
/// that fires does not stop a running or queued blocking task, so without this
/// the pool and the HTML copies would grow with every timed-out request.
pub fn supplied_limiter() -> &'static Arc<tokio::sync::Semaphore> {
    static LIMITER: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
    LIMITER.get_or_init(|| {
        let n = std::env::var(SUPPLIED_CONCURRENCY_ENV)
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(DEFAULT_SUPPLIED_CONCURRENCY)
            // `Semaphore::new` panics above MAX_PERMITS: clamp, never panic.
            .min(tokio::sync::Semaphore::MAX_PERMITS);
        Arc::new(tokio::sync::Semaphore::new(n))
    })
}

/// Read caller-supplied HTML: the same extraction, formatting, metadata,
/// `json_ld` and quality verdict as a fetched page, with `method = "supplied"`.
///
/// There is NO `HttpClient`, site handler or config in the signature: this
/// path cannot fetch, render, solve or retry, by construction. `params.url`
/// is the base URL and metadata only. Bounded by the same per-call
/// `timeout` semantics as [`read_page`]; extraction runs on the blocking pool
/// so the deadline can fire on a pathological document.
pub async fn read_supplied(params: &ReadParams) -> Result<ReadOutput, SuppliedError> {
    read_supplied_with(params, supplied_html_max_bytes(), supplied_limiter()).await
}

/// [`read_supplied`] with an explicit byte cap and the process limiter.
pub async fn read_supplied_capped(
    params: &ReadParams,
    cap: usize,
) -> Result<ReadOutput, SuppliedError> {
    read_supplied_with(params, cap, supplied_limiter()).await
}

/// [`read_supplied`] with an explicit byte cap and admission limiter.
pub async fn read_supplied_with(
    params: &ReadParams,
    cap: usize,
    limiter: &Arc<tokio::sync::Semaphore>,
) -> Result<ReadOutput, SuppliedError> {
    let html = params.html.as_deref().ok_or(SuppliedError::MissingHtml)?;
    if url::Url::parse(&params.url).is_err() {
        return Err(SuppliedError::InvalidUrl);
    }
    if html.len() > cap {
        return Err(SuppliedError::TooLarge {
            len: html.len(),
            cap,
        });
    }

    // Admission before the clone and the blocking task are created. The permit
    // bounds blocking jobs and their HTML copies; the request body itself was
    // already buffered and deserialized by the route (bounded per request by
    // its body limit), which admission cannot undo.
    let permit = Arc::clone(limiter)
        .try_acquire_owned()
        .map_err(|_| SuppliedError::Busy)?;

    let start = Instant::now();
    crate::metrics::record_read();
    let deadline = resolve_timeout(params.timeout);
    let secs = deadline.as_secs();
    let mut owned = params.clone();
    let html = owned.html.take().unwrap_or_default();
    let work = tokio::task::spawn_blocking(move || {
        let _permit = permit; // released only when the extraction finishes
        let format = ContentFormat::from_param(&owned.format);
        let extracted = content::extract_content(&html, &owned.url, format);
        let quality = quality_of(
            &extracted,
            format,
            PageMeta {
                status: 200,
                url: &owned.url,
                html: &html,
                interstitial: None,
            },
        );
        let mut output = build_output(extracted, &owned, "supplied", elapsed(start));
        output.quality = Some(quality);
        output
    });
    match tokio::time::timeout(deadline, work).await {
        Ok(Ok(output)) => Ok(output),
        Ok(Err(_)) => Err(SuppliedError::Internal),
        Err(_) => Err(SuppliedError::DeadlineExceeded { secs }),
    }
}

/// What the quality verdict needs to know about the fetched page.
struct PageMeta<'a> {
    status: u16,
    url: &'a str,
    html: &'a str,
    interstitial: Option<&'a crate::interstitial::Interstitial>,
}

/// Content-quality verdict for one extracted page. Reads the extraction
/// BEFORE `build_output` truncates or reformats it, so `max_length` and the
/// llm format cannot change the verdict. Report-only.
fn quality_of(
    extracted: &content::ExtractedContent,
    format: ContentFormat,
    page: PageMeta<'_>,
) -> crate::content_quality::ContentQuality {
    crate::content_quality::assess(&crate::content_quality::Input {
        status: page.status,
        url: page.url,
        html: page.html,
        title: &extracted.title,
        text: &extracted.content,
        text_is_html: format == ContentFormat::Html,
        interstitial: page.interstitial,
    })
}

/// Why a hop's page was rejected — the typed reason shared by the response
/// error text, the `tracing` line and the
/// `oxbrowser_read_hop_rejected_total{reason}` metric label (issue #265).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HopRejection {
    /// A Cloudflare-style challenge page, proven by the shared corroborated
    /// predicate in `interstitial` (never by a marker string alone).
    Challenge,
    /// A loading/JS shell: the markup never became content.
    Shell,
}

impl HopRejection {
    /// Every variant, so tests can derive completeness from this one list
    /// (see `LightpandaRejection::ALL`) instead of a hand-written copy.
    #[cfg(test)]
    pub(crate) const ALL: &[Self] = &[Self::Challenge, Self::Shell];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Challenge => "challenge",
            Self::Shell => "shell",
        }
    }
}

/// Why a Lightpanda render was rejected — the typed reason behind
/// `oxbrowser_lightpanda_rejected_total{reason}`. The `Hop` variants wrap
/// [`HopRejection`] so the shared challenge/shell labels have ONE source;
/// the remaining variants are Lightpanda-specific acceptance gates. The
/// metric rows in `metrics` take their labels from this enum's `as_str`,
/// and the typed recorder there matches it exhaustively — never a
/// hand-written string list a caller can pass an unknown token to. The
/// test-only `ALL` list pins that every variant has a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LightpandaRejection {
    /// The rendered page is a challenge/shell per the shared #265 verdict.
    Hop(HopRejection),
    /// The main frame was not HTTP 2xx (`LP.getPageStatus`).
    HttpStatus,
    /// The main frame landed on a URL failing SSRF validation.
    LandingBlocked,
    /// The rendered HTML is below the minimum-length floor.
    TooShort,
}

impl LightpandaRejection {
    /// Every variant, in render order. Covers every [`HopRejection`]
    /// variant (via `Hop`) plus the Lightpanda-specific gates. Test-only:
    /// production rows/recorder key off the variants themselves (the
    /// exhaustive matches fail to compile until a new variant is wired).
    #[cfg(test)]
    pub(crate) const ALL: &[Self] = &[
        Self::Hop(HopRejection::Challenge),
        Self::Hop(HopRejection::Shell),
        Self::HttpStatus,
        Self::LandingBlocked,
        Self::TooShort,
    ];

    pub(crate) const fn from_hop(rejection: HopRejection) -> Self {
        Self::Hop(rejection)
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Hop(rejection) => rejection.as_str(),
            Self::HttpStatus => "http_status",
            Self::LandingBlocked => "landing_blocked",
            Self::TooShort => "too_short",
        }
    }
}

/// The ONE verdict every content hop's HTML/extraction is judged by
/// (issue #265): is this a challenge page or a loading/JS shell rather than
/// content? Called from every hop that yields content — the direct path and
/// `chrome_fallback` — so no hop can return a challenge or a shell as a
/// successful read. Do not copy this check per hop; extend it here.
///
/// Precision-first, mirroring the quality gate's own stance: a miss is
/// acceptable, a rejected real page is not.
///
/// - Challenge: the shared corroborated body predicate in
///   [`crate::interstitial`]. A chrome-rendered hop has no response headers
///   for `detect_cloudflare` to key on, so the body must prove the challenge
///   by structure, or by the interstitial title plus an independent
///   Cloudflare artifact, on a stub with little real content. A raw marker
///   string (`_cf_chl_opt`, `cf-chl-`, `/cdn-cgi/challenge-platform`) is never
///   sufficient alone; neither is the quality gate's title-only `Challenge`
///   verdict.
/// - Shell: a structural JS-shell marker (empty mount point, enable-JS
///   message) AND an `Empty` quality verdict AND no substantive visible body
///   content outside shell scaffolding. Thinness or a low text-to-markup
///   ratio alone is never a rejection: a thin but real page (example.com) is
///   a successful read, and so is a short server-rendered confirmation that
///   happens to carry a standard `<noscript>` note.
pub(crate) fn hop_content_rejection(
    html: &str,
    quality: &crate::content_quality::ContentQuality,
) -> Option<HopRejection> {
    use crate::content_quality::Verdict;

    if crate::interstitial::corroborated_challenge_html(html) {
        return Some(HopRejection::Challenge);
    }
    if quality.verdict == Verdict::Empty
        && (quality.reason == "low_text_to_markup_ratio"
            || crate::content_detect::has_js_shell_markers(html))
        && !crate::content_quality::has_substantive_body_content(html)
    {
        return Some(HopRejection::Shell);
    }
    None
}

/// Render the error text for a rejected hop. One shape for both hops so a
/// caller can match the typed `hop_rejected:<reason>` token.
fn hop_rejection_error(method: &str, rejection: HopRejection) -> String {
    format!(
        "read rejected: {method} hop returned a {} page, not content (hop_rejected:{})",
        rejection.as_str(),
        rejection.as_str()
    )
}

/// Minimum rendered HTML size accepted from Lightpanda. This is an escalation
/// gate, not a general content-quality rule: the 2026-12 measurement corpus
/// had silent Lightpanda failures returning 79-406 bytes with exit success
/// while the smallest real control page was over 1 KiB. 512 bytes sits below
/// that control and above every observed silent shell. A thin real page that
/// trips it is not lost — it falls through to the Chrome hop.
const LIGHTPANDA_MIN_HTML_BYTES: usize = 512;

/// Whether the Lightpanda hop is enabled at all: a configured, non-blank
/// endpoint. The one spelling of the OFF state (empty/unset = disabled).
fn lightpanda_enabled(config: &crate::HttpConfig) -> bool {
    config
        .lightpanda_url
        .as_deref()
        .map(str::trim)
        .is_some_and(|url| !url.is_empty())
}

/// Time left on the enclosing per-call deadline (`read_page`'s `bounded`
/// seam), if any. `None` outside one (a direct `read_page_inner` call).
fn remaining_call_budget() -> Option<std::time::Duration> {
    crate::deadline::call_deadline()
        .map(|deadline| deadline.saturating_duration_since(tokio::time::Instant::now()))
}

/// The Lightpanda hop's budget, derived from what is LEFT of the call.
///
/// Without an enclosing deadline the configured per-page timeout stands
/// (direct `read_page_inner` callers/tests). Inside one, the hop can never
/// be given more than the remaining time — an unbounded configured timeout
/// would let the outer deadline cancel the pipeline mid-hop, so Chrome
/// never runs and the hop's terminal counter never fires. When Chrome is
/// eligible, its budget ([`CHROME_FALLBACK_BUDGET`]) is reserved first:
/// in full when the remainder is more than twice Chrome's budget, and
/// half the remainder when tighter (there Chrome cannot complete its full
/// budget inside the outer bound anyway, so reserving it all would starve
/// Lightpanda entirely for no benefit — splitting guarantees both hops a
/// bounded slice and the hop's own timeout always fires before the outer
/// deadline). `None` means the derived budget is exhausted: skip the hop.
fn lightpanda_budget(
    configured: std::time::Duration,
    remaining: Option<std::time::Duration>,
    chrome_eligible: bool,
) -> Option<std::time::Duration> {
    let Some(remaining) = remaining else {
        return Some(configured);
    };
    if remaining.is_zero() {
        return None;
    }
    let usable = if chrome_eligible {
        let reserve = CHROME_FALLBACK_BUDGET.min(remaining / 2);
        remaining.saturating_sub(reserve)
    } else {
        remaining
    };
    let budget = configured.min(usable);
    if budget.is_zero() { None } else { Some(budget) }
}

/// Try the Lightpanda escalation hop. `Some` only means ACCEPTED: every
/// rejection or error returns `None` so the caller can continue to the same
/// fallback it would have used without Lightpanda. Unlike `chrome_fallback`
/// this helper is not terminal, so a rejected render never becomes the
/// response error merely because Lightpanda was tried first.
///
/// The hop runs under a budget derived from the remaining call time
/// ([`lightpanda_budget`]), reserving Chrome's budget when `chrome_eligible`;
/// an exhausted budget skips the hop (counted in
/// `oxbrowser_lightpanda_skipped_total`) and returns `None` for Chrome.
async fn lightpanda_fallback(
    config: &crate::HttpConfig,
    params: &ReadParams,
    format: ContentFormat,
    start: Instant,
    chrome_eligible: bool,
) -> Option<ReadOutput> {
    let endpoint = config
        .lightpanda_url
        .as_deref()
        .map(str::trim)
        .filter(|url| !url.is_empty())?;

    // Lightpanda fetches outside Tor: an onion name sent there is a leak and
    // the render could not resolve it anyway. Same rule as chrome_fallback.
    if crate::tor::is_onion_url(&params.url) {
        tracing::debug!(url = %params.url, "lightpanda hop skipped: onion target");
        return None;
    }

    let Some(budget) = lightpanda_budget(
        config.lightpanda_timeout,
        remaining_call_budget(),
        chrome_eligible,
    ) else {
        crate::metrics::record_lightpanda_skipped();
        tracing::debug!(url = %params.url, "lightpanda hop skipped: derived budget exhausted");
        return None;
    };

    // The target is handed to a third-party browser service, so re-apply the
    // same pre-resolve SSRF validation every other outbound hop receives.
    // Async tier (no synchronous DNS on the worker), bounded by the derived
    // hop budget, and whatever it consumes comes OFF that budget — the
    // render below gets only what is left. A validation failure skips
    // Lightpanda; it is not an escalation error.
    let validation_start = Instant::now();
    match tokio::time::timeout(
        budget,
        crate::middleware_ssrf::validate_url_async(&params.url),
    )
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::warn!(url = %params.url, error = %e, "lightpanda hop skipped: target failed SSRF validation");
            return None;
        }
        Err(_) => {
            tracing::warn!(url = %params.url, "lightpanda hop skipped: SSRF validation exceeded the hop budget");
            return None;
        }
    }
    let budget = budget.saturating_sub(validation_start.elapsed());
    if budget.is_zero() {
        crate::metrics::record_lightpanda_skipped();
        tracing::debug!(url = %params.url, "lightpanda hop skipped: SSRF validation consumed the derived budget");
        return None;
    }

    crate::metrics::record_lightpanda_attempt();
    let lightpanda_start = Instant::now();
    let rendered =
        crate::lightpanda::render_html(endpoint, &params.url, budget, config.max_body_bytes).await;
    crate::metrics_lightpanda::record_latency(lightpanda_start.elapsed());

    let html = match rendered {
        Ok(html) => html,
        Err(crate::lightpanda::LightpandaError::HttpStatus(status)) => {
            crate::metrics::record_lightpanda_rejected(LightpandaRejection::HttpStatus);
            tracing::info!(url = %params.url, status, "lightpanda hop rejected: main frame was not HTTP 2xx");
            return None;
        }
        Err(crate::lightpanda::LightpandaError::LandingBlocked(reason)) => {
            crate::metrics::record_lightpanda_rejected(LightpandaRejection::LandingBlocked);
            tracing::warn!(url = %params.url, error = %reason, "lightpanda hop rejected: main frame landed on a URL failing SSRF validation");
            return None;
        }
        Err(crate::lightpanda::LightpandaError::BotChallenge(challenge)) => {
            crate::metrics::record_lightpanda_rejected(LightpandaRejection::from_hop(
                HopRejection::Challenge,
            ));
            tracing::info!(url = %params.url, challenge = %challenge, "lightpanda hop rejected: bot challenge reported");
            return None;
        }
        Err(e) => {
            crate::metrics::record_lightpanda_error();
            tracing::warn!(url = %params.url, kind = e.kind(), error = %e, "lightpanda hop failed");
            return None;
        }
    };

    if html.len() < LIGHTPANDA_MIN_HTML_BYTES {
        crate::metrics::record_lightpanda_rejected(LightpandaRejection::TooShort);
        tracing::info!(url = %params.url, bytes = html.len(), floor = LIGHTPANDA_MIN_HTML_BYTES, "lightpanda hop rejected: rendered HTML below length floor");
        return None;
    }

    let extracted = content::extract_content(&html, &params.url, format);
    let quality = quality_of(
        &extracted,
        format,
        PageMeta {
            // `render_html` has already required a 2xx main-frame status. The
            // exact 2xx value makes no difference to content_quality, whose
            // status rules key only on 401/403/429/404/410.
            status: 200,
            url: &params.url,
            html: &html,
            interstitial: None,
        },
    );
    if let Some(rejection) = hop_content_rejection(&html, &quality) {
        crate::metrics::record_lightpanda_rejected(LightpandaRejection::from_hop(rejection));
        tracing::info!(
            url = %params.url,
            reason = rejection.as_str(),
            "lightpanda hop rejected: rendered page is a {}, not content",
            rejection.as_str()
        );
        return None;
    }

    crate::metrics::record_lightpanda_accepted();
    // The ONE place a Lightpanda read counts as a fetch success (see
    // `chrome_fallback`): callers cannot tell an accepted render from None.
    crate::metrics::record_fetch_success();
    let mut output = build_output(extracted, params, "lightpanda", elapsed(start));
    output.quality = Some(quality);
    Some(output)
}

/// Call go-wowa chrome/interact to fetch a JS-rendered page.
async fn chrome_fallback(
    chrome_url: &str,
    secret: &str,
    params: &ReadParams,
    format: ContentFormat,
    start: Instant,
) -> Option<ReadOutput> {
    // go-wowa fetches outside Tor: an onion name sent there is a leak and the
    // render could not resolve it anyway. Onion targets have no chrome path.
    if crate::tor::is_onion_url(&params.url) {
        return None;
    }
    let body = serde_json::json!({
        "url": params.url,
        "actions": [
            {"type": "wait_for", "wait_ms": 4000},
            {"type": "evaluate", "script": "document.documentElement.outerHTML"}
        ],
        "timeout_secs": 15
    });

    let client = reqwest::Client::builder()
        .timeout(CHROME_FALLBACK_BUDGET)
        // Internal go-wowa hop: never inherit an ambient
        // HTTP(S)_PROXY/ALL_PROXY from the operator's env.
        .no_proxy()
        // `secret` is already GATED by the caller: read_page_inner passes
        // ox-browser's go-wowa secret only when the inbound request carried
        // the shared internal secret (inbound_auth `Authenticated`, set on
        // ok_secret only), and an empty string otherwise, so an anonymous or
        // bearer-only /read reaches go-wowa with no credential (SEC-CR-002).
        // Do not remove that gate: go-wowa renders this in mode=private, a
        // single incognito jar shared by every private session.
        .default_headers(crate::wowa_auth::headers(secret))
        // Never follow a redirect with a credentialed request (SEC-CR-010).
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    let resp = client.post(chrome_url).json(&body).send().await.ok()?;

    if !resp.status().is_success() {
        tracing::warn!(url = %params.url, status = %resp.status(), "Chrome fallback failed");
        return None;
    }

    // Body cap (issue #119): stream the response body with a running-total
    // byte cap instead of `resp.json()` which reads the full body unbounded.
    // The cap and counter route through the same body_cap ceiling as #118.
    let text = crate::body_cap::read_text_capped_reqwest(resp, CHROME_RENDER_MAX_BODY_BYTES)
        .await
        .ok()?;
    let data: serde_json::Value = serde_json::from_str(&text).ok()?;

    // Extract HTML from the evaluate action result
    let html = data["actions"]
        .as_array()?
        .iter()
        .find(|a| a["action"].as_str() == Some("evaluate"))
        .and_then(|a| a["data"].as_str())?;

    if html.is_empty() {
        return None;
    }

    let extracted = content::extract_content(html, &params.url, format);
    let quality = quality_of(
        &extracted,
        format,
        PageMeta {
            status: 200,
            url: &params.url,
            html,
            interstitial: None,
        },
    );
    // Issue #265: the chrome hop can render a Cloudflare challenge page or a
    // loading shell — go-wowa executes the page's JS but cannot pass a
    // managed challenge. That is a failure with a typed reason, never a
    // successful read. The check is the shared one (`hop_content_rejection`)
    // the direct path also uses.
    if let Some(rejection) = hop_content_rejection(html, &quality) {
        tracing::warn!(
            url = %params.url,
            reason = rejection.as_str(),
            "chrome hop rejected: rendered page is a {}, not content",
            rejection.as_str()
        );
        crate::metrics::record_hop_rejected(rejection);
        return Some(build_error_output(
            params,
            "chrome",
            elapsed(start),
            &hop_rejection_error("chrome", rejection),
        ));
    }
    // The ONE place a chrome read counts as a fetch success: callers cannot
    // tell a rejection output (an error `Some`) from a real read.
    crate::metrics::record_fetch_success();
    let mut output = build_output(extracted, params, "chrome", elapsed(start));
    output.quality = Some(quality);
    Some(output)
}

/// Extract the hostname from a URL (delegates to [`crate::url_util::extract_domain`]).
fn extract_domain(url: &str) -> String {
    crate::url_util::extract_domain(url).unwrap_or_default()
}

pub fn build_output(
    ext: content::ExtractedContent,
    params: &ReadParams,
    method: &str,
    ms: u64,
) -> ReadOutput {
    let format = content::ContentFormat::from_param(&params.format);
    let mut c = ext.content;

    // LLM format: post-process the markdown through the LLM cleanup pipeline.
    // This strips images/emphasis/CSS/JS noise, moves links to a footer, and
    // gates JSON-LD — producing token-optimized text for LLM consumption.
    if format == content::ContentFormat::Llm {
        let raw_output = ReadOutput {
            title: ext.title.clone(),
            content: std::mem::take(&mut c),
            author: ext.author.clone(),
            excerpt: ext.excerpt.clone(),
            url: params.url.clone(),
            format: params.format.clone(),
            length: 0,
            method: method.into(),
            elapsed_ms: ms,
            json_ld: ext.json_ld.clone(),
            og_image: ext.og_image.clone(),
            published_at: ext.meta.published_at.clone(),
            modified_at: ext.meta.modified_at.clone(),
            section: ext.meta.section.clone(),
            site_name: ext.meta.site_name.clone(),
            tags: ext.meta.tags.clone(),
            language: ext.meta.language.clone(),
            error: None,
            extraction_note: ext.extraction_note.clone(),
            quality: None,
            rate_limited: None,
            tls: None,
        };
        c = crate::llm::to_llm_text(&raw_output);
    }

    if params.max_length > 0 {
        c = content::truncate_utf8(&c, params.max_length);
    }
    let length = c.len();
    ReadOutput {
        title: ext.title,
        content: c,
        author: ext.author,
        excerpt: ext.excerpt,
        url: params.url.clone(),
        format: params.format.clone(),
        length,
        method: method.into(),
        elapsed_ms: ms,
        json_ld: ext.json_ld,
        og_image: ext.og_image,
        published_at: ext.meta.published_at,
        modified_at: ext.meta.modified_at,
        section: ext.meta.section,
        site_name: ext.meta.site_name,
        tags: ext.meta.tags,
        language: ext.meta.language,
        error: None,
        extraction_note: ext.extraction_note,
        quality: None,
        rate_limited: None,
        tls: None,
    }
}

pub fn build_error_output(params: &ReadParams, method: &str, ms: u64, msg: &str) -> ReadOutput {
    ReadOutput {
        title: String::new(),
        content: String::new(),
        author: String::new(),
        excerpt: String::new(),
        url: params.url.clone(),
        format: params.format.clone(),
        length: 0,
        method: method.into(),
        elapsed_ms: ms,
        json_ld: Vec::new(),
        og_image: String::new(),
        published_at: String::new(),
        modified_at: String::new(),
        section: String::new(),
        site_name: String::new(),
        tags: Vec::new(),
        language: String::new(),
        error: Some(msg.into()),
        extraction_note: None,
        quality: None,
        rate_limited: None,
        tls: None,
    }
}

pub fn elapsed(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[cfg(test)]
#[path = "read_pipeline_tests.rs"]
mod tests;
