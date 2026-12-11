use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use wreq::header::HeaderMap;

use super::*;
use crate::HttpConfig;
use crate::cloudflare::ChallengeType;
use crate::content::ReadParams;
use crate::cookie_cache::CookieCache;
use crate::cookie_provider::{CookieProvider, SolvedChallenge};
use crate::middleware::{Handler, Request};
use crate::render_cache::{RenderMode, RenderModeCache};
use crate::solver_negcache::SolverNegCache;
use crate::{HttpError, HttpResponse, Result};

// ─── helpers ─────────────────────────────────────────────────────────────────

fn params(url: &str) -> ReadParams {
    ReadParams {
        html: None,
        url: url.to_owned(),
        format: "text".into(),
        max_length: 0,
        timeout: None,
        tls_strict: false,
    }
}

/// Build a minimal HttpConfig with the supplied render cache and negcache.
fn config_with(
    render_cache: Option<Arc<RenderModeCache>>,
    negcache: Option<Arc<SolverNegCache>>,
) -> HttpConfig {
    HttpConfig {
        render_cache,
        solver_negcache: negcache,
        ..Default::default()
    }
}

/// Handler that always returns HTTP 200 with dummy HTML.
struct OkHandler {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Handler for OkHandler {
    async fn handle(&self, req: Request) -> Result<HttpResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(HttpResponse {
            status: 200,
            url: req.url,
            headers: HeaderMap::new(),
            body: "<html><body>content</body></html>".into(),
            tls_unverified_reason: None,
        })
    }
}

// ─── BUILD TESTS ─────────────────────────────────────────────────────────────

#[test]
fn build_output_populates_all_fields() {
    let ext = crate::content::ExtractedContent {
        title: "T".into(),
        content: "C".into(),
        author: "A".into(),
        excerpt: "E".into(),
        length: 1,
        json_ld: vec![],
        og_image: String::new(),
        meta: crate::content::ArticleMeta::default(),
        extraction_note: None,
    };
    let p = params("https://x.com");
    let out = build_output(ext, &p, "direct", 42);
    assert_eq!(out.title, "T");
    assert_eq!(out.url, "https://x.com");
    assert_eq!(out.method, "direct");
    assert_eq!(out.elapsed_ms, 42);
    assert!(out.error.is_none());
}

#[test]
fn build_error_output_has_error() {
    let p = params("https://fail.com");
    let out = build_error_output(&p, "direct", 10, "connection refused");
    assert_eq!(out.error.as_deref(), Some("connection refused"));
    assert!(out.content.is_empty());
}

#[test]
fn truncation_applied_when_max_length_set() {
    let ext = crate::content::ExtractedContent {
        title: "T".into(),
        content: "A".repeat(500),
        author: String::new(),
        excerpt: String::new(),
        length: 500,
        json_ld: vec![],
        og_image: String::new(),
        meta: crate::content::ArticleMeta::default(),
        extraction_note: None,
    };
    let p = ReadParams {
        html: None,
        url: "https://x.com".into(),
        format: "text".into(),
        max_length: 50,
        timeout: None,
        tls_strict: false,
    };
    let out = build_output(ext, &p, "direct", 0);
    assert!(out.content.len() <= 55);
}

// ─── INTEGRATION TEST 1: gating — negcache blocked → fast-fail, no http.get ──
//
// Drives `read_page_inner` with a GiveUp-cached domain whose negcache is STILL
// BLOCKED. Verifies:
//   a) return value is the fast-fail error.
//   b) the underlying handler (http.get) is NEVER called.
//
// RED on revert: removing the GiveUp match-arm from read_pipeline.rs causes the
// function to fall through to http.get(). handler_calls increments to 1 and the
// assertion fails.
//
// Also RED if the is_blocked re-check is removed (BUG A fix guard): without the
// re-check, all GiveUp entries fast-fail regardless — this test still passes,
// but test 2 (recovery) goes RED.
#[tokio::test]
async fn giveup_with_active_negcache_fast_fails_without_http_get() {
    let domain = "blocked.test";
    let url = format!("https://{domain}/page");

    // Negcache: domain is blocked (1-failure threshold → immediately blocked).
    let nc = Arc::new(SolverNegCache::new(
        1,
        Duration::from_secs(300),
        Duration::from_secs(300),
    ));
    // The read below runs with an authenticated-stamped client, so the
    // blocked entry must live in the authenticated cohort (SEC-CR-017).
    assert!(
        nc.record_failure(domain, true),
        "should block at threshold=1"
    );
    assert!(nc.is_blocked(domain, true));

    // Render cache: GiveUp already set (as if a prior request set it).
    let render_cache = Arc::new(RenderModeCache::new(Duration::from_secs(3600)));
    render_cache.set(domain, RenderMode::GiveUp);

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let cfg = config_with(Some(render_cache), Some(nc));
    let http = HttpClient::with_handler(handler, cfg);

    let out = read_page_inner(&http.with_authenticated(true), &params(&url), &[]).await;

    // Must fast-fail with the GiveUp error message.
    assert!(
        out.error.is_some(),
        "expected fast-fail error, got success with content={:?}",
        out.content
    );
    assert!(
        out.error.as_deref().unwrap().contains("GiveUp"),
        "error must mention GiveUp; got: {:?}",
        out.error
    );
    // The underlying handler MUST NOT have been called — that's the whole point.
    assert_eq!(
        handler_calls.load(Ordering::SeqCst),
        0,
        "http.get() must not be called when GiveUp is active"
    );
}

// ─── SEC-CR-017: an anonymous-cohort GiveUp must not fast-fail an
//     authenticated read ────────────────────────────────────────────────
//
// The GiveUp write is domain-keyed, but its authority is the negcache
// re-check, which is cohort-scoped. A `GiveUp` entry left behind by an
// anonymous solve storm (whose failures live under `(domain, false)`)
// re-validates as not-blocked for an authenticated caller → the entry is
// evicted and the real fetch proceeds.
//
// Mutation: revert the `is_blocked(&domain, authenticated)` re-check to a
// domain-only key — the anonymous cooldown then satisfies the check for the
// authenticated read → fast-fail → `handler_calls == 0` → RED.
#[tokio::test]
async fn giveup_written_by_anonymous_storm_does_not_fast_fail_authenticated_read() {
    let domain = "anon-poisoned.test";
    let url = format!("https://{domain}/page");

    // The anonymous cohort is blocked — as if three anonymous solve
    // failures had just tripped the cooldown and stamped GiveUp.
    let nc = Arc::new(SolverNegCache::new(
        1,
        Duration::from_secs(300),
        Duration::from_secs(300),
    ));
    assert!(nc.record_failure(domain, false));
    assert!(nc.is_blocked(domain, false));
    assert!(!nc.is_blocked(domain, true), "auth cohort must be clean");

    let render_cache = Arc::new(RenderModeCache::new(Duration::from_secs(3600)));
    render_cache.set(domain, RenderMode::GiveUp);

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let cfg = config_with(Some(render_cache.clone()), Some(nc));
    let http = HttpClient::with_handler(handler, cfg).with_authenticated(true);

    let out = read_page_inner(&http, &params(&url), &[]).await;

    // The GiveUp written by the anonymous storm is re-validated against the
    // AUTH cohort — not blocked → evicted and a real fetch runs.
    assert_eq!(
        render_cache.get(domain),
        None,
        "anonymous-cohort GiveUp must be evicted for an authenticated read"
    );
    assert_eq!(
        handler_calls.load(Ordering::SeqCst),
        1,
        "authenticated read must reach the handler (not fast-fail on the anon GiveUp)"
    );
    assert!(out.error.is_none(), "got: {:?}", out.error);
}

// ─── INTEGRATION TEST 2: recovery — GiveUp cached but negcache cooldown lifted ─
//
// Drives `read_page_inner` with a GiveUp-cached domain whose negcache has
// EXPIRED (is_blocked returns false). Verifies:
//   a) the GiveUp entry is removed from RenderModeCache.
//   b) http.get() IS called (the domain gets a real fetch attempt).
//   c) a successful fetch returns a non-error output.
//
// This test is the canonical proof that BUG A is fixed.
// RED on revert: removing the is_blocked re-check (reverting BUG A fix) causes
// the function to always fast-fail on GiveUp regardless of negcache state —
// handler_calls stays 0 and the assertion at the bottom fails.
#[tokio::test]
async fn giveup_with_expired_negcache_falls_through_to_fetch() {
    let domain = "recovering.test";
    let url = format!("https://{domain}/page");

    // Negcache with 0ms cooldown → already expired by the time the test runs.
    let nc = Arc::new(SolverNegCache::new(
        1,
        Duration::from_millis(0), // expires immediately
        Duration::from_secs(300),
    ));
    nc.record_failure(domain, true);
    // Yield to allow the 0ms cooldown to expire.
    tokio::time::sleep(Duration::from_millis(5)).await;
    assert!(!nc.is_blocked(domain, true), "cooldown should have expired");

    // Render cache: GiveUp set (simulates a prior request having set it with 3600s TTL).
    let render_cache = Arc::new(RenderModeCache::new(Duration::from_secs(3600)));
    render_cache.set(domain, RenderMode::GiveUp);

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let cfg = config_with(Some(render_cache.clone()), Some(nc));
    let http = HttpClient::with_handler(handler, cfg);

    let out = read_page_inner(&http.with_authenticated(true), &params(&url), &[]).await;

    // The GiveUp entry must have been removed.
    assert_eq!(
        render_cache.get(domain),
        None,
        "GiveUp entry must be removed when negcache cooldown has lifted"
    );

    // http.get() must have been called (domain got a real fetch attempt).
    assert_eq!(
        handler_calls.load(Ordering::SeqCst),
        1,
        "http.get() must be called after GiveUp eviction"
    );

    // The fetch succeeded → output should not have an error.
    assert!(
        out.error.is_none(),
        "recovered fetch must succeed; got error: {:?}",
        out.error
    );
}

// ─── INTEGRATION TEST 3: fetch_success_total for site-handler paths ──────────
//
// Drives `read_page_inner` via a site_handler that returns a successful
// ReadOutput. Verifies that `fetch_success_total` is incremented.
//
// This test is the canonical proof that BUG B is fixed for the site_handlers path.
// RED on revert: removing the `record_fetch_success()` call before the early
// return in the site_handlers loop causes `after == before` and the assertion fails.
#[tokio::test]
async fn site_handler_success_increments_fetch_success_total() {
    use crate::metrics::FETCH_SUCCESS_TOTAL;

    let before = FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);

    // A site_handler that returns a successful ReadOutput for any URL.
    let site_handler: SiteHandler = Arc::new(|p: ReadParams, _fmt, start| {
        Box::pin(async move {
            Some(build_output(
                crate::content::ExtractedContent {
                    title: "site".into(),
                    content: "body".into(),
                    author: String::new(),
                    excerpt: String::new(),
                    length: 4,
                    json_ld: vec![],
                    og_image: String::new(),
                    meta: crate::content::ArticleMeta::default(),
                    extraction_note: None,
                },
                &p,
                "site",
                elapsed(start),
            ))
        })
    });

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let cfg = config_with(None, None);
    let http = HttpClient::with_handler(handler, cfg);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params("https://example.com/page"),
        &[site_handler],
    )
    .await;

    // The site_handler succeeded → success counter must have incremented.
    let after = FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);
    assert!(
        after > before,
        "fetch_success_total must increment on site_handler success (before={before}, after={after})"
    );

    // The underlying http.get handler must NOT have been called (site_handler short-circuits).
    assert_eq!(
        handler_calls.load(Ordering::SeqCst),
        0,
        "http.get() must not be called when site_handler returns Some"
    );

    assert!(out.error.is_none());
}

// ─── INTEGRATION TEST 4: fetch_success_total NOT incremented on site-handler error ─
//
// Confirms the guard `output.error.is_none()` is correct: a site_handler that
// returns an error output does NOT increment the success counter.
#[tokio::test]
async fn site_handler_error_does_not_increment_fetch_success_total() {
    use crate::metrics::FETCH_SUCCESS_TOTAL;

    // A site_handler that returns an error ReadOutput.
    let site_handler: SiteHandler = Arc::new(|p: ReadParams, _fmt, start| {
        Box::pin(async move {
            Some(build_error_output(
                &p,
                "site",
                elapsed(start),
                "simulated error",
            ))
        })
    });

    let before = FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);

    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let cfg = config_with(None, None);
    let http = HttpClient::with_handler(handler, cfg);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params("https://example.com/page"),
        &[site_handler],
    )
    .await;

    let after = FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);
    assert_eq!(
        after, before,
        "fetch_success_total must NOT increment when site_handler returns an error"
    );

    assert!(out.error.is_some());
}

// ─── CLI `read` subcommand: shared-path parity + discriminating format mapping ──
//
// The CLI `read` subcommand (src/read.rs) calls `read_page` — the SAME
// function the `/read` HTTP handler (ox_js::read) and the MCP `read` tool
// call. These tests prove that parity against the shared function, without
// running a server:
//   1. `cli_and_api_paths_produce_same_read_output` — a ReadParams built the
//      CLI way (from a validated format string) and one built the API way
//      (serde-deserialised JSON, as axum's `Json<ReadParams>` does) produce
//      byte-identical output through `read_page_inner`.
//   2. `read_format_mapping_is_discriminating` — each `--format` value maps
//      to the ContentFormat the pipeline maps it to, and the outputs differ
//      across formats. A test that would still pass if the mapping were
//      swapped is not a test: `assert_ne` between text and markdown output
//      catches a swapped mapping.

/// Handler returning a fixed HTML body with a real article, so format
/// conversion has something to discriminate on.
struct FixedBodyHandler {
    body: String,
}

#[async_trait]
impl Handler for FixedBodyHandler {
    async fn handle(&self, req: Request) -> Result<HttpResponse> {
        Ok(HttpResponse {
            status: 200,
            url: req.url,
            headers: HeaderMap::new(),
            body: self.body.clone(),
            tls_unverified_reason: None,
        })
    }
}

fn article_html() -> &'static str {
    "<html><head><title>Article Title</title></head>\
     <body><article><h1>Heading One</h1><p>Body paragraph text.</p>\
     <p>Second <a href=\"/x\">link</a> paragraph.</p></article></body></html>"
}

fn http_with_article() -> HttpClient {
    let handler: Arc<dyn Handler> = Arc::new(FixedBodyHandler {
        body: article_html().to_string(),
    });
    let cfg = config_with(None, None);
    HttpClient::with_handler(handler, cfg)
}

#[tokio::test]
async fn cli_and_api_paths_produce_same_read_output() {
    let http = http_with_article();

    // CLI construction: build ReadParams from a validated format string
    // (exactly what src/read.rs::build_read_params does).
    let cli_params = ReadParams {
        html: None,
        url: "https://example.com/article".into(),
        format: "markdown".into(),
        max_length: 0,
        timeout: None,
        tls_strict: false,
    };
    // API construction: serde-deserialise JSON, as axum's `Json<ReadParams>`
    // does in the /read handler. The default format is "text" (content.rs).
    let api_params: ReadParams =
        serde_json::from_str(r#"{"url":"https://example.com/article","format":"markdown"}"#)
            .unwrap();

    // The two construction paths must agree on every field.
    assert_eq!(cli_params.url, api_params.url);
    assert_eq!(cli_params.format, api_params.format);
    assert_eq!(cli_params.max_length, api_params.max_length);

    let cli_out = read_page_inner(&http.with_authenticated(true), &cli_params, &[]).await;
    let api_out = read_page_inner(&http.with_authenticated(true), &api_params, &[]).await;

    // Byte-identical output through the shared function.
    assert_eq!(cli_out.content, api_out.content, "content must match");
    assert_eq!(cli_out.title, api_out.title, "title must match");
    assert_eq!(cli_out.format, api_out.format, "format must match");
    assert_eq!(cli_out.error, api_out.error, "error must match");
    assert_eq!(cli_out.method, api_out.method, "method must match");
}

#[tokio::test]
async fn read_format_mapping_is_discriminating() {
    let http = http_with_article();
    let url = "https://example.com/article";

    let mk = |fmt: &str| ReadParams {
        html: None,
        url: url.into(),
        format: fmt.into(),
        max_length: 0,
        timeout: None,
        tls_strict: false,
    };

    let md = read_page_inner(&http.with_authenticated(true), &mk("markdown"), &[]).await;
    let text = read_page_inner(&http.with_authenticated(true), &mk("text"), &[]).await;
    let html = read_page_inner(&http.with_authenticated(true), &mk("html"), &[]).await;
    let llm = read_page_inner(&http.with_authenticated(true), &mk("llm"), &[]).await;

    // markdown: contains the heading as markdown, not as a raw HTML tag.
    assert!(
        md.content.contains("Heading One"),
        "markdown must contain heading text; got: {:?}",
        md.content
    );
    assert!(
        !md.content.contains("<h1>"),
        "markdown must not contain raw <h1>; got: {:?}",
        md.content
    );

    // text: plain text — no markdown heading syntax, no HTML tags.
    assert!(
        !text.content.contains("# "),
        "text must not contain markdown heading syntax; got: {:?}",
        text.content
    );
    assert!(
        !text.content.contains("<h1>"),
        "text must not contain HTML tags; got: {:?}",
        text.content
    );

    // html: raw content node HTML — contains tags.
    assert!(
        html.content.contains('<'),
        "html format must contain HTML tags; got: {:?}",
        html.content
    );

    // llm: token-optimised — no raw HTML tags.
    assert!(
        !llm.content.contains("<h1>"),
        "llm must strip HTML tags; got: {:?}",
        llm.content
    );

    // The discriminator: markdown and text MUST differ. If from_param's
    // "markdown" mapping were swapped to Text, md.content == text.content
    // and this assertion fails — proving the mapping is wired, not a no-op.
    assert_ne!(
        md.content, text.content,
        "markdown and text output must differ (mapping must be discriminating)"
    );
    assert_ne!(
        html.content, text.content,
        "html and text output must differ"
    );
}

// ─── DEADLINE TESTS (issue #139) ─────────────────────────────────────────────

/// Handler that sleeps for the given duration before responding. Used to
/// trigger the per-call deadline in `read_page` (which wraps
/// `read_page_inner` with `deadline::bounded`).
struct SlowHandler {
    delay: Duration,
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Handler for SlowHandler {
    async fn handle(&self, req: Request) -> Result<HttpResponse> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.delay).await;
        Ok(HttpResponse {
            status: 200,
            url: req.url,
            headers: HeaderMap::new(),
            body: "<html><body>content</body></html>".into(),
            tls_unverified_reason: None,
        })
    }
}

/// `read_page` with `timeout: Some(1)` against a handler that sleeps
/// 10 s MUST return an error output whose `elapsed_ms` is ~1 s (the bound
/// fired), NOT ~10 s (the handler completed). This is the RED test for the
/// per-call deadline: on the old code (no `timeout` field, fixed
/// `PIPELINE_TIMEOUT = 30 s`), the handler sleeps 10 s and completes
/// successfully — `out.error` is `None` and `elapsed_ms` ≈ 10_000.
///
/// The mutation probe: change `read_page` to ignore `params.timeout`
/// (e.g. revert to a fixed 30 s) and this test goes RED — `out.error` is
/// `None` and `elapsed_ms` far exceeds 2_000.
#[tokio::test]
async fn read_page_deadline_fires_within_bound() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(SlowHandler {
        delay: Duration::from_secs(10),
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    let p = ReadParams {
        html: None,
        url: "https://slow.test/page".into(),
        format: "text".into(),
        max_length: 0,
        timeout: Some(1),
        tls_strict: false,
    };

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    // The bound fired → error output.
    assert!(out.error.is_some(), "expected deadline error, got success");
    assert!(
        out.error.as_deref().unwrap().contains("deadline"),
        "error must mention deadline; got: {:?}",
        out.error
    );
    // elapsed_ms should be ~1 s (the bound), NOT ~10 s (the handler).
    // Allow generous slack for scheduler latency on a loaded CI box.
    assert!(
        out.elapsed_ms < 3_000,
        "deadline should fire at ~1s, got elapsed_ms={}",
        out.elapsed_ms
    );
}

/// `read_page` with `timeout: None` (the default) against a fast
/// handler MUST complete successfully — the default bound (8 s) does not
/// fire on a sub-millisecond response. This is the byte-identical
/// no-field test: a caller that omits `timeout` gets the same
/// successful behavior as before the field existed (the default is
/// generous enough not to interfere with fast responses).
#[tokio::test]
async fn read_page_default_timeout_does_not_fire_on_fast_response() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    let p = ReadParams {
        html: None,
        url: "https://fast.test/page".into(),
        format: "text".into(),
        max_length: 0,
        timeout: None,
        tls_strict: false,
    };

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    assert!(
        out.error.is_none(),
        "expected success, got error: {:?}",
        out.error
    );
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
    assert!(!out.content.is_empty());
}

/// `read_page` with `timeout: Some(0)` MUST clamp up to 1 s (not
/// reject every request), so a fast handler still completes. This is the
/// ceiling-clamp test: `resolve_timeout(Some(0))` → 1 s, not 0 s.
#[tokio::test]
async fn read_page_timeout_zero_clamps_to_one_sec() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(OkHandler {
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    let p = ReadParams {
        html: None,
        url: "https://zero.test/page".into(),
        format: "text".into(),
        max_length: 0,
        timeout: Some(0),
        tls_strict: false,
    };

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    // A 0 s deadline clamped to 1 s should NOT fire on a fast handler.
    assert!(
        out.error.is_none(),
        "0s should clamp to 1s, not reject; got error: {:?}",
        out.error
    );
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
}

/// `read_page` with `timeout: Some(600)` MUST clamp down to the
/// ceiling (`MAX_CALL_TIMEOUT_SECS`), not use 600 s. Against a handler
/// that sleeps 100 ms, the call completes successfully — the ceiling
/// does not fire. This is the upper-clamp test:
/// `resolve_timeout(Some(600))` → the ceiling, not 600 s.
#[tokio::test]
async fn read_page_timeout_above_ceiling_clamps_down() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(SlowHandler {
        delay: Duration::from_millis(100),
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    let p = ReadParams {
        html: None,
        url: "https://ceiling.test/page".into(),
        format: "text".into(),
        max_length: 0,
        timeout: Some(600),
        tls_strict: false,
    };

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    // 600 s clamped to the ceiling should NOT fire on a 100 ms response.
    assert!(
        out.error.is_none(),
        "600s should clamp to MAX_CALL_TIMEOUT_SECS ceiling; got error: {:?}",
        out.error
    );
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
}

// ─── WIRE-NAME PARITY TESTS (issue #139 follow-up) ───────────────────────────
//
// The per-call deadline field is `timeout` on every caller-facing surface
// (`/fetch`, MCP `fetch`, CLI `--timeout`). `/read` and MCP `read` previously
// spelled it `timeout_secs` — a name that, sent to `/fetch`, was SILENTLY
// DROPPED (no `deny_unknown_fields`), so a caller guessing the wrong spelling
// got the 8 s default with no error. These tests pin the unified `timeout`
// name and the `timeout_secs` alias on every request DTO, asserting the
// RESOLVED deadline (not merely that deserialization succeeded — an unknown
// field deserializes fine and is dropped, so an `Ok(_)` assertion would pass
// on the broken code).
//
// RED on the pre-rename code: `{"timeout": 2}` is an unknown field on
// `ReadParams` (whose field was `timeout_secs`) → dropped →
// `resolve_timeout(None)` = 8 s default → the bound fires at ~8 s against the
// 10 s handler, producing an error string naming "8s" (not "2s") and an
// elapsed_ms of ~8_000 (not ~2_000). Both assertions below fail for that
// reason.

/// `/read` accepts the canonical `{"timeout": 2}` wire name and resolves the
/// deadline to 2 s — NOT the 8 s default. Drives the REAL `read_page` path
/// (deserialization → resolve_timeout → bounded → SlowHandler) so a dropped
/// field surfaces as a wrong resolved deadline, not a missing field access.
#[tokio::test]
async fn read_page_timeout_canonical_name_resolves_to_caller_value() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(SlowHandler {
        delay: Duration::from_secs(10),
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    // Construct via JSON deserialization — the wire path — NOT a struct
    // literal, so the test compiles on both the pre- and post-rename code
    // and the RED is a runtime assertion failure, not a build error.
    let p: ReadParams =
        serde_json::from_str(r#"{"url":"https://slow.test/page","timeout":2}"#).unwrap();

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    // The bound fired → error output naming the RESOLVED secs (2, not 8).
    assert!(out.error.is_some(), "expected deadline error, got success");
    let err = out.error.as_deref().unwrap();
    assert!(
        err.contains("2s per-call bound"),
        "resolved deadline must be 2s (caller-supplied), got: {err}"
    );
    // elapsed_ms ~2 s (the bound), NOT ~8 s (the default).
    assert!(
        out.elapsed_ms < 4_000,
        "deadline should fire at ~2s, got elapsed_ms={}",
        out.elapsed_ms
    );
}

/// `/read` still accepts the legacy `{"timeout_secs": 2}` spelling via the
/// serde alias and resolves to 2 s. Regression guard: the alias must keep
/// working after the canonical name became `timeout`.
#[tokio::test]
async fn read_page_timeout_secs_alias_resolves_to_caller_value() {
    let handler_calls = Arc::new(AtomicUsize::new(0));
    let handler: Arc<dyn Handler> = Arc::new(SlowHandler {
        delay: Duration::from_secs(10),
        calls: handler_calls.clone(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));

    let p: ReadParams =
        serde_json::from_str(r#"{"url":"https://slow.test/page","timeout_secs":2}"#).unwrap();

    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    assert!(out.error.is_some(), "expected deadline error, got success");
    let err = out.error.as_deref().unwrap();
    assert!(
        err.contains("2s per-call bound"),
        "alias must resolve to 2s, got: {err}"
    );
    assert!(
        out.elapsed_ms < 4_000,
        "alias deadline should fire at ~2s, got elapsed_ms={}",
        out.elapsed_ms
    );
}

/// go-wowa rejects requests without a credential: the chrome-render fallback
/// must carry `X-Internal-Secret`.
///
/// Falsification: drop the `.default_headers(...)` line in `chrome_fallback`
/// and the captured request has no secret → RED.
#[tokio::test]
async fn chrome_fallback_sends_internal_secret() {
    let (url, req) = crate::wowa_auth::capture_one(
        r#"{"actions":[{"action":"evaluate","data":"<html><body><p>hello world</p></body></html>"}]}"#,
    )
    .await;
    let out = chrome_fallback(
        &url,
        "s3cret",
        &params("https://example.com"),
        ContentFormat::Text,
        Instant::now(),
    )
    .await;
    assert!(out.is_some(), "chrome fallback returned None");
    let head = req.await.expect("capture");
    assert!(head.contains("x-internal-secret: s3cret"), "{head}");
}

/// The chrome fallback does not follow a redirect with the credential
/// (SEC-CR-010).
///
/// Falsification: remove `.redirect(Policy::none())` in `chrome_fallback`
/// and the 302 is followed → RED.
#[tokio::test]
async fn chrome_fallback_does_not_follow_redirects() {
    let (target, hit) = crate::wowa_auth::capture_one(r#"{"actions":[]}"#).await;
    let redirector = crate::wowa_auth::redirect_once(target).await;
    let _ = chrome_fallback(
        &redirector,
        "s3cret",
        &params("https://example.com"),
        ContentFormat::Text,
        Instant::now(),
    )
    .await;
    assert!(
        tokio::time::timeout(Duration::from_millis(300), hit)
            .await
            .is_err(),
        "redirect was followed"
    );
}

/// SEC-CR-002: go-wowa renders the chrome fallback in mode=private, a shared
/// incognito jar, so an anonymous caller must not get it with ox-browser's
/// fleet secret. read_page sends the secret to the fallback only when the
/// caller is authenticated.
///
/// Falsification: in read_page_inner set `chrome_secret` to the config value
/// regardless of `authenticated` and the anonymous row carries the secret → RED.
#[tokio::test]
async fn chrome_fallback_secret_gated_on_authentication() {
    use crate::render_cache::RenderModeCache;
    async fn head_for(authenticated: bool) -> String {
        let (wowa, captured) = crate::wowa_auth::capture_one(
            r#"{"actions":[{"action":"evaluate","data":"<html><body><p>hello world</p></body></html>"}]}"#,
        )
        .await;
        let rc = Arc::new(RenderModeCache::new(Duration::from_secs(3600)));
        rc.set("example.com", RenderMode::Chrome);
        let cfg = HttpConfig {
            chrome_render_url: Some(format!("{wowa}/api/v1/chrome/interact")),
            chrome_render_secret: "wowa-secret".into(),
            render_cache: Some(rc),
            ..Default::default()
        };
        let http = HttpClient::with_handler(
            Arc::new(OkHandler {
                calls: Arc::new(AtomicUsize::new(0)),
            }),
            cfg,
        );
        let _ = read_page_inner(
            &http.with_authenticated(authenticated),
            &params("https://example.com/p"),
            &[],
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), captured)
            .await
            .expect("chrome fallback never called go-wowa")
            .expect("capture")
    }
    assert!(
        head_for(true)
            .await
            .contains("x-internal-secret: wowa-secret"),
        "authenticated /read fallback must carry the secret"
    );
    assert!(
        !head_for(false).await.contains("x-internal-secret"),
        "anonymous /read fallback must NOT carry the fleet secret"
    );
}

// ─── ISSUE #265: a chrome hop that renders a challenge or a shell is a
//     failure, never a successful read ────────────────────────────────────
//
// The go-wowa stub (`wowa_auth::capture_one`) answers the chrome/interact
// POST with a rendered DOM that IS a Cloudflare challenge page (or, in the
// second test, a loading/JS shell). Before the fix, `chrome_fallback`
// extracted that page and returned it as a successful read with
// `method = "chrome"` — the silent failure the Lightpanda measurement
// caught on 5 of 60 public URLs.
//
// RED evidence: removing the `hop_content_rejection` check from
// `chrome_fallback` makes the stubbed challenge/shell page flow through as
// `Some(success output)` — `out.error` is `None` and the first assertion of
// each test fails.

/// go-wowa stub body: the evaluate action returns a rendered Cloudflare
/// managed-challenge page ("Just a moment…" + `_cf_chl_opt` markers).
const CF_CHALLENGE_WOWA_BODY: &str = r#"{"actions":[{"action":"evaluate","data":"<!DOCTYPE html><html><head><title>Just a moment...</title></head><body><div class=\"cf-chl-widget\"><script>window._cf_chl_opt={cvId: '3'};</script><script src=\"/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1\"></script><h1>Verify you are human</h1></div></body></html>"}]}"#;

/// go-wowa stub body: the evaluate action returns a loading/JS shell — an
/// empty framework mount point whose client-side render never happened.
const JS_SHELL_WOWA_BODY: &str = r#"{"actions":[{"action":"evaluate","data":"<html><head><title>My App</title></head><body><div id=\"root\"></div><script src=\"/static/app.js\"></script></body></html>"}]}"#;

/// go-wowa stub body: the evaluate action returns ordinary rendered content.
const CHROME_CONTENT_WOWA_BODY: &str = r#"{"actions":[{"action":"evaluate","data":"<html><head><title>Rendered article</title></head><body><article><p>Rendered chrome content with enough words to be real.</p></article></body></html>"}]}"#;

/// Drive `read_page_inner` with the render cache pre-set to `Chrome` for
/// `example.com` and the chrome endpoint pointing at a one-shot go-wowa
/// stub answering with `wowa_body`.
async fn read_via_stubbed_chrome(wowa_body: &'static str) -> ReadOutput {
    let (wowa, _capture) = crate::wowa_auth::capture_one(wowa_body).await;
    let rc = Arc::new(RenderModeCache::new(Duration::from_secs(3600)));
    rc.set("example.com", RenderMode::Chrome);
    let cfg = HttpConfig {
        chrome_render_url: Some(format!("{wowa}/api/v1/chrome/interact")),
        chrome_render_secret: "wowa-secret".into(),
        render_cache: Some(rc),
        ..Default::default()
    };
    let http = HttpClient::with_handler(
        Arc::new(OkHandler {
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        cfg,
    );
    read_page_inner(
        &http.with_authenticated(true),
        &params("https://example.com/p"),
        &[],
    )
    .await
}

/// A chrome hop that renders a Cloudflare challenge page MUST yield a
/// non-success read with the typed `hop_rejected:challenge` reason, and the
/// rejection must be counted under `oxbrowser_read_hop_rejected_total
/// {reason="challenge"}`.
///
/// RED when the check is removed from the chrome path: `chrome_fallback`
/// returns the challenge page as a success — `out.error` is `None` and the
/// first assertion fails.
#[tokio::test]
async fn chrome_hop_cf_challenge_is_rejected_not_a_successful_read() {
    use crate::metrics::HOP_REJECTED_CHALLENGE;

    let rejected_before = HOP_REJECTED_CHALLENGE.load(Ordering::Relaxed);
    let success_before = crate::metrics::FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);

    let out = read_via_stubbed_chrome(CF_CHALLENGE_WOWA_BODY).await;

    assert!(
        out.error.is_some(),
        "a chrome-rendered CF challenge must NOT be a successful read; got content: {:?}",
        out.content
    );
    let err = out.error.as_deref().unwrap();
    assert!(
        err.contains("hop_rejected:challenge"),
        "error must carry the typed hop_rejected:challenge reason; got: {err}"
    );
    assert_eq!(out.method, "chrome", "the failing hop is the chrome hop");

    let rejected_after = HOP_REJECTED_CHALLENGE.load(Ordering::Relaxed);
    assert!(
        rejected_after > rejected_before,
        "hop rejection must be counted (before={rejected_before}, after={rejected_after})"
    );
    let success_after = crate::metrics::FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);
    assert_eq!(
        success_after, success_before,
        "a rejected chrome hop must not count as a fetch success (before={success_before}, after={success_after})"
    );
}

/// A chrome hop that renders a loading/JS shell MUST yield a non-success
/// read with the typed `hop_rejected:shell` reason.
///
/// RED when the check is removed from the chrome path: the shell is
/// returned as a successful read — `out.error` is `None` and the first
/// assertion fails.
#[tokio::test]
async fn chrome_hop_js_shell_is_rejected_not_a_successful_read() {
    use crate::metrics::HOP_REJECTED_SHELL;

    let rejected_before = HOP_REJECTED_SHELL.load(Ordering::Relaxed);

    let out = read_via_stubbed_chrome(JS_SHELL_WOWA_BODY).await;

    assert!(
        out.error.is_some(),
        "a chrome-rendered JS shell must NOT be a successful read; got content: {:?}",
        out.content
    );
    let err = out.error.as_deref().unwrap();
    assert!(
        err.contains("hop_rejected:shell"),
        "error must carry the typed hop_rejected:shell reason; got: {err}"
    );

    let rejected_after = HOP_REJECTED_SHELL.load(Ordering::Relaxed);
    assert!(
        rejected_after > rejected_before,
        "shell rejection must be counted (before={rejected_before}, after={rejected_after})"
    );
}

/// The SAME shared check judges the direct path: a direct fetch returning a
/// CF challenge body (in a shape the middleware chain does not catch — a
/// 200 without the `server: cloudflare` header `detect_cloudflare` keys
/// on) is a typed failure, not a successful read.
#[tokio::test]
async fn direct_hop_cf_challenge_body_is_rejected() {
    struct ChallengeHandler;
    #[async_trait]
    impl Handler for ChallengeHandler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            Ok(HttpResponse {
                status: 200,
                url: req.url,
                headers: HeaderMap::new(),
                body: "<html><head><title>Just a moment...</title></head><body><script>window._cf_chl_opt={};</script></body></html>".into(),
                tls_unverified_reason: None,
            })
        }
    }
    let http = HttpClient::with_handler(Arc::new(ChallengeHandler), config_with(None, None));
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params("https://challenged.test/p"),
        &[],
    )
    .await;
    assert!(
        out.error.is_some(),
        "a direct CF challenge page must NOT be a successful read"
    );
    assert!(
        out.error
            .as_deref()
            .unwrap()
            .contains("hop_rejected:challenge"),
        "got: {:?}",
        out.error
    );
}

/// Precision guard: a thin but real page is NOT a shell. example.com-style
/// content (under the `needs_js_rendering` 200-visible-char floor, no shell
/// markers) must still read successfully — thinness alone never rejects.
#[tokio::test]
async fn thin_real_page_is_not_rejected() {
    struct ThinHandler;
    #[async_trait]
    impl Handler for ThinHandler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            Ok(HttpResponse {
                status: 200,
                url: req.url,
                headers: HeaderMap::new(),
                body: "<html><head><title>Example Domain</title></head><body><h1>Example Domain</h1><p>This domain is for use in illustrative examples in documents. You may use this domain in literature without prior coordination or asking for permission.</p></body></html>".into(),
                tls_unverified_reason: None,
            })
        }
    }
    let http = HttpClient::with_handler(Arc::new(ThinHandler), config_with(None, None));
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params("https://example.com/"),
        &[],
    )
    .await;
    assert!(
        out.error.is_none(),
        "a thin but real page must stay a successful read; got: {:?}",
        out.error
    );
}

/// A chrome hop that returns real content counts as exactly one fetch
/// success. Paired with the rejection test above, this pins the ownership:
/// the increment lives at chrome_fallback's successful return, not at the
/// callers that cannot tell a rejection output from a success.
///
/// Counter assertions in this file rely on nextest's process-per-test
/// isolation; `make test` and CI both run nextest.
#[tokio::test]
async fn chrome_hop_real_content_counts_success_once() {
    let before = crate::metrics::FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);

    let out = read_via_stubbed_chrome(CHROME_CONTENT_WOWA_BODY).await;

    assert!(
        out.error.is_none(),
        "rendered real content must stay a successful read; got: {:?}",
        out.error
    );
    assert_eq!(out.method, "chrome");
    let after = crate::metrics::FETCH_SUCCESS_TOTAL.load(Ordering::Relaxed);
    assert_eq!(
        after.saturating_sub(before),
        1,
        "one successful chrome read must count exactly one success (before={before}, after={after})"
    );
}

/// A server-rendered page that merely EMBEDS a `<noscript>` enable-JS note
/// (common on React SSR pages) is not a shell: the marker without the
/// empty-extraction verdict must not reject real content.
#[tokio::test]
async fn ssr_page_with_noscript_note_is_not_rejected() {
    struct NoscriptHandler;
    #[async_trait]
    impl Handler for NoscriptHandler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            let article = "Real server-rendered sentence with substance. ".repeat(12);
            Ok(HttpResponse {
                status: 200,
                url: req.url,
                headers: HeaderMap::new(),
                body: format!(
                    "<html><head><title>SSR Page</title></head><body><noscript>You need to enable JavaScript to run this app.</noscript><article><p>{article}</p></article></body></html>"
                ),
                tls_unverified_reason: None,
            })
        }
    }
    let http = HttpClient::with_handler(Arc::new(NoscriptHandler), config_with(None, None));
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params("https://ssr.test/p"),
        &[],
    )
    .await;
    assert!(
        out.error.is_none(),
        "a real SSR page with a noscript note must stay a successful read; got: {:?}",
        out.error
    );
}

// ─── ISSUE #266: Lightpanda escalation hop ───────────────────────────────────
//
// These tests never contact a live Lightpanda, go-wowa or target service. The
// Lightpanda endpoint is a local CDP-shaped WebSocket stub on 127.0.0.1; the
// Chrome endpoint is the existing one-shot local capture server; the target
// URL is a public IP literal so the SSRF pre-resolution in the hop cannot
// depend on external DNS.

/// Public IP literal used as the read target. An IP literal keeps the tests
/// hermetic while passing the production SSRF validation as a public address.
const LIGHTPANDA_TEST_TARGET: &str = "https://93.184.216.34/page";

/// One-shot go-wowa response whose evaluate action is a real (if thin) HTML
/// document. Even if the shared quality gate ever rejects it, the output
/// method is still `chrome`; the tests' fall-through assertions key on the
/// capture being hit, not on Chrome's extraction quality.
const CHROME_OK_WOWA_BODY: &str = r#"{"actions":[{"action":"evaluate","data":"<html><head><title>Chrome page</title></head><body><article><p>Chrome rendered fallback content for the test page.</p></article></body></html>"}]}"#;

#[derive(Clone)]
enum LightpandaScript {
    /// Complete the documented CDP sequence and return this HTML from
    /// `Runtime.evaluate`.
    Html(String),
    /// Complete the sequence with a caller-chosen main-frame HTTP status.
    HtmlWithStatus { html: String, status: u16 },
    /// Complete the sequence, but report that the main frame landed on
    /// `landing` (a redirect Lightpanda followed) rather than the navigated URL.
    HtmlLandingAt { html: String, landing: String },
    /// Complete navigation but report Lightpanda's main-frame bot-challenge
    /// diagnostic from `LP.getPageStatus`.
    BotChallenge,
    /// Answer `Page.navigate` with a CDP error. Used as the fast error case;
    /// `Hang` covers the timeout case without making the suite slow.
    CdpError,
    /// Never answer `Page.navigate`; the client's per-page budget must fire.
    Hang,
}

struct LightpandaStub {
    url: String,
    /// One entry per `Page.navigate` command. This is the attempt count that
    /// matters: connection handshakes and target setup are not page attempts,
    /// while a failed/timeout render still navigated exactly once.
    navigations: Arc<std::sync::Mutex<Vec<String>>>,
    /// Every CDP method received, in order. The exact-sequence assertion is
    /// what proves the client uses the documented navigate/wait/evaluate flow
    /// and never Lightpanda's markdown dump.
    commands: Arc<std::sync::Mutex<Vec<String>>>,
}

impl LightpandaStub {
    fn navigation_count(&self) -> usize {
        self.navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn navigated_urls(&self) -> Vec<String> {
        self.navigations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn commands(&self) -> Vec<String> {
        self.commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

async fn start_lightpanda_stub(script: LightpandaScript) -> LightpandaStub {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind lightpanda stub");
    let url = format!("ws://{}", listener.local_addr().expect("local addr"));
    let navigations = Arc::new(std::sync::Mutex::new(Vec::new()));
    let commands = Arc::new(std::sync::Mutex::new(Vec::new()));
    let accept_navigations = Arc::clone(&navigations);
    let accept_commands = Arc::clone(&commands);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let script = script.clone();
            let navigations = Arc::clone(&accept_navigations);
            let commands = Arc::clone(&accept_commands);
            tokio::spawn(async move {
                let _ = serve_lightpanda_connection(stream, script, navigations, commands).await;
            });
        }
    });
    LightpandaStub {
        url,
        navigations,
        commands,
    }
}

/// Speak just enough CDP to exercise the production client's exact command
/// sequence. Responses are keyed by the incoming `id`; navigation events are
/// deliberately interleaved before the `Page.navigate` response so the client
/// proves it demultiplexes events rather than taking the next JSON message as
/// its answer. Lifecycle completion itself is server-side (`LP.waitUntil`).
async fn serve_lightpanda_connection(
    stream: tokio::net::TcpStream,
    script: LightpandaScript,
    navigations: Arc<std::sync::Mutex<Vec<String>>>,
    commands: Arc<std::sync::Mutex<Vec<String>>>,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use futures_util::{SinkExt as _, StreamExt as _};

    let mut ws = tokio_tungstenite::accept_async(stream).await?;
    while let Some(message) = ws.next().await {
        let message = message?;
        if message.is_close() {
            break;
        }
        let Ok(text) = message.to_text() else {
            continue;
        };
        let request: serde_json::Value = serde_json::from_str(text)?;
        let Some(id) = request.get("id").cloned() else {
            continue;
        };
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("");
        commands
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(method.to_owned());
        let session_id = request.get("sessionId").cloned();

        let mut error_message: Option<&'static str> = None;
        if (method.starts_with("Page.")
            || method.starts_with("Runtime.")
            || method.starts_with("LP."))
            && session_id.is_none()
        {
            error_message = Some("missing sessionId");
        }
        let result = if error_message.is_some() {
            serde_json::Value::Null
        } else {
            match method {
                "Target.createBrowserContext" => {
                    serde_json::json!({ "browserContextId": "stub-context" })
                }
                "Target.createTarget" => serde_json::json!({ "targetId": "stub-target" }),
                "Target.attachToTarget" => serde_json::json!({ "sessionId": "stub-session" }),
                "Page.enable"
                | "Runtime.enable"
                | "LP.waitUntil"
                | "Target.closeTarget"
                | "Target.disposeBrowserContext" => serde_json::json!({}),
                "Page.navigate" => {
                    let url = request
                        .get("params")
                        .and_then(|p| p.get("url"))
                        .and_then(|u| u.as_str())
                        .unwrap_or("")
                        .to_owned();
                    navigations
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(url);
                    match &script {
                        LightpandaScript::Hang => continue,
                        LightpandaScript::CdpError => {
                            error_message = Some("stubbed CDP navigation failure");
                            serde_json::Value::Null
                        }
                        LightpandaScript::Html(_)
                        | LightpandaScript::HtmlWithStatus { .. }
                        | LightpandaScript::HtmlLandingAt { .. }
                        | LightpandaScript::BotChallenge => {
                            serde_json::json!({ "frameId": "stub-frame" })
                        }
                    }
                }
                "LP.getPageStatus" => {
                    let http_status = match &script {
                        LightpandaScript::HtmlWithStatus { status, .. } => *status,
                        _ => 200,
                    };
                    let bot_challenge = if matches!(&script, LightpandaScript::BotChallenge) {
                        serde_json::json!("cloudflare")
                    } else {
                        serde_json::Value::Null
                    };
                    serde_json::json!({
                        "httpStatus": http_status,
                        "botChallenge": bot_challenge,
                        "navigateError": null,
                        "resourceChallenge": null
                    })
                }
                "Page.getFrameTree" => {
                    let landing = match &script {
                        LightpandaScript::HtmlLandingAt { landing, .. } => landing.clone(),
                        _ => navigations
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .last()
                            .cloned()
                            .unwrap_or_default(),
                    };
                    serde_json::json!({
                        "frameTree": { "frame": { "id": "stub-frame", "url": landing } }
                    })
                }
                "Runtime.evaluate" => match &script {
                    LightpandaScript::Html(html)
                    | LightpandaScript::HtmlWithStatus { html, .. }
                    | LightpandaScript::HtmlLandingAt { html, .. } => {
                        serde_json::json!({
                            "result": { "type": "string", "value": html }
                        })
                    }
                    // Return otherwise-acceptable article HTML behind the bot
                    // diagnostic. If production stops honouring the diagnostic,
                    // this render is accepted and the test fails on `method`
                    // instead of only on a metric label.
                    LightpandaScript::BotChallenge => serde_json::json!({
                        "result": { "type": "string", "value": lightpanda_article_html() }
                    }),
                    _ => serde_json::json!({
                        "result": { "type": "string", "value": "" }
                    }),
                },
                _ => {
                    error_message = Some("unsupported stub method");
                    serde_json::Value::Null
                }
            }
        };

        // Real Lightpanda emits navigation/lifecycle events while the command
        // is in flight. Put them in front of the response so the test proves
        // the client matches responses by id instead of taking the next JSON
        // message as the answer.
        if method == "Page.navigate" && error_message.is_none() {
            for event_method in [
                "Page.frameStartedNavigating",
                "Page.frameStartedLoading",
                "Page.frameNavigated",
            ] {
                let mut event = serde_json::json!({
                    "method": event_method,
                    "params": {}
                });
                if let Some(session_id) = session_id.clone() {
                    event["sessionId"] = session_id;
                }
                ws.send(tokio_tungstenite::tungstenite::Message::text(
                    event.to_string(),
                ))
                .await?;
            }
        }

        let mut response = if let Some(message) = error_message {
            serde_json::json!({
                "id": id,
                "error": { "code": -32000, "message": message }
            })
        } else {
            serde_json::json!({
                "id": id,
                "result": result
            })
        };
        if let Some(session_id) = session_id {
            response["sessionId"] = session_id;
        }
        ws.send(tokio_tungstenite::tungstenite::Message::text(
            response.to_string(),
        ))
        .await?;
    }
    Ok(())
}

fn expected_lightpanda_accept_sequence() -> Vec<String> {
    [
        "Target.createBrowserContext",
        "Target.createTarget",
        "Target.attachToTarget",
        "Page.enable",
        "Runtime.enable",
        "Page.navigate",
        "LP.waitUntil",
        "LP.getPageStatus",
        "Page.getFrameTree",
        "Runtime.evaluate",
        "Target.closeTarget",
        "Target.disposeBrowserContext",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn lightpanda_article_html() -> String {
    let paragraph =
        "Lightpanda rendered this article with enough text to be real content. ".repeat(18);
    format!(
        "<html><head><title>Lightpanda article</title></head><body><article><h1>Lightpanda article</h1><p>{paragraph}</p></article></body></html>"
    )
}

fn lightpanda_challenge_html() -> String {
    // Under interstitial's stub visible-text ceiling (400 chars) like a real
    // challenge page, yet over the 15-word Empty floor so only the challenge
    // predicate (not thinness) can reject it.
    let filler = "checking your browser before the site loads ".repeat(6);
    // Invisible padding keeps the markup over the Lightpanda length floor.
    let pad = "x".repeat(600);
    format!(
        "<!DOCTYPE html><html><head><title>Just a moment...</title><script>window._cf_chl_opt={{cvId:'3'}};</script><script src=/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1></script></head><body><h1>Verify you are human</h1><p>{filler}</p><!--{pad}--></body></html>"
    )
}

/// Config for the insertion-point-A tests: a real render cache, the stubbed
/// Lightpanda endpoint and (optionally) the stubbed Chrome endpoint.
fn lightpanda_test_config(lightpanda_url: &str, chrome_render_url: Option<String>) -> HttpConfig {
    HttpConfig {
        lightpanda_url: Some(lightpanda_url.into()),
        lightpanda_timeout: Duration::from_secs(2),
        chrome_render_url,
        render_cache: Some(Arc::new(RenderModeCache::new(Duration::from_secs(3600)))),
        ..Default::default()
    }
}

/// `OkHandler`'s small dummy page is below `needs_js_rendering`'s visible-text
/// floor, so it reliably triggers insertion point A without any network.
fn js_shell_client(config: HttpConfig) -> HttpClient {
    HttpClient::with_handler(
        Arc::new(OkHandler {
            calls: Arc::new(AtomicUsize::new(0)),
        }),
        config,
    )
}

/// Drive insertion point A with the local Lightpanda and go-wowa stubs. The
/// returned capture handle proves whether the Chrome hop was contacted.
async fn drive_lightpanda_shell_with_chrome(
    script: LightpandaScript,
    adjust_config: impl FnOnce(&mut HttpConfig),
) -> (LightpandaStub, ReadOutput, tokio::task::JoinHandle<String>) {
    let lp = start_lightpanda_stub(script).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let mut config =
        lightpanda_test_config(&lp.url, Some(format!("{chrome}/api/v1/chrome/interact")));
    adjust_config(&mut config);
    let http = js_shell_client(config);
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;
    (lp, out, chrome_hit)
}

/// Accepted Lightpanda HTML becomes the read result with `method =
/// "lightpanda"`, and the more expensive Chrome hop is not contacted.
///
/// RED evidence: removing the insertion-point-A Lightpanda call makes the
/// read take the pre-existing Chrome path — `out.method` is `chrome`, the
/// first assertion fails, and the capture handle completes. Removing the
/// acceptance return inside `lightpanda_fallback` likewise falls through to
/// Chrome instead of producing the asserted method.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_accepted_content_returns_method_and_skips_chrome() {
    use crate::metrics::{LIGHTPANDA_ACCEPTED_TOTAL, LIGHTPANDA_ATTEMPTS_TOTAL};

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let accepted_before = LIGHTPANDA_ACCEPTED_TOTAL.load(Ordering::Relaxed);

    let http = js_shell_client(lightpanda_test_config(
        &lp.url,
        Some(format!("{chrome}/api/v1/chrome/interact")),
    ));
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(out.method, "lightpanda", "got output: {out:?}");
    assert!(
        out.error.is_none(),
        "accepted lightpanda render must be a success; got: {:?}",
        out.error
    );
    assert!(
        out.content.contains("Lightpanda article"),
        "extract_content must use the Lightpanda HTML; got: {:?}",
        out.content
    );
    assert_eq!(lp.navigated_urls(), vec![LIGHTPANDA_TEST_TARGET.to_owned()]);
    assert_eq!(
        lp.commands(),
        expected_lightpanda_accept_sequence(),
        "client must use the documented CDP navigate/wait/evaluate flow, never LP.dump markdown"
    );
    assert!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed) > attempts_before,
        "attempts metric must increment"
    );
    assert!(
        LIGHTPANDA_ACCEPTED_TOTAL.load(Ordering::Relaxed) > accepted_before,
        "accepted metric must increment"
    );

    // Give any erroneous concurrent Chrome call a short chance to reach the
    // capture server. In the correct pipeline no such call is ever started.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !chrome_hit.is_finished(),
        "Chrome must not be called when Lightpanda is accepted"
    );
}

/// A challenge page rendered by Lightpanda is not content: the shared #265
/// verdict rejects it and the pipeline falls through to the Chrome hop.
///
/// RED evidence: removing the `hop_content_rejection` arm from
/// `lightpanda_fallback` returns the challenge as `method = "lightpanda"` —
/// the method assertion fails and the Chrome capture is never hit. Removing
/// insertion point A entirely leaves the Lightpanda navigation count at zero.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_challenge_content_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_REJECTED_CHALLENGE;

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_challenge_html())).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let rejected_before = LIGHTPANDA_REJECTED_CHALLENGE.load(Ordering::Relaxed);

    let http = js_shell_client(lightpanda_test_config(
        &lp.url,
        Some(format!("{chrome}/api/v1/chrome/interact")),
    ));
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(lp.navigation_count(), 1, "Lightpanda must be tried once");
    assert_eq!(
        out.method, "chrome",
        "challenge must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_REJECTED_CHALLENGE.load(Ordering::Relaxed) > rejected_before,
        "challenge rejection metric must increment"
    );
}

/// A Lightpanda timeout is an escalation failure, not a read result: exactly
/// one navigation is attempted and the existing Chrome hop still runs.
///
/// RED evidence: removing insertion point A leaves `navigation_count() == 0`;
/// making the error arm terminal instead of fall-through yields a Lightpanda
/// error output rather than `method = "chrome"`, failing the method
/// assertion.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_timeout_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_ERRORS_TOTAL;

    let lp = start_lightpanda_stub(LightpandaScript::Hang).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let errors_before = LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed);
    let mut config =
        lightpanda_test_config(&lp.url, Some(format!("{chrome}/api/v1/chrome/interact")));
    config.lightpanda_timeout = Duration::from_millis(500);

    let http = js_shell_client(config);
    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(lp.navigation_count(), 1, "Lightpanda must be tried once");
    assert_eq!(
        out.method, "chrome",
        "timeout must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed) > errors_before,
        "timeout must increment the Lightpanda error metric"
    );
}

/// The default OFF state is behavioural identity: an empty configured URL is
/// not even an attempt, so no WebSocket connection or navigation reaches the
/// endpoint. The metric assertion is what makes the branch falsifiable — a
/// revert that removes the empty-string filter enters the hop and records an
/// attempt even though the empty endpoint itself cannot be connected.
///
/// RED evidence: remove `.filter(|url| !url.is_empty())` in
/// `lightpanda_fallback`; `LIGHTPANDA_ATTEMPTS_TOTAL` then increments and the
/// final equality fails.
#[tokio::test]
#[serial_test::serial]
async fn empty_lightpanda_url_never_contacts_endpoint() {
    use crate::metrics::LIGHTPANDA_ATTEMPTS_TOTAL;

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let mut config = lightpanda_test_config("", None);
    // Prove the pipeline itself rejects the empty string; `lightpanda_test_config`
    // uses `Some(url)` for every non-empty test.
    assert_eq!(config.lightpanda_url.as_deref(), Some(""));
    config.lightpanda_timeout = Duration::from_millis(250);

    let http = js_shell_client(config);
    let _ = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        0,
        "empty lightpanda_url must never contact the endpoint"
    );
    assert_eq!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed),
        attempts_before,
        "empty lightpanda_url is a validation skip, not an attempt"
    );
}

/// Solver provider whose `solve` always fails, standing in for a Byparr
/// failure without any live service.
struct FailingSolverProvider {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl CookieProvider for FailingSolverProvider {
    async fn solve(
        &self,
        _url: &str,
        _ct: ChallengeType,
        _authenticated: bool,
    ) -> std::result::Result<SolvedChallenge, String> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err("stubbed Byparr failure".into())
    }
}

/// Base handler that always presents a genuine CF challenge. The real
/// middleware chain runs around it, so the error passes through the solver
/// middleware and surfaces at `read_page_inner` as the production
/// `solver failed:` `ProxyPool` shape.
struct AlwaysCfBaseHandler;

#[async_trait]
impl Handler for AlwaysCfBaseHandler {
    async fn handle(&self, _req: Request) -> Result<HttpResponse> {
        Err(HttpError::Cloudflare(
            ChallengeType::JsChallenge,
            503,
            "ray-stub".into(),
        ))
    }
}

/// Insertion point B: when the solver provider fails, the pipeline makes one
/// final Lightpanda attempt before giving up. The full middleware chain is
/// real; only the base transport and the two services are stubs.
///
/// RED evidence: removing the solver-failure predicate or its
/// `lightpanda_fallback` call in the `Err(e)` arm leaves the navigation count
/// at zero and returns the direct solver error instead of `method =
/// "lightpanda"`. Calling the helper again on a repeated solver path raises
/// the navigation count above one.
#[tokio::test]
#[serial_test::serial]
async fn solver_failure_makes_exactly_one_lightpanda_attempt() {
    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let provider: Arc<dyn CookieProvider> = Arc::new(FailingSolverProvider {
        calls: Arc::clone(&provider_calls),
    });
    let config = HttpConfig {
        cookie_provider: Some(provider),
        cookie_cache: Some(Arc::new(CookieCache::new(Duration::from_secs(60)))),
        solver_negcache: Some(Arc::new(SolverNegCache::default())),
        quality_check: false,
        lightpanda_url: Some(lp.url.clone()),
        lightpanda_timeout: Duration::from_secs(2),
        ..Default::default()
    };
    let http = HttpClient::with_chain(Arc::new(AlwaysCfBaseHandler), config);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        1,
        "one challenged read = one solve"
    );
    assert_eq!(
        lp.navigation_count(),
        1,
        "solver failure must make exactly one Lightpanda attempt"
    );
    assert_eq!(out.method, "lightpanda", "got output: {out:?}");
    assert!(
        out.error.is_none(),
        "accepted final Lightpanda render must rescue the read; got {:?}",
        out.error
    );
}

/// The other half of insertion point B: a bare inferred 403/429 anti-bot
/// error gets the same single final Lightpanda attempt. This uses the typed
/// middleware error shape directly; the solver-failure test above covers the
/// real chain's inference/solver behaviour.
///
/// RED evidence: deleting `CloudflareInferred(403 | 429, _)` from the
/// predicate leaves `navigation_count() == 0` and the output is the original
/// direct error, not `method = "lightpanda"`.
#[tokio::test]
#[serial_test::serial]
async fn inferred_403_makes_one_final_lightpanda_attempt() {
    struct Inferred403Handler;
    #[async_trait]
    impl Handler for Inferred403Handler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            Err(HttpError::CloudflareInferred(
                403,
                Box::new(HttpResponse {
                    status: 403,
                    url: req.url,
                    headers: HeaderMap::new(),
                    body: "forbidden".into(),
                    tls_unverified_reason: None,
                }),
            ))
        }
    }

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let mut config = lightpanda_test_config(&lp.url, None);
    config.lightpanda_timeout = Duration::from_secs(2);
    let http = HttpClient::with_handler(Arc::new(Inferred403Handler), config);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        1,
        "inferred 403 must make one Lightpanda attempt"
    );
    assert_eq!(out.method, "lightpanda", "got output: {out:?}");
    assert!(out.error.is_none(), "got error: {:?}", out.error);
}

/// Inferred 429 is the same anti-bot wall as inferred 403 and is explicitly
/// part of insertion point B. Keeping this as its own test makes the `429`
/// half of the production pattern falsifiable rather than incidental.
///
/// RED evidence: changing the predicate to `CloudflareInferred(403, _)`
/// leaves `navigation_count() == 0` and the output is the direct 429 error,
/// not `method = "lightpanda"`.
#[tokio::test]
#[serial_test::serial]
async fn inferred_429_makes_one_final_lightpanda_attempt() {
    struct Inferred429Handler;
    #[async_trait]
    impl Handler for Inferred429Handler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            Err(HttpError::CloudflareInferred(
                429,
                Box::new(HttpResponse {
                    status: 429,
                    url: req.url,
                    headers: HeaderMap::new(),
                    body: "rate limited".into(),
                    tls_unverified_reason: None,
                }),
            ))
        }
    }

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let mut config = lightpanda_test_config(&lp.url, None);
    config.lightpanda_timeout = Duration::from_secs(2);
    let http = HttpClient::with_handler(Arc::new(Inferred429Handler), config);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        1,
        "inferred 429 must make one Lightpanda attempt"
    );
    assert_eq!(out.method, "lightpanda", "got output: {out:?}");
    assert!(out.error.is_none(), "got error: {:?}", out.error);
}

/// Insertion point B is for a solver-provider failure, not every error that
/// happens to be transported as `ProxyPool`. The typed prefix added to the
/// solver middleware is what keeps an ordinary proxy-pool outage from being
/// misread as "Byparr failed".
///
/// RED evidence: loosening the production predicate to any
/// `HttpError::ProxyPool` makes this test navigate Lightpanda once; the zero
/// navigation assertion fails.
#[tokio::test]
#[serial_test::serial]
async fn unrelated_proxy_pool_error_does_not_trigger_lightpanda() {
    struct ProxyPoolHandler;
    #[async_trait]
    impl Handler for ProxyPoolHandler {
        async fn handle(&self, _req: Request) -> Result<HttpResponse> {
            Err(HttpError::ProxyPool("upstream proxy down".into()))
        }
    }

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let http = HttpClient::with_handler(
        Arc::new(ProxyPoolHandler),
        lightpanda_test_config(&lp.url, None),
    );

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        0,
        "an unrelated ProxyPool error must not trigger the solver-failure hop"
    );
    assert_ne!(
        out.method, "lightpanda",
        "unrelated proxy failure must keep the direct error path; got {out:?}"
    );
}

/// The fast sibling of the timeout test: a CDP command error is also an
/// escalation failure and must not displace the existing Chrome hop.
///
/// RED evidence: removing insertion point A leaves `navigation_count() == 0`;
/// returning the error as a terminal output yields `method = "lightpanda"`
/// (or no Chrome call) instead of the asserted fall-through.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_cdp_error_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_ERRORS_TOTAL;

    let lp = start_lightpanda_stub(LightpandaScript::CdpError).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let errors_before = LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed);
    let http = js_shell_client(lightpanda_test_config(
        &lp.url,
        Some(format!("{chrome}/api/v1/chrome/interact")),
    ));

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(lp.navigation_count(), 1, "Lightpanda must be tried once");
    assert_eq!(
        out.method, "chrome",
        "CDP error must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed) > errors_before,
        "CDP error must increment the Lightpanda error metric"
    );
}

/// The length floor is an acceptance gate in its own right: a successful but
/// tiny Lightpanda render is treated as a silent empty render and falls
/// through, never becoming a thin successful read.
///
/// RED evidence: deleting the `LIGHTPANDA_MIN_HTML_BYTES` arm accepts the
/// tiny page as `method = "lightpanda"` and the Chrome capture is never hit.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_too_short_content_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_REJECTED_TOO_SHORT;

    let rejected_before = LIGHTPANDA_REJECTED_TOO_SHORT.load(Ordering::Relaxed);
    let (lp, out, chrome_hit) = drive_lightpanda_shell_with_chrome(
        LightpandaScript::Html("<html><body><p>short</p></body></html>".into()),
        |_| {},
    )
    .await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(
        out.method, "chrome",
        "too-short render must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_REJECTED_TOO_SHORT.load(Ordering::Relaxed) > rejected_before,
        "too_short rejection metric must increment"
    );
}

/// `LP.getPageStatus` must prove the main frame itself was an HTTP success.
/// A 403/429 wall can still execute enough JS to look like a render; it is a
/// rejection by status, never content.
///
/// RED evidence: deleting the 2xx gate accepts the article body as
/// `method = "lightpanda"` even though the main frame was 403.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_non_2xx_status_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_REJECTED_HTTP_STATUS;

    let rejected_before = LIGHTPANDA_REJECTED_HTTP_STATUS.load(Ordering::Relaxed);
    let (lp, out, chrome_hit) = drive_lightpanda_shell_with_chrome(
        LightpandaScript::HtmlWithStatus {
            html: lightpanda_article_html(),
            status: 403,
        },
        |_| {},
    )
    .await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(
        out.method, "chrome",
        "non-2xx render must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_REJECTED_HTTP_STATUS.load(Ordering::Relaxed) > rejected_before,
        "http_status rejection metric must increment"
    );
}

/// Lightpanda's own bot-challenge diagnostic is a rejection even before the
/// HTML is evaluated. This covers the main-frame `botChallenge` field; the
/// shared marker test above covers challenge markup Lightpanda fails to
/// diagnose.
///
/// RED evidence: deleting the `BotChallenge` arm accepts the stub's
/// otherwise-real article body as `method = "lightpanda"` even though
/// Lightpanda reported a bot challenge; the method assertion fails.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_bot_challenge_diagnostic_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_REJECTED_CHALLENGE;

    let rejected_before = LIGHTPANDA_REJECTED_CHALLENGE.load(Ordering::Relaxed);
    let (lp, out, chrome_hit) =
        drive_lightpanda_shell_with_chrome(LightpandaScript::BotChallenge, |_| {}).await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(
        out.method, "chrome",
        "bot challenge must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_REJECTED_CHALLENGE.load(Ordering::Relaxed) > rejected_before,
        "bot-challenge diagnostic must increment the challenge rejection metric"
    );
}

/// The already-materialised CDP HTML string uses the same body-cap failure
/// primitive as the streaming hops. An over-cap render is an escalation
/// failure and falls through rather than allocating its way into a success.
///
/// RED evidence: deleting the `ensure_len_within_cap` call after
/// `Runtime.evaluate` accepts the over-cap article as `method =
/// "lightpanda"`; the method assertion and body-cap counter both fail.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_over_cap_html_falls_through_to_chrome() {
    use crate::metrics::{BODY_CAP_REJECTIONS_TOTAL, LIGHTPANDA_ERRORS_TOTAL};

    let cap_rejections_before = BODY_CAP_REJECTIONS_TOTAL.load(Ordering::Relaxed);
    let errors_before = LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed);
    let html = lightpanda_article_html();
    let cap = (html.len() - 1) as u64;
    let (lp, out, chrome_hit) =
        drive_lightpanda_shell_with_chrome(LightpandaScript::Html(html), |config| {
            config.max_body_bytes = cap
        })
        .await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(
        out.method, "chrome",
        "over-cap render must fall through; got {out:?}"
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        BODY_CAP_REJECTIONS_TOTAL.load(Ordering::Relaxed) > cap_rejections_before,
        "over-cap CDP HTML must increment the shared body-cap counter"
    );
    assert!(
        LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed) > errors_before,
        "over-cap CDP HTML is a Lightpanda error outcome"
    );
}

/// SSRF validation is reapplied immediately before the target is handed to
/// the separate browser service. A private target must skip Lightpanda even
/// though the test's mock base handler bypassed the normal middleware chain.
///
/// RED evidence: deleting the `validate_url` arm lets the private target
/// through to the stub — `navigation_count()` becomes 1 and the attempts
/// counter increments.
#[tokio::test]
#[serial_test::serial]
async fn private_target_never_reaches_lightpanda() {
    use crate::metrics::LIGHTPANDA_ATTEMPTS_TOTAL;

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let http = js_shell_client(lightpanda_test_config(&lp.url, None));

    let _ = read_page_inner(
        &http.with_authenticated(true),
        &params("https://127.0.0.1:4443/private"),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        0,
        "private target must not reach Lightpanda"
    );
    assert_eq!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed),
        attempts_before,
        "an SSRF skip is not a billable Lightpanda attempt"
    );
}

/// SSRF class (#266 review): `validate_url` only sees the pre-navigation URL,
/// but Lightpanda follows redirects itself. A render whose main frame LANDED
/// on a loopback/private address must be rejected like any other rejected
/// render (Chrome fallback, typed metric) and its content must never be read.
///
/// RED evidence: deleting the landing-URL validation in `run_page_sequence`
/// accepts the (otherwise perfectly good) article as `method = "lightpanda"`,
/// `Runtime.evaluate` appears in the command log and the metric stays flat.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_landing_on_private_address_falls_through_to_chrome() {
    use crate::metrics::LIGHTPANDA_REJECTED_LANDING_BLOCKED;

    let rejected_before = LIGHTPANDA_REJECTED_LANDING_BLOCKED.load(Ordering::Relaxed);
    let (lp, out, chrome_hit) = drive_lightpanda_shell_with_chrome(
        LightpandaScript::HtmlLandingAt {
            html: lightpanda_article_html(),
            landing: "http://127.0.0.1:8080/internal".to_owned(),
        },
        |_| {},
    )
    .await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(
        out.method, "chrome",
        "a private landing URL must fall through like any rejection; got {out:?}"
    );
    assert!(
        !out.content.contains("Lightpanda article"),
        "content rendered at the blocked landing URL must never be returned: {:?}",
        out.content
    );
    assert!(
        !lp.commands().iter().any(|c| c == "Runtime.evaluate"),
        "the landing page's HTML must not even be read; commands: {:?}",
        lp.commands()
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called")
        .expect("capture");
    assert!(
        LIGHTPANDA_REJECTED_LANDING_BLOCKED.load(Ordering::Relaxed) > rejected_before,
        "landing_blocked rejection metric must increment"
    );
}

/// The landing check must not over-reject: a redirect to another PUBLIC URL
/// is an ordinary accepted render.
///
/// RED evidence: a landing check that rejects every landing URL different
/// from the navigated one falls through to Chrome and fails the method assertion.
#[tokio::test]
#[serial_test::serial]
async fn lightpanda_landing_on_other_public_url_is_accepted() {
    let (lp, out, _chrome_hit) = drive_lightpanda_shell_with_chrome(
        LightpandaScript::HtmlLandingAt {
            html: lightpanda_article_html(),
            landing: "https://93.184.216.35/final".to_owned(),
        },
        |_| {},
    )
    .await;

    assert_eq!(lp.navigation_count(), 1);
    assert_eq!(out.method, "lightpanda", "got output: {out:?}");
    assert!(out.error.is_none(), "got: {:?}", out.error);
}

/// Onion targets are refused before validation/resolution and are never
/// handed to the separate browser service, matching `chrome_fallback`.
#[tokio::test]
#[serial_test::serial]
async fn onion_target_never_reaches_lightpanda() {
    use crate::metrics::LIGHTPANDA_ATTEMPTS_TOTAL;

    let lp = start_lightpanda_stub(LightpandaScript::Html(lightpanda_article_html())).await;
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let http = js_shell_client(lightpanda_test_config(&lp.url, None));

    let _ = read_page_inner(
        &http.with_authenticated(true),
        &params("http://exampleabcdefghijklmnop.onion/page"),
        &[],
    )
    .await;

    assert_eq!(
        lp.navigation_count(),
        0,
        "onion target must not reach Lightpanda"
    );
    assert_eq!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed),
        attempts_before,
        "an onion skip is not a billable Lightpanda attempt"
    );
}

/// Solver/provider failure + Lightpanda timeout: the Chrome hop must run
/// exactly once, as it does for a Cloudflare error. Before the fix the
/// `ProxyPool("solver failed: …")` shape matched neither Cloudflare arm,
/// so a rejected/timed-out Lightpanda render ended the read in the direct
/// solver error with Chrome never contacted.
///
/// RED evidence: removing the solver-failure Chrome fall-through in the
/// `Err(e)` arm (or gating it on Lightpanda being disabled) leaves
/// `out.method == "direct"` with the solver error and the Chrome capture
/// never hit.
#[tokio::test]
#[serial_test::serial]
async fn solver_failure_lightpanda_timeout_falls_through_to_chrome_once() {
    use crate::metrics::{LIGHTPANDA_ATTEMPTS_TOTAL, LIGHTPANDA_ERRORS_TOTAL};

    let lp = start_lightpanda_stub(LightpandaScript::Hang).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let provider_calls = Arc::new(AtomicUsize::new(0));
    let provider: Arc<dyn CookieProvider> = Arc::new(FailingSolverProvider {
        calls: Arc::clone(&provider_calls),
    });
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let errors_before = LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed);
    let config = HttpConfig {
        cookie_provider: Some(provider),
        cookie_cache: Some(Arc::new(CookieCache::new(Duration::from_secs(60)))),
        solver_negcache: Some(Arc::new(SolverNegCache::default())),
        quality_check: false,
        lightpanda_url: Some(lp.url.clone()),
        lightpanda_timeout: Duration::from_millis(500),
        chrome_render_url: Some(format!("{chrome}/api/v1/chrome/interact")),
        render_cache: Some(Arc::new(RenderModeCache::new(Duration::from_secs(3600)))),
        ..Default::default()
    };
    let http = HttpClient::with_chain(Arc::new(AlwaysCfBaseHandler), config);

    let out = read_page_inner(
        &http.with_authenticated(true),
        &params(LIGHTPANDA_TEST_TARGET),
        &[],
    )
    .await;

    assert_eq!(
        provider_calls.load(Ordering::SeqCst),
        1,
        "one challenged read = one solve"
    );
    assert_eq!(
        lp.navigation_count(),
        1,
        "solver failure must make exactly one Lightpanda attempt"
    );
    assert_eq!(
        out.method, "chrome",
        "Lightpanda timeout after solver failure must fall through to Chrome; got {out:?}"
    );
    assert!(out.error.is_none(), "got error: {:?}", out.error);
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called after Lightpanda timeout")
        .expect("capture");
    assert_eq!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed),
        attempts_before + 1,
        "exactly one Lightpanda attempt must be counted"
    );
    assert_eq!(
        LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed),
        errors_before + 1,
        "the Lightpanda timeout is its terminal counter"
    );
}

/// Tight outer deadline + stalling Lightpanda, driven through the PUBLIC
/// deadline-wrapped entry (`read_page`, not `read_page_inner`): the hop's
/// budget is derived from the remaining call time (reserving Chrome), so
/// its own timeout fires first, its terminal counter records, and Chrome
/// still answers inside the deadline.
///
/// RED evidence: reverting `lightpanda_budget` to the configured 10 s
/// timeout lets the 2 s outer deadline cancel the pipeline mid-hop —
/// `out` is the deadline error (`method = "direct"`), the Lightpanda
/// error counter never increments, and Chrome is never called.
#[tokio::test]
#[serial_test::serial]
async fn tight_deadline_stalling_lightpanda_still_reaches_chrome() {
    use crate::metrics::{LIGHTPANDA_ATTEMPTS_TOTAL, LIGHTPANDA_ERRORS_TOTAL};

    let lp = start_lightpanda_stub(LightpandaScript::Hang).await;
    let (chrome, chrome_hit) = crate::wowa_auth::capture_one(CHROME_OK_WOWA_BODY).await;
    let attempts_before = LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed);
    let errors_before = LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed);
    let mut config =
        lightpanda_test_config(&lp.url, Some(format!("{chrome}/api/v1/chrome/interact")));
    config.lightpanda_timeout = Duration::from_secs(10);

    let http = js_shell_client(config);
    let mut p = params(LIGHTPANDA_TEST_TARGET);
    p.timeout = Some(2);
    let out = read_page(&http.with_authenticated(true), &p, &[]).await;

    assert_eq!(lp.navigation_count(), 1, "Lightpanda must be tried once");
    assert_eq!(
        out.method, "chrome",
        "Chrome must answer inside the deadline; got {out:?}"
    );
    assert!(
        out.error.is_none(),
        "deadline must not cancel the pipeline mid-Lightpanda; got: {:?}",
        out.error
    );
    assert!(
        out.elapsed_ms < 2000,
        "read must finish inside its 2s deadline; elapsed={}",
        out.elapsed_ms
    );
    tokio::time::timeout(Duration::from_secs(3), chrome_hit)
        .await
        .expect("Chrome fallback was not called inside the deadline")
        .expect("capture");
    assert_eq!(
        LIGHTPANDA_ATTEMPTS_TOTAL.load(Ordering::Relaxed),
        attempts_before + 1,
        "exactly one Lightpanda attempt must be counted"
    );
    assert_eq!(
        LIGHTPANDA_ERRORS_TOTAL.load(Ordering::Relaxed),
        errors_before + 1,
        "the Lightpanda terminal (timeout) counter must fire before the outer deadline"
    );
}

/// The budget derivation in isolation: no enclosing deadline keeps the
/// configured timeout; an exhausted remainder skips; abundant time
/// reserves Chrome's full budget; tight time splits the remainder.
#[test]
fn lightpanda_budget_reserves_chrome_and_skips_when_exhausted() {
    assert_eq!(
        lightpanda_budget(Duration::from_secs(10), None, true),
        Some(Duration::from_secs(10)),
        "no enclosing deadline: configured timeout stands"
    );
    assert_eq!(
        lightpanda_budget(
            Duration::from_secs(90),
            Some(Duration::from_secs(100)),
            true
        ),
        Some(Duration::from_secs(80)),
        "abundant remainder reserves Chrome's full 20s budget"
    );
    assert_eq!(
        lightpanda_budget(
            Duration::from_secs(90),
            Some(Duration::from_secs(100)),
            false
        ),
        Some(Duration::from_secs(90)),
        "no Chrome eligibility: nothing reserved"
    );
    assert_eq!(
        lightpanda_budget(Duration::from_secs(10), Some(Duration::from_secs(2)), true),
        Some(Duration::from_secs(1)),
        "tight remainder splits between the hops"
    );
    assert_eq!(
        lightpanda_budget(Duration::from_secs(10), Some(Duration::ZERO), true),
        None,
        "exhausted remainder skips the hop"
    );
    assert_eq!(
        lightpanda_budget(Duration::ZERO, Some(Duration::from_secs(5)), false),
        None,
        "a zero derived budget skips the hop"
    );
}

/// Every [`HopRejection`] variant has a Lightpanda counter row, and the
/// typed recorder increments exactly that row. Serial + delta assertions:
/// the shell row is touched only by this test, and the challenge row only
/// by the other serial Lightpanda tests, so an exact +1 delta is immune
/// to parallel tests.
///
/// RED evidence: mapping `Hop(Shell)` to the challenge counter in
/// `record_lightpanda_rejected`, or removing a row from
/// `LIGHTPANDA_REJECTED_ROWS` (rendered labels are derived from
/// `LightpandaRejection::ALL`), leaves a delta at zero / a row missing.
#[test]
#[serial_test::serial]
fn every_hop_rejection_variant_has_a_lightpanda_counter_row() {
    use crate::metrics::{
        LIGHTPANDA_REJECTED_CHALLENGE, LIGHTPANDA_REJECTED_SHELL, record_lightpanda_rejected,
    };

    for hop in HopRejection::ALL {
        assert!(
            LightpandaRejection::ALL.contains(&LightpandaRejection::from_hop(*hop)),
            "ALL must cover HopRejection::{}",
            hop.as_str()
        );
    }
    let body = crate::metrics::render();
    for reason in LightpandaRejection::ALL {
        assert!(
            body.lines().any(|line| line.starts_with(&format!(
                "oxbrowser_lightpanda_rejected_total{{reason=\"{}\"}}",
                reason.as_str()
            ))),
            "missing rendered Lightpanda rejection row for reason={}",
            reason.as_str()
        );
    }

    for hop in HopRejection::ALL {
        let counter = match hop {
            HopRejection::Challenge => &LIGHTPANDA_REJECTED_CHALLENGE,
            HopRejection::Shell => &LIGHTPANDA_REJECTED_SHELL,
        };
        let before = counter.load(Ordering::Relaxed);
        record_lightpanda_rejected(LightpandaRejection::from_hop(*hop));
        assert_eq!(
            counter.load(Ordering::Relaxed),
            before + 1,
            "typed recorder must increment the {} row by exactly one",
            hop.as_str()
        );
    }
}

// ─── False-positive precision fixtures (issue #265 fix round) ───────────────
//
// Each fixture drives the real direct-hop path (`read_page_inner` → extraction
// → quality verdict → hop_content_rejection). These are pages production must
// ACCEPT; before the corroboration fix each one was rejected by a different
// too-broad rule.

/// A full article fronted by Cloudflare. Cloudflare injects the
/// challenge-platform beacon into ordinary pages; the beacon string is not
/// the page structure and must not reject the article by itself.
const CF_BEACON_ARTICLE_HTML: &str = r#"<html><head><title>Infrastructure Notes</title><script src="/cdn-cgi/challenge-platform/h/g/orchestrate/beacon/v1"></script></head><body><article><h1>Infrastructure notes</h1><p>Cloudflare sat in front of the ordinary article, but the report itself was complete. The beacon script was only one tag in the head, not a challenge presented to the reader.</p><p>Several paragraphs of operational detail followed. The piece explained caching behaviour, measured latency at the edge, and closed with recommendations for operators who run their own origin servers.</p><p>The article remained readable end to end, with enough substantive text that no precision-first gate could mistake it for an interstitial.</p></article></body></html>"#;

/// A short but readable page whose title happens to be the Cloudflare
/// challenge phrase. There is no challenge form, widget, config or beacon:
/// the title coincidence alone must not reject it.
const JUST_A_MOMENT_REAL_PAGE_HTML: &str = r#"<html><head><title>Just a moment...</title></head><body><main><p>Your train leaves at 19:40 from platform two. Please board now.</p></main></body></html>"#;

/// A short server-rendered confirmation page with the standard React
/// noscript note. The visible confirmation is real body content outside the
/// shell scaffolding, so the shell marker must not reject it.
const SHORT_SSR_CONFIRMATION_HTML: &str = r#"<html><head><title>Reservation confirmed</title></head><body><noscript>You need to enable JavaScript to run this app.</noscript><main><h1>Your reservation is confirmed</h1><p>Reference ABC123.</p></main></body></html>"#;

async fn read_html_fixture(html: &str, url: &str) -> ReadOutput {
    let handler: Arc<dyn Handler> = Arc::new(FixedBodyHandler {
        body: html.to_owned(),
    });
    let http = HttpClient::with_handler(handler, config_with(None, None));
    read_page_inner(&http.with_authenticated(true), &params(url), &[]).await
}

/// RED while `hop_content_rejection` treats `/cdn-cgi/challenge-platform` as
/// sufficient by itself: this full article is rejected as a challenge before
/// extraction quality or page structure are considered.
#[tokio::test]
async fn cloudflare_beacon_inside_full_article_is_accepted() {
    let out = read_html_fixture(CF_BEACON_ARTICLE_HTML, "https://article.test/p").await;
    assert!(
        out.error.is_none(),
        "a full Cloudflare-fronted article must not be rejected on the beacon alone; got: {:?}",
        out.error
    );
    assert!(
        out.content.contains("operational detail"),
        "the article body must survive extraction; got: {:?}",
        out.content
    );
}

/// RED while a quality `Challenge` verdict is a hard rejection: the quality
/// rule fires on the short challenge-shaped title, but there is no independent
/// challenge evidence in the page.
#[tokio::test]
async fn short_real_page_titled_just_a_moment_is_accepted() {
    let out = read_html_fixture(JUST_A_MOMENT_REAL_PAGE_HTML, "https://travel.test/p").await;
    assert!(
        out.error.is_none(),
        "a short real page titled 'Just a moment' must not be rejected without challenge evidence; got: {:?}",
        out.error
    );
    assert!(
        out.content.contains("platform two"),
        "the short page body must survive extraction; got: {:?}",
        out.content
    );
}

/// RED while `Empty + enable-JS marker` is enough for a shell rejection: this
/// confirmation is short, so the quality verdict is Empty, but its visible
/// confirmation is substantive body content outside the noscript scaffolding.
#[tokio::test]
async fn short_ssr_confirmation_with_noscript_note_is_accepted() {
    let out = read_html_fixture(SHORT_SSR_CONFIRMATION_HTML, "https://booking.test/p").await;
    assert!(
        out.error.is_none(),
        "a short SSR confirmation with a noscript note must not be rejected as a shell; got: {:?}",
        out.error
    );
    assert!(
        out.content.contains("reservation is confirmed")
            || out.content.contains("Reference ABC123"),
        "the confirmation body must survive extraction; got: {:?}",
        out.content
    );
}
