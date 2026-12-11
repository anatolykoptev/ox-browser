use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use wreq::header::HeaderMap;

use super::*;
use crate::HttpConfig;
use crate::content::ReadParams;
use crate::middleware::{Handler, Request};
use crate::render_cache::{RenderMode, RenderModeCache};
use crate::solver_negcache::SolverNegCache;
use crate::{HttpResponse, Result};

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
