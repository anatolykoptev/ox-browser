//! Rate-limit middleware that integrates [`DomainLimiter`] into the
//! middleware chain.
//!
//! Port of go-stealth's `RateLimitMiddleware`. Waits for permission before
//! each request and automatically marks domains as rate-limited on 429
//! responses with a `Retry-After` header.

use std::sync::Arc;
use tokio::time::Instant;

use async_trait::async_trait;

use crate::middleware::{Handler, MiddlewareFn, Request};
use crate::ratelimit_domain::DomainLimiter;
use crate::retry_parse::parse_retry_after;
use crate::{HttpResponse, Result};

/// Returns a middleware that enforces per-domain rate limits.
///
/// Before each request, calls `limiter.acquire(url, deadline)` to sleep until the
/// permit is due (or refuses with `RateLimited` when that is past the call's
/// deadline). After receiving a 429, parses `Retry-After`
/// and marks the domain as blocked for the specified duration.
pub fn rate_limit_middleware(limiter: Arc<DomainLimiter>) -> MiddlewareFn {
    Arc::new(move |next: Arc<dyn Handler>| -> Arc<dyn Handler> {
        Arc::new(RateLimitHandler {
            limiter: limiter.clone(),
            next,
        })
    })
}

struct RateLimitHandler {
    limiter: Arc<DomainLimiter>,
    next: Arc<dyn Handler>,
}

#[async_trait]
impl Handler for RateLimitHandler {
    async fn handle(&self, req: Request) -> Result<HttpResponse> {
        // Sleep until a permit is due, but never past the call's deadline:
        // a wait that cannot fit comes back as `RateLimited` (429 upstream of
        // here) instead of a 504 after the whole budget is burned.
        self.limiter
            .acquire(&req.url, crate::deadline::call_deadline())
            .await?;

        let resp = self.next.handle(req.clone()).await?;

        // On 429, parse Retry-After and mark the domain blocked.
        if resp.status == 429
            && let Some(ra) = resp.headers.get("retry-after")
            && let Some(dur) = parse_retry_after(ra.to_str().unwrap_or(""))
        {
            self.limiter
                .mark_rate_limited(&req.url, Instant::now() + dur);
        }

        Ok(resp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::middleware::chain;
    use wreq::header::{HeaderMap, HeaderValue};

    struct FixedHandler {
        status: u16,
        headers: HeaderMap,
    }

    #[async_trait]
    impl Handler for FixedHandler {
        async fn handle(&self, req: Request) -> Result<HttpResponse> {
            Ok(HttpResponse {
                status: self.status,
                url: req.url,
                headers: self.headers.clone(),
                body: String::new(),
                tls_unverified_reason: None,
            })
        }
    }

    fn test_limiter() -> Arc<DomainLimiter> {
        use crate::ratelimit_domain::DomainConfig;
        use std::time::Duration;
        Arc::new(DomainLimiter::new(vec![DomainConfig {
            domain: String::new(), // catch-all
            requests_per_window: 100,
            window_duration: Duration::from_secs(60),
            min_delay: Duration::ZERO,
            random_delay: Duration::ZERO,
        }]))
    }

    fn test_req() -> Request {
        Request {
            method: "GET".into(),
            url: "https://example.com/page".into(),
            headers: vec![],
            body: None,
            proxy: None,
            authenticated: false,
            tls_fallback: false,
            tls_fallback_spent: Default::default(),
        }
    }

    #[tokio::test]
    async fn passes_through_on_200() {
        let base: Arc<dyn Handler> = Arc::new(FixedHandler {
            status: 200,
            headers: HeaderMap::new(),
        });
        let handler = chain(vec![rate_limit_middleware(test_limiter())], base);
        let resp = handler.handle(test_req()).await.unwrap();
        assert_eq!(resp.status, 200);
    }

    #[tokio::test]
    async fn marks_rate_limited_on_429() {
        let mut headers = HeaderMap::new();
        headers.insert("retry-after", HeaderValue::from_static("60"));
        let limiter = test_limiter();
        let base: Arc<dyn Handler> = Arc::new(FixedHandler {
            status: 429,
            headers,
        });
        let handler = chain(vec![rate_limit_middleware(limiter.clone())], base);

        // First request goes through (returns 429, marks domain).
        let resp = handler.handle(test_req()).await.unwrap();
        assert_eq!(resp.status, 429);

        // The domain should now be marked as blocked in the limiter.
        assert!(!limiter.allow("https://example.com/other"));
    }

    fn slow_limiter(window_secs: u64) -> Arc<DomainLimiter> {
        use crate::ratelimit_domain::DomainConfig;
        use std::time::Duration;
        Arc::new(DomainLimiter::new(vec![DomainConfig {
            domain: String::new(),
            requests_per_window: 1,
            window_duration: Duration::from_secs(window_secs),
            min_delay: Duration::ZERO,
            random_delay: Duration::ZERO,
        }]))
    }

    fn ok_handler() -> Arc<dyn Handler> {
        Arc::new(FixedHandler {
            status: 200,
            headers: HeaderMap::new(),
        })
    }

    /// The 504 incident: the permit is 60 s away and the call has 10 s. The
    /// middleware must refuse at once with `RateLimited` instead of sleeping
    /// into the deadline. Reverting the middleware to a blind wait turns this
    /// into `DeadlineExceeded` after 10 virtual seconds.
    #[tokio::test(start_paused = true)]
    async fn refuses_immediately_when_wait_exceeds_remaining_budget() {
        let _gauge = crate::metrics::GAUGE_TEST_LOCK.lock().await;
        use crate::deadline::{CallOutcome, bounded};
        use std::time::Duration;

        let handler = chain(vec![rate_limit_middleware(slow_limiter(60))], ok_handler());
        handler.handle(test_req()).await.unwrap(); // takes the only slot

        let started = tokio::time::Instant::now();
        let outcome = bounded(Duration::from_secs(10), handler.handle(test_req())).await;
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "refusal must not sleep, slept {:?}",
            started.elapsed()
        );
        match outcome {
            CallOutcome::Ok(Err(crate::HttpError::RateLimited { retry_after, rule })) => {
                assert_eq!(retry_after, Duration::from_secs(60));
                assert_eq!(rule, "catch_all");
            }
            other => panic!("expected RateLimited, got {other:?}"),
        }
    }

    /// A wait that fits the budget is slept in one computed step, then the
    /// request goes through.
    #[tokio::test(start_paused = true)]
    async fn sleeps_when_wait_fits_budget() {
        let _gauge = crate::metrics::GAUGE_TEST_LOCK.lock().await;
        use crate::deadline::{CallOutcome, bounded};
        use std::time::Duration;

        let handler = chain(vec![rate_limit_middleware(slow_limiter(5))], ok_handler());
        handler.handle(test_req()).await.unwrap();

        let started = tokio::time::Instant::now();
        let outcome = bounded(Duration::from_secs(30), handler.handle(test_req())).await;
        assert!(matches!(outcome, CallOutcome::Ok(Ok(_))), "{outcome:?}");
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }
}
