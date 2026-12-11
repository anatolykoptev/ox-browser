//! CF solver middleware — intercepts Cloudflare errors, solves via CookieProvider, retries.

use std::sync::Arc;

use async_trait::async_trait;
use tracing::{info, warn};

use crate::cloudflare::ChallengeType;
use crate::cookie_cache::CookieCache;
use crate::cookie_provider::{CookieProvider, SolvedChallenge};
use crate::error::HttpError;
use crate::metrics::{SolverOutcome, record_solver_outcome};
use crate::middleware::{Handler, MiddlewareFn, Request};
use crate::middleware_retry::is_idempotent;
use crate::solver_negcache::{SolverNegCache, record_solver_giveup};
use crate::{HttpResponse, Result};

/// Prefix carried by the solver middleware's provider-failure error. Kept as
/// one constant because `HttpError::ProxyPool` is the existing solver-decision
/// transport across module boundaries; the read pipeline must distinguish a
/// real failed solve from an unrelated proxy-pool error without matching a
/// second hand-written copy of the string.
pub(crate) const SOLVER_FAILED_PREFIX: &str = "solver failed:";

/// Returns a middleware that auto-solves CF challenges via a [`CookieProvider`].
///
/// On `HttpError::Cloudflare` (except `Block`), calls the provider, caches
/// the result, injects cookies, and retries the request once.
///
/// A shared [`SolverNegCache`] bounds the retry storm: a domain whose solves
/// keep failing is put on cooldown so we stop paying for doomed 15-25s solves.
pub fn solver_middleware(
    provider: Arc<dyn CookieProvider>,
    cache: Arc<CookieCache>,
) -> MiddlewareFn {
    solver_middleware_with_negcache(provider, cache, Arc::new(SolverNegCache::default()))
}

/// Like [`solver_middleware`] but with an explicit (shared/testable) negative
/// cache.
pub fn solver_middleware_with_negcache(
    provider: Arc<dyn CookieProvider>,
    cache: Arc<CookieCache>,
    negcache: Arc<SolverNegCache>,
) -> MiddlewareFn {
    Arc::new(move |next: Arc<dyn Handler>| -> Arc<dyn Handler> {
        Arc::new(SolverHandler {
            next,
            provider: Arc::clone(&provider),
            cache: Arc::clone(&cache),
            negcache: Arc::clone(&negcache),
        })
    })
}

struct SolverHandler {
    next: Arc<dyn Handler>,
    provider: Arc<dyn CookieProvider>,
    cache: Arc<CookieCache>,
    negcache: Arc<SolverNegCache>,
}

impl SolverHandler {
    /// Solve a CF challenge and retry the request once with the solution.
    /// Used for both genuine CF challenges (any method — CF intercepted the
    /// request, the origin never saw it) and inferred challenges (idempotent
    /// methods only — the caller gates the non-idempotent case before
    /// reaching here).
    /// Shared cooldown gate: if the domain is on negcache cooldown **for this
    /// caller's authentication cohort**, count the skip and return the
    /// solver-decision error. Called from both the top of `handle` (pre-send
    /// fast-fail) and `solve_and_retry` (covers the stale-evict path, which
    /// returns before `handle`'s own check).
    ///
    /// `authenticated` is the gate's `ok_secret` decision carried on the
    /// request — the negcache is keyed `(domain, authenticated)` so an
    /// anonymous solve storm can never block authenticated callers
    /// (SEC-CR-017, ox-browser#177).
    fn negcache_reject(&self, domain: &str, authenticated: bool) -> Option<HttpError> {
        if !self.negcache.is_blocked(domain, authenticated) {
            return None;
        }
        record_solver_giveup(domain);
        record_solver_outcome(SolverOutcome::NegcacheSkip);
        // Return ProxyPool (not Cloudflare) — this is a solver decision,
        // not a fresh CF challenge. Consistent with the N failures before
        // cooldown trips; the GiveUp gate in read_pipeline fast-fails either way.
        Some(HttpError::ProxyPool(format!(
            "solver negcache: domain {domain} on cooldown"
        )))
    }

    async fn solve_and_retry(
        &self,
        mut req: Request,
        domain: &str,
        challenge_type: ChallengeType,
    ) -> Result<HttpResponse> {
        // Retry-storm guard: if this domain is on cooldown for this caller's
        // cohort after repeated solve failures, skip the 15-25s solver and
        // surface the CF error immediately. A success below clears the
        // cooldown.
        if let Some(err) = self.negcache_reject(domain, req.authenticated) {
            return Err(err);
        }

        record_solver_outcome(SolverOutcome::Attempted);
        let started = std::time::Instant::now();
        info!(domain = %domain, challenge = %challenge_type, "solver: solving challenge");
        // #177: the inbound caller's gate decision rides on the request —
        // the provider relays ox-browser's go-wowa secret only when true.
        let solution = match self
            .provider
            .solve(&req.url, challenge_type, req.authenticated)
            .await
        {
            Ok(s) => {
                record_solver_outcome(SolverOutcome::Solved);
                info!(
                    domain = %domain,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "solver: challenge solved"
                );
                s
            }
            Err(e) => {
                record_solver_outcome(SolverOutcome::ProviderFailed);
                warn!(
                    domain = %domain,
                    error = %e,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "solver: solve failed"
                );
                // NOTE: we count all solver errors (including transient
                // 502/timeout) toward the cooldown. A go-browser blip trips
                // a 5-min per-domain cooldown which auto-recovers — acceptable
                // trade-off vs. the 20-143× retry storm that results from NOT
                // rate-limiting doomed solve attempts.
                // The failure lands in THIS caller's authentication cohort
                // (`req.authenticated`) — anonymous failures must never put
                // the domain on cooldown for authenticated callers
                // (SEC-CR-017, ox-browser#177).
                self.negcache.record_failure(domain, req.authenticated);
                return Err(HttpError::ProxyPool(format!("{SOLVER_FAILED_PREFIX} {e}")));
            }
        };
        // Strip the body before caching: the cache is keyed by domain while
        // the body belongs to this exact URL — a cached body replayed for a
        // different path would serve wrong content, and holding a large HTML
        // string for the TTL is dead weight (the cache path reads cookies+UA
        // only).
        let mut cached = solution.clone();
        cached.body = None;
        self.cache.put(domain, cached);
        // A real solution ends any storm for this domain — in the caller's
        // cohort only; the other cohort's streak has its own cause (SEC-CR-017).
        self.negcache.record_success(domain, req.authenticated);

        // If the solver returned the cleared page body, serve it directly for
        // GET — the only method a browser navigation answers correctly
        // (avoids replaying cf_clearance through a client fingerprint CF
        // rejects, ox-browser#162). Non-GET falls through to the cookie+UA
        // resend: a GET-rendered page must not answer a POST/PUT/etc.
        if req.method.eq_ignore_ascii_case("GET")
            && let Some(ref body) = solution.body
        {
            info!(domain = %domain, "solver: using body from solve response");
            return Ok(HttpResponse {
                status: 200,
                url: req.url.clone(),
                headers: wreq::header::HeaderMap::new(),
                body: body.clone(),
                tls_unverified_reason: None,
            });
        }

        // No body — retry with cookies + UA
        inject_solution(&mut req, &solution);
        let res = self.next.handle(req).await;
        // A fresh challenge answering the resend means the clearance the
        // provider just sold us was rejected — count it separately from
        // `solved` (which only measures the provider's claim) so a solve
        // that does not end the challenge is visible (issue #154).
        if let Err(HttpError::Cloudflare(..) | HttpError::CloudflareInferred(..)) = &res {
            record_solver_outcome(SolverOutcome::PostSolveRechallenge);
        }
        res
    }
}

/// Extract the domain (host) from a URL string (delegates to [`crate::url_util::extract_domain`]).
fn domain_from_url(url: &str) -> String {
    crate::url_util::extract_domain(url).unwrap_or_default()
}

/// Build a `cookie` header value from a solved challenge.
fn cookie_header(solution: &SolvedChallenge) -> String {
    solution
        .cookies
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ")
}

/// Inject cookies and user-agent from a solved challenge into the request.
/// CF binds cf_clearance to the UA — mismatch causes 403.
fn inject_solution(req: &mut Request, solution: &SolvedChallenge) {
    let value = cookie_header(solution);
    req.set_header("cookie", value);
    if !solution.user_agent.is_empty() {
        req.set_header("user-agent", solution.user_agent.clone());
    }
}

impl SolverHandler {
    /// Route a CF-error result to the right solver action. Shared by the cold
    /// path (no cached solution) and the stale-eviction path (cached solution
    /// rejected) so both make identical decisions (issue #125).
    async fn resolve_challenge(
        &self,
        req: Request,
        domain: &str,
        err: HttpError,
    ) -> Result<HttpResponse> {
        match err {
            // Block errors are not solvable — pass through.
            HttpError::Cloudflare(ChallengeType::Block, status, ray) => {
                record_solver_outcome(SolverOutcome::BlockPassthrough);
                Err(HttpError::Cloudflare(ChallengeType::Block, status, ray))
            }
            // F1: inferred-from-status challenge on a non-idempotent method.
            // The origin MAY have processed the request — do not re-send.
            // Return the original response so the caller sees the real
            // status + body instead of a synthesised empty error.
            HttpError::CloudflareInferred(_, resp) if !is_idempotent(&req.method) => {
                record_solver_outcome(SolverOutcome::InferredPassthrough);
                info!(
                    domain = %domain,
                    method = %req.method,
                    "solver: inferred challenge on non-idempotent method — returning original response, not re-sending"
                );
                Ok(*resp)
            }
            // Genuine CF challenge (any method) — solve and retry once.
            // CF intercepted the request; the origin never saw it, so
            // re-sending is safe even for POST.
            HttpError::Cloudflare(challenge_type, _status, _ray) => {
                self.solve_and_retry(req, domain, challenge_type).await
            }
            // Inferred challenge on an idempotent method — solve as a
            // JsChallenge (the quality_check default) and retry once.
            HttpError::CloudflareInferred(_, _) => {
                self.solve_and_retry(req, domain, ChallengeType::JsChallenge)
                    .await
            }
            // Everything else passes through.
            other => Err(other),
        }
    }
}

#[async_trait]
impl Handler for SolverHandler {
    async fn handle(&self, req: Request) -> Result<HttpResponse> {
        // Never hand an onion URL to the solver: Byparr / go-wowa would fetch
        // it outside Tor, leaking the name (and could not resolve it anyway).
        if crate::tor::is_onion_url(&req.url) {
            return self.next.handle(req).await;
        }
        let domain = domain_from_url(&req.url);

        // Check cache first — inject cookies if we have a prior solution.
        // This is the first (and only) send of the request with cached
        // cookies — not a re-send of a failed attempt, so the F1
        // idempotency gate does not apply here.
        // SEC-CR-019 (accepted): the cache is keyed by domain only, so a
        // clearance solved for an authenticated caller is replayed for an
        // anonymous one. That is cookie reuse, not secret exposure — the
        // go-wowa credential is only ever attached by `provider.solve` under
        // `req.authenticated`, never by this cache path.
        if let Some(solution) = self.cache.get(&domain) {
            info!(domain = %domain, "solver: using cached cookies");
            record_solver_outcome(SolverOutcome::CacheHit);
            // Inject into a CLONE: if the cached send is rejected we pass the
            // PRISTINE request to resolve_challenge — otherwise the resend
            // would inherit the evicted session's user-agent (inject_solution
            // only overrides it when the fresh solution provides one; a
            // provider returning an empty UA would mix stale fingerprint with
            // fresh clearance, and CF UA-binding would reject the resend).
            let mut send_req = req.clone();
            inject_solution(&mut send_req, &solution);
            return match self.next.handle(send_req).await {
                // The cached solution was rejected with a fresh challenge —
                // it is stale (CF rotated the clearance or it was bound to a
                // different fingerprint/IP). Evict once, then resolve the
                // challenge for real. Before this, stale entries were replayed
                // forever — nothing revalidated them (issue #125).
                Err(e @ (HttpError::Cloudflare(..) | HttpError::CloudflareInferred(..))) => {
                    self.cache.remove_if(&domain, &solution);
                    record_solver_outcome(SolverOutcome::StaleEvicted);
                    info!(
                        domain = %domain,
                        "solver: cached solution rejected — evicted, resolving fresh"
                    );
                    self.resolve_challenge(req, &domain, e).await
                }
                other => other,
            };
        }

        // No cached cookies — fast-fail before paying for the inner retry
        // loop: a domain on cooldown would burn N upstream requests before
        // the error reached the negcache check inside solve_and_retry.
        // (The solver sits OUTSIDE the retry middleware — see
        // build_middlewares — so this check is what preserves the storm
        // guard's fast-fail semantics.) The check is cohort-scoped: the
        // request's own gate decision — an anonymous storm never fast-fails
        // an authenticated caller here (SEC-CR-017).
        if let Some(err) = self.negcache_reject(&domain, req.authenticated) {
            return Err(err);
        }

        // No cached cookies — try the request normally.
        match self.next.handle(req.clone()).await {
            Err(e @ (HttpError::Cloudflare(..) | HttpError::CloudflareInferred(..))) => {
                self.resolve_challenge(req, &domain, e).await
            }
            // Everything else passes through.
            other => other,
        }
    }
}

#[cfg(test)]
#[path = "middleware_solver_tests.rs"]
mod tests;
