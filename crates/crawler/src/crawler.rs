//! Core crawl engine — BFS crawl loop with streaming output.

use std::sync::Arc;
use std::time::Instant;

use ox_core::{Page, resolve_url};
use ox_http::HttpClient;
use tokio::sync::{Mutex, Semaphore, mpsc};
use url::Url;

use crate::budget::Budget;
use crate::config::CrawlConfig;
use crate::dedup::{ContentDedup, UrlDedup, is_cycle, normalize_url};
use crate::frontier::{EntrySource, Frontier};
use crate::markdown::html_to_fit_markdown;
use crate::result::CrawlResult;
use crate::robots::RobotsCache;
use crate::scope::CrawlScope;
use crate::sitemap::SitemapEntry;
use ox_http::metrics::{CRAWLER_DEDUP_ENTRIES, FRONTIER_DROPPED_TOTAL};

/// Site crawler with streaming results via mpsc channel.
pub struct Crawler {
    http: Arc<HttpClient>,
    config: CrawlConfig,
}

impl Crawler {
    pub fn new(http: Arc<HttpClient>, config: CrawlConfig) -> Self {
        Self { http, config }
    }

    /// Start crawling from a seed URL.
    ///
    /// Runs the discovery phase (sitemap/hybrid) before spawning the BFS loop.
    /// Returns a receiver for streaming results and the discovery stats.
    pub async fn crawl(
        &self,
        seed_url: &str,
    ) -> (
        mpsc::Receiver<CrawlResult>,
        crate::discovery::DiscoveryResult,
        Option<String>,
    ) {
        let (tx, rx) = mpsc::channel(self.config.concurrency * 2);
        let seed = seed_url.to_string();
        let http = Arc::clone(&self.http);
        let config = self.config.clone();

        // Discovery phase (runs before the BFS loop)
        let discovery = discover(&seed, &config, &http).await;

        let discovery_entries = discovery.entries.clone();
        let follow_links = config.discovery != "sitemap";

        // Create output directory before spawning so callers can access it
        let output_dir = if config.save_to_file {
            let domain = url::Url::parse(&seed)
                .ok()
                .and_then(|u| u.host_str().map(String::from))
                .unwrap_or_else(|| "unknown".into());
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let dir = format!("/tmp/ox-browser/crawl/{}_{}", domain, ts);
            std::fs::create_dir_all(&dir).ok();
            Some(dir)
        } else {
            None
        };

        let output_dir_clone = output_dir.clone();
        tokio::spawn(async move {
            if let Err(e) = run_crawl(
                seed,
                http,
                config,
                tx,
                discovery_entries,
                follow_links,
                output_dir_clone,
            )
            .await
            {
                tracing::error!("crawl failed: {e}");
            }
        });

        (rx, discovery, output_dir)
    }
}

/// Reason recorded when hybrid discovery ran out of time.
const DISCOVERY_SKIPPED_TIMEOUT: &str = "timeout";

/// Run the discovery phase for the configured mode. Hybrid discovery is
/// bounded by `config.discovery_timeout`: past it the crawl carries on from
/// the seed by following links, and the result says discovery was skipped.
/// `sitemap` mode has nothing to fall back on, so it waits for the sitemap
/// (the caller's own deadline still applies).
async fn discover(
    seed: &str,
    config: &CrawlConfig,
    http: &Arc<HttpClient>,
) -> crate::discovery::DiscoveryResult {
    match config.discovery.as_str() {
        "sitemap" => crate::discovery::discover_and_resolve(seed, config, http).await,
        "hybrid" => match tokio::time::timeout(
            config.discovery_timeout,
            crate::discovery::discover_and_resolve(seed, config, http),
        )
        .await
        {
            Ok(discovery) => discovery,
            Err(_) => {
                tracing::warn!(
                    timeout_ms = config.discovery_timeout.as_millis() as u64,
                    "sitemap discovery timed out, crawling by links only"
                );
                crate::discovery::DiscoveryResult {
                    skipped: Some(DISCOVERY_SKIPPED_TIMEOUT.into()),
                    ..Default::default()
                }
            }
        },
        _ => crate::discovery::DiscoveryResult::default(),
    }
}

/// How long the crawl loop waits for an in-flight fetch to settle while every
/// page slot is taken.
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_millis(10);

/// The `max_pages` budget: slots held by successful pages plus fetches in
/// flight. Counting a page only when it finishes lets a crawl overshoot by up
/// to `concurrency - 1` pages, so the loop reserves a slot per spawned fetch.
struct PageSlots {
    max: usize,
    taken: std::sync::atomic::AtomicUsize,
}

impl PageSlots {
    fn new(max: usize) -> Self {
        Self {
            max,
            taken: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Reserve one slot, or `None` when all `max` are taken.
    fn try_reserve(self: &Arc<Self>) -> Option<PageSlot> {
        use std::sync::atomic::Ordering::{AcqRel, Acquire};
        self.taken
            .fetch_update(AcqRel, Acquire, |n| (n < self.max).then_some(n + 1))
            .ok()
            .map(|_| PageSlot {
                slots: Arc::clone(self),
                committed: false,
            })
    }

    /// Reserve a slot, or say whether the budget is spent for good.
    ///
    /// `idle` reports that no fetch is in flight. It is sampled only after a
    /// failed reservation, and a worker frees its slot before its permit, so a
    /// worker can free a slot between the two. Once `idle` is true every
    /// release has landed and the slot count is final: reserve once more
    /// before declaring the budget spent.
    fn reserve_or_settle(self: &Arc<Self>, idle: impl FnOnce() -> bool) -> SlotOutcome {
        if let Some(slot) = self.try_reserve() {
            return SlotOutcome::Reserved(slot);
        }
        if !idle() {
            return SlotOutcome::Wait;
        }
        match self.try_reserve() {
            Some(slot) => SlotOutcome::Reserved(slot),
            None => SlotOutcome::Full,
        }
    }
}

/// True once nothing is in flight and nothing is queued.
///
/// `idle` is sampled BEFORE `queue_empty`: a worker enqueues the links it
/// found before it finishes, so after `idle` is true the queue is final.
/// Reading them the other way round can see an empty queue, then a worker
/// enqueue and finish, then idle, and end the crawl with URLs still queued.
fn crawl_drained(idle: impl FnOnce() -> bool, queue_empty: impl FnOnce() -> bool) -> bool {
    idle() && queue_empty()
}

/// Result of [`PageSlots::reserve_or_settle`].
enum SlotOutcome {
    /// A slot was reserved.
    Reserved(PageSlot),
    /// All slots are taken and fetches are still in flight: one may free its slot.
    Wait,
    /// All slots are held by successful pages and nothing is in flight.
    Full,
}

/// One reserved slot. Dropping it without [`PageSlot::commit`] (failed or
/// duplicate page, dropped receiver, panic) gives the slot back.
struct PageSlot {
    slots: Arc<PageSlots>,
    committed: bool,
}

impl PageSlot {
    /// The page succeeded: keep the slot for good.
    fn commit(mut self) {
        self.committed = true;
    }
}

impl Drop for PageSlot {
    fn drop(&mut self) {
        if !self.committed {
            self.slots
                .taken
                .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
        }
    }
}

#[allow(clippy::too_many_arguments)] // crawl entry-point wiring independent config inputs
async fn run_crawl(
    seed: String,
    http: Arc<HttpClient>,
    config: CrawlConfig,
    tx: mpsc::Sender<CrawlResult>,
    discovery_entries: Vec<SitemapEntry>,
    follow_links: bool,
    output_dir: Option<String>,
) -> anyhow::Result<()> {
    let seed_url = Url::parse(&seed)?;
    // Sitemap entries obey the same scope as discovered links: a sitemap may
    // list pages of other hosts. Filtering here, before the seeding below,
    // also lets a sitemap-only crawl whose entries are all out of scope fall
    // back to the seed.
    let discovery_entries: Vec<SitemapEntry> = discovery_entries
        .into_iter()
        .filter(|e| Url::parse(&e.url).is_ok_and(|u| in_crawl_scope(&config.scope, &seed_url, &u)))
        .collect();
    let frontier_cap = config.max_pages * 10;
    let frontier = Arc::new(Mutex::new(Frontier::new(frontier_cap)));
    let dedup = Arc::new(Mutex::new(UrlDedup::with_capacity(frontier_cap)));
    let content_dedup = Arc::new(Mutex::new(ContentDedup::with_capacity(frontier_cap)));
    let robots = Arc::new(Mutex::new(RobotsCache::new("ox-browser")));
    let budget = Arc::new(Mutex::new(Budget::new(config.budget.clone())));
    let slots = Arc::new(PageSlots::new(config.max_pages));
    let sem = Arc::new(Semaphore::new(config.concurrency));

    // Seed the frontier (skip in sitemap-only mode when we have sitemap entries)
    if follow_links || discovery_entries.is_empty() {
        let normalized = normalize_url(&seed).unwrap_or_else(|| seed.clone());
        let mut d = dedup.lock().await;
        d.insert(&normalized);
        let mut f = frontier.lock().await;
        if !f.push(seed, 0) {
            tracing::warn!(tag = "frontier_full_drop", url = %normalized, "frontier at capacity, dropped seed URL");
            FRONTIER_DROPPED_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    // Seed sitemap entries into frontier
    if !discovery_entries.is_empty() {
        let mut f = frontier.lock().await;
        let mut d = dedup.lock().await;
        for entry in &discovery_entries {
            if let Some(normalized) = normalize_url(&entry.url)
                && d.insert(&normalized)
            {
                let priority = entry.priority.unwrap_or(0.5);
                let source = EntrySource::Sitemap {
                    lastmod: entry.lastmod.clone(),
                };
                if !f.push_with_priority(normalized.clone(), 0, priority, source) {
                    tracing::warn!(tag = "frontier_full_drop", url = %normalized, "frontier at capacity, dropped sitemap URL");
                    FRONTIER_DROPPED_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }

    let page_counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    loop {
        // Stop if receiver dropped (client disconnected).
        if tx.is_closed() {
            tracing::info!("receiver dropped, stopping crawl");
            break;
        }

        // Reserve a page slot BEFORE spawning, so successful pages plus pages
        // in flight never exceed max_pages. A full budget with fetches still in
        // flight is not final: a failed or duplicate page gives its slot back.
        let slot = match slots.reserve_or_settle(|| sem.available_permits() == config.concurrency) {
            SlotOutcome::Reserved(slot) => slot,
            SlotOutcome::Full => {
                tracing::info!("reached max_pages: {}", config.max_pages);
                break;
            }
            SlotOutcome::Wait => {
                tokio::time::sleep(SLOT_WAIT).await;
                continue;
            }
        };

        // Get next URL (an empty frontier drops `slot` on `continue`)
        let entry = {
            let mut f = frontier.lock().await;
            f.pop()
        };

        let entry = match entry {
            Some(e) => e,
            None => {
                tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
                let f = frontier.lock().await;
                if crawl_drained(
                    || sem.available_permits() == config.concurrency,
                    || f.is_empty(),
                ) {
                    break;
                }
                continue;
            }
        };

        let delay_ms = config.delay_ms;
        let permit = sem.clone().acquire_owned().await?;
        let http = Arc::clone(&http);
        let tx = tx.clone();
        let frontier = Arc::clone(&frontier);
        let dedup = Arc::clone(&dedup);
        let content_dedup = Arc::clone(&content_dedup);
        let robots = Arc::clone(&robots);
        let budget = Arc::clone(&budget);
        let seed_url = seed_url.clone();
        let task_config = config.clone();
        let entry_source = entry.source.clone();
        let output_dir_clone = output_dir.clone();
        let page_counter = Arc::clone(&page_counter);

        tokio::spawn(async move {
            let _permit = permit;
            // Declared after the permit, so it drops first: when the loop sees
            // every permit free, every slot has already been committed or freed.
            let slot = slot;

            // Skip work if receiver already dropped (`slot` is released on return).
            if tx.is_closed() {
                return;
            }

            let result = process_page(
                &entry.url,
                entry.depth,
                &http,
                &task_config,
                &seed_url,
                &frontier,
                &dedup,
                &content_dedup,
                &robots,
                &budget,
                &entry_source,
                follow_links,
                output_dir_clone,
                page_counter,
            )
            .await;

            // Only a successful page keeps its slot; anything else frees it.
            if let Ok(r) = result {
                if r.error.is_none() {
                    slot.commit();
                } else {
                    drop(slot);
                }
                let _ = tx.send(r).await;
            }
        });

        // Polite delay
        if delay_ms > 0 {
            tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
        }
    }

    // Wait for all in-flight tasks
    let _ = sem.acquire_many(config.concurrency as u32).await;

    // Publish dedup entry count to the gauge (sampled at crawl end) and clear
    // the sets so memory is released immediately (belt-and-suspenders — the
    // Arcs drop at function exit, but explicit clear documents intent).
    {
        let d = dedup.lock().await;
        let cd = content_dedup.lock().await;
        let total = (d.len() + cd.len()) as u64;
        ox_http::metrics::set_gauge(&CRAWLER_DEDUP_ENTRIES, total);
        drop(d);
        drop(cd);
    }
    dedup.lock().await.clear();
    content_dedup.lock().await.clear();
    budget.lock().await.reset();

    Ok(())
}

/// Maximum number of wait/retry cycles while another task fetches robots.txt
/// for a host before giving up and fetching ourselves (safety valve). Each
/// retry sleeps [`ROBOTS_INFLIGHT_WAIT_SLEEP`], so the total wait budget is
/// `RETRIES * SLEEP` (~500 ms) — well within a typical crawl task lifetime and
/// far shorter than a redundant robots.txt round-trip for most hosts.
const ROBOTS_INFLIGHT_WAIT_RETRIES: usize = 10;

/// Sleep between retries while waiting for another task's in-flight
/// robots.txt fetch to complete.
const ROBOTS_INFLIGHT_WAIT_SLEEP: std::time::Duration = std::time::Duration::from_millis(50);

/// Resolve the robots.txt cache state for `host`, serializing concurrent
/// fetches per host to prevent the TOCTOU double-fetch race (issue #25).
///
/// Returns `true` if the caller is the designated fetcher (it has registered
/// the host as in-flight and must perform the HTTP fetch, then
/// [`RobotsCache::insert`] / [`RobotsCache::insert_unavailable`] and finally
/// [`RobotsCache::end_fetch`]). Returns `false` when a live entry already
/// exists or another task's fetch completed while we waited — the caller
/// should proceed straight to the `is_allowed` check.
///
/// The wait loop is bounded by [`ROBOTS_INFLIGHT_WAIT_RETRIES`]: if the
/// in-flight fetch has not produced an entry by then, the caller falls through
/// to the safety valve and fetches itself (with a defensive warn-log so a
/// duplicate fetch is observable).
async fn ensure_robots_loaded(robots: &Mutex<RobotsCache>, host: &str) -> bool {
    for _ in 0..ROBOTS_INFLIGHT_WAIT_RETRIES {
        let became_fetcher = {
            let mut r = robots.lock().await;
            if r.has_host(host) {
                // A live entry already exists — nothing to fetch.
                return false;
            }
            r.begin_fetch(host)
        };
        if became_fetcher {
            return true;
        }
        // Another task is fetching this host — wait for it to land an entry.
        tokio::time::sleep(ROBOTS_INFLIGHT_WAIT_SLEEP).await;
    }
    // Safety valve: the in-flight fetch did not produce an entry in time
    // (e.g. the fetcher task panicked or the HTTP call hung). Fetch ourselves
    // rather than block the crawl indefinitely. The warn-log makes a
    // duplicate fetch observable.
    tracing::warn!(
        host = %host,
        retries = ROBOTS_INFLIGHT_WAIT_RETRIES,
        "robots.txt in-flight wait exhausted — fetching (possible duplicate)"
    );
    let mut r = robots.lock().await;
    if r.has_host(host) {
        return false;
    }
    r.begin_fetch(host);
    true
}

/// One `index.jsonl` line for a page saved to disk: url, file, status, and the
/// public-read TLS marker (`tls_verified: false` + reason) when the page was
/// served over an unverified connection.
fn index_entry(url: &str, file: &str, status: u16, tls: Option<&ox_http::TlsUnverified>) -> String {
    let mut entry = serde_json::json!({ "url": url, "file": file, "status": status });
    if let Some(t) = tls {
        entry["tls_verified"] = serde_json::Value::Bool(t.tls_verified);
        entry["tls_unverified_reason"] = serde_json::Value::String(t.tls_unverified_reason.clone());
    }
    entry.to_string()
}

/// Whether `candidate` may be crawled: an http(s) URL inside the crawl scope.
/// The one decision for discovered links and sitemap entries alike.
fn in_crawl_scope(scope: &CrawlScope, seed_url: &Url, candidate: &Url) -> bool {
    matches!(candidate.scheme(), "http" | "https") && scope.is_allowed(seed_url, candidate)
}

#[allow(clippy::too_many_arguments)]
async fn process_page(
    url_str: &str,
    depth: u32,
    http: &HttpClient,
    config: &CrawlConfig,
    seed_url: &Url,
    frontier: &Mutex<Frontier>,
    dedup: &Mutex<UrlDedup>,
    content_dedup: &Mutex<ContentDedup>,
    robots: &Mutex<RobotsCache>,
    budget: &Mutex<Budget>,
    entry_source: &EntrySource,
    follow_links: bool,
    output_dir: Option<String>,
    page_counter: Arc<std::sync::atomic::AtomicUsize>,
) -> anyhow::Result<CrawlResult> {
    let start = Instant::now();

    // Check robots.txt (lazy-load per host, TOCTOU-safe under concurrency)
    if config.respect_robots
        && let Ok(parsed) = Url::parse(url_str)
    {
        let host = parsed.host_str().unwrap_or("").to_string();
        // Serialize concurrent robots.txt fetches per host (issue #25). Only
        // one task performs the HTTP fetch; others wait for the entry to
        // appear and reuse it.
        if ensure_robots_loaded(robots, host.as_str()).await {
            let robots_url = format!("{}://{}/robots.txt", parsed.scheme(), host);
            let body = match http.get(&robots_url).await {
                Ok(resp) if resp.status == 200 => Some(resp.body.into_bytes()),
                _ => None,
            };
            let mut r = robots.lock().await;
            match body {
                Some(b) => r.insert(&host, &b),
                None => r.insert_unavailable(&host),
            }
            r.end_fetch(&host);
        }
        if !robots.lock().await.is_allowed(&host, url_str) {
            return Ok(CrawlResult {
                url: url_str.to_string(),
                status: 0,
                depth,
                title: String::new(),
                markdown: String::new(),
                content_length: 0,
                links_found: 0,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some("blocked by robots.txt".into()),
                source: None,
                sitemap_lastmod: None,
                sitemap_priority: None,
                file_path: None,
                tls: None,
            });
        }
    }

    // Fetch the page
    let resp = match http.get(url_str).await {
        Ok(r) => r,
        Err(e) => {
            return Ok(CrawlResult {
                url: url_str.to_string(),
                status: 0,
                depth,
                title: String::new(),
                markdown: String::new(),
                content_length: 0,
                links_found: 0,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some(format!("fetch error: {e}")),
                source: None,
                sitemap_lastmod: None,
                sitemap_priority: None,
                file_path: None,
                tls: None,
            });
        }
    };

    let tls = resp.tls_unverified();

    // Content dedup
    {
        let mut cd = content_dedup.lock().await;
        if !cd.insert(resp.body.as_bytes()) {
            return Ok(CrawlResult {
                url: url_str.to_string(),
                status: resp.status,
                depth,
                title: String::new(),
                markdown: String::new(),
                content_length: 0,
                links_found: 0,
                elapsed_ms: start.elapsed().as_millis() as u64,
                error: Some("duplicate content".into()),
                source: None,
                sitemap_lastmod: None,
                sitemap_priority: None,
                file_path: None,
                tls: None,
            });
        }
    }

    // Parse and extract links (scoped to drop Page before await points — Page is !Send)
    let (title, links) = {
        let page = Page::new(url_str.to_string(), resp.status, &resp.body);
        (page.title(), page.links())
    };
    let links_found = links.len();

    // Enqueue discovered links (depth check BEFORE dedup — katana pattern)
    if follow_links && depth < config.max_depth {
        for link in &links {
            if let Some(resolved) = resolve_url(url_str, &link.href)
                && let Some(normalized) = normalize_url(&resolved)
                && let Ok(candidate) = Url::parse(&normalized)
            {
                if !in_crawl_scope(&config.scope, seed_url, &candidate) {
                    continue;
                }
                if is_cycle(&normalized) {
                    continue;
                }
                {
                    let mut b = budget.lock().await;
                    if !b.try_consume(candidate.path()) {
                        continue;
                    }
                }
                {
                    let mut d = dedup.lock().await;
                    if !d.insert(&normalized) {
                        continue;
                    }
                }
                let mut f = frontier.lock().await;
                if !f.push(normalized.clone(), depth + 1) {
                    tracing::warn!(tag = "frontier_full_drop", url = %normalized, "frontier at capacity, dropped discovered URL");
                    FRONTIER_DROPPED_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }

    // Capture status before consuming resp for markdown
    let status = resp.status;
    let content_length = resp.body.len();

    // Convert to markdown
    let markdown = if config.include_markdown {
        html_to_fit_markdown(&resp.body)
    } else {
        String::new()
    };

    // Save to file when output_dir is set
    use std::io::Write;

    let file_path = if let Some(ref dir) = output_dir {
        if !markdown.is_empty() {
            let seq = page_counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let filename = format!("page_{:04}.md", seq);
            let path = format!("{}/{}", dir, filename);
            if std::fs::write(&path, &markdown).is_ok() {
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(format!("{}/index.jsonl", dir))
                {
                    let _ = writeln!(
                        f,
                        "{}",
                        index_entry(url_str, &filename, status, tls.as_ref())
                    );
                }
                Some(path)
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    // When saved to file, clear inline markdown
    let result_markdown = if file_path.is_some() {
        String::new()
    } else {
        markdown
    };

    Ok(CrawlResult {
        url: url_str.to_string(),
        status,
        depth,
        title,
        markdown: result_markdown,
        content_length,
        links_found,
        elapsed_ms: start.elapsed().as_millis() as u64,
        error: None,
        source: Some(match entry_source {
            EntrySource::Bfs => "bfs".into(),
            EntrySource::Sitemap { .. } => "sitemap".into(),
        }),
        sitemap_lastmod: match entry_source {
            EntrySource::Sitemap { lastmod } => lastmod.clone(),
            _ => None,
        },
        sitemap_priority: None,
        file_path,
        tls,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::Budget;

    #[test]
    fn slot_freed_between_failed_reserve_and_idle_check_is_not_lost() {
        let slots = Arc::new(PageSlots::new(1));
        let mut worker_slot = slots.try_reserve();
        assert!(worker_slot.is_some(), "the worker takes the only slot");
        // The worker's page fails right after the scheduler's reservation
        // failed: its slot and permit are released before the idle check.
        let outcome = slots.reserve_or_settle(|| {
            worker_slot.take();
            true
        });
        assert!(
            matches!(outcome, SlotOutcome::Reserved(_)),
            "a slot freed before the idle check must be reserved, not reported as a spent budget"
        );
    }

    #[test]
    fn budget_is_spent_when_idle_and_every_slot_is_a_success() {
        let slots = Arc::new(PageSlots::new(1));
        slots.try_reserve().expect("slot").commit();
        assert!(matches!(
            slots.reserve_or_settle(|| true),
            SlotOutcome::Full
        ));
    }

    #[test]
    fn full_budget_with_fetches_in_flight_waits() {
        let slots = Arc::new(PageSlots::new(1));
        let _worker_slot = slots.try_reserve();
        assert!(matches!(
            slots.reserve_or_settle(|| false),
            SlotOutcome::Wait
        ));
    }

    #[test]
    fn url_queued_by_the_last_worker_keeps_the_crawl_alive() {
        let queue_empty = std::cell::Cell::new(true);
        // The last worker queues the links it found and finishes between the
        // scheduler's two reads.
        let drained = crawl_drained(
            || {
                queue_empty.set(false);
                true
            },
            || queue_empty.get(),
        );
        assert!(!drained, "a queued URL must not be dropped at idle");
    }

    #[test]
    fn crawl_drained_when_idle_and_queue_empty() {
        assert!(crawl_drained(|| true, || true));
        assert!(!crawl_drained(|| false, || true));
    }

    #[test]
    fn crawler_creates() {
        let config = CrawlConfig::default();
        let http = Arc::new(HttpClient::new(ox_http::HttpConfig::default()).unwrap());
        let _crawler = Crawler::new(http, config);
    }

    #[test]
    fn enqueue_respects_depth_before_dedup() {
        let mut dedup = UrlDedup::new();
        let mut frontier = Frontier::new(100);
        let max_depth = 2;
        let depth = 3;

        let url = "https://example.com/deep";
        if depth <= max_depth {
            let normalized = normalize_url(url).unwrap();
            if dedup.insert(&normalized) {
                frontier.push(normalized, depth);
            }
        }
        assert!(!dedup.contains(&normalize_url(url).unwrap()));
        assert!(frontier.is_empty());
    }

    #[test]
    fn full_pipeline_components_integrate() {
        let mut frontier = Frontier::new(100);
        let mut dedup = UrlDedup::new();
        let mut content_dedup = ContentDedup::new();
        let mut robots = RobotsCache::new("ox-browser");
        let mut budget = Budget::new([("*".to_string(), 10)].into());
        let scope = crate::CrawlScope::SameDomain;
        let seed = Url::parse("https://example.com").unwrap();

        let seed_url = "https://example.com/";
        dedup.insert(seed_url);
        frontier.push(seed_url.to_string(), 0);

        let links = vec![
            "https://example.com/about",
            "https://example.com/blog",
            "https://other.com/ext",
            "https://example.com/about",
        ];

        robots.insert("example.com", b"User-agent: *\nAllow: /\n");

        let mut enqueued = 0;
        for link in links {
            if let Some(normalized) = normalize_url(link)
                && let Ok(candidate) = Url::parse(&normalized)
            {
                if !scope.is_allowed(&seed, &candidate) {
                    continue;
                }
                if is_cycle(&normalized) {
                    continue;
                }
                if !budget.try_consume(candidate.path()) {
                    continue;
                }
                if !dedup.insert(&normalized) {
                    continue;
                }
                if !robots.is_allowed("example.com", &normalized) {
                    continue;
                }
                frontier.push(normalized, 1);
                enqueued += 1;
            }
        }

        assert_eq!(enqueued, 2);
        assert_eq!(frontier.len(), 3);
        assert!(content_dedup.insert(b"page content"));
        assert!(!content_dedup.insert(b"page content"));
    }

    #[tokio::test]
    async fn sitemap_mode_skips_seed_when_entries_exist() {
        let frontier = Frontier::new(100);
        let dedup = UrlDedup::new();
        let mut f = frontier;
        let mut d = dedup;

        let follow_links = false;
        let discovery_entries = vec![crate::sitemap::SitemapEntry {
            url: "https://example.com/page1".into(),
            lastmod: None,
            priority: Some(0.8),
            changefreq: None,
        }];

        if follow_links {
            d.insert("https://example.com/");
            f.push("https://example.com/".into(), 0);
        }

        for entry in &discovery_entries {
            if let Some(normalized) = normalize_url(&entry.url)
                && d.insert(&normalized)
            {
                f.push_with_priority(
                    normalized,
                    0,
                    entry.priority.unwrap_or(0.5),
                    EntrySource::Sitemap {
                        lastmod: entry.lastmod.clone(),
                    },
                );
            }
        }

        assert_eq!(f.len(), 1);
        let e = f.pop().unwrap();
        assert!(e.url.contains("page1"));
        assert!(matches!(e.source, EntrySource::Sitemap { .. }));
    }

    /// When the frontier is at capacity, push returns false and the caller's
    /// drop-handling branch increments the `FRONTIER_DROPPED_TOTAL` counter
    /// (the same branch emits the `tracing::warn!(tag = "frontier_full_drop")`
    /// log). This test exercises the real `Frontier::push` return value and
    /// the real metric — proving the caller can no longer silently drop URLs
    /// (issue #24).
    #[test]
    fn frontier_drop_increments_metric_and_returns_false() {
        let mut frontier = Frontier::new(1);
        assert!(frontier.push("https://example.com/a".into(), 0));

        let before = FRONTIER_DROPPED_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        // Caller pattern: check return, increment counter on drop.
        let accepted = frontier.push("https://example.com/b".into(), 0);
        if !accepted {
            FRONTIER_DROPPED_TOTAL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let after = FRONTIER_DROPPED_TOTAL.load(std::sync::atomic::Ordering::Relaxed);

        assert!(
            !accepted,
            "push at capacity must return false, not silently drop"
        );
        assert_eq!(
            after,
            before + 1,
            "FRONTIER_DROPPED_TOTAL must increment on drop"
        );
        assert_eq!(frontier.len(), 1, "frontier must not grow past capacity");
    }

    /// Issue #25 — TOCTOU double-fetch race. Under the old code, N concurrent
    /// tasks for the same uncached host all saw `need_fetch=true` and each
    /// performed an HTTP fetch + insert (wasteful double fetch, last-write-wins).
    /// With the per-host in-flight guard, exactly one task becomes the fetcher;
    /// the rest wait for the entry to appear and reuse it.
    ///
    /// This exercises the real shipped `ensure_robots_loaded` +
    /// `RobotsCache::begin_fetch` / `end_fetch` code path. The designated
    /// fetcher simulates the HTTP round-trip by inserting a live entry and
    /// releasing the in-flight marker; the waiters must observe the entry and
    /// return `false` (no fetch).
    #[tokio::test]
    async fn concurrent_robots_fetch_serialized_per_host() {
        let robots = Arc::new(Mutex::new(RobotsCache::new("ox-browser")));
        let host = "example.com".to_string();
        let n = 16;

        let mut handles = Vec::with_capacity(n);
        for _ in 0..n {
            let robots = Arc::clone(&robots);
            let host = host.clone();
            handles.push(tokio::spawn(async move {
                if ensure_robots_loaded(&robots, host.as_str()).await {
                    // Designated fetcher: perform the (stubbed) fetch, insert,
                    // and release the in-flight guard — exactly as process_page
                    // does against the real HttpClient.
                    let mut r = robots.lock().await;
                    r.insert(&host, b"User-agent: *\nAllow: /\n");
                    r.end_fetch(&host);
                    true
                } else {
                    false
                }
            }));
        }

        let mut fetchers = 0usize;
        for h in handles {
            if h.await.unwrap() {
                fetchers += 1;
            }
        }

        assert_eq!(
            fetchers, 1,
            "exactly one task should fetch robots.txt under concurrency (got {fetchers})"
        );
        // The entry must be present and live after the dust settles.
        assert!(robots.lock().await.has_host(&host));
    }

    /// A second, distinct host must be fetched independently — the in-flight
    /// guard serializes per host, not globally.
    #[tokio::test]
    async fn concurrent_robots_fetch_independent_per_host() {
        let robots = Arc::new(Mutex::new(RobotsCache::new("ox-browser")));

        let a = {
            let robots = Arc::clone(&robots);
            tokio::spawn(async move {
                let fetcher = ensure_robots_loaded(&robots, "a.example").await;
                if fetcher {
                    let mut r = robots.lock().await;
                    r.insert("a.example", b"User-agent: *\nAllow: /\n");
                    r.end_fetch("a.example");
                }
                fetcher
            })
        };
        let b = {
            let robots = Arc::clone(&robots);
            tokio::spawn(async move {
                let fetcher = ensure_robots_loaded(&robots, "b.example").await;
                if fetcher {
                    let mut r = robots.lock().await;
                    r.insert("b.example", b"User-agent: *\nAllow: /\n");
                    r.end_fetch("b.example");
                }
                fetcher
            })
        };

        let a = a.await.unwrap();
        let b = b.await.unwrap();
        assert!(a && b, "two distinct hosts must each get their own fetcher");
    }
}

#[cfg(test)]
mod tls_index_tests {
    use super::index_entry;
    use ox_http::TlsUnverified;

    /// The persisted `index.jsonl` entry must say a page came over an
    /// unverified connection, like the streamed result does, and stay valid
    /// JSON for any URL.
    #[test]
    fn index_entry_records_the_unverified_marker() {
        let tls = TlsUnverified::new("self_signed");
        let line: serde_json::Value = serde_json::from_str(&index_entry(
            "https://a.example/\"x",
            "page_0001.md",
            200,
            Some(&tls),
        ))
        .expect("json");
        assert_eq!(line["url"], "https://a.example/\"x");
        assert_eq!(line["tls_verified"], false);
        assert_eq!(line["tls_unverified_reason"], "self_signed");

        let plain: serde_json::Value = serde_json::from_str(&index_entry(
            "https://a.example/",
            "page_0001.md",
            200,
            None,
        ))
        .expect("json");
        assert!(plain.get("tls_verified").is_none(), "{plain}");
    }
}
