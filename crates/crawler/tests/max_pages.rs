//! `max_pages` is a hard cap on successful pages, even with concurrent fetches.
//!
//! Drives the real `Crawler` + `HttpClient` against a local mock site (no
//! external network). Every response is delayed so that `concurrency` fetches
//! are genuinely in flight at once, which is the condition under which the
//! crawl loop used to overshoot the budget.
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ox_crawler::{CrawlConfig, CrawlResult, CrawlScope, Crawler};
use ox_http::{HttpClient, HttpConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Pages linked from each site's seed page (`/<site>/0`).
const LINKED_PAGES: usize = 39;
/// Server-side delay per response; keeps several fetches in flight at once.
const RESPONSE_DELAY: Duration = Duration::from_millis(80);
/// Upper bound for one whole crawl, so a hang fails loudly instead of stalling CI.
const CRAWL_TIMEOUT: Duration = Duration::from_secs(60);

/// Body shared by every odd `/dup/N` page: the second and later ones are
/// reported as "duplicate content" by the crawler.
const DUP_BODY: &str = "<html><head><title>same</title></head><body><p>same</p></body></html>";

/// Seed page body: unique text plus links to `/<site>/1..=LINKED_PAGES`.
fn seed_body(site: &str) -> String {
    let links: String = (1..=LINKED_PAGES)
        .map(|n| format!("<a href=\"/{site}/{n}\">p{n}</a>"))
        .collect();
    format!(
        "<html><head><title>{site} 0</title></head><body><p>unique {site} 0</p>{links}</body></html>"
    )
}

/// Body for `/<site>/<n>`. `/ok/*`: every page unique. `/dup/*`: odd pages share one body.
fn page_body(site: &str, n: usize) -> String {
    if n == 0 {
        return seed_body(site);
    }
    if site == "dup" && n % 2 == 1 {
        return DUP_BODY.to_string();
    }
    format!(
        "<html><head><title>{site} {n}</title></head><body><p>unique {site} {n}</p></body></html>"
    )
}

async fn serve(mut sock: TcpStream) {
    let mut buf = vec![0u8; 4096];
    let n = sock.read(&mut buf).await.unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    tokio::time::sleep(RESPONSE_DELAY).await;
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let (status, body) = match parts.as_slice() {
        [site @ ("ok" | "dup"), n] => match n.parse::<usize>() {
            Ok(n) if n <= LINKED_PAGES => ("200 OK", page_body(site, n)),
            _ => ("404 Not Found", String::new()),
        },
        _ => ("404 Not Found", String::new()),
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
}

/// Start the mock site once for the whole test binary, on its own thread and
/// runtime (each `#[tokio::test]` runtime dies with its test), and allow its
/// loopback port through the SSRF guard.
fn site_addr() -> SocketAddr {
    static ADDR: OnceLock<SocketAddr> = OnceLock::new();
    *ADDR.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("mock site runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                tx.send(listener.local_addr().expect("addr"))
                    .expect("send addr");
                loop {
                    if let Ok((sock, _)) = listener.accept().await {
                        tokio::spawn(serve(sock));
                    }
                }
            });
        });
        let addr = rx.recv().expect("mock site address");
        // SAFETY: every test goes through this OnceLock before it touches the
        // network, so the variable is written exactly once, before any reader.
        unsafe {
            std::env::set_var(
                "OX_HTTP_PRIVATE_ALLOWLIST",
                format!("127.0.0.1:{}", addr.port()),
            );
        }
        addr
    })
}

/// Crawl `/<site>/0` and return every result the client would receive.
async fn crawl(site: &str, max_pages: usize, concurrency: usize) -> Vec<CrawlResult> {
    let addr = site_addr();
    let http = Arc::new(HttpClient::new(HttpConfig::default()).expect("http client"));
    let config = CrawlConfig {
        max_pages,
        concurrency,
        delay_ms: 0,
        respect_robots: false,
        discovery: "bfs".into(),
        scope: CrawlScope::SameHost,
        ..CrawlConfig::default()
    };
    let (mut rx, _, _) = Crawler::new(http, config)
        .crawl(&format!("http://{addr}/{site}/0"))
        .await;
    let mut results = Vec::new();
    tokio::time::timeout(CRAWL_TIMEOUT, async {
        while let Some(r) = rx.recv().await {
            results.push(r);
        }
    })
    .await
    .expect("crawl did not finish in time");
    results
}

fn successes(results: &[CrawlResult]) -> usize {
    results.iter().filter(|r| r.error.is_none()).count()
}

#[tokio::test]
async fn never_returns_more_than_max_pages_with_concurrent_fetches() {
    let results = crawl("ok", 3, 5).await;
    assert_eq!(
        successes(&results),
        3,
        "max_pages=3 with 40 good pages must yield exactly 3 successful pages, got urls: {:?}",
        results.iter().map(|r| &r.url).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn failed_and_duplicate_pages_free_their_slot() {
    // /dup/N: odd pages share one body, so only the first of them succeeds;
    // 21 good pages exist (seed, first odd, 19 even) and 19 duplicates fail.
    let results = crawl("dup", 5, 5).await;
    assert_eq!(
        successes(&results),
        5,
        "duplicates must not eat the budget; got: {:?}",
        results
            .iter()
            .map(|r| (&r.url, &r.error))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn crawl_ends_when_good_pages_run_out_before_max_pages() {
    let results = crawl("dup", 100, 5).await;
    assert_eq!(successes(&results), 21, "all good pages must be crawled");
    assert_eq!(
        results.iter().filter(|r| r.error.is_some()).count(),
        19,
        "every duplicate is reported as an error result"
    );
}
