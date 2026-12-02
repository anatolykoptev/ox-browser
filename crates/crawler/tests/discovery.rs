//! Discovery behaviour of `Crawler` against a local mock site (no external
//! network): sitemap entries obey the crawl scope, and a slow sitemap cannot
//! stall a hybrid crawl.
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ox_crawler::{CrawlConfig, CrawlResult, CrawlScope, Crawler, DiscoveryResult};
use ox_http::{HttpClient, HttpConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// How long a "hanging" sitemap endpoint holds the connection.
const HANG: Duration = Duration::from_secs(30);
/// Upper bound for one whole crawl, so a hang fails loudly instead of stalling CI.
const CRAWL_TIMEOUT: Duration = Duration::from_secs(10);

struct Site {
    addr: SocketAddr,
    /// Every request path the server has seen.
    hits: Mutex<Vec<String>>,
}

fn page(n: usize) -> String {
    let links: String = (1..=3)
        .map(|i| format!("<a href=\"/s/{i}\">p{i}</a>"))
        .collect();
    let links = if n == 0 { links } else { String::new() };
    format!("<html><head><title>s {n}</title></head><body><p>unique {n}</p>{links}</body></html>")
}

/// Sitemap with one in-scope page and one page on another host name
/// (`localhost` is a different host from `127.0.0.1`).
fn offhost_sitemap(port: u16) -> String {
    format!(
        "<?xml version=\"1.0\"?><urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\
         <url><loc>http://127.0.0.1:{port}/s/1</loc></url>\
         <url><loc>http://localhost:{port}/offhost/1</loc></url></urlset>"
    )
}

async fn serve(mut sock: TcpStream, site: Arc<Site>) {
    let mut buf = vec![0u8; 4096];
    let n = sock.read(&mut buf).await.unwrap_or(0);
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    if let Ok(mut hits) = site.hits.lock() {
        hits.push(path.clone());
    }
    let (status, ctype, body) = if path == "/sm/offhost.xml" {
        (
            "200 OK",
            "application/xml",
            offhost_sitemap(site.addr.port()),
        )
    } else if path.starts_with("/sm/hang") {
        tokio::time::sleep(HANG).await;
        ("200 OK", "application/xml", String::new())
    } else if let Some(n) = path
        .strip_prefix("/s/")
        .and_then(|n| n.parse::<usize>().ok())
    {
        ("200 OK", "text/html", page(n))
    } else if path.starts_with("/offhost/") {
        ("200 OK", "text/html", page(99))
    } else {
        ("404 Not Found", "text/plain", String::new())
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = sock.write_all(resp.as_bytes()).await;
    let _ = sock.shutdown().await;
}

/// Start the mock site once for the test binary, on its own thread and
/// runtime, and let the SSRF guard reach its loopback port under both host names.
fn site() -> &'static Arc<Site> {
    static SITE: OnceLock<Arc<Site>> = OnceLock::new();
    SITE.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        let hits_site: Arc<OnceLock<Arc<Site>>> = Arc::new(OnceLock::new());
        let for_thread = Arc::clone(&hits_site);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Runtime::new().expect("mock site runtime");
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
                let addr = listener.local_addr().expect("addr");
                let site = Arc::new(Site {
                    addr,
                    hits: Mutex::new(Vec::new()),
                });
                let _ = for_thread.set(Arc::clone(&site));
                tx.send(()).expect("ready");
                loop {
                    if let Ok((sock, _)) = listener.accept().await {
                        tokio::spawn(serve(sock, Arc::clone(&site)));
                    }
                }
            });
        });
        rx.recv().expect("mock site ready");
        let site = Arc::clone(hits_site.get().expect("site set before ready"));
        let port = site.addr.port();
        // SAFETY: every test goes through this OnceLock before it touches the
        // network, so the variable is written once, before any reader.
        unsafe {
            std::env::set_var(
                "OX_HTTP_PRIVATE_ALLOWLIST",
                format!("127.0.0.1:{port},localhost:{port}"),
            );
        }
        site
    })
}

fn config(discovery: &str, sitemap: &str) -> CrawlConfig {
    CrawlConfig {
        max_pages: 20,
        concurrency: 2,
        delay_ms: 0,
        respect_robots: false,
        scope: CrawlScope::SameHost,
        discovery: discovery.into(),
        sitemap_url: Some(format!("http://{}{sitemap}", site().addr)),
        discovery_timeout: Duration::from_millis(300),
        ..CrawlConfig::default()
    }
}

/// Crawl `/s/0` and return the discovery result and every result received.
async fn crawl(config: CrawlConfig) -> (DiscoveryResult, Vec<CrawlResult>) {
    let http = Arc::new(HttpClient::new(HttpConfig::default()).expect("http client"));
    let seed = format!("http://{}/s/0", site().addr);
    tokio::time::timeout(CRAWL_TIMEOUT, async {
        let (mut rx, discovery, _) = Crawler::new(http, config).crawl(&seed).await;
        let mut results = Vec::new();
        while let Some(r) = rx.recv().await {
            results.push(r);
        }
        (discovery, results)
    })
    .await
    .expect("crawl did not finish in time")
}

fn hit(path: &str) -> bool {
    site()
        .hits
        .lock()
        .map(|h| h.iter().any(|p| p == path))
        .unwrap_or(false)
}

#[tokio::test]
async fn sitemap_entries_obey_the_crawl_scope() {
    let (_, results) = crawl(config("hybrid", "/sm/offhost.xml")).await;
    let urls: Vec<&str> = results.iter().map(|r| r.url.as_str()).collect();
    assert!(
        urls.iter().any(|u| u.ends_with("/s/1")),
        "the in-scope sitemap entry is crawled, got {urls:?}"
    );
    assert!(
        !urls.iter().any(|u| u.contains("localhost")),
        "an off-host sitemap entry must not be crawled under same_host, got {urls:?}"
    );
    assert!(
        !hit("/offhost/1"),
        "the off-host page must never be fetched"
    );
}

#[tokio::test]
async fn slow_sitemap_does_not_stall_a_hybrid_crawl() {
    let (discovery, results) = crawl(config("hybrid", "/sm/hang-a.xml")).await;
    assert_eq!(
        discovery.skipped.as_deref(),
        Some("timeout"),
        "a timed-out discovery is reported as skipped"
    );
    let ok = results.iter().filter(|r| r.error.is_none()).count();
    assert_eq!(
        ok, 4,
        "BFS from the seed still crawls the site (seed + 3 links)"
    );
}

#[tokio::test]
async fn explicit_bfs_never_touches_the_sitemap() {
    let (discovery, results) = crawl(config("bfs", "/sm/hang-b.xml")).await;
    assert!(discovery.skipped.is_none());
    assert_eq!(results.iter().filter(|r| r.error.is_none()).count(), 4);
    assert!(
        !hit("/sm/hang-b.xml"),
        "bfs mode must not fetch the sitemap"
    );
}
