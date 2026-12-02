//! The MCP `fetch` and `crawl` tools opt their outgoing requests in to the
//! public-read TLS fallback (`Request::tls_fallback`) unless `tls_strict`, and
//! report an unverified page. A probe handler at the bottom of the real chain
//! records what the tools stamped.
//!
//! Falsification: drop `with_tls_fallback` from a tool, or ignore `tls_strict`,
//! and the matching row is RED.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ox_http::{CookieCache, Handler, HttpClient, HttpConfig, HttpResponse, Request};
use ox_js::gobrowser_proxy::GoBrowserProxy;

use super::chrome_interact;
use super::*;

struct Probe {
    seen: Mutex<Vec<bool>>,
    unverified: Option<&'static str>,
}

#[async_trait]
impl Handler for Probe {
    async fn handle(&self, req: Request) -> ox_http::Result<HttpResponse> {
        self.seen.lock().unwrap().push(req.tls_fallback);
        Ok(HttpResponse {
            status: 200,
            url: req.url,
            headers: Default::default(),
            body: "<html><body><p>probe</p></body></html>".into(),
            tls_unverified_reason: self.unverified.map(str::to_owned),
        })
    }
}

struct NoSolver;

#[async_trait]
impl ox_http::CookieProvider for NoSolver {
    async fn solve(
        &self,
        _url: &str,
        _ct: ox_http::ChallengeType,
        _authenticated: bool,
    ) -> Result<ox_http::SolvedChallenge, String> {
        Err("no solver in tests".into())
    }
}

fn probe(unverified: Option<&'static str>) -> Arc<Probe> {
    Arc::new(Probe {
        seen: Mutex::new(Vec::new()),
        unverified,
    })
}

fn server(p: &Arc<Probe>) -> OxMcpServer {
    let http = HttpClient::with_chain(
        Arc::clone(p) as Arc<dyn Handler>,
        HttpConfig {
            retry: None,
            cloudflare_detect: false,
            quality_check: false,
            ..HttpConfig::default()
        },
    );
    OxMcpServer::new(
        Arc::new(NoSolver),
        Arc::new(CookieCache::new(Duration::from_secs(60))),
        Arc::new(http),
        EndpointDefaults::default(),
        ox_media::MediaConfig::default(),
        Arc::new(GoBrowserProxy::new("http://127.0.0.1:1".to_owned(), "")),
    )
}

fn auth() -> ox_js::inbound_auth::InboundAuth {
    chrome_interact::inbound_auth(&Extensions::new())
}

fn json_of(res: &CallToolResult) -> serde_json::Value {
    let text = serde_json::to_string(res).expect("serialize");
    let v: serde_json::Value = serde_json::from_str(&text).expect("json");
    serde_json::from_str(v["content"][0]["text"].as_str().expect("text")).expect("tool json")
}

fn fetch_input(tls_strict: bool) -> FetchInput {
    serde_json::from_value(serde_json::json!({
        "url": "https://example.com/",
        "timeout": 5,
        "tls_strict": tls_strict,
    }))
    .expect("input")
}

#[tokio::test]
async fn fetch_opts_in_unless_strict() {
    for (tls_strict, want) in [(false, true), (true, false)] {
        let p = probe(None);
        let res = server(&p)
            .do_fetch(fetch_input(tls_strict), auth())
            .await
            .expect("fetch");
        assert_eq!(json_of(&res)["status"], 200);
        assert_eq!(
            *p.seen.lock().unwrap(),
            vec![want],
            "tls_strict={tls_strict}"
        );
    }
}

#[tokio::test]
async fn fetch_reports_an_unverified_page() {
    let p = probe(Some("self_signed"));
    let res = server(&p)
        .do_fetch(fetch_input(false), auth())
        .await
        .expect("fetch");
    let v = json_of(&res);
    assert_eq!(v["tls_verified"], false);
    assert_eq!(v["tls_unverified_reason"], "self_signed");

    let p = probe(None);
    let res = server(&p)
        .do_fetch(fetch_input(false), auth())
        .await
        .expect("fetch");
    assert!(json_of(&res).get("tls_verified").is_none());
}

#[tokio::test]
async fn crawl_opts_in_unless_strict_and_reports_unverified_pages() {
    for (tls_strict, want) in [(false, true), (true, false)] {
        let p = probe(Some("expired"));
        let input: CrawlInput = serde_json::from_value(serde_json::json!({
            "url": "https://example.com/",
            "max_pages": 1,
            "max_depth": 0,
            "discovery": "bfs",
            "tls_strict": tls_strict,
        }))
        .expect("input");
        let res = server(&p).do_crawl(input, auth()).await.expect("crawl");
        let seen = p.seen.lock().unwrap().clone();
        assert!(!seen.is_empty(), "the crawl fetched nothing");
        assert!(
            seen.iter().all(|s| *s == want),
            "tls_strict={tls_strict}: stamp must be {want}, got {seen:?}"
        );
        let page = &json_of(&res)["pages"][0];
        assert_eq!(page["tls_verified"], false, "{page}");
        assert_eq!(page["tls_unverified_reason"], "expired");
    }
}
