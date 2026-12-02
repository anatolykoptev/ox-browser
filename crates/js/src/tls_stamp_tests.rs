//! The REST `/fetch` and `/crawl` handlers opt their outgoing requests in to
//! the public-read TLS fallback (`Request::tls_fallback`) and honour
//! `tls_strict` and the caller-header rule. A probe handler at the bottom of
//! the real chain records what the handlers stamped.
//!
//! Falsification: drop `with_tls_fallback` from a handler (strict forever),
//! ignore `tls_strict`, or skip the header rule and the matching row is RED.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::Json;
use axum::extract::State;
use ox_http::{CookieCache, Handler, HttpClient, HttpConfig, HttpResponse, Request};

use crate::fetch::{FetchRequest, fetch};
use crate::gobrowser_proxy::GoBrowserProxy;
use crate::inbound_auth::InboundAuth;
use crate::{AppState, EndpointDefaults};

/// Records the `tls_fallback` stamp of every request that reaches it and
/// answers with a page that was (or was not) served unverified.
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

fn state(probe: &Arc<Probe>) -> AppState {
    let client = HttpClient::with_chain(
        Arc::clone(probe) as Arc<dyn Handler>,
        HttpConfig {
            retry: None,
            cloudflare_detect: false,
            quality_check: false,
            ..HttpConfig::default()
        },
    );
    AppState::new(
        Arc::new(crate::tests::MockProvider),
        Arc::new(CookieCache::new(Duration::from_secs(60))),
        Arc::new(client),
        EndpointDefaults::default(),
        ox_media::MediaConfig::default(),
        Arc::new(GoBrowserProxy::new("http://127.0.0.1:1".to_string(), "")),
    )
}

fn probe(unverified: Option<&'static str>) -> Arc<Probe> {
    Arc::new(Probe {
        seen: Mutex::new(Vec::new()),
        unverified,
    })
}

fn fetch_req(tls_strict: bool, headers: &[(&str, &str)]) -> FetchRequest {
    FetchRequest {
        url: "https://example.com/".into(),
        method: None,
        body: None,
        content_type: None,
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<HashMap<_, _>>(),
        timeout: Some(5),
        tls_strict,
    }
}

#[tokio::test]
async fn fetch_opts_in_unless_strict_or_caller_headers_could_be_credentials() {
    for (tls_strict, headers, want) in [
        (false, vec![], true),
        (false, vec![("Accept", "text/html")], true),
        (true, vec![], false),
        (false, vec![("x-api-key", "k")], false),
        (false, vec![("Authorization", "Bearer t")], false),
        (false, vec![("Cookie", "a=b")], false),
    ] {
        let p = probe(None);
        let (_, _, Json(body)) = fetch(
            State(state(&p)),
            InboundAuth::from_marker(None),
            Json(fetch_req(tls_strict, &headers)),
        )
        .await;
        assert_eq!(body.status, 200);
        assert_eq!(
            *p.seen.lock().unwrap(),
            vec![want],
            "tls_strict={tls_strict} headers={headers:?}"
        );
    }
}

#[tokio::test]
async fn fetch_reports_an_unverified_page_and_stays_silent_otherwise() {
    let p = probe(Some("expired"));
    let (_, _, Json(body)) = fetch(
        State(state(&p)),
        InboundAuth::from_marker(None),
        Json(fetch_req(false, &[])),
    )
    .await;
    let json = serde_json::to_value(&body).unwrap();
    assert_eq!(json["tls_verified"], false);
    assert_eq!(json["tls_unverified_reason"], "expired");

    let p = probe(None);
    let (_, _, Json(body)) = fetch(
        State(state(&p)),
        InboundAuth::from_marker(None),
        Json(fetch_req(false, &[])),
    )
    .await;
    let json = serde_json::to_value(&body).unwrap();
    assert!(
        json.get("tls_verified").is_none(),
        "verified stays byte-identical: {json}"
    );
    assert!(json.get("tls_unverified_reason").is_none());
}

#[tokio::test]
async fn crawl_opts_in_unless_strict() {
    use crate::crawl::{CrawlRequest, crawl};
    for (tls_strict, want) in [(false, true), (true, false)] {
        let p = probe(None);
        let req: CrawlRequest = serde_json::from_value(serde_json::json!({
            "url": "https://example.com/",
            "max_pages": 1,
            "max_depth": 0,
            "discovery": "bfs",
            "tls_strict": tls_strict,
        }))
        .unwrap();
        // Keep the SSE response (it owns the result channel) alive until the
        // assertions: dropping it would stop the crawl before its first fetch.
        let _response = crawl(State(state(&p)), InboundAuth::from_marker(None), Json(req)).await;
        // The crawl workers run after the handler returns: wait for the first
        // request on the observable condition, not a guessed sleep.
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen = p.seen.lock().unwrap().clone();
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!seen.is_empty(), "the crawl fetched nothing within 5 s");
        assert!(
            seen.iter().all(|s| *s == want),
            "tls_strict={tls_strict}: every crawl request must carry stamp {want}, got {seen:?}"
        );
    }
}
