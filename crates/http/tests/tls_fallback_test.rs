//! Public-read TLS fallback, end to end through the real middleware chain and
//! the real wreq/BoringSSL client against a local TLS server whose certificate
//! fails verification.
//!
//! Every case drives `HttpClient` (SSRF guard, solver/cookie-cache middleware,
//! `WreqHandler`), never the handler alone, so removing the fallback call, the
//! opt-in stamp or the credential guard turns a test RED.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use ox_http::content::ReadParams;
use ox_http::tls_fallback::{
    FALLBACK_EXPIRED, FALLBACK_OTHER, FALLBACK_SELF_SIGNED, FALLBACK_UNKNOWN_ISSUER, TlsUnverified,
};
use ox_http::{
    ChallengeType, CookieCache, CookieProvider, HttpClient, HttpConfig, SolvedChallenge,
    read_pipeline,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, SanType, date_time_ymd,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serial_test::serial;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const BODY: &str = "<html><head><title>tls-fallback</title></head><body><article><p>served over an unverified connection</p></article></body></html>";
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// What certificate the test server presents.
enum Cert {
    /// Self-signed leaf for 127.0.0.1.
    SelfSigned,
    /// Leaf for 127.0.0.1 issued by a CA that is not in any trust store.
    UnknownIssuer,
    /// Self-signed leaf for 127.0.0.1 whose validity ended in 2001.
    Expired,
    /// Self-signed leaf whose only name is `other.example`.
    WrongName,
}

struct Server {
    port: u16,
    hits: Arc<AtomicUsize>,
    /// Whether any request carried an `Authorization` header.
    auth_seen: Arc<AtomicBool>,
}

/// Behaviour knobs of the test server.
struct Opts {
    redirect_to: Option<String>,
    /// Close this many connections before any handshake (an ordinary
    /// connection failure, not a certificate failure).
    drop_first: usize,
    status: u16,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            redirect_to: None,
            drop_first: 0,
            status: 200,
        }
    }
}

fn leaf_params(expired: bool) -> CertificateParams {
    let mut p = CertificateParams::new(Vec::<String>::new()).expect("params");
    p.subject_alt_names = vec![SanType::IpAddress(LOOPBACK)];
    p.distinguished_name.push(DnType::CommonName, "127.0.0.1");
    if expired {
        p.not_before = date_time_ymd(2000, 1, 1);
        p.not_after = date_time_ymd(2001, 1, 1);
    }
    p
}

fn identity(kind: &Cert) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = KeyPair::generate().expect("key");
    let cert = match kind {
        Cert::SelfSigned => leaf_params(false).self_signed(&key).expect("self-signed"),
        Cert::Expired => leaf_params(true).self_signed(&key).expect("expired"),
        Cert::WrongName => {
            let mut p = leaf_params(false);
            p.subject_alt_names = vec![SanType::DnsName("other.example".try_into().expect("dns"))];
            p.self_signed(&key).expect("wrong name")
        }
        Cert::UnknownIssuer => {
            let ca_key = KeyPair::generate().expect("ca key");
            let mut ca = CertificateParams::new(Vec::<String>::new()).expect("ca params");
            ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            ca.distinguished_name
                .push(DnType::CommonName, "untrusted test ca");
            let issuer = Issuer::new(ca, ca_key);
            leaf_params(false).signed_by(&key, &issuer).expect("signed")
        }
    };
    (
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
}

/// An HTTPS server on 127.0.0.1 answering every GET with `BODY` (or a 302 to
/// `redirect_to`). `hits` counts requests that completed a TLS handshake.
async fn spawn_server(kind: Cert, redirect_to: Option<String>) -> Server {
    spawn_with(
        kind,
        Opts {
            redirect_to,
            ..Opts::default()
        },
    )
    .await
}

async fn spawn_with(kind: Cert, opts: Opts) -> Server {
    let (cert, key) = identity(&kind);
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let auth_seen = Arc::new(AtomicBool::new(false));
    let hits_srv = Arc::clone(&hits);
    let auth_srv = Arc::clone(&auth_seen);
    let accepted = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            if accepted.fetch_add(1, Ordering::SeqCst) < opts.drop_first {
                drop(tcp);
                continue;
            }
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits_srv);
            let auth_seen = Arc::clone(&auth_srv);
            let redirect_to = opts.redirect_to.clone();
            let status = opts.status;
            tokio::spawn(async move {
                // A client that rejects the certificate aborts the handshake:
                // not a hit.
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                if String::from_utf8_lossy(&buf[..n])
                    .to_ascii_lowercase()
                    .contains("\r\nauthorization:")
                {
                    auth_seen.store(true, Ordering::SeqCst);
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = match redirect_to {
                    Some(to) => format!(
                        "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    None => format!(
                        "HTTP/1.1 {status} X\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                        BODY.len()
                    ),
                };
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    Server {
        port,
        hits,
        auth_seen,
    }
}

/// A plain-HTTP origin (no certificate to verify) answering 200 or a 302.
async fn spawn_http_origin(redirect_to: Option<String>) -> Server {
    let listener = TcpListener::bind((LOOPBACK, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            let hits = Arc::clone(&hits_srv);
            let redirect_to = redirect_to.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = tcp.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = match redirect_to {
                    Some(to) => format!(
                        "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    None => format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                        BODY.len()
                    ),
                };
                let _ = tcp.write_all(resp.as_bytes()).await;
                let _ = tcp.shutdown().await;
            });
        }
    });
    Server {
        port,
        hits,
        auth_seen: Arc::new(AtomicBool::new(false)),
    }
}

impl Server {
    fn url(&self) -> String {
        format!("https://127.0.0.1:{}/", self.port)
    }
    fn http_url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }
}

/// Admit the server's loopback `host:port` through the SSRF allowlist for the
/// duration of the test (the guard stays on for everything else).
struct Allow;
impl Allow {
    fn port(port: u16) -> Self {
        Self::ports(&[port])
    }
    fn ports(ports: &[u16]) -> Self {
        let list = ports
            .iter()
            .map(|p| format!("127.0.0.1:{p}"))
            .collect::<Vec<_>>()
            .join(",");
        // SAFETY: every test here is #[serial(ssrf_allowlist_env)].
        unsafe { std::env::set_var("OX_HTTP_PRIVATE_ALLOWLIST", list) };
        Self
    }
}
impl Drop for Allow {
    fn drop(&mut self) {
        // SAFETY: see `Allow::port`.
        unsafe { std::env::remove_var("OX_HTTP_PRIVATE_ALLOWLIST") };
    }
}

fn client() -> HttpClient {
    HttpClient::new(HttpConfig {
        timeout: Duration::from_secs(10),
        ..HttpConfig::default()
    })
    .expect("client")
}

fn count(c: &std::sync::atomic::AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn self_signed_public_read_is_served_unverified_and_counted() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let before = count(&FALLBACK_SELF_SIGNED);

    let resp = client()
        .with_tls_fallback(true)
        .get(&srv.url())
        .await
        .expect("fallback must serve the page");

    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, BODY);
    assert_eq!(resp.tls_unverified_reason.as_deref(), Some("self_signed"));
    assert!(!resp.tls_verified());
    assert_eq!(
        count(&FALLBACK_SELF_SIGNED),
        before + 1,
        "one fallback, one count"
    );
    let metrics = ox_http::render_metrics();
    assert!(
        metrics.contains("oxbrowser_tls_unverified_fallback_total{reason=\"self_signed\"}"),
        "counter not exported: {metrics}"
    );
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        1,
        "the page is fetched once"
    );
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn strict_is_the_default_without_the_opt_in() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let before = count(&FALLBACK_SELF_SIGNED);

    // No `with_tls_fallback`: a client nobody opted in must refuse the page.
    let err = client()
        .get(&srv.url())
        .await
        .expect_err("strict by default");

    assert!(err.to_string().contains("request failed"), "{err}");
    assert_eq!(
        count(&FALLBACK_SELF_SIGNED),
        before,
        "no fallback was taken"
    );
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        0,
        "no request reached the server"
    );
}

/// The reason names what is wrong with the certificate the server presented.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn the_reason_names_what_is_wrong_with_the_certificate() {
    for (cert, want) in [
        (Cert::UnknownIssuer, "unknown_issuer"),
        (Cert::Expired, "expired"),
        (Cert::WrongName, "hostname_mismatch"),
    ] {
        let srv = spawn_server(cert, None).await;
        let _allow = Allow::port(srv.port);
        let before = count(&FALLBACK_UNKNOWN_ISSUER);
        let resp = client()
            .with_tls_fallback(true)
            .get(&srv.url())
            .await
            .expect("served");
        assert_eq!(resp.tls_unverified_reason.as_deref(), Some(want));
        let bumped = count(&FALLBACK_UNKNOWN_ISSUER) - before;
        assert_eq!(bumped, u64::from(want == "unknown_issuer"), "{want}");
    }
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn read_honours_tls_strict() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let http = client();
    let params = |tls_strict| ReadParams {
        url: srv.url(),
        format: "text".into(),
        max_length: 0,
        timeout: Some(15),
        html: None,
        tls_strict,
    };

    let strict = read_pipeline::read_page(&http, &params(true), &[]).await;
    assert!(
        strict.error.is_some(),
        "tls_strict:true must refuse: {strict:?}"
    );
    assert!(strict.tls.is_none());

    let open = read_pipeline::read_page(&http, &params(false), &[]).await;
    assert!(
        open.error.is_none(),
        "default read must succeed: {:?}",
        open.error
    );
    assert!(
        open.content.contains("unverified connection"),
        "{}",
        open.content
    );
    assert_eq!(open.tls, Some(TlsUnverified::new("self_signed")));
    let json = serde_json::to_value(&open).expect("json");
    assert_eq!(json["tls_verified"], false);
    assert_eq!(json["tls_unverified_reason"], "self_signed");
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn credentialed_requests_fail_closed() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let before_all = count(&FALLBACK_SELF_SIGNED) + count(&FALLBACK_OTHER);
    let http = client().with_tls_fallback(true);

    for (name, value) in [
        ("Cookie", "session=abc"),
        ("Authorization", "Bearer token"),
        ("Proxy-Authorization", "Basic abc"),
    ] {
        let res = http.get_with_headers(&srv.url(), &[(name, value)]).await;
        assert!(res.is_err(), "{name} must keep the request strict: {res:?}");
    }
    let post = http.post(&srv.url(), "{}", "application/json").await;
    assert!(post.is_err(), "a POST must stay strict");

    assert_eq!(
        count(&FALLBACK_SELF_SIGNED) + count(&FALLBACK_OTHER),
        before_all,
        "no credentialed request may take the fallback"
    );
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        0,
        "nothing was sent to the server"
    );
}

struct NeverSolves;

#[async_trait]
impl CookieProvider for NeverSolves {
    async fn solve(
        &self,
        _url: &str,
        _challenge_type: ChallengeType,
        _authenticated: bool,
    ) -> Result<SolvedChallenge, String> {
        Err("not used".into())
    }
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn cookie_cache_path_fails_closed() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let cache = Arc::new(CookieCache::new(Duration::from_secs(60)));
    cache.put(
        "127.0.0.1",
        SolvedChallenge {
            cookies: [("cf_clearance".to_owned(), "clearance".to_owned())].into(),
            user_agent: "ua".into(),
            body: None,
        },
    );
    let http = HttpClient::new(HttpConfig {
        timeout: Duration::from_secs(10),
        cookie_provider: Some(Arc::new(NeverSolves)),
        cookie_cache: Some(cache),
        ..HttpConfig::default()
    })
    .expect("client")
    .with_tls_fallback(true);

    let res = http.get(&srv.url()).await;

    assert!(
        res.is_err(),
        "a request carrying cached cookies must stay strict: {res:?}"
    );
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        0,
        "the cookies were never sent"
    );
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn ssrf_guard_still_blocks_before_the_fallback() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    // Deliberately NOT allowlisted: the loopback target must be refused by the
    // SSRF guard, not reached over an unverified connection.
    let res = client().with_tls_fallback(true).get(&srv.url()).await;

    assert!(res.is_err(), "loopback must stay blocked: {res:?}");
    assert_eq!(srv.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn redirect_from_the_fallback_client_is_still_ssrf_checked() {
    // The unverified server redirects to a loopback port that is NOT
    // allowlisted; the fallback client must refuse the hop.
    let target = spawn_server(Cert::SelfSigned, None).await;
    let redirector = spawn_server(
        Cert::SelfSigned,
        Some(format!("https://127.0.0.1:{}/internal", target.port)),
    )
    .await;
    let _allow = Allow::port(redirector.port);

    let res = client()
        .with_tls_fallback(true)
        .get(&redirector.url())
        .await;

    assert!(
        res.is_err(),
        "redirect into a blocked target must fail: {res:?}"
    );
    // The fallback client DID reach the redirector (its 302 is what it then
    // refused to follow); without the fallback nothing connects at all.
    assert_eq!(
        redirector.hits.load(Ordering::SeqCst),
        1,
        "the fallback client never connected"
    );
    tokio::time::sleep(Duration::from_millis(200)).await; // let a stray connection land
    assert_eq!(
        target.hits.load(Ordering::SeqCst),
        0,
        "blocked target was contacted"
    );
}

// ── review round: userinfo, per-hop fallback, typed classifier, budget ───────

/// URL userinfo becomes a Basic `Authorization` header inside wreq, so a
/// userinfo URL is credentialed even with an empty header list: it must stay
/// strict. RED without the userinfo guard: the unverified attempt sends the
/// header to the self-signed server.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn url_userinfo_never_reaches_an_unverified_server() {
    let srv = spawn_server(Cert::SelfSigned, None).await;
    let _allow = Allow::port(srv.port);
    let before = count(&FALLBACK_SELF_SIGNED);

    let res = client()
        .with_tls_fallback(true)
        .get(&format!("https://user:pass@127.0.0.1:{}/", srv.port))
        .await;

    assert!(res.is_err(), "a userinfo URL must stay strict: {res:?}");
    assert!(
        !srv.auth_seen.load(Ordering::SeqCst),
        "Authorization reached the server"
    );
    assert_eq!(srv.hits.load(Ordering::SeqCst), 0);
    assert_eq!(count(&FALLBACK_SELF_SIGNED), before);
}

/// A redirect target with userinfo is refused on the fallback path too.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn redirect_target_userinfo_is_refused_on_the_fallback() {
    let target = spawn_server(Cert::SelfSigned, None).await;
    let redirector = spawn_server(
        Cert::SelfSigned,
        Some(format!("https://user:pass@127.0.0.1:{}/", target.port)),
    )
    .await;
    let _allow = Allow::ports(&[redirector.port, target.port]);

    let res = client()
        .with_tls_fallback(true)
        .get(&redirector.url())
        .await;

    assert!(res.is_err(), "userinfo redirect must be refused: {res:?}");
    assert_eq!(
        target.hits.load(Ordering::SeqCst),
        0,
        "target was contacted"
    );
    assert!(!target.auth_seen.load(Ordering::SeqCst));
}

/// Each hop is retried on its own: bad hop -> bad hop is two fallbacks, and
/// the reason is the first failing hop's.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn every_failing_hop_is_retried_on_its_own() {
    let target = spawn_server(Cert::Expired, None).await;
    let redirector = spawn_server(
        Cert::SelfSigned,
        Some(format!("https://127.0.0.1:{}/", target.port)),
    )
    .await;
    let _allow = Allow::ports(&[redirector.port, target.port]);
    let (b_self, b_exp) = (count(&FALLBACK_SELF_SIGNED), count(&FALLBACK_EXPIRED));

    let resp = client()
        .with_tls_fallback(true)
        .get(&redirector.url())
        .await
        .expect("served");

    assert_eq!(resp.body, BODY);
    assert_eq!(resp.tls_unverified_reason.as_deref(), Some("self_signed"));
    assert_eq!(count(&FALLBACK_SELF_SIGNED), b_self + 1);
    assert_eq!(
        count(&FALLBACK_EXPIRED),
        b_exp + 1,
        "second hop is its own fallback"
    );
}

/// Bad hop then a plain origin: the marker stays (the redirect itself came
/// over an unverified connection) and names the hop that failed, not the final
/// peer (which has no certificate).
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn reason_names_the_hop_that_failed_not_the_final_peer() {
    let origin = spawn_http_origin(None).await;
    let redirector = spawn_server(Cert::SelfSigned, Some(origin.http_url())).await;
    let _allow = Allow::ports(&[redirector.port, origin.port]);

    let resp = client()
        .with_tls_fallback(true)
        .get(&redirector.url())
        .await
        .expect("served");

    assert_eq!(resp.body, BODY);
    assert_eq!(resp.tls_unverified_reason.as_deref(), Some("self_signed"));
}

/// A verified (plain) origin redirecting to a bad-cert host: only the second
/// hop needs, and gets, the fallback.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn verified_origin_then_bad_host_falls_back_for_the_second_hop_only() {
    let bad = spawn_server(Cert::SelfSigned, None).await;
    let origin = spawn_http_origin(Some(bad.url())).await;
    let _allow = Allow::ports(&[origin.port, bad.port]);
    let before = count(&FALLBACK_SELF_SIGNED);

    let resp = client()
        .with_tls_fallback(true)
        .get(&origin.http_url())
        .await
        .expect("served");

    assert_eq!(resp.body, BODY);
    assert_eq!(resp.tls_unverified_reason.as_deref(), Some("self_signed"));
    assert_eq!(
        count(&FALLBACK_SELF_SIGNED),
        before + 1,
        "one unverified hop"
    );
}

/// The classifier is typed: marker words inside the caller's URL plus an
/// ordinary connection failure must NOT fall back. RED with a text match
/// on the formatted error: the second connection would be served unverified.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn marker_text_in_the_url_does_not_trigger_the_fallback() {
    let srv = spawn_with(
        Cert::SelfSigned,
        Opts {
            drop_first: 1,
            ..Opts::default()
        },
    )
    .await;
    let _allow = Allow::port(srv.port);
    let before = count(&FALLBACK_SELF_SIGNED);

    let res = client()
        .with_tls_fallback(true)
        .get(&format!(
            "https://127.0.0.1:{}/CERTIFICATE_VERIFY_FAILED",
            srv.port
        ))
        .await;

    assert!(
        res.is_err(),
        "a plain connection failure must not fall back: {res:?}"
    );
    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        0,
        "no unverified request was made"
    );
    assert_eq!(count(&FALLBACK_SELF_SIGNED), before);
}

/// One fallback per logical request however often the retry middleware
/// re-sends it. RED without the shared budget: every retry takes its own.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn the_retry_middleware_cannot_multiply_the_fallback() {
    use ox_http::RetryConfig;
    let srv = spawn_with(
        Cert::SelfSigned,
        Opts {
            status: 500,
            ..Opts::default()
        },
    )
    .await;
    let _allow = Allow::port(srv.port);
    let http = HttpClient::new(HttpConfig {
        timeout: Duration::from_secs(10),
        retry: Some(RetryConfig {
            max_retries: 3,
            initial_wait: Duration::from_millis(1),
            max_wait: Duration::from_millis(5),
            multiplier: 1.0,
            jitter_pct: 0.0,
        }),
        ..HttpConfig::default()
    })
    .expect("client")
    .with_tls_fallback(true);

    let _ = http.get(&srv.url()).await;

    assert_eq!(
        srv.hits.load(Ordering::SeqCst),
        1,
        "exactly one unverified request"
    );
}

/// The unverified marker survives a reroute across the onion boundary.
#[tokio::test]
#[serial(ssrf_allowlist_env)]
async fn the_marker_survives_an_onion_reroute() {
    // A plain HTTP stand-in for the Tor HTTP proxy: answers any request 200.
    let tor = spawn_http_origin(None).await;
    let redirector = spawn_server(Cert::SelfSigned, Some("http://hidden.onion/".into())).await;
    let _allow = Allow::ports(&[redirector.port]);
    let http = HttpClient::new(HttpConfig {
        timeout: Duration::from_secs(10),
        tor_proxy: Some(format!("http://127.0.0.1:{}", tor.port)),
        ..HttpConfig::default()
    })
    .expect("client")
    .with_tls_fallback(true);

    let resp = http
        .get(&redirector.url())
        .await
        .expect("served via tor stub");

    assert_eq!(
        tor.hits.load(Ordering::SeqCst),
        1,
        "the onion hop reached the stub"
    );
    assert_eq!(resp.tls_unverified_reason.as_deref(), Some("self_signed"));
}
