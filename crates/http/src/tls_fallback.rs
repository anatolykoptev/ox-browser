//! Public-read TLS fallback: a page read that sends none of our credentials
//! is not refused over its certificate.
//!
//! A certificate problem on a public site (unknown or removed root, expired,
//! hostname mismatch, self-signed) is the site's problem, not ours, and a read
//! of public data is a capability, not something to guard. When the verified
//! attempt fails with a certificate-verification error, a request that opted
//! in ([`crate::Request::tls_fallback`]) is retried ONCE on a client with
//! verification off, and the response is marked
//! [`crate::HttpResponse::tls_unverified_reason`].
//!
//! **Strict is the default.** [`crate::Request::tls_fallback`] is `false`
//! unless a public-read entry point set it, and [`eligible`] additionally
//! refuses any request that carries what an unverified connection could leak
//! or tamper with: a cookie or authorization header, a body, a non-read
//! method, or a proxy (an authenticated proxy would see its credential over a
//! hop nobody verified). A new outbound path therefore never inherits the
//! fallback by accident.
//!
//! Metric: `oxbrowser_tls_unverified_fallback_total{reason}`.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::middleware::Request;

/// The marker a response carries when it was served over an unverified
/// connection. Flatten it into an output struct
/// (`#[serde(flatten, skip_serializing_if = "Option::is_none")]`) and the JSON
/// gains `tls_verified: false` plus the reason; a verified response stays
/// byte-identical to before.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TlsUnverified {
    /// Always `false` — the field exists so consumers read `tls_verified`.
    pub tls_verified: bool,
    /// [`CertFailure::as_str`] of the verification failure that was bypassed.
    pub tls_unverified_reason: String,
}

impl TlsUnverified {
    pub fn new(reason: &str) -> Self {
        Self {
            tls_verified: false,
            tls_unverified_reason: reason.to_owned(),
        }
    }
}

/// Headers whose presence marks a request as credentialed.
const CREDENTIAL_HEADERS: &[&str] = &["cookie", "authorization", "proxy-authorization"];

/// Why verification failed. Bounded label set for the metric.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CertFailure {
    SelfSigned,
    UnknownIssuer,
    Expired,
    NotYetValid,
    HostnameMismatch,
    /// A certificate-verification failure none of the above names.
    Other,
}

impl CertFailure {
    /// Stable metric label / response `tls_unverified_reason` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfSigned => "self_signed",
            Self::UnknownIssuer => "unknown_issuer",
            Self::Expired => "expired",
            Self::NotYetValid => "not_yet_valid",
            Self::HostnameMismatch => "hostname_mismatch",
            Self::Other => "other",
        }
    }
}

pub static FALLBACK_SELF_SIGNED: AtomicU64 = AtomicU64::new(0);
pub static FALLBACK_UNKNOWN_ISSUER: AtomicU64 = AtomicU64::new(0);
pub static FALLBACK_EXPIRED: AtomicU64 = AtomicU64::new(0);
pub static FALLBACK_NOT_YET_VALID: AtomicU64 = AtomicU64::new(0);
pub static FALLBACK_HOSTNAME_MISMATCH: AtomicU64 = AtomicU64::new(0);
pub static FALLBACK_OTHER: AtomicU64 = AtomicU64::new(0);

/// `(reason, counter)` rows rendered as
/// `oxbrowser_tls_unverified_fallback_total{reason}`.
pub static FALLBACK_ROWS: &[(&str, &AtomicU64)] = &[
    ("self_signed", &FALLBACK_SELF_SIGNED),
    ("unknown_issuer", &FALLBACK_UNKNOWN_ISSUER),
    ("expired", &FALLBACK_EXPIRED),
    ("not_yet_valid", &FALLBACK_NOT_YET_VALID),
    ("hostname_mismatch", &FALLBACK_HOSTNAME_MISMATCH),
    ("other", &FALLBACK_OTHER),
];

/// Count one unverified fallback and log it (one WARN: host and reason).
pub fn record_fallback(url: &str, reason: CertFailure) {
    let label = reason.as_str();
    if let Some((_, c)) = FALLBACK_ROWS.iter().find(|(k, _)| *k == label) {
        c.fetch_add(1, Ordering::Relaxed);
    }
    tracing::warn!(
        host = crate::url_util::extract_host(url).unwrap_or_default(),
        reason = label,
        "tls verification failed on a public read — served over one unverified retry"
    );
}

/// BoringSSL `ERR_LIB_SSL`.
const ERR_LIB_SSL: i32 = 16;
/// BoringSSL `SSL_R_CERTIFICATE_VERIFY_FAILED`.
const SSL_R_CERTIFICATE_VERIFY_FAILED: i32 = 125;

/// Did this attempt fail BoringSSL's certificate verification? `false` for any
/// other error (a handshake that fails for another reason, a timeout, a refused
/// connection) — those never trigger the fallback.
///
/// Typed: the source chain is searched for a `btls::ssl::Error` whose error
/// stack holds `SSL_R_CERTIFICATE_VERIFY_FAILED`. Nothing is matched against
/// formatted text, because wreq's `Display`/`Debug` embed the caller's URL and
/// a URL containing the marker words must not qualify. The specific X.509
/// verdict is not part of the error, so the reason shown to the caller comes
/// from [`classify_peer`].
pub fn is_cert_verify_failure(err: &wreq::Error) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if is_verify_failure(e) {
            return true;
        }
        cur = e.source();
    }
    false
}

fn is_verify_failure(e: &(dyn std::error::Error + 'static)) -> bool {
    if let Some(ssl) = e.downcast_ref::<btls::ssl::Error>() {
        return ssl.ssl_error().is_some_and(|stack| {
            stack.errors().iter().any(|x| {
                x.library_code() == ERR_LIB_SSL
                    && x.reason_code() == SSL_R_CERTIFICATE_VERIFY_FAILED
            })
        });
    }
    // `io::Error::source` skips a custom inner error; look at it directly.
    e.downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
        .is_some_and(|inner| is_verify_failure(inner))
}

/// `true` when the URL carries userinfo (`user:pass@`). wreq turns it into a
/// Basic `Authorization` header, so such a request is credentialed even with
/// an empty header list and must never ride the fallback.
pub fn url_has_userinfo(url: &str) -> bool {
    url::Url::parse(url).is_ok_and(|u| !u.username().is_empty() || u.password().is_some())
}

/// Name why the certificate the server presented would not have verified, from
/// the leaf (DER) the unverified connection received. `request_host` is the
/// host of the URL asked for and `final_host` the host the response came from:
/// a redirect to another host means the certificate is not the one that
/// failed, so the answer is [`CertFailure::Other`].
///
/// Order: expired, not yet valid, hostname mismatch, self-signed, else an
/// issuer we do not trust (an unknown or removed root, or a missing
/// intermediate). Uses `rustls-webpki` for the parsing and the name match.
pub fn classify_peer(
    leaf_der: Option<&[u8]>,
    request_host: &str,
    final_host: &str,
    now: std::time::SystemTime,
) -> CertFailure {
    use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
    use webpki::{EndEntityCert, Error, KeyUsage};

    let Some(der) = leaf_der else {
        return CertFailure::Other;
    };
    if !request_host.eq_ignore_ascii_case(final_host) {
        return CertFailure::Other;
    }
    let der = CertificateDer::from(der);
    let Ok(cert) = EndEntityCert::try_from(&der) else {
        return CertFailure::Other;
    };
    let Ok(since_epoch) = now.duration_since(std::time::UNIX_EPOCH) else {
        return CertFailure::Other;
    };
    // No trust anchors and no intermediates: path building checks the leaf's
    // own validity window first, then reports `UnknownIssuer`.
    match cert.verify_for_usage(
        &[],
        &[],
        &[],
        UnixTime::since_unix_epoch(since_epoch),
        KeyUsage::server_auth(),
        None,
        None,
    ) {
        Err(Error::CertExpired { .. }) => return CertFailure::Expired,
        Err(Error::CertNotValidYet { .. }) => return CertFailure::NotYetValid,
        _ => {}
    }
    let name_ok = ServerName::try_from(final_host)
        .ok()
        .is_some_and(|name| cert.verify_is_valid_for_subject_name(&name).is_ok());
    if !name_ok {
        return CertFailure::HostnameMismatch;
    }
    if cert.issuer() == cert.subject() {
        return CertFailure::SelfSigned;
    }
    CertFailure::UnknownIssuer
}

/// Caller-supplied header names that cannot carry a credential. A `/fetch`
/// caller may send arbitrary headers (`x-api-key`, `x-auth-token`, …); sending
/// one over an unverified connection would hand it to whoever sits in the
/// middle, so the call opts in to the fallback only when every caller header
/// is in this public set.
const PUBLIC_CALLER_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "accept-encoding",
    "user-agent",
    "referer",
    "cache-control",
    "pragma",
    "range",
    "if-modified-since",
    "if-none-match",
    "dnt",
];

/// `true` when every caller-supplied header name is in the public set.
pub fn caller_headers_are_public<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    names.into_iter().all(|n| {
        PUBLIC_CALLER_HEADERS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(n))
    })
}

/// May this request be retried without verification? Only an opted-in,
/// credential-free, body-free, proxy-free read.
pub fn eligible(req: &Request) -> bool {
    req.tls_fallback
        && req.proxy.is_none()
        && req.body.is_none()
        && matches!(req.method.to_ascii_uppercase().as_str(), "GET" | "HEAD")
        && !CREDENTIAL_HEADERS.iter().any(|h| req.has_header(h))
        && !url_has_userinfo(&req.url)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(url: &str) -> Request {
        Request {
            method: "GET".into(),
            url: url.into(),
            tls_fallback: true,
            ..Request::default()
        }
    }

    #[test]
    fn caller_headers_public_set_is_closed() {
        assert!(caller_headers_are_public(["Accept", "referer"]));
        assert!(caller_headers_are_public(std::iter::empty()));
        for h in [
            "x-api-key",
            "X-Auth-Token",
            "Cookie",
            "authorization",
            "x-custom",
        ] {
            assert!(!caller_headers_are_public(["accept", h]), "{h}");
        }
    }

    #[test]
    fn eligible_only_for_opted_in_credential_free_reads() {
        assert!(eligible(&read("https://a.example/")));
        let mut strict = read("https://a.example/");
        strict.tls_fallback = false;
        assert!(!eligible(&strict), "strict is the default");
        for h in ["Cookie", "authorization", "Proxy-Authorization"] {
            let mut r = read("https://a.example/");
            r.headers.push((h.into(), "x".into()));
            assert!(!eligible(&r), "{h} must keep the request strict");
        }
        let mut proxied = read("https://a.example/");
        proxied.proxy = Some("http://p.example:8080".into());
        assert!(!eligible(&proxied));
        let mut post = read("https://a.example/");
        post.method = "POST".into();
        assert!(!eligible(&post));
        let creds = read("https://user:pass@a.example/");
        assert!(!eligible(&creds), "URL userinfo is a credential");
        let mut body = read("https://a.example/");
        body.body = Some(b"x".to_vec());
        assert!(!eligible(&body));
    }
}
