use wreq::header::HeaderMap;

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub url: String,
    pub headers: HeaderMap,
    pub body: String,
    /// `Some(reason)` when certificate verification failed and the public-read
    /// TLS fallback served this body over an unverified connection (see
    /// [`crate::tls_fallback`]); `None` for every normally verified response.
    pub tls_unverified_reason: Option<String>,
}

impl HttpResponse {
    /// `false` when this body arrived over a connection whose certificate was
    /// NOT verified (the public-read fallback), `true` otherwise.
    pub fn tls_verified(&self) -> bool {
        self.tls_unverified_reason.is_none()
    }

    /// The output marker for an unverified response, `None` when verified.
    pub fn tls_unverified(&self) -> Option<crate::tls_fallback::TlsUnverified> {
        self.tls_unverified_reason
            .as_deref()
            .map(crate::tls_fallback::TlsUnverified::new)
    }
}
