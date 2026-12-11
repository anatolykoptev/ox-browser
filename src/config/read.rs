//! `/read` pipeline escalation settings.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReadSection {
    /// Lightpanda CDP endpoint (`ws://host:9222`; an `http(s)` service base URL
    /// is accepted and normalised to WebSocket). Empty/unset disables the hop.
    ///
    /// The Lightpanda sidecar MUST run with isolated egress: its own
    /// network, with private/reserved ranges rejected at that network
    /// (firewall or egress proxy). ox-browser's landing-URL check only
    /// sees the main frame, and only AFTER Lightpanda has already followed
    /// redirects and fetched subresources — it is defence in depth, not
    /// the egress boundary.
    pub lightpanda_url: Option<String>,
    /// Whole per-page Lightpanda budget in seconds: connect, navigation,
    /// network-idle wait, HTML evaluation and target cleanup.
    pub lightpanda_timeout_secs: u64,
}

impl Default for ReadSection {
    fn default() -> Self {
        Self {
            lightpanda_url: None,
            // One source for the default: the library config.
            lightpanda_timeout_secs: ox_http::HttpConfig::default().lightpanda_timeout.as_secs(),
        }
    }
}
