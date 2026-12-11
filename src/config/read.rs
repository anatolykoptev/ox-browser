//! `/read` pipeline escalation settings.

use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ReadSection {
    /// Lightpanda CDP endpoint (`ws://host:9222`; an `http(s)` service base URL
    /// is accepted and normalised to WebSocket). Empty/unset disables the hop.
    pub lightpanda_url: Option<String>,
    /// Whole per-page Lightpanda budget in seconds: connect, navigation,
    /// network-idle wait, HTML evaluation and target cleanup.
    pub lightpanda_timeout_secs: u64,
}

impl Default for ReadSection {
    fn default() -> Self {
        Self {
            lightpanda_url: None,
            lightpanda_timeout_secs: 10,
        }
    }
}
