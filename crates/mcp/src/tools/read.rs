//! MCP tool: read — unified content extraction.
//!
//! Thin wrapper over `ox_http::read_pipeline::read_page`.

use ox_http::content::ReadParams;
use ox_http::read_pipeline;
use ox_js::inbound_auth::InboundAuth;
use rmcp::ErrorData as McpError;
use rmcp::model::*;
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;

use super::OxMcpServer;

/// Input for the `read` MCP tool (extends ReadParams with JsonSchema).
#[derive(Debug, Deserialize, JsonSchema)]
pub struct ReadInput {
    /// URL to read content from.
    pub url: String,
    /// Output format: "text" (default), "markdown", "html", or "llm".
    /// "llm" produces token-optimized text: strips images/emphasis/CSS/JS
    /// noise, moves links to a deduplicated footer, gates JSON-LD.
    #[serde(default = "default_format")]
    pub format: String,
    /// Max content length in chars. 0 = unlimited.
    #[serde(default)]
    pub max_length: usize,
    /// Per-call deadline in seconds. `None` → seam default; `Some(s)` →
    /// clamped to `[1, MAX_CALL_TIMEOUT_SECS]`. Bounds the whole read
    /// pipeline, not one attempt. Same field/units/ceiling as `/fetch`,
    /// `/read`, MCP `fetch`, and the CLI `--timeout` flag (issue #139).
    /// The legacy `timeout_secs` spelling is accepted via a serde alias
    /// but is not the canonical name.
    #[serde(default, alias = "timeout_secs")]
    pub timeout: Option<u64>,
    /// NOT SUPPORTED over MCP. Typed to accept any value so that a caller who
    /// sends it gets an explicit invalid-arguments error instead of a silent
    /// fetch of `url`. Supplied-HTML extraction is HTTP-only (`POST /read`):
    /// the MCP transport buffers and can log whole requests. Deliberately not
    /// advertised in the input schema (`schemars(skip)`): a rejected argument
    /// must not be part of the contract clients read (issue #260).
    #[serde(default)]
    #[schemars(skip)]
    pub html: Option<serde_json::Value>,
    /// Set true to refuse a page whose TLS certificate fails verification
    /// (unknown or removed root, expired, hostname mismatch, self-signed).
    /// Default false: such a public page is still read over one unverified
    /// retry and the result carries `tls_verified: false` plus
    /// `tls_unverified_reason`.
    #[serde(default)]
    pub tls_strict: bool,
}

fn default_format() -> String {
    "text".into()
}

impl From<ReadInput> for ReadParams {
    fn from(i: ReadInput) -> Self {
        Self {
            url: i.url,
            format: i.format,
            max_length: i.max_length,
            timeout: i.timeout,
            html: None,
            tls_strict: i.tls_strict,
        }
    }
}

impl OxMcpServer {
    pub(crate) async fn do_read(
        &self,
        input: ReadInput,
        auth: InboundAuth,
    ) -> Result<CallToolResult, McpError> {
        if input.html.is_some() {
            // Reject, never ignore: ignoring would FETCH `url` for a caller who
            // asked for no-network extraction.
            return Err(McpError::invalid_params(
                "html is HTTP-only; use POST /read",
                None,
            ));
        }
        let params: ReadParams = input.into();
        // The gate decision arrives stamped on the `client_for` client —
        // read_page reads it back for its chrome/negcache gates (SEC-CR-018).
        let http = self.client_for(auth);
        let output = read_pipeline::read_page(&http, &params, &self.site_handlers).await;

        let is_err = output.error.is_some();
        let json = serde_json::to_string(&output).unwrap_or_default();
        if is_err {
            Ok(CallToolResult::error(vec![ContentBlock::text(json)]))
        } else {
            Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
        }
    }
}

#[cfg(test)]
#[path = "read_tests.rs"]
mod tests;
