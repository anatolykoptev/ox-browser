//! Minimal Lightpanda CDP client.
//!
//! Lightpanda runs as a separate network service (`lightpanda serve`); this
//! module speaks raw CDP JSON-RPC over its WebSocket endpoint. The command
//! sequence is deliberately small and explicit rather than a browser
//! automation client: create an isolated target, navigate it, wait for
//! network idle through Lightpanda's documented `LP.waitUntil`, inspect the
//! main-frame status, then read `document.documentElement.outerHTML` with
//! `Runtime.evaluate`. Its markdown dump is never used — extraction is the
//! read pipeline's job.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::HttpError;

/// Errors whose cause is the Lightpanda hop itself. `HttpStatus` and
/// `BotChallenge` are deliberately separate: they are valid renders that the
/// read pipeline must REJECT (and may escalate past), not transport failures.
#[derive(Debug, thiserror::Error)]
pub(crate) enum LightpandaError {
    #[error("invalid Lightpanda CDP endpoint: {0}")]
    InvalidEndpoint(String),
    #[error("Lightpanda WebSocket connect failed: {0}")]
    Connect(String),
    #[error("Lightpanda WebSocket transport during {method}: {message}")]
    Transport {
        method: &'static str,
        message: String,
    },
    #[error("Lightpanda CDP {method} failed: {message}")]
    Cdp {
        method: &'static str,
        message: String,
    },
    #[error("Lightpanda navigation failed: {0}")]
    Navigation(String),
    #[error("Lightpanda per-page timeout")]
    Timeout,
    #[error("Lightpanda main-frame HTTP status {0}")]
    HttpStatus(u16),
    #[error("Lightpanda reported a bot challenge: {0}")]
    BotChallenge(String),
    /// The main frame landed (after redirects or a script navigation) on a URL
    /// that fails the SSRF validation. A valid render that must be rejected;
    /// its content is never read.
    #[error("Lightpanda main frame landed on a blocked URL: {0}")]
    LandingBlocked(String),
    #[error("Lightpanda returned no document HTML")]
    NoHtml,
    #[error(transparent)]
    BodyCap(#[from] HttpError),
}

impl LightpandaError {
    /// Bounded token for logs and metrics-adjacent debugging. Never a URL or
    /// service response string.
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::InvalidEndpoint(_) => "invalid_endpoint",
            Self::Connect(_) => "connect",
            Self::Transport { .. } => "transport",
            Self::Cdp { .. } => "cdp",
            Self::Navigation(_) => "navigation",
            Self::Timeout => "timeout",
            Self::HttpStatus(_) => "http_status",
            Self::BotChallenge(_) => "bot_challenge",
            Self::LandingBlocked(_) => "landing_blocked",
            Self::NoHtml => "no_html",
            Self::BodyCap(_) => "body_cap",
        }
    }
}

/// Render `target_url` in Lightpanda and return the post-JS HTML of the main
/// frame. `timeout` bounds connect, navigation, network-idle waiting,
/// evaluation and cleanup as one per-page budget.
pub(crate) async fn render_html(
    endpoint: &str,
    target_url: &str,
    timeout: Duration,
    max_body_bytes: u64,
) -> Result<String, LightpandaError> {
    match tokio::time::timeout(
        timeout,
        render_html_inner(endpoint, target_url, timeout, max_body_bytes),
    )
    .await
    {
        Ok(result) => result,
        Err(_) => Err(LightpandaError::Timeout),
    }
}

/// One hop's budget and its absolute deadline. The landing check near the
/// end of the sequence is bounded by what is LEFT of it, not a fresh one.
struct HopBudget {
    timeout: Duration,
    deadline: std::time::Instant,
}

impl HopBudget {
    fn remaining(&self) -> Duration {
        self.deadline
            .checked_duration_since(std::time::Instant::now())
            .unwrap_or_default()
    }
}

async fn render_html_inner(
    endpoint: &str,
    target_url: &str,
    timeout: Duration,
    max_body_bytes: u64,
) -> Result<String, LightpandaError> {
    let budget = HopBudget {
        timeout,
        deadline: std::time::Instant::now() + timeout,
    };
    let endpoint = normalise_endpoint(endpoint)?;
    // The JSON-RPC envelope and string escaping travel in the same WebSocket
    // message as the HTML. Keep a bounded allowance for that overhead; the
    // exact body-cap guarantee is applied below to the decoded HTML itself.
    let cap = usize::try_from(max_body_bytes).unwrap_or(usize::MAX);
    let ws_cap = cap.saturating_add(1024 * 1024);
    let ws_config = WebSocketConfig::default()
        .max_message_size(Some(ws_cap))
        // Tungstenite's default frame ceiling is 16 MiB even when the message
        // ceiling is raised. Lightpanda may send the evaluated document as one
        // frame, so both ceilings must follow the configured body cap.
        .max_frame_size(Some(ws_cap));
    let (ws, _) =
        tokio_tungstenite::connect_async_with_config(endpoint.as_str(), Some(ws_config), true)
            .await
            .map_err(|e| LightpandaError::Connect(e.to_string()))?;

    let mut cdp = CdpClient::new(ws);
    let mut cleanup = Cleanup::default();
    let result =
        run_page_sequence(&mut cdp, &mut cleanup, target_url, max_body_bytes, budget).await;
    cleanup.run(&mut cdp).await;
    result
}

/// Normalise the operator-supplied endpoint to the WebSocket scheme CDP uses.
/// `http(s)` is accepted as the service base URL and mapped to `ws(s)`; every
/// other scheme is refused. The value is operator config, so it may
/// legitimately point at a private sidecar and is not SSRF-checked here.
fn normalise_endpoint(raw: &str) -> Result<String, LightpandaError> {
    let invalid = |why: &str| LightpandaError::InvalidEndpoint(why.to_owned());
    let mut url = url::Url::parse(raw.trim()).map_err(|e| invalid(&e.to_string()))?;
    if url.host_str().is_none() {
        return Err(invalid("missing host"));
    }
    match url.scheme() {
        "ws" | "wss" => {}
        "http" => url
            .set_scheme("ws")
            .map_err(|_| invalid("cannot convert http endpoint to ws"))?,
        "https" => url
            .set_scheme("wss")
            .map_err(|_| invalid("cannot convert https endpoint to wss"))?,
        scheme => {
            return Err(invalid(&format!(
                "unsupported scheme {scheme:?}; use ws:// or wss://"
            )));
        }
    }
    Ok(url.into())
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

struct CdpClient {
    ws: WsStream,
    next_id: u64,
}

impl CdpClient {
    fn new(ws: WsStream) -> Self {
        Self { ws, next_id: 0 }
    }

    /// Send one command and wait for its response. Lightpanda events may be
    /// interleaved with responses; this client has one command in flight at a
    /// time, so non-matching messages can be ignored safely here. Waiting for
    /// load state is server-side (`LP.waitUntil`), not event reconstruction.
    async fn command(
        &mut self,
        method: &'static str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, LightpandaError> {
        self.next_id += 1;
        let id = self.next_id;
        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(session_id) = session_id {
            payload["sessionId"] = Value::String(session_id.to_owned());
        }
        self.ws
            .send(Message::text(payload.to_string()))
            .await
            .map_err(|e| LightpandaError::Transport {
                method,
                message: e.to_string(),
            })?;

        loop {
            let message = match self.ws.next().await {
                Some(Ok(message)) => message,
                Some(Err(e)) => {
                    return Err(LightpandaError::Transport {
                        method,
                        message: e.to_string(),
                    });
                }
                None => {
                    return Err(LightpandaError::Transport {
                        method,
                        message: "connection closed".into(),
                    });
                }
            };
            if message.is_close() {
                return Err(LightpandaError::Transport {
                    method,
                    message: "connection closed by peer".into(),
                });
            }
            let Ok(text) = message.to_text() else {
                continue;
            };
            let value: Value =
                serde_json::from_str(text).map_err(|e| LightpandaError::Transport {
                    method,
                    message: format!("invalid CDP JSON: {e}"),
                })?;
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = value.get("error") {
                let message = error
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown CDP error")
                    .to_owned();
                if method == "LP.waitUntil" && message == "Timeout" {
                    return Err(LightpandaError::Timeout);
                }
                return Err(LightpandaError::Cdp { method, message });
            }
            return Ok(value.get("result").cloned().unwrap_or(Value::Null));
        }
    }
}

#[derive(Default)]
struct Cleanup {
    browser_context_id: Option<String>,
    target_id: Option<String>,
}

impl Cleanup {
    /// Best-effort target/context disposal. The connection close is the final
    /// cleanup guarantee; these commands keep a healthy long-lived Lightpanda
    /// server from retaining pages when the client disconnects cleanly.
    async fn run(self, cdp: &mut CdpClient) {
        let cleanup = async {
            if let Some(ref target_id) = self.target_id {
                let _ = cdp
                    .command("Target.closeTarget", json!({ "targetId": target_id }), None)
                    .await;
            }
            if let Some(ref browser_context_id) = self.browser_context_id {
                let _ = cdp
                    .command(
                        "Target.disposeBrowserContext",
                        json!({ "browserContextId": browser_context_id }),
                        None,
                    )
                    .await;
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(500), cleanup).await;
        let _ = cdp.ws.close(None).await;
    }
}

fn required_string<'a>(
    value: &'a Value,
    key: &str,
    method: &'static str,
) -> Result<&'a str, LightpandaError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| LightpandaError::Cdp {
            method,
            message: format!("response missing string field {key}"),
        })
}

async fn run_page_sequence(
    cdp: &mut CdpClient,
    cleanup: &mut Cleanup,
    target_url: &str,
    max_body_bytes: u64,
    budget: HopBudget,
) -> Result<String, LightpandaError> {
    let context = cdp
        .command("Target.createBrowserContext", json!({}), None)
        .await?;
    let browser_context_id =
        required_string(&context, "browserContextId", "Target.createBrowserContext")?.to_owned();
    cleanup.browser_context_id = Some(browser_context_id.clone());

    let target = cdp
        .command(
            "Target.createTarget",
            json!({
                "browserContextId": browser_context_id,
                "url": "about:blank",
            }),
            None,
        )
        .await?;
    let target_id = required_string(&target, "targetId", "Target.createTarget")?.to_owned();
    cleanup.target_id = Some(target_id.clone());

    let attached = cdp
        .command(
            "Target.attachToTarget",
            json!({
                "targetId": target_id,
                "flatten": true,
            }),
            None,
        )
        .await?;
    let session_id = required_string(&attached, "sessionId", "Target.attachToTarget")?.to_owned();
    let session = Some(session_id.as_str());

    cdp.command("Page.enable", json!({}), session).await?;
    cdp.command("Runtime.enable", json!({}), session).await?;

    let navigate = cdp
        .command("Page.navigate", json!({ "url": target_url }), session)
        .await?;
    if let Some(error_text) = navigate.get("errorText").and_then(Value::as_str)
        && !error_text.is_empty()
    {
        return Err(LightpandaError::Navigation(error_text.to_owned()));
    }

    // Lightpanda declares this parameter as u32. Clamp rather than letting an
    // absurd operator timeout turn the wait command itself into InvalidParams.
    let wait_ms = u32::try_from(budget.timeout.as_millis()).unwrap_or(u32::MAX);
    cdp.command(
        "LP.waitUntil",
        json!({
            "until": "networkidle",
            "timeout": wait_ms,
        }),
        session,
    )
    .await?;

    let status = cdp.command("LP.getPageStatus", json!({}), session).await?;
    if let Some(navigate_error) = status.get("navigateError").and_then(Value::as_str)
        && !navigate_error.is_empty()
    {
        return Err(LightpandaError::Navigation(navigate_error.to_owned()));
    }
    if let Some(bot_challenge) = status.get("botChallenge").and_then(Value::as_str)
        && !bot_challenge.is_empty()
    {
        return Err(LightpandaError::BotChallenge(bot_challenge.to_owned()));
    }
    let http_status = status
        .get("httpStatus")
        .and_then(Value::as_u64)
        .ok_or_else(|| LightpandaError::Navigation("main frame has no HTTP status".into()))?;
    let http_status = u16::try_from(http_status)
        .map_err(|_| LightpandaError::Navigation("main-frame HTTP status out of range".into()))?;
    if !(200..300).contains(&http_status) {
        return Err(LightpandaError::HttpStatus(http_status));
    }

    // `validate_url` only ever saw the pre-navigation URL; Lightpanda follows
    // redirects and resolves DNS itself. Read where the main frame actually
    // landed and apply the same validation before any content is read, so a
    // redirect to a private address cannot become the read result. This is
    // defence in depth only — the sidecar MUST run with isolated egress
    // (see the `lightpanda_url` config docs), because subresources were
    // already fetched by then. The check runs the async SSRF tier
    // (`tokio::net::lookup_host`, never a synchronous `ToSocketAddrs` on
    // the worker) bounded by the hop budget that remains.
    let frame_tree = cdp.command("Page.getFrameTree", json!({}), session).await?;
    let landing = frame_tree
        .pointer("/frameTree/frame/url")
        .and_then(Value::as_str)
        .ok_or_else(|| LightpandaError::Cdp {
            method: "Page.getFrameTree",
            message: "response missing main frame url".into(),
        })?
        .to_owned();
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(LightpandaError::Timeout);
    }
    tokio::time::timeout(
        remaining,
        crate::middleware_ssrf::validate_url_async(&landing),
    )
    .await
    .map_err(|_| LightpandaError::Timeout)?
    .map_err(|e| LightpandaError::LandingBlocked(e.to_string()))?;

    let evaluated = cdp
        .command(
            "Runtime.evaluate",
            json!({
                "expression": "document.documentElement.outerHTML",
                "returnByValue": true,
            }),
            session,
        )
        .await?;
    if let Some(exception) = evaluated.get("exceptionDetails")
        && !exception.is_null()
    {
        return Err(LightpandaError::Cdp {
            method: "Runtime.evaluate",
            message: format!("page evaluation threw: {exception}"),
        });
    }
    let html = evaluated
        .get("result")
        .and_then(|r| r.get("value"))
        .and_then(Value::as_str)
        .ok_or(LightpandaError::NoHtml)?;
    crate::body_cap::ensure_len_within_cap(
        html.len() as u64,
        max_body_bytes,
        "lightpanda Runtime.evaluate html",
    )?;
    Ok(html.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Operators naturally copy either the WebSocket CDP address or the
    /// service's HTTP base URL from compose. Both spellings must resolve to
    /// the same WebSocket endpoint; unrelated schemes stay hard failures.
    #[test]
    fn normalise_endpoint_accepts_ws_and_http_service_urls() {
        assert_eq!(
            normalise_endpoint("ws://lightpanda:9222").unwrap(),
            "ws://lightpanda:9222/"
        );
        assert_eq!(
            normalise_endpoint("http://lightpanda:9222").unwrap(),
            "ws://lightpanda:9222/"
        );
        assert_eq!(
            normalise_endpoint("https://lightpanda.example:9443/cdp").unwrap(),
            "wss://lightpanda.example:9443/cdp"
        );
    }

    #[test]
    fn normalise_endpoint_rejects_non_websocket_scheme() {
        assert!(matches!(
            normalise_endpoint("ftp://lightpanda:9222"),
            Err(LightpandaError::InvalidEndpoint(_))
        ));
        assert!(matches!(
            normalise_endpoint("not-a-url"),
            Err(LightpandaError::InvalidEndpoint(_))
        ));
    }
}
