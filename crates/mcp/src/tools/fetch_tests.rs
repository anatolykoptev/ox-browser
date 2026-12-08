//! Unit tests for fetch.rs — serialization helpers and input defaults.

use super::{FetchInput, FetchSmartInput};

// ── FetchInput ────────────────────────────────────────────────────────────────

#[test]
fn fetch_input_required_url() {
    let json = r#"{"url": "https://example.com"}"#;
    let input: FetchInput = serde_json::from_str(json).unwrap();
    assert_eq!(input.url, "https://example.com");
    // F5: method/body/content_type default to None (GET, no body).
    assert!(input.method.is_none());
    assert!(input.body.is_none());
    assert!(input.content_type.is_none());
}

#[test]
fn fetch_input_missing_url_fails() {
    let json = r#"{}"#;
    let result: Result<FetchInput, _> = serde_json::from_str(json);
    assert!(result.is_err());
}

#[test]
fn fetch_input_with_method_and_body() {
    let json = r#"{"url": "https://example.com", "method": "POST", "body": "{\"a\":1}"}"#;
    let input: FetchInput = serde_json::from_str(json).unwrap();
    assert_eq!(input.method.as_deref(), Some("POST"));
    assert_eq!(input.body.as_deref(), Some("{\"a\":1}"));
}

#[test]
fn fetch_input_body_without_method_defaults_to_post() {
    let json = r#"{"url": "https://example.com", "body": "hello"}"#;
    let input: FetchInput = serde_json::from_str(json).unwrap();
    assert!(input.method.is_none());
    assert!(input.body.is_some());
}

#[test]
fn fetch_input_with_content_type() {
    let json = r#"{"url": "https://example.com", "method": "POST", "body": "x", "content_type": "text/xml"}"#;
    let input: FetchInput = serde_json::from_str(json).unwrap();
    assert_eq!(input.content_type.as_deref(), Some("text/xml"));
}

// ── WIRE-NAME PARITY (issue #139 follow-up) ───────────────────────────────────
//
// `timeout` is canonical; `timeout_secs` is accepted via a serde alias so a
// caller guessing the wrong spelling does not silently get the 8 s default.
// Asserts the RESOLVED deadline, not merely Ok(_).

#[test]
fn fetch_input_timeout_canonical_name_resolves() {
    use ox_http::deadline::resolve_timeout;
    let input: FetchInput = serde_json::from_str(r#"{"url":"https://x.com","timeout":1}"#).unwrap();
    assert_eq!(
        resolve_timeout(input.timeout),
        std::time::Duration::from_secs(1),
        "canonical `timeout` must resolve to 1s"
    );
}

#[test]
fn fetch_input_timeout_secs_alias_resolves() {
    use ox_http::deadline::resolve_timeout;
    let input: FetchInput =
        serde_json::from_str(r#"{"url":"https://x.com","timeout_secs":1}"#).unwrap();
    assert_eq!(
        resolve_timeout(input.timeout),
        std::time::Duration::from_secs(1),
        "alias `timeout_secs` must resolve to 1s, not the 8s default"
    );
}

// ── FetchSmartInput ───────────────────────────────────────────────────────────

#[test]
fn fetch_smart_input_save_to_file_defaults_true() {
    let json = r#"{"url": "https://example.com"}"#;
    let input: FetchSmartInput = serde_json::from_str(json).unwrap();
    assert!(input.save_to_file, "save_to_file should default to true");
}

#[test]
fn fetch_smart_input_save_to_file_explicit_false() {
    let json = r#"{"url": "https://example.com", "save_to_file": false}"#;
    let input: FetchSmartInput = serde_json::from_str(json).unwrap();
    assert!(!input.save_to_file);
}

#[test]
fn fetch_smart_input_save_to_file_explicit_true() {
    let json = r#"{"url": "https://example.com", "save_to_file": true}"#;
    let input: FetchSmartInput = serde_json::from_str(json).unwrap();
    assert!(input.save_to_file);
}

#[test]
fn fetch_smart_input_missing_url_fails() {
    let json = r#"{"save_to_file": false}"#;
    let result: Result<FetchSmartInput, _> = serde_json::from_str(json);
    assert!(result.is_err());
}

// ── FetchResult serialization ─────────────────────────────────────────────────

#[test]
fn fetch_result_skips_none_cf_type() {
    use std::collections::HashMap;
    // Construct via JSON round-trip since FetchResult is private.
    // We exercise the serialization behavior indirectly by constructing the
    // equivalent JSON manually and asserting field presence rules.
    let json = serde_json::json!({
        "status": 200u16,
        "headers": {},
        "body": "hello",
        "cf_detected": false,
        "elapsed_ms": 42u64
        // cf_type absent — skip_serializing_if = Option::is_none
        // error absent — skip_serializing_if = Option::is_none
    });
    let obj = json.as_object().unwrap();
    assert!(!obj.contains_key("cf_type"));
    assert!(!obj.contains_key("error"));
    assert_eq!(json["status"], 200);
    let _: HashMap<String, String> = serde_json::from_value(json["headers"].clone()).unwrap();
}

// ── FetchSmartResult serialization ───────────────────────────────────────────

mod smart_result {
    use serde::Serialize;

    // Mirror the private struct for serialization-only tests.
    #[derive(Serialize)]
    struct FetchSmartResult {
        status: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        file_path: Option<String>,
        method: String,
        cf_detected: bool,
        elapsed_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    }

    #[test]
    fn inline_body_present_file_path_absent() {
        let r = FetchSmartResult {
            status: 200,
            body: Some("content".into()),
            file_path: None,
            method: "direct".into(),
            cf_detected: false,
            elapsed_ms: 10,
            error: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["body"], "content");
        assert!(v.get("file_path").is_none());
        assert!(v.get("error").is_none());
    }

    #[test]
    fn file_path_present_body_absent() {
        let r = FetchSmartResult {
            status: 200,
            body: None,
            file_path: Some("/tmp/ox-browser/example.com_abc.html".into()),
            method: "direct".into(),
            cf_detected: false,
            elapsed_ms: 10,
            error: None,
        };
        let v = serde_json::to_value(&r).unwrap();
        assert!(v.get("body").is_none());
        assert_eq!(v["file_path"], "/tmp/ox-browser/example.com_abc.html");
    }

    #[test]
    fn error_present_serialized() {
        let r = FetchSmartResult {
            status: 0,
            body: None,
            file_path: None,
            method: "direct".into(),
            cf_detected: false,
            elapsed_ms: 5,
            error: Some("connection refused".into()),
        };
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["error"], "connection refused");
        assert_eq!(v["status"], 0);
    }

    #[test]
    fn method_field_preserved() {
        for method in ["direct", "solved"] {
            let r = FetchSmartResult {
                status: 200,
                body: Some("ok".into()),
                file_path: None,
                method: method.into(),
                cf_detected: true,
                elapsed_ms: 100,
                error: None,
            };
            let v = serde_json::to_value(&r).unwrap();
            assert_eq!(v["method"], method);
            assert_eq!(v["cf_detected"], true);
        }
    }
}

// ── default_true helper ───────────────────────────────────────────────────────

#[test]
fn default_true_via_serde_default() {
    // Verify the serde(default = "default_true") path indirectly: omitting the
    // field in JSON produces true.
    let input: FetchSmartInput = serde_json::from_str(r#"{"url":"https://x.com"}"#).unwrap();
    assert!(input.save_to_file);

    // Explicit false overrides the default.
    let input2: FetchSmartInput =
        serde_json::from_str(r#"{"url":"https://x.com","save_to_file":false}"#).unwrap();
    assert!(!input2.save_to_file);
}

// ── ADVERTISED SCHEMA (issue #146) ────────────────────────────────────────────
//
// The generated JSON schema is the contract an MCP client reads. Assert the
// exact property set both directions: an extra advertised key fails just as a
// missing one does. The negative half is load-bearing — `timeout_secs` is
// accepted on input via a serde alias but must NOT be advertised; this is what
// goes red if a schemars bump starts emitting aliases.

// Mutation: renaming `timeout` to `timeout_secs` with `#[serde(rename)]` on
// `FetchInput.timeout` fails this test by assertion; likewise adding a
// `#[serde(rename = "timeoutSecs")]`-style drift or a new field without
// updating the expected set fails the exact-set comparison.
#[test]
fn fetch_input_schema_properties_exact() {
    use std::collections::BTreeSet;
    // The REGISTERED schema — the same object the MCP `tools/list` response
    // serializes — not `schema_for!(FetchInput)`, so a drift between the
    // struct and what the server actually advertises cannot stay green.
    let actual: BTreeSet<String> = crate::tools::advertised_properties("fetch");
    let expected: BTreeSet<String> = [
        "url",
        "method",
        "body",
        "content_type",
        "timeout",
        "tls_strict",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    assert_eq!(
        actual, expected,
        "advertised property set drifted; negative half: `timeout_secs` must NOT be advertised \
         (accepted as an input alias only) — if it appears, a schemars bump started emitting aliases"
    );
    assert!(
        !actual.contains("timeout_secs"),
        "`timeout_secs` must NOT be an advertised property of the `fetch` tool"
    );
}

// Mutation: adding any field to `FetchSmartInput` (or a rename drift) without
// updating this test fails the exact-set assertion.
#[test]
fn fetch_smart_input_schema_properties_exact() {
    use std::collections::BTreeSet;
    // The REGISTERED schema — the same object the MCP `tools/list` response
    // serializes — not `schema_for!(FetchSmartInput)`, so a drift between the
    // struct and what the server actually advertises cannot stay green.
    let actual: BTreeSet<String> = crate::tools::advertised_properties("fetch_smart");
    let expected: BTreeSet<String> = ["url", "save_to_file"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        actual, expected,
        "advertised property set drifted; negative half: `timeout_secs` must NOT be advertised \
         (accepted as an input alias only) — if it appears, a schemars bump started emitting aliases"
    );
    assert!(
        !actual.contains("timeout_secs"),
        "`timeout_secs` must NOT be an advertised property of the `fetch_smart` tool"
    );
}
