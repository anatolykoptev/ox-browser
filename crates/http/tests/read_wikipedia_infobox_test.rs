//! Regression guard for reader output on Wikipedia infoboxes and citations:
//! key-value rows must stay quotable (`Developer: Linux Foundation`) and
//! reference superscripts must not become bracketed marker noise in prose.
//!
//! The fixture is a trimmed copy of the public Wikipedia Valkey article HTML:
//! the infobox plus the licensing/fork paragraph, with site chrome removed.

use ox_http::content::ReadParams;
use ox_http::read_pipeline::read_supplied;

const FIXTURE: &str = include_str!("fixtures/wikipedia_valkey.html");
const URL: &str = "https://en.wikipedia.org/wiki/Valkey";

fn params(format: &str, html: &str) -> ReadParams {
    serde_json::from_value(serde_json::json!({
        "url": URL,
        "format": format,
        "html": html,
    }))
    .unwrap()
}

fn page(body: &str) -> String {
    format!(
        "<html><head><title>Fixture</title></head><body><main><h1>Fixture</h1>{body}</main></body></html>"
    )
}

fn has_line(content: &str, expected: &str) -> bool {
    content.lines().any(|line| line.trim() == expected)
}

#[tokio::test]
async fn wikipedia_infobox_is_key_value_lines_and_citations_are_removed() {
    let out = read_supplied(&params("llm", FIXTURE)).await.unwrap();

    assert!(
        out.content.contains("Developer: Linux Foundation"),
        "infobox key/value row missing or glued: {:?}",
        out.content
    );
    assert!(
        out.content
            .contains("under the new name Valkey, retaining the BSD license."),
        "fork sentence missing or still interrupted by a citation marker: {:?}",
        out.content
    );
    for marker in ["[4]", "\\[4\\]", "[citation needed]"] {
        assert!(
            !out.content.contains(marker),
            "citation marker {marker:?} survived: {:?}",
            out.content
        );
    }
}

#[tokio::test]
async fn valkey_infobox_website_row_keeps_markdown_link() {
    let out = read_supplied(&params("markdown", FIXTURE)).await.unwrap();

    assert!(
        has_line(&out.content, "Website: [valkey.io](https://valkey.io/)"),
        "Website row is not a markdown link to its href: {:?}",
        out.content
    );
}

#[tokio::test]
async fn trailing_break_inside_website_link_does_not_swallow_license_row() {
    let html = page(
        r##"<p>Prose that gives the extractor an article-shaped container.</p>
        <table class="infobox"><tbody>
        <tr><th>Website</th><td><a href="https://example.org/">Example<br></a></td></tr>
        <tr><th>License</th><td>MIT</td></tr>
        </tbody></table>"##,
    );
    let out = read_supplied(&params("markdown", &html)).await.unwrap();

    assert!(
        has_line(&out.content, "Website: [Example](https://example.org/)"),
        "Website row is not a well-formed markdown link: {:?}",
        out.content
    );
    assert!(
        has_line(&out.content, "License: MIT"),
        "License row missing or incorrectly linked: {:?}",
        out.content
    );
}

#[tokio::test]
async fn javascript_href_in_key_value_cell_is_text_only() {
    let html = page(
        r##"<p>Prose that gives the extractor an article-shaped container.</p>
        <table class="infobox"><tbody>
        <tr><th>Website</th><td><a href="javascript:alert(1)">example</a></td></tr>
        <tr><th>License</th><td>MIT</td></tr>
        </tbody></table>"##,
    );
    let out = read_supplied(&params("markdown", &html)).await.unwrap();

    assert!(
        out.content.contains("Website: example"),
        "javascript link text missing: {:?}",
        out.content
    );
    assert!(
        !out.content.contains("javascript:alert"),
        "javascript href survived as a link destination: {:?}",
        out.content
    );
}

#[tokio::test]
async fn infobox_caption_full_width_rows_and_hidden_cell_content_are_structural() {
    let html = page(
        r##"<p>Prose that makes this a readable article fixture rather than a bare table.</p>
        <table class="infobox_v2"><caption>Software facts</caption><tbody>
        <tr><th colspan="2">ExampleDB</th></tr>
        <tr><th>Developer</th><td>Visible Team<span class="noprint">; noprint noise</span><span hidden> hidden attribute noise</span><span aria-hidden="true"> aria noise</span><span style="display:none"> display noise</span><span style="visibility: hidden"> visibility noise</span></td></tr>
        <tr><th>License</th><td>MIT</td></tr>
        </tbody></table>"##,
    );
    let out = read_supplied(&params("llm", &html)).await.unwrap();

    for line in [
        "Software facts",
        "ExampleDB",
        "Developer: Visible Team",
        "License: MIT",
    ] {
        assert!(
            has_line(&out.content, line),
            "missing infobox line {line:?}: {:?}",
            out.content
        );
    }
    let caption_pos = out.content.find("Software facts").unwrap();
    let title_pos = out.content.find("ExampleDB").unwrap();
    assert!(
        caption_pos < title_pos,
        "caption is not the first infobox line: {:?}",
        out.content
    );
    for hidden in [
        "noprint noise",
        "hidden attribute noise",
        "aria noise",
        "display noise",
        "visibility noise",
    ] {
        assert!(
            !out.content.contains(hidden),
            "hidden cell content {hidden:?} survived: {:?}",
            out.content
        );
    }
}

#[tokio::test]
async fn scope_row_table_without_caption_or_thead_is_key_value_lines() {
    let html = page(
        r##"<p>Prose that gives the extractor an article-shaped container.</p>
        <table><tbody>
        <tr><th scope="row">Population</th><td>10</td></tr>
        <tr><th scope="row">Area</th><td>20 square kilometres</td></tr>
        </tbody></table>"##,
    );
    let out = read_supplied(&params("llm", &html)).await.unwrap();

    for line in ["Population: 10", "Area: 20 square kilometres"] {
        assert!(
            has_line(&out.content, line),
            "missing key/value line {line:?}: {:?}",
            out.content
        );
    }
}

#[tokio::test]
async fn citation_structures_are_removed_but_bracket_text_and_urls_stay() {
    let html = page(
        r##"<p>Use arr[0] and the year [2019] exactly as written.</p>
        <p>Alpha beta<span role="doc-noteref">[9]</span> gamma.</p>
        <p>Delta epsilon<sup><a href="#cite_note-local">[8]</a></sup> zeta.</p>
        <p><a href="https://example.com/search?field[1]=x">query link</a></p>"##,
    );
    let out = read_supplied(&params("llm", &html)).await.unwrap();
    // htmd escapes prose brackets for Markdown (`arr\[0\]`); unescape those
    // representation backslashes before checking that the text itself survived.
    let visible = out.content.replace("\\[", "[").replace("\\]", "]");

    for expected in [
        "arr[0]",
        "[2019]",
        "Alpha beta gamma.",
        "Delta epsilon zeta.",
        "field[1]=x",
    ] {
        assert!(
            visible.contains(expected),
            "expected text or URL part {expected:?} missing: {:?}",
            out.content
        );
    }
    for marker in ["[8]", "[9]"] {
        assert!(
            !visible.contains(marker),
            "structural citation marker {marker:?} survived: {:?}",
            out.content
        );
    }
}

#[tokio::test]
async fn captioned_scope_row_data_table_stays_a_table() {
    let html = page(
        r##"<p>Prose that gives the extractor an article-shaped container.</p>
        <table><caption>Measurements</caption><tbody>
        <tr><th scope="row">Mass</th><td>10</td></tr>
        <tr><th scope="row">Length</th><td>20</td></tr>
        </tbody></table>"##,
    );
    let out = read_supplied(&params("llm", &html)).await.unwrap();

    for line in ["Mass: 10", "Length: 20"] {
        assert!(
            !has_line(&out.content, line),
            "captioned data table was rewritten as key/value line {line:?}: {:?}",
            out.content
        );
    }
    assert!(
        out.content.lines().any(|line| line.contains("| Mass")),
        "captioned data table did not stay in markdown table form: {:?}",
        out.content
    );
}
