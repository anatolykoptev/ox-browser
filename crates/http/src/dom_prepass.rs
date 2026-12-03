//! Structural DOM pre-pass before Markdown conversion.
//!
//! The pass acts only on element structure (tag names, classes, ARIA roles,
//! attributes), never on text patterns. Once HTML becomes Markdown, a citation
//! marker like `[4]` is indistinguishable from prose or code such as `arr[4]`.
//!
//! Mirrors the design merged in go-engine's `extract/dom_prepass.go`:
//! citation-reference elements are removed, and tables with positive
//! key/value evidence become one block element per `Key: Value` row.

use dom_query::{Document, NodeRef};
use once_cell::sync::Lazy;
use regex::Regex;

/// Rewrite a parsed document before `htmd` serializes it as Markdown.
pub(crate) fn prepare_dom(doc: &Document) {
    remove_citation_refs(doc);
    rewrite_key_value_tables(doc);
}

fn remove_citation_refs(doc: &Document) {
    let mut doomed = Vec::new();
    collect_citation_refs(doc.root(), &mut doomed);
    for node in doomed {
        node.remove_from_parent();
    }
}

fn collect_citation_refs<'a>(node: NodeRef<'a>, doomed: &mut Vec<NodeRef<'a>>) {
    for child in node.children() {
        if !child.is_element() {
            continue;
        }
        if let Some(target) = citation_ref(child) {
            doomed.push(target);
            continue;
        }
        collect_citation_refs(child, doomed);
    }
}

/// Return the node to remove when `el` is a citation reference. A cite anchor
/// takes its wrapping `<sup>` along when the anchor is all the `<sup>` holds.
fn citation_ref<'a>(el: NodeRef<'a>) -> Option<NodeRef<'a>> {
    let tag = tag_name(el);
    if (tag == "sup" && el.has_class("reference")) || attr(el, "role") == "doc-noteref" {
        return Some(el);
    }
    if tag == "a" && attr(el, "href").starts_with("#cite_note") {
        if let Some(parent) = el.parent()
            && tag_name(parent) == "sup"
            && node_text(parent) == node_text(el)
        {
            return Some(parent);
        }
        return Some(el);
    }
    None
}

fn rewrite_key_value_tables(doc: &Document) {
    let tables = doc.select("table").nodes().to_vec();
    for table in tables {
        if table.parent().is_none() {
            continue;
        }
        let Some(lines) = key_value_lines(table) else {
            continue;
        };
        let mut replacement = String::from("<div>");
        for line in lines {
            replacement.push_str("<p>");
            replacement.push_str(&escape_html(&line));
            replacement.push_str("</p>");
        }
        replacement.push_str("</div>");
        table.replace_with_html(replacement);
    }
}

/// Return the `Key: Value` lines of `table`, or `None` when the table lacks
/// positive key/value evidence or has any row of another shape.
fn key_value_lines(table: NodeRef<'_>) -> Option<Vec<String>> {
    if contains_table(table) {
        return None;
    }

    let infobox = table.has_class("infobox") || table.has_class("infobox_v2");
    let caption = table_caption(table);
    if !infobox && (has_child(table, "caption") || has_child(table, "thead")) {
        return None;
    }

    let mut lines = Vec::new();
    if !caption.is_empty() {
        lines.push(caption);
    }

    let mut pairs = 0;
    for row in table_rows(table) {
        let (line, is_pair, row_ok) = key_value_row(row_cells(row), infobox);
        if !row_ok {
            return None;
        }
        if is_pair {
            pairs += 1;
        }
        if !line.is_empty() {
            lines.push(line);
        }
    }
    if pairs < 2 {
        return None;
    }
    Some(lines)
}

/// Width of a key/value row: a key cell plus a value cell.
const KV_ROW_WIDTH: usize = 2;

/// Render one row: a `th`+`td` pair (evidence: infobox table or
/// `th[scope=row]`) or, in an infobox, a lone full-width cell. Any other
/// shape is not a key/value row.
fn key_value_row(cells: Vec<NodeRef<'_>>, infobox: bool) -> (String, bool, bool) {
    if cells.len() == 2
        && tag_name(cells[0]) == "th"
        && tag_name(cells[1]) == "td"
        && (infobox || attr(cells[0], "scope") == "row")
    {
        let key = cell_text(cells[0]);
        let value = cell_text(cells[1]);
        let line = match (key.is_empty(), value.is_empty()) {
            (false, false) => format!("{key}: {value}"),
            (true, false) => value,
            _ => key,
        };
        return (line, true, true);
    }

    if infobox && cells.len() == 1 && int_attr(cells[0], "colspan") >= KV_ROW_WIDTH {
        return (cell_text(cells[0]), false, true);
    }

    (String::new(), false, false)
}

/// Rows of `table` itself, looking through table section elements.
fn table_rows<'a>(table: NodeRef<'a>) -> Vec<NodeRef<'a>> {
    let mut rows = Vec::new();
    collect_table_rows(table, &mut rows);
    rows
}

fn collect_table_rows<'a>(node: NodeRef<'a>, rows: &mut Vec<NodeRef<'a>>) {
    for child in node.children() {
        match tag_name(child).as_str() {
            "tr" => {
                if !is_hidden(child) {
                    rows.push(child);
                }
            }
            "thead" | "tbody" | "tfoot" => collect_table_rows(child, rows),
            _ => {}
        }
    }
}

fn row_cells<'a>(row: NodeRef<'a>) -> Vec<NodeRef<'a>> {
    row.children()
        .into_iter()
        .filter(|cell| matches!(tag_name(*cell).as_str(), "th" | "td") && !is_hidden(*cell))
        .collect()
}

fn contains_table(node: NodeRef<'_>) -> bool {
    node.children()
        .into_iter()
        .any(|child| tag_name(child) == "table" || contains_table(child))
}

/// A cell's visible text on one line: `<br>` and list items become `, `,
/// whitespace (including NBSP) collapses, and script/style/hidden subtrees
/// are skipped.
fn cell_text(node: NodeRef<'_>) -> String {
    let mut text = String::new();
    collect_cell_text(node, &mut text);
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .replace(" ,", ",")
        .trim_matches(|c| c == ',' || c == ' ')
        .to_string()
}

fn collect_cell_text(node: NodeRef<'_>, out: &mut String) {
    for child in node.children() {
        if child.is_text() {
            out.push_str(&child.text());
            continue;
        }
        if !child.is_element() {
            continue;
        }
        let tag = tag_name(child);
        if tag == "script" || tag == "style" || is_hidden(child) {
            continue;
        }
        if tag == "br" || tag == "li" {
            out.push_str(", ");
        }
        collect_cell_text(child, out);
    }
}

fn table_caption(table: NodeRef<'_>) -> String {
    table
        .children()
        .into_iter()
        .find(|child| tag_name(*child) == "caption")
        .map(|caption| cell_text(caption))
        .unwrap_or_default()
}

fn has_child(node: NodeRef<'_>, name: &str) -> bool {
    node.children()
        .into_iter()
        .any(|child| tag_name(child) == name)
}

fn int_attr(node: NodeRef<'_>, name: &str) -> usize {
    attr(node, name).trim().parse().unwrap_or(0)
}

static HIDDEN_STYLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(?:display\s*:\s*none|visibility\s*:\s*hidden)").unwrap());

/// Whether an element is hidden from readers by structural signal: the
/// `hidden` attribute, `aria-hidden="true"`, class `noprint`, or inline
/// `display:none` / `visibility:hidden`.
fn is_hidden(node: NodeRef<'_>) -> bool {
    node.is_element()
        && (node.has_attr("hidden")
            || attr(node, "aria-hidden") == "true"
            || node.has_class("noprint")
            || HIDDEN_STYLE_RE.is_match(&attr(node, "style")))
}

fn node_text(node: NodeRef<'_>) -> String {
    node.text().trim().to_string()
}

fn tag_name(node: NodeRef<'_>) -> String {
    node.node_name()
        .map(|name| name.to_ascii_lowercase())
        .unwrap_or_default()
}

fn attr(node: NodeRef<'_>, name: &str) -> String {
    node.attr(name)
        .map(|value| value.to_string())
        .unwrap_or_default()
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table_evidence_ok(table_html: &str) -> bool {
        let doc = Document::from(format!("<html><body>{table_html}</body></html>"));
        let table = *doc.select("table").nodes().first().unwrap();
        key_value_lines(table).is_some()
    }

    #[test]
    fn key_value_evidence_requires_positive_structure() {
        let cases = [
            (
                "infobox class",
                r#"<table class="infobox"><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                true,
            ),
            (
                "th scope=row rows",
                r#"<table><tr><th scope="row">A</th><td>1</td></tr><tr><th scope="row">B</th><td>2</td></tr></table>"#,
                true,
            ),
            (
                "plain th/td without evidence",
                r#"<table><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "scope=row plus a header row",
                r#"<table><tr><th></th><th>H</th></tr><tr><th scope="row">A</th><td>1</td></tr><tr><th scope="row">B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "infobox lone cell spanning the row",
                r#"<table class="infobox"><tr><td colspan="2">Title</td></tr><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                true,
            ),
            (
                "infobox lone cell without colspan",
                r#"<table class="infobox"><tr><td>Title</td></tr><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "scope=row with caption",
                r#"<table><caption>Units</caption><tr><th scope="row">A</th><td>1</td></tr><tr><th scope="row">B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "scope=row with thead",
                r#"<table><thead><tr><td colspan="2">H</td></tr></thead><tr><th scope="row">A</th><td>1</td></tr><tr><th scope="row">B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "hidden row ignored",
                r#"<table class="infobox"><tr style="display: none"><td>x</td><td>y</td></tr><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                true,
            ),
            (
                "single pair",
                r#"<table class="infobox"><tr><th>A</th><td>1</td></tr></table>"#,
                false,
            ),
            (
                "nested table",
                r#"<table class="infobox"><tr><th>A</th><td><table><tr><td>x</td></tr></table></td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                false,
            ),
            (
                "infobox with odd row",
                r#"<table class="infobox"><tr><th>A</th><td>1</td></tr><tr><td>x</td><td>y</td></tr><tr><th>B</th><td>2</td></tr></table>"#,
                false,
            ),
        ];
        for (name, html, want) in cases {
            assert_eq!(table_evidence_ok(html), want, "{name}");
        }
    }

    #[test]
    fn infobox_caption_is_the_first_line() {
        let doc = Document::from(
            r#"<html><body><table class="infobox"><caption>Valkey</caption><tr><th>A</th><td>1</td></tr><tr><th>B</th><td>2</td></tr></table></body></html>"#,
        );
        let table = *doc.select("table").nodes().first().unwrap();
        let lines = key_value_lines(table).unwrap();
        assert_eq!(lines, ["Valkey", "A: 1", "B: 2"]);
    }
}
