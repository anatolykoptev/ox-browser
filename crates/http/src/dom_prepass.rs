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
            replacement.push_str(&line);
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
        let key = cell_content(cells[0]);
        let value = cell_content(cells[1]);
        let line = match (key.text.is_empty(), value.text.is_empty()) {
            (false, false) => format!("{}: {}", key.html, value.html),
            (true, false) => value.html,
            _ => key.html,
        };
        return (line, true, true);
    }

    if infobox && cells.len() == 1 && int_attr(cells[0], "colspan") >= KV_ROW_WIDTH {
        return (cell_content(cells[0]).html, false, true);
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
                if !is_hidden_in_table(child) {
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
        .filter(|cell| {
            matches!(tag_name(*cell).as_str(), "th" | "td") && !is_hidden_in_table(*cell)
        })
        .collect()
}

fn contains_table(node: NodeRef<'_>) -> bool {
    node.children()
        .into_iter()
        .any(|child| tag_name(child) == "table" || contains_table(child))
}

/// A cell's visible content on one line: block elements become `, `,
/// whitespace (including NBSP) collapses, script/style/hidden subtrees are
/// skipped, and safe links keep enough HTML for htmd to emit a Markdown link.
#[derive(Default)]
struct CellContent {
    text: String,
    html: String,
    pending_space: bool,
    pending_separator: bool,
}

impl CellContent {
    fn push_text(&mut self, raw: &str) {
        for ch in raw.chars() {
            if ch.is_whitespace() {
                if !self.text.is_empty() && !self.pending_separator {
                    self.pending_space = true;
                }
                continue;
            }
            self.begin_visible_content();
            self.text.push(ch);
            push_escaped_text_char(&mut self.html, ch);
        }
    }

    fn begin_visible_content(&mut self) {
        if self.pending_separator {
            if !self.text.is_empty() {
                self.text.push_str(", ");
                self.html.push_str(", ");
            }
            self.pending_separator = false;
            self.pending_space = false;
            return;
        }
        if self.pending_space {
            if !self.text.ends_with(' ') {
                self.text.push(' ');
                self.html.push(' ');
            }
            self.pending_space = false;
        }
    }

    fn push_boundary(&mut self) {
        if self.text.is_empty() {
            return;
        }
        self.pending_separator = true;
        self.pending_space = false;
    }

    fn push_link(&mut self, href: &str, inner: CellContent) {
        if inner.text.is_empty() {
            return;
        }
        self.begin_visible_content();
        self.text.push_str(&inner.text);
        self.html
            .push_str(&format!("<a href=\"{}\">", escape_html_attr(href)));
        self.html.push_str(&inner.html);
        self.html.push_str("</a>");
    }
}

fn cell_content(node: NodeRef<'_>) -> CellContent {
    let mut content = CellContent::default();
    collect_cell_text(node, &mut content);
    content
}

fn collect_cell_text(node: NodeRef<'_>, out: &mut CellContent) {
    for child in node.children() {
        if child.is_text() {
            out.push_text(&child.text());
            continue;
        }
        if !child.is_element() {
            continue;
        }
        let tag = tag_name(child);
        if tag == "script" || tag == "style" || is_hidden_in_table(child) {
            continue;
        }
        let block_boundary = is_block_boundary(&tag);
        if block_boundary {
            out.push_boundary();
        }
        if tag == "a"
            && let Some(href) = kept_href(child)
        {
            let inner = cell_content(child);
            out.push_link(&href, inner);
        } else {
            collect_cell_text(child, out);
        }
        if block_boundary {
            out.push_boundary();
        }
    }
}

const BLOCK_BOUNDARY_TAGS: &[&str] = &[
    "address",
    "article",
    "aside",
    "blockquote",
    "details",
    "dialog",
    "dd",
    "div",
    "dl",
    "dt",
    "fieldset",
    "figcaption",
    "figure",
    "footer",
    "form",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hgroup",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "summary",
    "table",
    "tbody",
    "thead",
    "tfoot",
    "tr",
    "td",
    "th",
    "ul",
    "br",
];

fn is_block_boundary(tag: &str) -> bool {
    BLOCK_BOUNDARY_TAGS.contains(&tag)
}

fn kept_href(node: NodeRef<'_>) -> Option<String> {
    let href = attr(node, "href");
    let href = href.trim();
    if href.is_empty() {
        return None;
    }
    let compact: String = href
        .chars()
        .filter(|ch| !ch.is_whitespace() && !ch.is_control())
        .collect();
    let lower = compact.to_ascii_lowercase();
    if lower.starts_with("#cite_note")
        || lower.starts_with("javascript:")
        || lower.starts_with("data:")
        || lower.starts_with("vbscript:")
    {
        return None;
    }
    Some(href.to_string())
}

fn table_caption(table: NodeRef<'_>) -> String {
    table
        .children()
        .into_iter()
        .find(|child| tag_name(*child) == "caption")
        .map(|caption| cell_content(caption).html)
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

/// Whether a table element is hidden from readers. The inline-style and ARIA
/// meaning comes from the shared noise predicate; `hidden` and `noprint` are
/// table-only because the noise pass deliberately keeps `hidden` subtrees.
fn is_hidden_in_table(node: NodeRef<'_>) -> bool {
    node.is_element()
        && (node.has_attr("hidden") || node.has_class("noprint") || crate::noise::is_hidden(&node))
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

fn escape_html_attr(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn push_escaped_text_char(out: &mut String, ch: char) {
    match ch {
        '&' => out.push_str("&amp;"),
        '<' => out.push_str("&lt;"),
        '>' => out.push_str("&gt;"),
        _ => out.push(ch),
    }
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

    #[test]
    fn block_boundaries_separate_without_gluing_inline_text() {
        let doc = Document::from(
            r#"<html><body><table><tr><td><div>10 mg</div><div>20 mg</div></td></tr></table></body></html>"#,
        );
        let cell = *doc.select("td").nodes().first().unwrap();
        assert_eq!(cell_content(cell).text, "10 mg, 20 mg");

        let doc = Document::from(
            r#"<html><body><table><tr><td><b>Linux</b> Foundation</td></tr></table></body></html>"#,
        );
        let cell = *doc.select("td").nodes().first().unwrap();
        assert_eq!(cell_content(cell).text, "Linux Foundation");
    }

    #[test]
    fn article_and_section_siblings_get_block_boundary() {
        let doc = Document::from(
            r#"<html><body><table><tr><td><article>Alpha</article><section>Beta</section></td></tr></table></body></html>"#,
        );
        let cell = *doc.select("td").nodes().first().unwrap();
        assert_eq!(cell_content(cell).text, "Alpha, Beta");

        let doc = Document::from(
            r#"<html><body><table><tr><td><article>Alpha</article><article>Beta</article></td></tr></table></body></html>"#,
        );
        let cell = *doc.select("td").nodes().first().unwrap();
        assert_eq!(cell_content(cell).text, "Alpha, Beta");
    }

    #[test]
    fn hidden_style_matches_only_whole_declarations_in_key_value_tables() {
        let doc = Document::from(
            r#"<html><body><table class="infobox"><tbody>
            <tr><th>Custom</th><td>keep custom<span style="--mobile-display: none"> custom suffix</span></td></tr>
            <tr><th>Prefixed</th><td>keep prefixed<span style="x-display:none"> prefixed suffix</span></td></tr>
            <tr><th>Display</th><td>shown<span style="DISPLAY : none !important"> display hidden</span></td></tr>
            <tr><th>Visibility</th><td>shown<span style="color:red; visibility:hidden"> visibility hidden</span></td></tr>
            <tr><th>License</th><td>MIT</td></tr>
            </tbody></table></body></html>"#,
        );
        let table = *doc.select("table").nodes().first().unwrap();
        let lines = key_value_lines(table).unwrap();

        assert!(
            lines
                .iter()
                .any(|line| line == "Custom: keep custom custom suffix")
        );
        assert!(
            lines
                .iter()
                .any(|line| line == "Prefixed: keep prefixed prefixed suffix")
        );
        assert!(lines.iter().any(|line| line == "Display: shown"));
        assert!(lines.iter().any(|line| line == "Visibility: shown"));
        assert!(lines.iter().any(|line| line == "License: MIT"));
    }

    #[test]
    fn display_none_with_extra_whitespace_is_hidden_in_noise_and_tables() {
        let noise_doc = Document::from(
            r#"<html><body><div style="display:  none">Hidden noise</div><div>Visible</div></body></html>"#,
        );
        crate::noise::remove_noise(&noise_doc);
        let html = noise_doc.html();
        assert!(!html.contains("Hidden noise"));
        assert!(html.contains("Visible"));

        let table_doc = Document::from(
            r#"<html><body><table class="infobox"><tr><th>Dose</th><td>10 mg<span style="display:  none"> hidden dose</span></td></tr><tr><th>License</th><td>MIT</td></tr></table></body></html>"#,
        );
        prepare_dom(&table_doc);
        let html = table_doc.html();
        assert!(html.contains("Dose: 10 mg"));
        assert!(!html.contains("hidden dose"));
    }
}
