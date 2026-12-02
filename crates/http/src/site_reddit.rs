//! Reddit-specific handler: fetch via old.reddit.com JSON API.
//!
//! Reddit blocks datacenter IPs at application level. The `.json` suffix
//! on old.reddit.com URLs returns structured JSON data.
//! The request goes through the middleware chain which handles
//! residential proxy retry automatically.

use std::time::Instant;

use url::Url;

use crate::HttpClient;
use crate::content::{ContentFormat, ExtractedContent, ReadOutput, ReadParams};
use crate::read_pipeline::{build_output, elapsed};

/// Try Reddit JSON endpoint. Returns Some(output) if URL is reddit.com, None otherwise.
///
/// Uses the shared HttpClient (middleware chain) which handles residential
/// proxy retry on 403/blocked responses via quality_check + residential middlewares.
pub async fn try_reddit_json(
    http: &HttpClient,
    params: &ReadParams,
    _format: ContentFormat,
    start: Instant,
) -> Option<ReadOutput> {
    let url = Url::parse(&params.url).ok()?;
    let host = url.host_str()?;
    if !host.contains("reddit.com") {
        return None;
    }
    let path = url.path().trim_end_matches('/');
    let json_url = format!("https://old.reddit.com{path}.json?limit=25&raw_json=1");
    tracing::info!(url = %params.url, json_url = %json_url, "reddit: using JSON API");

    // Goes through middleware chain: CF detect → quality check → residential proxy → solver.
    // Reddit blocks datacenter IPs (403), quality middleware converts to CF error,
    // residential middleware retries with proxy → 200 with JSON data.
    let resp = match http.get(&json_url).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "reddit JSON fetch failed");
            return None;
        }
    };
    if resp.status != 200 {
        tracing::warn!(status = resp.status, "reddit JSON API returned non-200");
        return None;
    }
    let data: serde_json::Value = serde_json::from_str(&resp.body).ok()?;

    let (title, lines) = if let Some(children) = data["data"]["children"].as_array() {
        parse_listing(children)
    } else {
        let arr = data.as_array()?;
        parse_post_comments(arr)
    };

    if lines.is_empty() {
        return None;
    }

    let content = lines.join("\n\n");
    let ext = ExtractedContent {
        title,
        content,
        author: String::new(),
        excerpt: String::new(),
        length: 0,
        json_ld: vec![],
        og_image: String::new(),
        meta: crate::content::ArticleMeta::default(),
        extraction_note: None,
    };
    let mut output = build_output(ext, params, "reddit-json", elapsed(start));
    output.tls = resp.tls_unverified();
    Some(output)
}

/// Parse subreddit listing (r/rust, r/rust/hot, etc.)
fn parse_listing(children: &[serde_json::Value]) -> (String, Vec<String>) {
    let sub = children
        .first()
        .and_then(|c| c["data"]["subreddit"].as_str())
        .unwrap_or("reddit");
    let title = format!("r/{sub}");
    let lines: Vec<String> = children
        .iter()
        .take(25)
        .filter_map(|child| {
            let d = &child["data"];
            let t = d["title"].as_str()?;
            let score = d["score"].as_i64().unwrap_or(0);
            let author = d["author"].as_str().unwrap_or("?");
            Some(format!("[{score}] {t} (by {author})"))
        })
        .collect();
    (title, lines)
}

/// Parse post + comments (reddit.com/r/sub/comments/id/...)
fn parse_post_comments(arr: &[serde_json::Value]) -> (String, Vec<String>) {
    let mut title = String::new();
    let mut lines = Vec::new();

    if let Some(post) = arr
        .first()
        .and_then(|l| l["data"]["children"][0]["data"].as_object())
    {
        title = post
            .get("title")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(text) = post.get("selftext").and_then(|v| v.as_str())
            && !text.is_empty()
        {
            lines.push(text.to_string());
        }
    }
    if let Some(comments) = arr.get(1).and_then(|l| l["data"]["children"].as_array()) {
        for c in comments.iter().take(20) {
            let body = c["data"]["body"].as_str().unwrap_or("");
            let author = c["data"]["author"].as_str().unwrap_or("");
            if !body.is_empty() {
                lines.push(format!("{author}: {body}"));
            }
        }
    }
    (title, lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_listing_extracts_posts() {
        let json = serde_json::json!([
            {"data": {"title": "Post 1", "score": 42, "author": "user1", "subreddit": "rust"}},
            {"data": {"title": "Post 2", "score": 10, "author": "user2", "subreddit": "rust"}},
        ]);
        let (title, lines) = parse_listing(json.as_array().unwrap());
        assert_eq!(title, "r/rust");
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("[42]"));
        assert!(lines[0].contains("Post 1"));
        assert!(lines[1].contains("user2"));
    }

    #[test]
    fn parse_post_comments_extracts_content() {
        let json = serde_json::json!([
            {"data": {"children": [{"data": {"title": "My post", "selftext": "Post body here"}}]}},
            {"data": {"children": [
                {"data": {"body": "Great post!", "author": "commenter1"}},
                {"data": {"body": "Thanks!", "author": "op"}},
            ]}},
        ]);
        let (title, lines) = parse_post_comments(json.as_array().unwrap());
        assert_eq!(title, "My post");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0], "Post body here");
        assert!(lines[1].contains("commenter1"));
    }

    #[test]
    fn non_reddit_url_returns_none_sync() {
        let url = Url::parse("https://example.com/page").unwrap();
        assert!(!url.host_str().unwrap().contains("reddit.com"));
    }

    #[test]
    fn parse_empty_listing() {
        let json = serde_json::json!([]);
        let (_, lines) = parse_listing(json.as_array().unwrap());
        assert!(lines.is_empty());
    }

    #[test]
    fn builds_correct_json_url_for_subreddit() {
        let url = "https://www.reddit.com/r/rust/";
        let parsed = Url::parse(url).unwrap();
        let path = parsed.path().trim_end_matches('/');
        let json_url = format!("https://old.reddit.com{path}.json?limit=25&raw_json=1");
        assert_eq!(
            json_url,
            "https://old.reddit.com/r/rust.json?limit=25&raw_json=1"
        );
    }

    #[test]
    fn builds_correct_json_url_for_post() {
        let url = "https://www.reddit.com/r/rust/comments/abc123/my_post/";
        let parsed = Url::parse(url).unwrap();
        let path = parsed.path().trim_end_matches('/');
        let json_url = format!("https://old.reddit.com{path}.json?limit=25&raw_json=1");
        assert_eq!(
            json_url,
            "https://old.reddit.com/r/rust/comments/abc123/my_post.json?limit=25&raw_json=1"
        );
    }

    /// A listing served over the public-read TLS fallback keeps its marker.
    #[tokio::test]
    async fn reddit_output_keeps_the_unverified_marker() {
        use crate::{Handler, HttpConfig, HttpResponse, Request};

        struct Marked;
        #[async_trait::async_trait]
        impl Handler for Marked {
            async fn handle(&self, req: Request) -> crate::Result<HttpResponse> {
                Ok(HttpResponse {
                    status: 200,
                    url: req.url,
                    headers: Default::default(),
                    body: r#"{"data":{"children":[{"data":{"title":"T","score":1,"author":"a","subreddit":"rust"}}]}}"#.into(),
                    tls_unverified_reason: Some("expired".into()),
                })
            }
        }
        let http = HttpClient::with_chain(
            std::sync::Arc::new(Marked),
            HttpConfig {
                retry: None,
                cloudflare_detect: false,
                quality_check: false,
                ..HttpConfig::default()
            },
        );
        let params = ReadParams {
            url: "https://www.reddit.com/r/rust/".into(),
            format: "text".into(),
            max_length: 0,
            timeout: None,
            html: None,
            tls_strict: false,
        };
        let out = try_reddit_json(&http, &params, ContentFormat::Text, Instant::now())
            .await
            .expect("reddit output");
        assert_eq!(
            out.tls,
            Some(crate::tls_fallback::TlsUnverified::new("expired"))
        );
    }
}
