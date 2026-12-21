//! v1's whole-document HTML scanner, kept only as a test oracle for
//! [`stream`](super::stream).

use super::classify::{collapse_ws, decode_entities_into, Extracted, BLOCK, SKIP_CONTENT};

pub fn extract(html: &str) -> Extracted {
    let lower = html.to_ascii_lowercase(); // same byte offsets as `html`
    let bytes = html.as_bytes();
    let mut out = Extracted::default();
    let mut raw_text = String::with_capacity(html.len() / 4);
    let mut nofollow_page = false;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let end = html[i..].find('<').map_or(html.len(), |j| i + j);
            decode_entities_into(&html[i..end], &mut raw_text);
            i = end;
            continue;
        }
        if lower[i..].starts_with("<!--") {
            i = lower[i + 4..]
                .find("-->")
                .map_or(html.len(), |j| i + 4 + j + 3);
            continue;
        }
        let Some(tag_end) = tag_end(bytes, i) else {
            break; // unterminated tag: ignore the rest
        };
        let closing = bytes.get(i + 1) == Some(&b'/');
        let name_start = if closing { i + 2 } else { i + 1 };
        let name_len = lower[name_start..tag_end]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        let name = &lower[name_start..name_start + name_len];
        let attrs = &html[name_start + name_len..tag_end];

        if !closing && SKIP_CONTENT.contains(&name) {
            let close = format!("</{name}");
            let content_end = lower[tag_end..]
                .find(&close)
                .map_or(html.len(), |j| tag_end + j);
            if name == "script" {
                out.script_bytes += content_end - tag_end;
            }
            i = lower[content_end..]
                .find('>')
                .map_or(html.len(), |j| content_end + j + 1);
            continue;
        }
        if !closing && name == "title" && out.title.is_none() {
            let end = lower[tag_end..]
                .find("</title")
                .map_or(html.len(), |j| tag_end + j);
            let mut t = String::new();
            decode_entities_into(&html[tag_end + 1..end.max(tag_end + 1)], &mut t);
            let t = collapse_ws(&t);
            if !t.is_empty() {
                out.title = Some(t);
            }
            i = lower[end..].find('>').map_or(html.len(), |j| end + j + 1);
            continue;
        }
        if !closing {
            match name {
                "a" => {
                    if let Some(href) = attr(attrs, "href") {
                        let rel = attr(attrs, "rel").unwrap_or_default().to_ascii_lowercase();
                        if !rel.split_whitespace().any(|r| r == "nofollow") {
                            out.links.push(href);
                        }
                    }
                }
                "base" if out.base.is_none() => out.base = attr(attrs, "href"),
                "meta" => {
                    if let (Some(n), Some(c)) = (attr(attrs, "name"), attr(attrs, "content")) {
                        out.meta
                            .push((n.to_ascii_lowercase(), c.to_ascii_lowercase()));
                    }
                    let is_robots =
                        attr(attrs, "name").is_some_and(|n| n.eq_ignore_ascii_case("robots"));
                    let content = attr(attrs, "content")
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    if is_robots && (content.contains("nofollow") || content.contains("none")) {
                        nofollow_page = true;
                    }
                }
                _ => {}
            }
        }
        if BLOCK.contains(&name) {
            raw_text.push('\n');
        } else {
            raw_text.push(' ');
        }
        i = tag_end + 1;
    }

    if nofollow_page {
        out.links.clear();
    }
    out.text = raw_text
        .lines()
        .map(collapse_ws)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    out
}

/// Index of the `>` closing the tag that starts at `start`, skipping quoted
/// attribute values.
fn tag_end(bytes: &[u8], start: usize) -> Option<usize> {
    let mut quote = None;
    for (j, &b) in bytes.iter().enumerate().skip(start + 1) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(j),
            None => {}
        }
    }
    None
}

/// Value of attribute `name` in a tag's attribute text, entity-decoded.
fn attr(attrs: &str, name: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let b = lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = lower[from..].find(name) {
        let at = from + rel;
        from = at + name.len();
        let boundary = at == 0 || b[at - 1].is_ascii_whitespace() || b[at - 1] == b'/';
        let mut j = at + name.len();
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if !boundary || b.get(j) != Some(&b'=') {
            continue;
        }
        j += 1;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        let raw = match b.get(j) {
            Some(&q @ (b'"' | b'\'')) => {
                let end = attrs[j + 1..]
                    .find(q as char)
                    .map_or(attrs.len(), |k| j + 1 + k);
                &attrs[j + 1..end]
            }
            Some(_) => {
                let end = attrs[j..]
                    .find(|c: char| c.is_ascii_whitespace() || c == '>')
                    .map_or(attrs.len(), |k| j + k);
                &attrs[j..end]
            }
            None => "",
        };
        let mut v = String::new();
        decode_entities_into(raw.trim(), &mut v);
        return Some(v);
    }
    None
}
