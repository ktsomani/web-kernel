//! Escalation classifier: decide what a fetched page needs next.
//!
//! - `OK_HTML`: real content; its clean text is extracted.
//! - `UNCHANGED_304`: the server confirmed our cached copy is current.
//! - `NEEDS_JS`: almost no visible text plus client-rendering markers
//!   (`__NEXT_DATA__`, `__NUXT__`, an empty `#root`/`#app`, ...): a headless
//!   browser would see more.
//! - `SOFT_BLOCKED`: a `200` that is really a bot wall (Cloudflare challenge,
//!   CAPTCHA interstitial, ...).
//!
//! Markers are split by strength. Strong ones only appear on challenge pages
//! (Cloudflare's `cf-mitigated: challenge` header or `_cf_chl_opt` object,
//! DataDome's `captcha-delivery.com` iframe) and always count. Wall wording
//! ("verify you are human", a "Just a moment..." title) counts on pages with
//! under 1,500 characters of text. Widgets and scripts (a reCAPTCHA div,
//! Cloudflare's bot-detection script) also sit on ordinary pages, so they
//! count only under 250 characters: a short article with a CAPTCHA-guarded
//! contact form stays `OK_HTML`.
//!
//! The HTML handling is a small purpose-built scanner, not a full parser: it
//! drops `script`/`style`/`noscript`/`template`/`svg`, comments and tags,
//! decodes common entities, keeps block boundaries as line breaks, and
//! collects `<a href>` links honouring `rel=nofollow`, `<base href>` and
//! `<meta name=robots content=nofollow>`.

/// Visible-text length under which a page counts as "nearly empty".
pub const TINY_TEXT_CHARS: usize = 250;
/// Visible-text length under which weak bot-wall markers count.
pub const WALL_TEXT_CHARS: usize = 1_500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PageClass {
    OkHtml,
    Unchanged304,
    NeedsJs,
    SoftBlocked,
}

impl PageClass {
    pub fn as_str(self) -> &'static str {
        match self {
            PageClass::OkHtml => "OK_HTML",
            PageClass::Unchanged304 => "UNCHANGED_304",
            PageClass::NeedsJs => "NEEDS_JS",
            PageClass::SoftBlocked => "SOFT_BLOCKED",
        }
    }

    /// Whether the page should go to `escalate.jsonl`.
    pub fn escalate(self) -> bool {
        matches!(self, PageClass::NeedsJs | PageClass::SoftBlocked)
    }
}

/// Result of classifying one response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Classified {
    pub class: PageClass,
    pub title: Option<String>,
    /// Clean visible text (filled for `OK_HTML` only).
    pub text: String,
    /// Characters of visible text found.
    pub text_chars: usize,
    /// Markers that drove the decision.
    pub reasons: Vec<&'static str>,
    /// Raw `<a href>` values (`OK_HTML` only), minus nofollow.
    pub links: Vec<String>,
    /// `<base href>`, if the page set one.
    pub base: Option<String>,
    /// The page asked not to be indexed (meta robots or X-Robots-Tag).
    /// Its text is withheld; it is still fetched and its links followed
    /// unless it also says nofollow.
    pub noindex: bool,
}

/// Indexing directives a page set for us.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Directives {
    pub noindex: bool,
    pub nofollow: bool,
}

impl Directives {
    fn add(&mut self, list: &str) {
        for d in list.split(',').map(|d| d.trim().to_ascii_lowercase()) {
            match d.as_str() {
                "noindex" => self.noindex = true,
                "nofollow" => self.nofollow = true,
                "none" => {
                    self.noindex = true;
                    self.nofollow = true;
                }
                _ => {}
            }
        }
    }
}

/// Directives that carry a value after a colon, so a leading `word:` in
/// an X-Robots-Tag is not necessarily a user-agent prefix.
const VALUED_DIRECTIVES: &[&str] = &[
    "unavailable_after",
    "max-snippet",
    "max-image-preview",
    "max-video-preview",
];

/// `X-Robots-Tag` headers that apply to us: unprefixed ones, and ones
/// prefixed with our product token (`drum-frontier: noindex`). Headers
/// addressed to other bots (`googlebot: noindex`) are ignored.
pub fn header_directives(headers: &[(String, String)], token: &str) -> Directives {
    let mut d = Directives::default();
    for (_, value) in headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("x-robots-tag"))
    {
        let (agent, list) = match value.split_once(':') {
            Some((a, rest))
                if !a.trim().is_empty()
                    && !a.contains([',', ' '])
                    && !VALUED_DIRECTIVES.contains(&a.trim().to_ascii_lowercase().as_str()) =>
            {
                (Some(a.trim().to_ascii_lowercase()), rest)
            }
            _ => (None, value.as_str()),
        };
        if agent
            .as_deref()
            .is_none_or(|a| !token.is_empty() && a == token)
        {
            d.add(list);
        }
    }
    d
}

/// `<meta name="robots">` and `<meta name="<our token>">` directives.
pub fn meta_directives(meta: &[(String, String)], token: &str) -> Directives {
    let mut d = Directives::default();
    for (name, content) in meta {
        if name == "robots" || (!token.is_empty() && name == token) {
            d.add(content);
        }
    }
    d
}

/// Classify a response as a generic crawler (only unprefixed and
/// `robots` directives apply). `headers` are (lower-case name, value) pairs.
pub fn classify(status: u16, headers: &[(String, String)], body: &str) -> Classified {
    classify_as(status, headers, body, "")
}

/// Classify a response for the crawler whose robots product token is
/// `token`, so bot-specific meta tags and X-Robots-Tag headers count.
pub fn classify_as(
    status: u16,
    headers: &[(String, String)],
    body: &str,
    token: &str,
) -> Classified {
    let token = token.to_ascii_lowercase();
    let mut dir = header_directives(headers, &token);
    if status == 304 {
        return Classified {
            class: PageClass::Unchanged304,
            title: None,
            text: String::new(),
            text_chars: 0,
            reasons: vec!["304 Not Modified"],
            links: Vec::new(),
            base: None,
            noindex: dir.noindex,
        };
    }
    let page = extract(body);
    let from_meta = meta_directives(&page.meta, &token);
    dir.noindex |= from_meta.noindex;
    dir.nofollow |= from_meta.nofollow;
    let text_chars = page.text.chars().count();
    let lower = body.to_ascii_lowercase();
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.to_ascii_lowercase())
    };

    let mut reasons = Vec::new();
    // Any 2xx: AWS WAF and some Anubis setups send their challenge as 202.
    if (200..300).contains(&status) {
        if header("cf-mitigated").is_some_and(|v| v.contains("challenge")) {
            reasons.push("header cf-mitigated: challenge");
        }
        for (needle, why) in STRONG_WALL {
            if lower.contains(needle) {
                reasons.push(*why);
            }
        }
        // Widgets and scripts also sit on ordinary pages: only a page that
        // is essentially nothing else counts.
        if text_chars < TINY_TEXT_CHARS {
            for (needle, why) in WALL_WIDGETS {
                if lower.contains(needle) {
                    reasons.push(*why);
                }
            }
        }
        // Wall wording and titles: a short page saying it.
        if text_chars < WALL_TEXT_CHARS {
            for (needle, why) in WALL_PHRASES {
                if lower.contains(needle) {
                    reasons.push(*why);
                }
            }
            if page.title.as_deref().is_some_and(|t| {
                WALL_TITLES
                    .iter()
                    .any(|w| t.to_ascii_lowercase().contains(w))
            }) {
                reasons.push("bot-wall page title");
            }
        }
    }
    if !reasons.is_empty() {
        return Classified {
            class: PageClass::SoftBlocked,
            title: page.title,
            text: String::new(),
            text_chars,
            reasons,
            links: Vec::new(),
            base: None,
            noindex: dir.noindex,
        };
    }

    if text_chars < TINY_TEXT_CHARS {
        for (needle, why) in JS_MARKERS {
            if lower.contains(needle) {
                reasons.push(*why);
            }
        }
        if body.len() > 2_000 && page.script_bytes * 2 > body.len() {
            reasons.push("scripts are over half the document");
        }
        if !reasons.is_empty() {
            return Classified {
                class: PageClass::NeedsJs,
                title: page.title,
                text: String::new(),
                text_chars,
                reasons,
                links: Vec::new(),
                base: None,
                noindex: dir.noindex,
            };
        }
    }

    Classified {
        class: PageClass::OkHtml,
        title: page.title,
        text: page.text,
        text_chars,
        reasons,
        links: if dir.nofollow { Vec::new() } else { page.links },
        base: page.base,
        noindex: dir.noindex,
    }
}

const STRONG_WALL: &[(&str, &str)] = &[
    ("_cf_chl_opt", "Cloudflare challenge (_cf_chl_opt)"),
    ("cf-browser-verification", "Cloudflare browser verification"),
    ("captcha-delivery.com", "DataDome CAPTCHA"),
    ("px-captcha", "PerimeterX CAPTCHA"),
];

const WALL_WIDGETS: &[(&str, &str)] = &[
    (
        "/cdn-cgi/challenge-platform/",
        "Cloudflare challenge platform script",
    ),
    (
        "challenges.cloudflare.com/turnstile",
        "Cloudflare Turnstile",
    ),
    ("g-recaptcha", "reCAPTCHA widget"),
    ("hcaptcha.com", "hCaptcha widget"),
    ("_incapsula_resource", "Imperva/Incapsula"),
    ("awswaf", "AWS WAF challenge"),
    ("/_fs-ch-", "Fastly client challenge"),
    ("__js_p_", "JavaScript cookie challenge (__js_p_)"),
    ("lsrecaptcha-form", "LiteSpeed reCAPTCHA"),
    // On longer pages this is ordinary form wording.
    ("you are not a robot", "\"you are not a robot\""),
];

const WALL_PHRASES: &[(&str, &str)] = &[
    ("verify you are human", "\"verify you are human\""),
    ("are you a robot", "\"are you a robot\""),
    ("unusual traffic from your computer", "\"unusual traffic\""),
    (
        "enable javascript and cookies to continue",
        "\"enable JavaScript and cookies\"",
    ),
    ("checking your browser", "\"checking your browser\""),
    (
        "your browser is being verified",
        "\"your browser is being verified\"",
    ),
    (
        "the requested url was rejected",
        "\"the requested URL was rejected\" (WAF)",
    ),
    ("/.within.website/x/", "Anubis proof-of-work challenge"),
];

const WALL_TITLES: &[&str] = &[
    "just a moment",
    "attention required",
    "access denied",
    "security check",
    "are you a robot",
    "captcha",
    "client challenge",
    "bot verification",
    "request rejected",
    "making sure you're not a bot",
];

const JS_MARKERS: &[(&str, &str)] = &[
    ("id=\"__next_data__\"", "__NEXT_DATA__"),
    ("window.__nuxt__", "__NUXT__"),
    ("window.__initial_state__", "__INITIAL_STATE__"),
    ("window.__apollo_state__", "__APOLLO_STATE__"),
    ("<div id=\"root\"></div>", "empty #root"),
    ("<div id=\"app\"></div>", "empty #app"),
    ("<div id=\"__next\"></div>", "empty #__next"),
    ("<app-root></app-root>", "empty <app-root>"),
    ("ng-version=", "Angular app"),
    ("data-reactroot", "React root"),
    (
        "you need to enable javascript",
        "\"enable JavaScript\" notice",
    ),
];

// ---- HTML scanning ------------------------------------------------------------

/// What the scanner pulled out of a document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extracted {
    pub title: Option<String>,
    pub text: String,
    /// `<a href>` values in document order (raw, unresolved), minus
    /// `rel=nofollow`. Empty if the page says `<meta name=robots nofollow>`.
    pub links: Vec<String>,
    /// `<base href>`, if any.
    pub base: Option<String>,
    pub script_bytes: usize,
    /// Every `<meta name=... content=...>` pair, lower-cased.
    pub meta: Vec<(String, String)>,
}

const SKIP_CONTENT: &[&str] = &[
    "script", "style", "noscript", "template", "svg", "iframe", "object",
];
const BLOCK: &[&str] = &[
    "p",
    "div",
    "br",
    "li",
    "ul",
    "ol",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "tr",
    "td",
    "th",
    "table",
    "section",
    "article",
    "header",
    "footer",
    "nav",
    "aside",
    "main",
    "blockquote",
    "pre",
    "hr",
    "dd",
    "dt",
    "figcaption",
    "form",
];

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

fn collapse_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decode `&amp;`-style and numeric character references.
fn decode_entities_into(s: &str, out: &mut String) {
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';').filter(|&k| k <= 10);
        let decoded = semi.and_then(|k| {
            let ent = &after[..k];
            let c = match ent {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                "nbsp" => ' ',
                _ => {
                    let num = ent.strip_prefix('#')?;
                    let code = match num.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => num.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, k))
        });
        match decoded {
            Some((c, k)) => {
                out.push(c);
                rest = &after[k + 1..];
            }
            None => {
                out.push('&');
                rest = after;
            }
        }
    }
    out.push_str(rest);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdr(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn article(extra: &str) -> String {
        let para = "<p>The committee published its findings after a year of hearings, \
            interviews and site visits across the region. Its report recommends new \
            maintenance schedules, an independent safety office, and public quarterly \
            updates on every open repair order.</p>";
        format!(
            "<!doctype html><html><head><title>Bridge report &amp; findings</title>\
             <style>p{{color:red}}</style><script>var x = '<p>not text</p>';</script></head>\
             <body><nav><a href=\"/\">Home</a></nav><article><h1>Report</h1>{}{extra}</article></body></html>",
            para.repeat(3)
        )
    }

    #[test]
    fn ok_html_extracts_clean_text() {
        let c = classify(200, &[], &article(""));
        assert_eq!(c.class, PageClass::OkHtml);
        assert_eq!(c.title.as_deref(), Some("Bridge report & findings"));
        assert!(c.text.starts_with("Home\nReport\nThe committee published"));
        assert!(!c.text.contains("not text"));
        assert!(!c.text.contains("color"));
        assert!(c.text_chars > 600);
    }

    #[test]
    fn not_modified() {
        assert_eq!(classify(304, &[], "").class, PageClass::Unchanged304);
    }

    #[test]
    fn cloudflare_challenge_is_soft_blocked() {
        let page = "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>\
            <div class=\"main-wrapper\"><noscript>Enable JavaScript and cookies to continue</noscript>\
            </div><script>(function(){window._cf_chl_opt={cvId: '3',cZone: 'example.com'};\
            var a = document.createElement('script');a.src = '/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1';\
            })();</script></body></html>";
        let c = classify(200, &hdr(&[("cf-mitigated", "challenge")]), page);
        assert_eq!(c.class, PageClass::SoftBlocked);
        assert!(c.reasons.contains(&"header cf-mitigated: challenge"));
        assert!(c.reasons.contains(&"Cloudflare challenge (_cf_chl_opt)"));
        assert!(c.reasons.contains(&"bot-wall page title"));
    }

    #[test]
    fn captcha_interstitial_is_soft_blocked() {
        let page = "<html><head><title>Security check</title></head><body><h1>Please verify you are human</h1>\
            <div class=\"g-recaptcha\" data-sitekey=\"x\"></div></body></html>";
        assert_eq!(classify(200, &[], page).class, PageClass::SoftBlocked);
        let datadome = "<html><body><iframe src=\"https://geo.captcha-delivery.com/captcha/?initialCid=x\"></iframe></body></html>";
        assert_eq!(classify(200, &[], datadome).class, PageClass::SoftBlocked);
    }

    #[test]
    fn captcha_widget_under_a_real_article_is_fine() {
        let page = article(
            "<form><div class=\"g-recaptcha\"></div></form>\
            <script src=\"/cdn-cgi/challenge-platform/scripts/jsd/main.js\"></script>",
        );
        let c = classify(200, &[], &page);
        assert_eq!(c.class, PageClass::OkHtml, "{:?}", c.reasons);
    }

    #[test]
    fn wall_markers_only_count_on_200() {
        let page = "<html><head><title>Just a moment...</title></head><body></body></html>";
        assert_eq!(classify(200, &[], page).class, PageClass::SoftBlocked);
        assert_eq!(classify(404, &[], page).class, PageClass::OkHtml);
    }

    #[test]
    fn next_js_shell_needs_js() {
        let page = "<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=\"__next\"></div>\
            <script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"pageProps\":{}}}</script>\
            <script src=\"/_next/static/chunks/main.js\" async></script></body></html>";
        let c = classify(200, &[], page);
        assert_eq!(c.class, PageClass::NeedsJs);
        assert!(c.reasons.contains(&"__NEXT_DATA__"));
        assert!(c.reasons.contains(&"empty #__next"));
    }

    #[test]
    fn empty_root_and_script_heavy_pages_need_js() {
        let cra = "<html><head><title>App</title></head><body><noscript>You need to enable JavaScript to run this app.</noscript>\
            <div id=\"root\"></div><script src=\"/static/js/main.js\"></script></body></html>";
        assert_eq!(classify(200, &[], cra).class, PageClass::NeedsJs);
        let heavy = format!(
            "<html><body><p>Loading</p><script>{}</script></body></html>",
            "x=1;".repeat(1000)
        );
        assert_eq!(classify(200, &[], &heavy).class, PageClass::NeedsJs);
    }

    #[test]
    fn server_rendered_next_page_is_ok() {
        // __NEXT_DATA__ with real text: SSR worked, no browser needed.
        let page = article("<script id=\"__NEXT_DATA__\" type=\"application/json\">{}</script>");
        assert_eq!(classify(200, &[], &page).class, PageClass::OkHtml);
    }

    #[test]
    fn short_plain_page_is_ok() {
        let c = classify(
            200,
            &[],
            "<html><body><p>Moved to the new office.</p></body></html>",
        );
        assert_eq!(c.class, PageClass::OkHtml);
        assert_eq!(c.text, "Moved to the new office.");
    }

    #[test]
    fn links_respect_nofollow_and_base() {
        let page = "<html><head><base href=\"https://cdn.example.com/docs/\"></head><body>\
            <a href=\"a.html\">A</a> <A HREF='/b?x=1&amp;y=2'>B</A> <a rel=\"nofollow ugc\" href=\"/spam\">S</a>\
            <a name=\"anchor\">no href</a><a href=c.html>C</a><a data-href=\"/fake\" href=\"/d\">D</a></body></html>";
        let e = extract(page);
        assert_eq!(e.base.as_deref(), Some("https://cdn.example.com/docs/"));
        assert_eq!(e.links, ["a.html", "/b?x=1&y=2", "c.html", "/d"]);
        let blocked =
            extract("<meta name=\"robots\" content=\"noindex, nofollow\"><a href=\"/x\">x</a>");
        assert!(blocked.links.is_empty());
    }

    #[test]
    fn scanner_survives_odd_markup() {
        let e = extract("<p title=\"a > b\">x &lt;y&gt; &#169; &#x263A; &bogus; & z</p><!-- <a href=/hidden> --><p>tail");
        assert_eq!(e.text, "x <y> \u{a9} \u{263a} &bogus; & z\ntail");
        assert!(e.links.is_empty());
        assert_eq!(extract("<div unterminated").text, "");
        assert_eq!(extract("").text, "");
    }
}

#[cfg(test)]
mod wall_tests {
    use super::*;

    fn class(html: &str) -> PageClass {
        classify(200, &[], html).class
    }

    /// Trimmed copies of walls the 100K census counted as content.
    #[test]
    fn walls_served_as_200() {
        for html in [
            r#"<html><head><link href="/_fs-ch-1T1wmsGaOgGaSxcX/assets/styles.css" rel="stylesheet"><title>Client Challenge</title></head><body><div id="loading-error">A required part of this site couldn’t load. This may be due to a browser extension, network issues, or browser settings.</div></body></html>"#,
            r#"<html><body><div class="gorizontal-vertikal"><img src="data:image/gif;base64,R0"></div><script>var code = get_param("__js_p_", "int", 0);</script></body></html>"#,
            r#"<html><head><title>Bot Verification</title></head><body><h3>Verifying that you are not a robot...</h3><form id="lsrecaptcha-form" method="POST"></form></body></html>"#,
            "<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br>Your support ID is 6c27</body></html>",
            "<html><body><h1>Security Check</h1><p>Your browser is being verified</p></body></html>",
            "<html><body><p>Checking your browser</p><p>Verifying your connection.</p></body></html>",
            "<html><head><title>Making sure you&#39;re not a bot!</title></head><body><p>Loading...</p></body></html>",
        ] {
            assert_eq!(class(html), PageClass::SoftBlocked, "{html}");
            assert_eq!(classify(202, &[], html).class, PageClass::SoftBlocked, "202: {html}");
        }
    }

    #[test]
    fn the_same_words_on_real_pages_are_content() {
        let filler = "Our guide explains the options in plain language. ";
        // A contact form asking for a tick, on a page with real text.
        let form = format!("<p>{}</p><label>Confirm that you are not a robot</label>", filler.repeat(8));
        assert_eq!(class(&form), PageClass::OkHtml);
        // An article about these walls.
        let article = format!("<p>Sites say \"checking your browser\" first. {}</p>", filler.repeat(40));
        assert_eq!(class(&article), PageClass::OkHtml);
    }
}

#[cfg(test)]
mod noindex_tests {
    use super::*;

    const ARTICLE: &str = "<p>The committee published its findings after a year of hearings, interviews and \
        site visits across the region, recommending new maintenance schedules and an independent safety office \
        with public quarterly updates on every open repair order.</p><a href=\"/next\">next</a>";

    fn page(head: &str) -> String {
        format!("<html><head><title>Report</title>{head}</head><body><article>{ARTICLE}</article></body></html>")
    }

    fn hdr(v: &str) -> Vec<(String, String)> {
        vec![("x-robots-tag".to_owned(), v.to_owned())]
    }

    #[test]
    fn meta_robots_noindex_keeps_links() {
        let c = classify(
            200,
            &[],
            &page("<meta name=\"robots\" content=\"noindex\">"),
        );
        assert_eq!(c.class, PageClass::OkHtml);
        assert!(c.noindex);
        assert_eq!(
            c.links,
            ["/next"],
            "noindex alone does not stop link discovery"
        );
        let none = classify(200, &[], &page("<meta name=\"ROBOTS\" content=\"NONE\">"));
        assert!(
            none.noindex && none.links.is_empty(),
            "none = noindex, nofollow"
        );
    }

    #[test]
    fn meta_for_our_token_only_counts_for_us() {
        let html = page("<meta name=\"drum-frontier\" content=\"noindex, nofollow\">");
        assert!(
            !classify(200, &[], &html).noindex,
            "generic classification ignores bot-specific tags"
        );
        let c = classify_as(200, &[], &html, "drum-frontier");
        assert!(c.noindex && c.links.is_empty());
        let other = page("<meta name=\"googlebot\" content=\"noindex\">");
        assert!(!classify_as(200, &[], &other, "drum-frontier").noindex);
    }

    #[test]
    fn x_robots_tag_header() {
        let tok = "drum-frontier";
        assert!(classify_as(200, &hdr("noindex"), &page(""), tok).noindex);
        assert!(classify_as(200, &hdr("NoIndex, NoFollow"), &page(""), tok)
            .links
            .is_empty());
        assert!(!classify_as(200, &hdr("googlebot: noindex"), &page(""), tok).noindex);
        assert!(classify_as(200, &hdr("drum-frontier: noindex"), &page(""), tok).noindex);
        assert!(
            !classify_as(
                200,
                &hdr("unavailable_after: 25 Jun 2030 15:00:00 PST"),
                &page(""),
                tok
            )
            .noindex
        );
        assert!(!classify_as(200, &hdr("max-snippet: 20, noarchive"), &page(""), tok).noindex);
        let both = vec![
            ("x-robots-tag".to_owned(), "googlebot: nofollow".to_owned()),
            ("X-Robots-Tag".to_owned(), "none".to_owned()),
        ];
        let c = classify_as(200, &both, &page(""), tok);
        assert!(
            c.noindex && c.links.is_empty(),
            "every applicable header counts"
        );
    }

    #[test]
    fn noindex_survives_on_304_and_other_classes() {
        assert!(classify_as(304, &hdr("noindex"), "", "x").noindex);
        let shell = "<html><head><meta name=\"robots\" content=\"noindex\"></head><body><div id=\"root\"></div>\
                     <script id=\"__NEXT_DATA__\">{}</script></body></html>";
        let c = classify(200, &[], shell);
        assert_eq!(c.class, PageClass::NeedsJs);
        assert!(c.noindex);
    }

    #[test]
    fn directive_parsing_edge_cases() {
        let mut d = Directives::default();
        d.add(" noarchive ,nosnippet");
        assert_eq!(d, Directives::default());
        assert_eq!(header_directives(&hdr(""), "x"), Directives::default());
        assert_eq!(
            meta_directives(&[("description".into(), "noindex".into())], "x"),
            Directives::default()
        );
    }
}
