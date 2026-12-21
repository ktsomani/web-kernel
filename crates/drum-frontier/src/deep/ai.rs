//! What a site says about AI use, as short labels for the `ai_signals`
//! column: `robots:` ones come from robots.txt, the others with the page.

use url::Url;

use crate::census::signals::{
    bot_verdicts, header_content_usage, robots_content_usage, robots_signals, Usage,
};
use crate::crawl::stream::Page;

fn usage(from: &str, u: Usage) -> impl Iterator<Item = String> + '_ {
    u.into_iter().map(move |(label, yes)| {
        format!(
            "{from}:content-usage:{label}={}",
            if yes { "y" } else { "n" }
        )
    })
}

pub(super) fn in_robots(body: &str, url: &Url) -> Vec<String> {
    let Ok(root) = url.join("/") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    // Bots shut out by name, where crawlers in general are not.
    let verdicts = bot_verdicts(body, &root);
    if !verdicts.iter().any(|v| v.bot == "*" && v.blocked) {
        let shut = verdicts.iter().filter(|v| v.blocked);
        out.extend(shut.map(|v| format!("robots:blocks:{}", v.bot)));
    }
    let s = robots_signals(body);
    for (k, v) in s.content_signal {
        out.push(format!("robots:content-signal:{k}={v}"));
    }
    if s.cf_managed {
        out.push("robots:cloudflare-managed".into());
    }
    if !s.licenses.is_empty() {
        out.push("robots:license".into());
    }
    out.extend(usage(
        "robots",
        robots_content_usage(body, &root).unwrap_or_default(),
    ));
    out
}

pub(super) fn in_page(headers: &[(String, String)], page: Option<&Page>) -> Vec<String> {
    let mut out: Vec<String> =
        usage("header", header_content_usage(headers).unwrap_or_default()).collect();
    let mut tags = |from: &str, value: &str| {
        for t in value
            .split([',', ':'])
            .map(|t| t.trim().to_ascii_lowercase())
        {
            let label = format!("{from}:{t}");
            if matches!(t.as_str(), "noai" | "noimageai") && !out.contains(&label) {
                out.push(label);
            }
        }
    };
    for (_, v) in headers.iter().filter(|(k, _)| k == "x-robots-tag") {
        tags("header", v);
    }
    let meta = page.map(|p| p.content.meta.as_slice()).unwrap_or_default();
    for (_, v) in meta
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("robots"))
    {
        tags("meta", v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels() {
        let url = Url::parse("https://a.test/robots.txt").unwrap();
        let robots = "User-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nAllow: /\nContent-Signal: search=yes, ai-train=no\nContent-Usage: train-ai=n\n";
        assert_eq!(
            in_robots(robots, &url),
            [
                "robots:blocks:GPTBot",
                "robots:content-signal:ai-train=no",
                "robots:content-signal:search=yes",
                "robots:content-usage:train-ai=n"
            ]
        );
        assert!(
            in_robots("User-agent: *\nDisallow: /\n", &url).is_empty(),
            "not about AI"
        );
        let headers = [("x-robots-tag".to_owned(), "noai, noimageai".to_owned())];
        let page = Page::parse("<meta name=robots content='noindex, noai'><p>x");
        assert_eq!(
            in_page(&headers, Some(&page)),
            ["header:noai", "header:noimageai", "meta:noai"]
        );
    }
}
