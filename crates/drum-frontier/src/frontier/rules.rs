//! Which URLs may enter the frontier, and in what spelling.
//!
//! [`canonical`] adds one rule to [`url_norm`](crate::url_norm): `ref` is a
//! tracking parameter here. It is kept out of `url_norm` itself because v1
//! stores (DRUM, `delta.tsv`) hold keys computed without it.

use url::Url;

use crate::url_norm::{normalize, NormError, NormalizedUrl};

pub const MAX_URL_LEN: usize = 512;
pub const MAX_PATH_DEPTH: usize = 12;
pub const MAX_QUERY_PARAMS: usize = 6;

const BINARY_EXTENSIONS: &[&str] = &[
    "7z", "aac", "apk", "avi", "avif", "bin", "bmp", "bz2", "css", "csv", "dmg", "doc", "docx",
    "eot", "epub", "exe", "flac", "flv", "gif", "gz", "ico", "iso", "jar", "jpeg", "jpg", "js",
    "json", "m4a", "m4v", "mkv", "mov", "mp3", "mp4", "mpeg", "mpg", "msi", "ogg", "otf", "pdf",
    "pkg", "png", "ppt", "pptx", "rar", "rpm", "rss", "svg", "swf", "tar", "tgz", "tif", "tiff",
    "ttf", "wav", "webm", "webp", "wmv", "woff", "woff2", "xls", "xlsx", "xml", "xz", "zip",
];

const CALENDAR_WORDS: &[&str] = &[
    "cal", "calendar", "events", "event", "agenda", "schedule", "diary",
];

/// Drop `ref=` from an already normalized URL.
pub fn canonical(u: NormalizedUrl) -> Result<NormalizedUrl, NormError> {
    // `https://info@example.com/`: a mistyped address, or credentials we
    // must not use. Either way the page is the one without them.
    if u.as_str().contains('@') {
        if let Ok(mut bare) = Url::parse(u.as_str()) {
            if (!bare.username().is_empty() || bare.password().is_some())
                && bare.set_username("").is_ok()
                && bare.set_password(None).is_ok()
            {
                return canonical(normalize(bare.as_str())?);
            }
        }
    }
    let Some((head, query)) = u.as_str().split_once('?') else {
        return Ok(u);
    };
    let is_ref = |p: &&str| {
        p.split('=')
            .next()
            .is_some_and(|k| k.eq_ignore_ascii_case("ref"))
    };
    if !query.split('&').any(|p| is_ref(&p)) {
        return Ok(u);
    }
    let kept: Vec<&str> = query.split('&').filter(|p| !is_ref(p)).collect();
    normalize(&if kept.is_empty() {
        head.to_owned()
    } else {
        format!("{head}?{}", kept.join("&"))
    })
}

/// Why a URL must not be queued, if it must not.
pub fn reject(url: &str) -> Option<&'static str> {
    if url.len() > MAX_URL_LEN {
        return Some("too_long");
    }
    let u = Url::parse(url).ok()?;
    let segs: Vec<&str> = u.path().split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() > MAX_PATH_DEPTH {
        return Some("too_deep");
    }
    if u.query()
        .is_some_and(|q| q.split('&').count() > MAX_QUERY_PARAMS)
    {
        return Some("too_many_params");
    }
    if let Some((stem, ext)) = segs.last().and_then(|s| s.rsplit_once('.')) {
        if !stem.is_empty() && BINARY_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) {
            return Some("binary");
        }
    }
    if repeats(&segs) {
        return Some("repeating_path");
    }
    is_calendar(&segs).then_some("calendar")
}

/// A run of segments directly followed by itself (`/a/b/a/b/`), one segment
/// three times in a row, or four times anywhere. `/blog/blog/` and `/1/1/`
/// occur on real sites and pass.
fn repeats(segs: &[&str]) -> bool {
    let run = (2..=segs.len() / 2).any(|n| segs.windows(2 * n).any(|w| w[..n] == w[n..]));
    run || segs.windows(3).any(|w| w[0] == w[1] && w[1] == w[2])
        || segs
            .iter()
            .any(|s| segs.iter().filter(|t| *t == s).count() >= 4)
}

/// A calendar view of a date (`/cal/2026/01/02/...`): every page links to
/// the next day, forever. Dated articles (`/2026/01/02/title`) have no
/// calendar word before the date and pass.
fn is_calendar(segs: &[&str]) -> bool {
    let digits = |s: &str, len: std::ops::RangeInclusive<usize>| {
        len.contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    let Some(word) = segs
        .iter()
        .position(|s| CALENDAR_WORDS.contains(&s.to_ascii_lowercase().as_str()))
    else {
        return false;
    };
    let rest = &segs[word + 1..];
    let split = rest
        .windows(2)
        .any(|w| digits(w[0], 4..=4) && w[0].starts_with(['1', '2']) && digits(w[1], 1..=2));
    // `2026-01`, `2026-01-02`
    let joined = rest.iter().any(|s| {
        let p: Vec<&str> = s.split('-').collect();
        (2..=3).contains(&p.len()) && digits(p[0], 4..=4) && p[1..].iter().all(|x| digits(x, 1..=2))
    });
    split || joined
}

#[cfg(test)]
mod tests {
    use super::*;

    fn why(path: &str) -> Option<&'static str> {
        reject(&format!("https://example.com{path}"))
    }

    #[test]
    fn traps_are_rejected() {
        assert_eq!(why("/cal/2026/01/02/"), Some("calendar"));
        assert_eq!(why("/cal/2026/01/02/day/view"), Some("calendar"));
        assert_eq!(why("/en/Events/2026-01"), Some("calendar"));
        assert_eq!(why("/a/b/a/b/"), Some("repeating_path"));
        assert_eq!(why("/shop/x/y/z/x/y/z"), Some("repeating_path"));
        assert_eq!(why("/a/a/a"), Some("repeating_path"));
        assert_eq!(why("/a/1/a/2/a/3/a"), Some("repeating_path"));
        assert_eq!(why("/1/2/3/4/5/6/7/8/9/10/11/12/13"), Some("too_deep"));
        assert_eq!(
            why("/s?a=1&b=2&c=3&d=4&e=5&f=6&g=7"),
            Some("too_many_params")
        );
        assert_eq!(why(&format!("/{}", "x".repeat(512))), Some("too_long"));
        for f in [
            "/a.jpg",
            "/b.PNG",
            "/c.pdf?v=2",
            "/d/e.zip",
            "/f.mp4",
            "/feed.xml",
        ] {
            assert_eq!(why(f), Some("binary"), "{f}");
        }
    }

    #[test]
    fn ordinary_urls_pass() {
        for p in [
            "/",
            "/2026/01/02/budget-approved",
            "/events/summer-fair",
            "/calendar",
            "/blog/blog/",
            "/a/1/1",
            "/docs/v1.2",
            "/item.html?a=1&b=2&c=3&d=4&e=5&f=6",
            "/.png",
        ] {
            assert_eq!(why(p), None, "{p}");
        }
    }

    #[test]
    fn spellings_of_one_page_share_a_key() {
        let key = |u: &str| canonical(normalize(u).unwrap()).unwrap();
        let a = key("https://Example.com/p?b=2&a=1#top");
        for u in [
            "https://example.com/p?a=1&b=2&utm_source=x",
            "https://example.com/p?ref=home&fbclid=1&a=1&b=2",
            "HTTPS://EXAMPLE.COM:443/p?REF=z&gclid=9&b=2&a=1",
        ] {
            assert_eq!(key(u).key(), a.key(), "{u}");
        }
        assert_eq!(
            key("https://example.com/?ref=a").as_str(),
            "https://example.com/"
        );
        assert_ne!(
            key("https://example.com/p?href=1").as_str(),
            "https://example.com/p"
        );
    }
}
