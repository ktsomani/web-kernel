//! URL canonicalization for the crawl frontier.
//!
//! Every URL that enters the frontier goes through [`normalize`] (or
//! [`resolve`] for `Location:` headers and in-page links). The result is a
//! [`NormalizedUrl`] carrying:
//!
//! - the canonical string, used for dedup and as the fetch target;
//! - the registrable domain (eTLD+1, via the Public Suffix List), used to
//!   group subdomains for politeness and crawl budgets;
//! - a deterministic 64-bit key (`xxh3_64` of the canonical string, unseeded),
//!   safe to persist and compare across processes and machines.
//!
//! Canonicalization rules, in order:
//!
//! 1. Reject inputs longer than [`MAX_URL_BYTES`], and any scheme other than
//!    `http` / `https`.
//! 2. Lowercase scheme and host (IDNs become punycode), drop a trailing dot
//!    on the host, remove default ports (`:80` for http, `:443` for https),
//!    resolve `.` / `..` path segments.
//! 3. Strip the fragment.
//! 4. Drop tracking query params (`utm_*`, `fbclid`, `gclid`, matched
//!    case-insensitively on the decoded key) and empty `&&` segments, then
//!    sort the rest by key, then value. A query left empty is removed along
//!    with its `?`.
//!
//! Path case and query encoding are preserved: servers may treat them as
//! significant, so changing them would merge distinct resources.

use std::fmt;

use url::{form_urlencoded, Host, Url};
use xxhash_rust::xxh3::xxh3_64;

/// Longest URL, in bytes, that the frontier accepts (input and canonical form).
pub const MAX_URL_BYTES: usize = 2048;

/// Query keys dropped regardless of case, in addition to the `utm_` prefix.
const TRACKING_KEYS: &[&str] = &["fbclid", "gclid"];
const TRACKING_PREFIX: &str = "utm_";

/// Why a URL was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NormError {
    /// The input, or its canonical form, is longer than [`MAX_URL_BYTES`].
    TooLong { len: usize },
    /// The input is not a parseable absolute (or resolvable relative) URL.
    Parse(url::ParseError),
    /// The scheme is not `http` or `https`.
    UnsupportedScheme(String),
    /// The URL has no usable host (e.g. `http://./`).
    MissingHost,
}

impl fmt::Display for NormError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NormError::TooLong { len } => {
                write!(f, "URL is {len} bytes; the limit is {MAX_URL_BYTES}")
            }
            NormError::Parse(e) => write!(f, "invalid URL: {e}"),
            NormError::UnsupportedScheme(s) => write!(f, "unsupported scheme `{s}`"),
            NormError::MissingHost => f.write_str("URL has no host"),
        }
    }
}

impl std::error::Error for NormError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            NormError::Parse(e) => Some(e),
            _ => None,
        }
    }
}

impl From<url::ParseError> for NormError {
    fn from(e: url::ParseError) -> Self {
        NormError::Parse(e)
    }
}

/// A canonical http(s) URL plus the keys the frontier schedules and dedups by.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NormalizedUrl {
    canonical: String,
    host: String,
    registrable_domain: Option<String>,
    key: u64,
}

impl NormalizedUrl {
    /// The canonical URL string.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    /// The canonical host: a lowercase ASCII domain, an IPv4 address, or a
    /// bracketed IPv6 address.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The registrable domain (eTLD+1) per the Public Suffix List, e.g.
    /// `example.co.uk` for `a.b.example.co.uk`.
    ///
    /// `None` for IP hosts and for hosts that are themselves a public suffix
    /// or have no label above one (e.g. `localhost`, `github.io`).
    pub fn registrable_domain(&self) -> Option<&str> {
        self.registrable_domain.as_deref()
    }

    /// The key to group politeness delays and crawl budgets by: the
    /// registrable domain when there is one, otherwise the host itself.
    pub fn budget_key(&self) -> &str {
        self.registrable_domain.as_deref().unwrap_or(&self.host)
    }

    /// Deterministic 64-bit dedup key: unseeded `xxh3_64` of [`Self::as_str`].
    pub fn key(&self) -> u64 {
        self.key
    }

    /// Resolve a link or redirect `Location` found on this page.
    pub fn join(&self, location: &str) -> Result<NormalizedUrl, NormError> {
        resolve(&self.canonical, location)
    }
}

impl fmt::Display for NormalizedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical)
    }
}

impl AsRef<str> for NormalizedUrl {
    fn as_ref(&self) -> &str {
        &self.canonical
    }
}

/// Canonicalize an absolute URL.
pub fn normalize(raw: &str) -> Result<NormalizedUrl, NormError> {
    check_len(raw.len())?;
    canonicalize(Url::parse(raw)?)
}

/// Resolve `location` (absolute, protocol-relative, path-, query- or
/// fragment-only) against `base`, then canonicalize it.
///
/// Use this for HTTP redirects and in-page links. `base` must itself be an
/// http(s) URL; the resolved URL is checked again, so a redirect to
/// `ftp:` or `javascript:` is refused.
pub fn resolve(base: &str, location: &str) -> Result<NormalizedUrl, NormError> {
    check_len(base.len())?;
    check_len(location.len())?;
    let base = Url::parse(base)?;
    check_scheme(&base)?;
    canonicalize(base.join(location)?)
}

fn check_len(len: usize) -> Result<(), NormError> {
    if len > MAX_URL_BYTES {
        Err(NormError::TooLong { len })
    } else {
        Ok(())
    }
}

fn check_scheme(url: &Url) -> Result<(), NormError> {
    // The parser has already lowercased the scheme.
    match url.scheme() {
        "http" | "https" => Ok(()),
        other => Err(NormError::UnsupportedScheme(other.to_owned())),
    }
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

fn canonicalize(mut url: Url) -> Result<NormalizedUrl, NormError> {
    check_scheme(&url)?;

    // Host: for http(s) the parser already lowercases it, applies IDNA
    // (punycode) and normalizes IPv4 forms. Drop a trailing root dot so
    // `example.com.` and `example.com` dedup together.
    let is_domain = matches!(url.host(), Some(Host::Domain(_)));
    if is_domain {
        let host = url.host_str().ok_or(NormError::MissingHost)?;
        if host.ends_with('.') {
            let trimmed = host.trim_end_matches('.').to_ascii_lowercase();
            if trimmed.is_empty() {
                return Err(NormError::MissingHost);
            }
            url.set_host(Some(&trimmed))?;
        }
    }

    // Default ports. The parser drops these already; kept explicit so the
    // rule does not depend on that detail.
    if url.port().is_some() && url.port() == default_port(url.scheme()) {
        // Cannot fail for http(s) URLs with a host.
        let _ = url.set_port(None);
    }

    url.set_fragment(None);

    let query = url.query().map(canonical_query);
    if let Some(q) = query {
        url.set_query(if q.is_empty() { None } else { Some(&q) });
    }

    check_len(url.as_str().len())?;

    let (host, registrable_domain) = match url.host() {
        Some(Host::Domain(d)) => {
            let reg = psl::domain_str(d).map(str::to_owned);
            (d.to_owned(), reg)
        }
        Some(Host::Ipv4(ip)) => (ip.to_string(), None),
        Some(Host::Ipv6(ip)) => (format!("[{ip}]"), None),
        None => return Err(NormError::MissingHost),
    };

    let canonical = String::from(url);
    let key = xxh3_64(canonical.as_bytes());
    Ok(NormalizedUrl {
        canonical,
        host,
        registrable_domain,
        key,
    })
}

/// Drop tracking params and empty segments, then sort by (key, value).
///
/// Segments stay byte-for-byte as the parser left them; decoding is only
/// used to recognise tracking keys (so `utm%5Fsource` is caught too).
fn canonical_query(query: &str) -> String {
    // (key, whole segment): sort by key first, then by the full segment so
    // repeated keys (`a=2&a=1`) become order-independent. Segments are
    // emitted unchanged, so `k` and `k=` stay distinct.
    let mut pairs: Vec<(&str, &str)> = query
        .split('&')
        .filter(|seg| !seg.is_empty())
        .map(|seg| (seg.split_once('=').map_or(seg, |(k, _)| k), seg))
        .filter(|(k, _)| !is_tracking_key(k))
        .collect();
    pairs.sort_unstable();

    let segments: Vec<&str> = pairs.into_iter().map(|(_, seg)| seg).collect();
    segments.join("&")
}

fn is_tracking_key(raw_key: &str) -> bool {
    let decoded = form_urlencoded::parse(raw_key.as_bytes())
        .next()
        .map(|(k, _)| k.into_owned())
        .unwrap_or_default()
        .to_ascii_lowercase();
    decoded.starts_with(TRACKING_PREFIX) || TRACKING_KEYS.contains(&decoded.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canon(raw: &str) -> String {
        normalize(raw)
            .unwrap_or_else(|e| panic!("{raw:?} should normalize: {e}"))
            .as_str()
            .to_owned()
    }

    fn redirect(base: &str, location: &str) -> String {
        resolve(base, location)
            .unwrap_or_else(|e| panic!("{location:?} against {base:?} should resolve: {e}"))
            .as_str()
            .to_owned()
    }

    // ---- 1. Rejection ---------------------------------------------------

    #[test]
    fn rejects_non_http_schemes() {
        for raw in [
            "ftp://example.com/file",
            "mailto:someone@example.com",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "ws://example.com/socket",
        ] {
            assert!(
                matches!(normalize(raw), Err(NormError::UnsupportedScheme(_))),
                "{raw} should be rejected"
            );
        }
    }

    #[test]
    fn scheme_check_is_case_insensitive() {
        assert_eq!(canon("HtTpS://example.com/"), "https://example.com/");
        assert!(matches!(
            normalize("FTP://example.com/"),
            Err(NormError::UnsupportedScheme(s)) if s == "ftp"
        ));
    }

    #[test]
    fn rejects_relative_and_garbage_input() {
        assert!(matches!(
            normalize("/just/a/path"),
            Err(NormError::Parse(_))
        ));
        assert!(matches!(normalize(""), Err(NormError::Parse(_))));
        assert!(matches!(normalize("http://"), Err(NormError::Parse(_))));
    }

    #[test]
    fn length_limit_is_2048_bytes() {
        let prefix = "http://example.com/";
        let at_limit = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
        assert_eq!(at_limit.len(), MAX_URL_BYTES);
        assert!(normalize(&at_limit).is_ok());

        let over = format!("{at_limit}a");
        assert_eq!(normalize(&over), Err(NormError::TooLong { len: 2049 }));
    }

    #[test]
    fn length_limit_counts_bytes_not_chars() {
        // 'é' is 2 bytes; 1015 of them push the input past 2048 bytes
        // while staying well under 2048 chars.
        let raw = format!("http://example.com/{}", "é".repeat(1015));
        assert!(raw.chars().count() < MAX_URL_BYTES);
        assert!(matches!(normalize(&raw), Err(NormError::TooLong { .. })));
    }

    #[test]
    fn canonical_form_is_also_length_checked() {
        // Each raw space becomes "%20" (3 bytes), so a fitting input can
        // expand past the limit once percent-encoded.
        let raw = format!("http://example.com/{}", " x".repeat(700));
        assert!(raw.len() <= MAX_URL_BYTES);
        assert!(matches!(normalize(&raw), Err(NormError::TooLong { .. })));
    }

    #[test]
    fn rejects_dot_only_host() {
        assert!(normalize("http://./").is_err());
        assert!(normalize("http://../").is_err());
    }

    // ---- 2. Case, ports, fragments, paths -------------------------------

    #[test]
    fn lowercases_scheme_and_host_but_not_path_or_query() {
        assert_eq!(
            canon("HTTP://WWW.Example.COM/Some/Path?Q=Value"),
            "http://www.example.com/Some/Path?Q=Value"
        );
    }

    #[test]
    fn uppercase_host_variants_share_a_key() {
        let a = normalize("https://EXAMPLE.com/x").unwrap();
        let b = normalize("https://example.COM/x").unwrap();
        let c = normalize("HTTPS://Example.Com/x").unwrap();
        assert_eq!(a.key(), b.key());
        assert_eq!(b.key(), c.key());
        assert_eq!(a.host(), "example.com");
    }

    #[test]
    fn idn_hosts_become_punycode() {
        assert_eq!(
            canon("http://Bücher.Example/"),
            "http://xn--bcher-kva.example/"
        );
    }

    #[test]
    fn removes_default_ports_only() {
        assert_eq!(canon("http://example.com:80/a"), "http://example.com/a");
        assert_eq!(canon("https://example.com:443/a"), "https://example.com/a");
        // Swapped defaults are not defaults.
        assert_eq!(
            canon("http://example.com:443/a"),
            "http://example.com:443/a"
        );
        assert_eq!(
            canon("https://example.com:80/a"),
            "https://example.com:80/a"
        );
        assert_eq!(
            canon("http://example.com:8080/a"),
            "http://example.com:8080/a"
        );
    }

    #[test]
    fn strips_fragments() {
        assert_eq!(
            canon("https://example.com/page#section-2"),
            "https://example.com/page"
        );
        assert_eq!(
            canon("https://example.com/page?a=1#x"),
            "https://example.com/page?a=1"
        );
        assert_eq!(canon("https://example.com/#"), "https://example.com/");
    }

    #[test]
    fn empty_path_becomes_slash_and_dot_segments_resolve() {
        assert_eq!(canon("http://example.com"), "http://example.com/");
        assert_eq!(
            canon("http://example.com/a/./b/../c"),
            "http://example.com/a/c"
        );
    }

    #[test]
    fn trailing_dot_on_host_is_dropped() {
        let a = normalize("http://example.com./x").unwrap();
        assert_eq!(a.as_str(), "http://example.com/x");
        assert_eq!(a.key(), normalize("http://example.com/x").unwrap().key());
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(canon("  https://example.com/x \n"), "https://example.com/x");
    }

    // ---- Tracking params ------------------------------------------------

    #[test]
    fn strips_utm_fbclid_gclid() {
        assert_eq!(
            canon(
                "https://shop.example.com/p?id=7&utm_source=news&utm_medium=email\
                 &utm_campaign=x&fbclid=abc&gclid=def"
            ),
            "https://shop.example.com/p?id=7"
        );
    }

    #[test]
    fn tracking_match_is_case_insensitive_and_decodes_keys() {
        assert_eq!(
            canon("https://example.com/?UTM_Source=a&FBCLID=b&GClid=c&utm%5Fterm=d&k=v"),
            "https://example.com/?k=v"
        );
    }

    #[test]
    fn tracking_params_without_values_are_stripped() {
        assert_eq!(
            canon("https://example.com/?utm_source&fbclid=&k=1"),
            "https://example.com/?k=1"
        );
    }

    #[test]
    fn only_tracking_params_removes_the_question_mark() {
        assert_eq!(
            canon("https://example.com/a?utm_source=x&gclid=y"),
            "https://example.com/a"
        );
        assert_eq!(canon("https://example.com/a?"), "https://example.com/a");
        assert_eq!(canon("https://example.com/a?&&"), "https://example.com/a");
    }

    #[test]
    fn lookalike_keys_are_kept() {
        // Only the exact prefix `utm_` and exact names count.
        assert_eq!(
            canon("https://example.com/?utm=1&notutm_x=2&fbclid2=3&xgclid=4"),
            "https://example.com/?fbclid2=3&notutm_x=2&utm=1&xgclid=4"
        );
    }

    #[test]
    fn tracking_value_text_does_not_trigger_removal() {
        assert_eq!(
            canon("https://example.com/?ref=utm_source"),
            "https://example.com/?ref=utm_source"
        );
    }

    // ---- Query ordering -------------------------------------------------

    #[test]
    fn sorts_query_params_by_key() {
        assert_eq!(
            canon("https://example.com/?c=3&a=1&b=2"),
            "https://example.com/?a=1&b=2&c=3"
        );
    }

    #[test]
    fn sorts_by_key_not_by_raw_segment() {
        // Raw-string sort would put "a-b=1" first ('-' < '='); key order
        // puts "a" before "a-b".
        assert_eq!(
            canon("https://example.com/?a-b=1&a=2"),
            "https://example.com/?a=2&a-b=1"
        );
    }

    #[test]
    fn duplicate_keys_are_order_independent() {
        let variants = [
            "https://example.com/s?tag=b&q=rust&tag=a",
            "https://example.com/s?tag=a&tag=b&q=rust",
            "https://example.com/s?q=rust&tag=b&tag=a",
            "https://example.com/s?tag=a&q=rust&utm_source=x&tag=b#top",
        ];
        let expected = "https://example.com/s?q=rust&tag=a&tag=b";
        let first = normalize(variants[0]).unwrap();
        for v in variants {
            let n = normalize(v).unwrap();
            assert_eq!(n.as_str(), expected, "{v}");
            assert_eq!(n.key(), first.key(), "{v}");
        }
    }

    #[test]
    fn exact_duplicate_pairs_are_kept() {
        // Repeated identical pairs can matter to servers; keep both.
        assert_eq!(
            canon("https://example.com/?a=1&a=1"),
            "https://example.com/?a=1&a=1"
        );
    }

    #[test]
    fn bare_key_and_empty_value_stay_distinct() {
        assert_eq!(
            canon("https://example.com/?b=&a"),
            "https://example.com/?a&b="
        );
        assert_ne!(
            normalize("https://example.com/?a").unwrap().key(),
            normalize("https://example.com/?a=").unwrap().key()
        );
    }

    #[test]
    fn empty_segments_are_dropped() {
        assert_eq!(
            canon("https://example.com/?&b=2&&a=1&"),
            "https://example.com/?a=1&b=2"
        );
    }

    #[test]
    fn query_encoding_is_preserved() {
        // `+` and `%20` may mean different things to a server; leave them.
        assert_eq!(
            canon("https://example.com/?q=a+b&p=a%20b"),
            "https://example.com/?p=a%20b&q=a+b"
        );
    }

    // ---- 3. Registrable domain ------------------------------------------

    #[test]
    fn subdomains_share_registrable_domain() {
        let hosts = [
            "https://example.com/",
            "https://www.example.com/",
            "https://a.b.c.example.com/x",
            "http://API.Example.com:8080/",
        ];
        for h in hosts {
            let n = normalize(h).unwrap();
            assert_eq!(n.registrable_domain(), Some("example.com"), "{h}");
            assert_eq!(n.budget_key(), "example.com", "{h}");
        }
    }

    #[test]
    fn multi_label_public_suffixes() {
        let n = normalize("https://news.bbc.co.uk/").unwrap();
        assert_eq!(n.registrable_domain(), Some("bbc.co.uk"));
        let n = normalize("https://shop.example.com.au/").unwrap();
        assert_eq!(n.registrable_domain(), Some("example.com.au"));
    }

    #[test]
    fn private_suffixes_split_tenants() {
        // github.io is on the PSL's private section: each user is its own site.
        let a = normalize("https://alice.github.io/").unwrap();
        let b = normalize("https://bob.github.io/").unwrap();
        assert_eq!(a.registrable_domain(), Some("alice.github.io"));
        assert_ne!(a.budget_key(), b.budget_key());
    }

    #[test]
    fn ip_hosts_have_no_registrable_domain() {
        let v4 = normalize("http://192.168.0.1:8080/x").unwrap();
        assert_eq!(v4.registrable_domain(), None);
        assert_eq!(v4.budget_key(), "192.168.0.1");

        let v6 = normalize("http://[2001:DB8::1]/").unwrap();
        assert_eq!(v6.registrable_domain(), None);
        assert_eq!(v6.host(), "[2001:db8::1]");
        assert_eq!(v6.budget_key(), "[2001:db8::1]");
    }

    #[test]
    fn bare_suffix_host_falls_back_to_host() {
        let n = normalize("http://localhost:3000/").unwrap();
        assert_eq!(n.registrable_domain(), None);
        assert_eq!(n.budget_key(), "localhost");
    }

    // ---- 4. Hashing -----------------------------------------------------

    #[test]
    fn key_is_xxh3_of_canonical() {
        let n = normalize("https://Example.com:443/a?b=2&a=1#f").unwrap();
        assert_eq!(n.key(), xxh3_64(n.as_str().as_bytes()));
        assert_eq!(n.key(), xxh3_64(b"https://example.com/a?a=1&b=2"));
    }

    #[test]
    fn key_is_stable_across_releases() {
        // Keys are persisted; this pins the algorithm (unseeded xxh3_64).
        // If this fails, every stored key is invalidated.
        assert_eq!(normalize("https://example.com/").unwrap().key(), GOLDEN_KEY);
    }
    const GOLDEN_KEY: u64 = 5_522_761_390_303_137_003;

    #[test]
    fn distinct_urls_get_distinct_keys() {
        let a = normalize("https://example.com/a").unwrap();
        let b = normalize("https://example.com/b").unwrap();
        let c = normalize("http://example.com/a").unwrap();
        assert_ne!(a.key(), b.key());
        assert_ne!(a.key(), c.key());
    }

    // ---- Relative redirects ---------------------------------------------

    const BASE: &str = "https://Example.com/a/b/c?x=1#frag";

    #[test]
    fn redirect_path_relative() {
        assert_eq!(redirect(BASE, "d"), "https://example.com/a/b/d");
        assert_eq!(redirect(BASE, "./d"), "https://example.com/a/b/d");
        assert_eq!(redirect(BASE, "../d"), "https://example.com/a/d");
        assert_eq!(redirect(BASE, "../../../../d"), "https://example.com/d");
    }

    #[test]
    fn redirect_absolute_path_is_cleaned() {
        assert_eq!(
            redirect(BASE, "/landing?utm_source=ad&z=1&y=2#hero"),
            "https://example.com/landing?y=2&z=1"
        );
    }

    #[test]
    fn redirect_query_only_and_fragment_only() {
        assert_eq!(
            redirect(BASE, "?q=2&p=1"),
            "https://example.com/a/b/c?p=1&q=2"
        );
        // A fragment-only Location points back at the base document.
        assert_eq!(redirect(BASE, "#other"), "https://example.com/a/b/c?x=1");
        assert_eq!(redirect(BASE, ""), "https://example.com/a/b/c?x=1");
    }

    #[test]
    fn redirect_protocol_relative_keeps_base_scheme() {
        assert_eq!(
            redirect(BASE, "//CDN.Example.com:443/img.png"),
            "https://cdn.example.com/img.png"
        );
        assert_eq!(
            redirect("http://example.com/", "//cdn.example.com:80/x"),
            "http://cdn.example.com/x"
        );
    }

    #[test]
    fn redirect_absolute_to_other_host() {
        let n = resolve(BASE, "HTTP://Other.ORG:80/path?gclid=1").unwrap();
        assert_eq!(n.as_str(), "http://other.org/path");
        assert_eq!(n.registrable_domain(), Some("other.org"));
    }

    #[test]
    fn redirect_https_to_http_downgrade_is_allowed_but_distinct() {
        let up = redirect("http://example.com/x", "https://example.com/x");
        assert_eq!(up, "https://example.com/x");
        assert_ne!(
            normalize(&up).unwrap().key(),
            normalize("http://example.com/x").unwrap().key()
        );
    }

    #[test]
    fn redirect_to_bad_scheme_is_rejected() {
        for loc in [
            "ftp://example.com/f",
            "javascript:alert(1)",
            "mailto:a@b.c",
            "data:,x",
        ] {
            assert!(
                matches!(resolve(BASE, loc), Err(NormError::UnsupportedScheme(_))),
                "{loc}"
            );
        }
    }

    #[test]
    fn redirect_from_non_http_base_is_rejected() {
        assert!(matches!(
            resolve("ftp://example.com/dir/", "file.txt"),
            Err(NormError::UnsupportedScheme(_))
        ));
    }

    #[test]
    fn redirect_location_too_long_is_rejected() {
        let loc = format!("/{}", "a".repeat(MAX_URL_BYTES));
        assert!(matches!(
            resolve(BASE, &loc),
            Err(NormError::TooLong { .. })
        ));
    }

    #[test]
    fn redirect_resolution_that_exceeds_limit_is_rejected() {
        // Both inputs fit; the joined result does not.
        let base = format!("https://example.com/{}/", "a".repeat(1500));
        let loc = "b".repeat(1000);
        assert!(base.len() <= MAX_URL_BYTES && loc.len() <= MAX_URL_BYTES);
        assert!(matches!(
            resolve(&base, &loc),
            Err(NormError::TooLong { .. })
        ));
    }

    #[test]
    fn join_on_normalized_url_matches_resolve() {
        let page = normalize(BASE).unwrap();
        let via_join = page.join("../next?utm_medium=x&b=1&a=2").unwrap();
        assert_eq!(via_join.as_str(), "https://example.com/a/next?a=2&b=1");
        assert_eq!(via_join.budget_key(), page.budget_key());
    }

    #[test]
    fn redirect_and_direct_forms_dedup_together() {
        let via_redirect = resolve("https://www.example.com/old", "/new?b=2&a=1&fbclid=z").unwrap();
        let direct = normalize("HTTPS://WWW.EXAMPLE.COM:443/new?a=1&b=2#top").unwrap();
        assert_eq!(via_redirect, direct);
    }

    // ---- Error display --------------------------------------------------

    #[test]
    fn errors_display_usefully() {
        assert_eq!(
            normalize("ftp://x.com/").unwrap_err().to_string(),
            "unsupported scheme `ftp`"
        );
        assert_eq!(
            NormError::TooLong { len: 3000 }.to_string(),
            "URL is 3000 bytes; the limit is 2048"
        );
    }
}
