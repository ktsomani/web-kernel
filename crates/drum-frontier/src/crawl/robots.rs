//! robots.txt: an RFC 9309 parser plus a per-origin cache kept on disk.
//!
//! Parsing follows RFC 9309:
//!
//! - groups start with one or more `user-agent` lines; the groups whose
//!   user-agent matches our product token (case-insensitively) are merged,
//!   and when they exist they are the only rules that apply;
//! - `allow` / `disallow` patterns support `*` and a trailing `$`; the
//!   longest matching pattern wins, and `allow` wins a tie;
//! - an empty `disallow` is no rule; `/robots.txt` itself is always allowed;
//! - only the first 500 KiB are parsed.
//!
//! **Without a group for us** RFC 9309 says to use `*`. We go further and
//! also honour the groups a site wrote for the major search engines
//! (Googlebot, Bingbot): a URL is allowed only if `*` *and* each of those
//! groups allow it, and the largest `crawl-delay` among them applies. A site
//! that keeps search engines out of `/private` meant crawlers in general,
//! and a site that blocks `*` but admits Googlebot did not admit us. We are
//! never more permissive than plain RFC 9309.
//!
//! `crawl-delay` (not in RFC 9309, but widely used) is read from the same
//! groups.
//!
//! Fetch outcomes are handled as RFC 9309 §2.3.1 says: a 2xx body is parsed;
//! any 4xx except 429 means "no restrictions"; a 429, a 5xx or a network
//! error means "assume complete disallow" and is retried after a short TTL.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::Url;
use xxhash_rust::xxh3::xxh3_64;

/// RFC 9309 §2.5: crawlers must parse at least 500 KiB.
pub const MAX_ROBOTS_BYTES: usize = 500 * 1024;
/// How long a fetched (or 4xx) robots.txt is trusted.
pub const ROBOTS_TTL: Duration = Duration::from_secs(24 * 3600);
/// How long "unreachable, assume disallow" is cached before retrying.
pub const ROBOTS_ERROR_TTL: Duration = Duration::from_secs(10 * 60);
/// In-memory entries kept before the map is cleared (disk keeps the rest).
const MEM_CAP: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Rule {
    allow: bool,
    pattern: String,
}

/// Search-engine product tokens whose groups we also honour when a site has
/// no group for us (see the module docs).
pub const SEARCH_ENGINE_AGENTS: &[&str] = &["googlebot", "bingbot"];

/// The rules that apply to us for one origin.
#[derive(Debug, Clone, PartialEq)]
pub struct RobotsRules {
    /// Rule sets that must *all* allow a URL (one set when the site has a
    /// group for us).
    groups: Vec<Vec<Rule>>,
    /// The user-agent each entry of `groups` was written for.
    group_names: Vec<String>,
    disallow_all: bool,
    /// `crawl-delay` in seconds: the largest among the applicable groups.
    pub crawl_delay: Option<f64>,
}

/// Why a URL is or is not allowed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RobotsDecision {
    pub allowed: bool,
    /// The deciding line, e.g. `Disallow: /search`, if a rule matched.
    pub rule: Option<String>,
    /// The user-agent group that rule came from (`*`, `googlebot`, ...).
    pub group: Option<String>,
}

impl RobotsRules {
    /// No robots.txt (or a 4xx): everything allowed.
    pub fn allow_all() -> RobotsRules {
        RobotsRules {
            groups: Vec::new(),
            group_names: Vec::new(),
            disallow_all: false,
            crawl_delay: None,
        }
    }

    /// robots.txt unreachable: nothing allowed.
    pub fn disallow_all() -> RobotsRules {
        RobotsRules {
            groups: Vec::new(),
            group_names: Vec::new(),
            disallow_all: true,
            crawl_delay: None,
        }
    }

    /// Parse `body` for the crawler whose product token is `token`
    /// (e.g. `drum-frontier`).
    pub fn parse(body: &str, token: &str) -> RobotsRules {
        RobotsRules::parse_with(body, token, SEARCH_ENGINE_AGENTS)
    }

    /// Plain RFC 9309: the group for `token` if the file has one, else `*`,
    /// with no search-engine fallback. This is what another bot (GPTBot,
    /// CCBot, ...) would apply, so `census` uses it to measure blocks.
    /// An empty `token` reads the `*` group alone.
    pub fn parse_strict(body: &str, token: &str) -> RobotsRules {
        RobotsRules::parse_with(body, token, &[])
    }

    /// Whether the file has a group naming our token itself (as opposed to
    /// rules inherited from `*` or a fallback group).
    pub fn has_own_group(&self, token: &str) -> bool {
        let token = token.to_ascii_lowercase();
        !token.is_empty() && self.group_names.len() == 1 && self.group_names[0] == token
    }

    fn parse_with(body: &str, token: &str, fallback_agents: &[&str]) -> RobotsRules {
        let body = truncate_at_char(body, MAX_ROBOTS_BYTES);
        let token = token.to_ascii_lowercase();

        // Slot 0: us; slot 1: `*`; then one slot per search engine.
        let slots = 2 + fallback_agents.len();
        let mut groups: Vec<Group> = (0..slots).map(|_| Group::default()).collect();
        let mut matched = vec![false; slots];

        // The group being read: which slots its user-agent lines named, and
        // whether a rule line has been seen (a user-agent line after a rule
        // starts a new group).
        let mut naming = vec![false; slots];
        let mut in_rules = false;

        for raw in body.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            match key.as_str() {
                "user-agent" => {
                    if in_rules {
                        naming.iter_mut().for_each(|n| *n = false);
                        in_rules = false;
                    }
                    let agent = value.to_ascii_lowercase();
                    let slot = if agent == "*" {
                        Some(1)
                    } else if !token.is_empty() && agent_matches(&agent, &token) {
                        Some(0)
                    } else {
                        fallback_agents
                            .iter()
                            .position(|se| agent_matches(&agent, se))
                            .map(|i| 2 + i)
                    };
                    if let Some(s) = slot {
                        naming[s] = true;
                        matched[s] = true;
                    }
                }
                "allow" | "disallow" | "crawl-delay" => {
                    in_rules = true;
                    for (s, group) in groups.iter_mut().enumerate() {
                        if naming[s] {
                            group.add(&key, value);
                        }
                    }
                }
                _ => {}
            }
        }

        // Our own group wins outright; otherwise every one of `*` and the
        // search-engine groups that exist must allow a URL.
        let slot_name = |s: usize| match s {
            0 => token.clone(),
            1 => "*".to_owned(),
            n => fallback_agents[n - 2].to_owned(),
        };
        let chosen: Vec<(String, Group)> = if matched[0] {
            vec![(slot_name(0), groups.swap_remove(0))]
        } else {
            groups
                .into_iter()
                .enumerate()
                .filter(|(s, _)| *s >= 1 && matched[*s])
                .map(|(s, g)| (slot_name(s), g))
                .collect()
        };
        let crawl_delay = chosen
            .iter()
            .filter_map(|(_, g)| g.crawl_delay)
            .fold(None, |acc: Option<f64>, d| {
                Some(acc.map_or(d, |a| a.max(d)))
            });
        let (group_names, groups) = chosen.into_iter().map(|(n, g)| (n, g.rules)).unzip();
        RobotsRules {
            groups,
            group_names,
            disallow_all: false,
            crawl_delay,
        }
    }

    /// Whether `url` may be fetched.
    pub fn allowed(&self, url: &Url) -> bool {
        self.decide(url).allowed
    }

    /// Whether `url` may be fetched, and the rule that decided it.
    pub fn decide(&self, url: &Url) -> RobotsDecision {
        let path = url.path();
        if path == "/robots.txt" {
            return RobotsDecision {
                allowed: true,
                rule: None,
                group: None,
            };
        }
        if self.disallow_all {
            return RobotsDecision {
                allowed: false,
                rule: Some("robots.txt unreachable: assume complete disallow".into()),
                group: None,
            };
        }
        let target = match url.query() {
            Some(q) => format!("{path}?{q}"),
            None => path.to_owned(),
        };
        let mut deciding: Option<(String, &Rule)> = None;
        for (rules, name) in self.groups.iter().zip(&self.group_names) {
            if let Some(rule) = best_rule(rules, &target) {
                if !rule.allow {
                    return RobotsDecision {
                        allowed: false,
                        rule: Some(format!("Disallow: {}", rule.pattern)),
                        group: Some(name.clone()),
                    };
                }
                deciding.get_or_insert((name.clone(), rule));
            }
        }
        RobotsDecision {
            allowed: true,
            rule: deciding
                .as_ref()
                .map(|(_, r)| format!("Allow: {}", r.pattern)),
            group: deciding.map(|(n, _)| n),
        }
    }

    pub fn is_disallow_all(&self) -> bool {
        self.disallow_all
    }
}

/// RFC 9309 matching within one group: the longest matching pattern
/// decides, `allow` wins a tie, and no match means allowed.
fn best_rule<'a>(rules: &'a [Rule], target: &str) -> Option<&'a Rule> {
    let mut best: Option<&Rule> = None;
    for rule in rules {
        if pattern_matches(&rule.pattern, target) {
            let better = match best {
                None => true,
                Some(b) => {
                    rule.pattern.len() > b.pattern.len()
                        || (rule.pattern.len() == b.pattern.len() && rule.allow && !b.allow)
                }
            };
            if better {
                best = Some(rule);
            }
        }
    }
    best
}

#[derive(Default)]
struct Group {
    rules: Vec<Rule>,
    crawl_delay: Option<f64>,
}

impl Group {
    fn add(&mut self, key: &str, value: &str) {
        match key {
            "crawl-delay" => {
                if let Ok(d) = value.parse::<f64>() {
                    if d.is_finite() && d >= 0.0 {
                        self.crawl_delay = Some(self.crawl_delay.map_or(d, |c: f64| c.max(d)));
                    }
                }
            }
            _ if value.is_empty() => {} // `Disallow:` with no path is no rule.
            _ => self.rules.push(Rule {
                allow: key == "allow",
                pattern: encode_pattern(value),
            }),
        }
    }
}

/// RFC 9309 §2.2.1: match the product token, case-insensitively. Also
/// accept a user-agent line that carries a version (`token/1.0`).
fn agent_matches(agent: &str, token: &str) -> bool {
    agent == token
        || agent
            .strip_prefix(token)
            .is_some_and(|r| r.starts_with('/'))
}

/// Percent-encode non-ASCII bytes and normalise existing escapes to upper
/// case, the form `url` serialises paths in.
pub(crate) fn encode_pattern(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    let bytes = p.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%'
            && bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
            && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit)
        {
            out.push('%');
            out.push(bytes[i + 1].to_ascii_uppercase() as char);
            out.push(bytes[i + 2].to_ascii_uppercase() as char);
            i += 3;
            continue;
        }
        if b.is_ascii() {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
        i += 1;
    }
    out
}

/// `*` matches any run of characters; a final `$` anchors the end.
/// Otherwise a pattern is a prefix match.
pub(crate) fn pattern_matches(pattern: &str, target: &str) -> bool {
    let (pattern, anchored) = match pattern.strip_suffix('$') {
        Some(p) => (p, true),
        None => (pattern, false),
    };
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or("");
    let Some(mut rest) = target.strip_prefix(first) else {
        return false;
    };
    let parts: Vec<&str> = parts.collect();
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        if last && anchored {
            return rest.ends_with(part);
        }
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    !anchored || rest.is_empty()
}

fn truncate_at_char(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ---- Cache -------------------------------------------------------------------

/// What a robots.txt fetch produced, before parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RobotsFetch {
    /// 2xx with this body.
    Body(String),
    /// 4xx other than 429: no restrictions.
    Unavailable,
    /// 429, 5xx or a network error: assume complete disallow for now.
    Unreachable,
}

/// robots.txt rules per origin, in memory and on disk.
pub struct RobotsCache {
    dir: PathBuf,
    token: String,
    mem: Mutex<HashMap<String, (Arc<RobotsRules>, SystemTime)>>,
}

impl RobotsCache {
    /// Cache files go in `dir`; `token` is our product token.
    pub fn new(dir: impl Into<PathBuf>, token: &str) -> io::Result<RobotsCache> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        Ok(RobotsCache {
            dir,
            token: token.to_ascii_lowercase(),
            mem: Mutex::new(HashMap::new()),
        })
    }

    /// `scheme://host[:port]`, the unit robots.txt applies to.
    pub fn origin(url: &Url) -> String {
        url.origin().ascii_serialization()
    }

    /// Rules for `url`'s origin, fetching robots.txt with `fetch` only if
    /// neither memory nor disk has a fresh copy.
    pub async fn get<F, Fut>(&self, url: &Url, fetch: F) -> Arc<RobotsRules>
    where
        F: FnOnce(Url) -> Fut,
        Fut: std::future::Future<Output = RobotsFetch>,
    {
        let origin = Self::origin(url);
        let now = SystemTime::now();
        if let Some((rules, expires)) = self.mem.lock().unwrap().get(&origin) {
            if *expires > now {
                return Arc::clone(rules);
            }
        }
        let (rules, expires) = match self.load(&origin, now) {
            Some(hit) => hit,
            None => {
                let robots_url = url.join("/robots.txt").expect("http(s) URL joins");
                let fetched = fetch(robots_url).await;
                let _ = self.store(&origin, &fetched, now);
                self.interpret(&fetched, now)
            }
        };
        let rules = Arc::new(rules);
        let mut mem = self.mem.lock().unwrap();
        if mem.len() >= MEM_CAP {
            mem.clear();
        }
        mem.insert(origin, (Arc::clone(&rules), expires));
        rules
    }

    fn interpret(&self, fetched: &RobotsFetch, at: SystemTime) -> (RobotsRules, SystemTime) {
        match fetched {
            RobotsFetch::Body(body) => (RobotsRules::parse(body, &self.token), at + ROBOTS_TTL),
            RobotsFetch::Unavailable => (RobotsRules::allow_all(), at + ROBOTS_TTL),
            RobotsFetch::Unreachable => (RobotsRules::disallow_all(), at + ROBOTS_ERROR_TTL),
        }
    }

    fn path(&self, origin: &str) -> PathBuf {
        self.dir
            .join(format!("{:016x}.robots", xxh3_64(origin.as_bytes())))
    }

    /// File format: `origin\nfetched-unix-secs\nkind\n` then the body.
    fn store(&self, origin: &str, fetched: &RobotsFetch, at: SystemTime) -> io::Result<()> {
        let secs = at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (kind, body) = match fetched {
            RobotsFetch::Body(b) => ("body", b.as_str()),
            RobotsFetch::Unavailable => ("unavailable", ""),
            RobotsFetch::Unreachable => ("unreachable", ""),
        };
        let path = self.path(origin);
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, format!("{origin}\n{secs}\n{kind}\n{body}"))?;
        fs::rename(tmp, path)
    }

    fn load(&self, origin: &str, now: SystemTime) -> Option<(RobotsRules, SystemTime)> {
        let text = fs::read_to_string(self.path(origin)).ok()?;
        let mut parts = text.splitn(4, '\n');
        if parts.next()? != origin {
            return None; // hash collision or foreign file
        }
        let secs: u64 = parts.next()?.parse().ok()?;
        let fetched = match parts.next()? {
            "body" => RobotsFetch::Body(parts.next().unwrap_or("").to_owned()),
            "unavailable" => RobotsFetch::Unavailable,
            "unreachable" => RobotsFetch::Unreachable,
            _ => return None,
        };
        let (rules, expires) = self.interpret(&fetched, UNIX_EPOCH + Duration::from_secs(secs));
        (expires > now).then_some((rules, expires))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(body: &str) -> RobotsRules {
        RobotsRules::parse(body, "drum-frontier")
    }

    fn ok(r: &RobotsRules, path: &str) -> bool {
        r.allowed(&Url::parse(&format!("https://example.com{path}")).unwrap())
    }

    #[test]
    fn empty_or_missing_allows_everything() {
        let r = rules("");
        assert!(ok(&r, "/") && ok(&r, "/anything?x=1"));
        assert!(ok(&RobotsRules::allow_all(), "/private"));
    }

    #[test]
    fn disallow_all_still_allows_robots_txt() {
        let r = RobotsRules::disallow_all();
        assert!(!ok(&r, "/"));
        assert!(ok(&r, "/robots.txt"));
    }

    #[test]
    fn longest_match_wins_and_allow_wins_ties() {
        let r =
            rules("User-agent: *\nDisallow: /shop\nAllow: /shop/public\nDisallow: /a\nAllow: /a\n");
        assert!(!ok(&r, "/shop/cart"));
        assert!(ok(&r, "/shop/public/item"));
        assert!(ok(&r, "/a/b"), "equal length: allow wins");
        assert!(ok(&r, "/other"));
    }

    #[test]
    fn wildcards_and_end_anchor() {
        let r = rules(
            "User-agent: *\nDisallow: /*.pdf$\nDisallow: /*?sessionid=\nDisallow: /cal/*/archive\n",
        );
        assert!(!ok(&r, "/docs/report.pdf"));
        assert!(ok(&r, "/docs/report.pdf?download=1"), "$ anchors the end");
        assert!(ok(&r, "/docs/report.pdfx"));
        assert!(!ok(&r, "/page?sessionid=123"));
        assert!(!ok(&r, "/cal/2026/archive/12"));
        assert!(ok(&r, "/cal/2026/current"));
    }

    #[test]
    fn our_group_beats_star_and_groups_merge() {
        let body = "\
User-agent: *
Disallow: /

User-agent: Drum-Frontier
Disallow: /private
Crawl-delay: 2.5

User-agent: otherbot
Disallow: /x

user-agent: drum-frontier/0.1
Disallow: /tmp
";
        let r = rules(body);
        assert!(
            ok(&r, "/public"),
            "the * group must not apply when ours exists"
        );
        assert!(!ok(&r, "/private/a"));
        assert!(!ok(&r, "/tmp/b"), "both of our groups are merged");
        assert_eq!(r.crawl_delay, Some(2.5));
    }

    #[test]
    fn shared_group_with_several_agents() {
        let r = rules("User-agent: a\nUser-agent: drum-frontier\nDisallow: /no\n\nUser-agent: *\nDisallow: /\n");
        assert!(!ok(&r, "/no"));
        assert!(ok(&r, "/yes"));
    }

    #[test]
    fn falls_back_to_star_group() {
        let r = rules("User-agent: otherbot\nDisallow: /\n\nUser-agent: *\nDisallow: /search\nCrawl-delay: 4\n");
        assert!(!ok(&r, "/search?q=x"));
        assert!(ok(&r, "/"), "groups for unrelated bots do not apply");
        assert_eq!(r.crawl_delay, Some(4.0));
    }

    #[test]
    fn search_engine_restrictions_apply_when_we_have_no_group() {
        // `*` allows everything, but the owner kept search engines out of
        // /private: we stay out too.
        let r = rules("User-agent: *\nAllow: /\n\nUser-agent: Googlebot\nDisallow: /private\n");
        assert!(!ok(&r, "/private/x"));
        assert!(ok(&r, "/public"));
        // Bingbot's restrictions count as well, independently.
        let r = rules("User-agent: *\nDisallow:\n\nUser-agent: bingbot\nDisallow: /beta\n");
        assert!(!ok(&r, "/beta"));
        assert!(ok(&r, "/"));
    }

    #[test]
    fn admitting_only_search_engines_does_not_admit_us() {
        // A common pattern: block everyone, let the big engines in.
        let r = rules("User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nAllow: /\n\nUser-agent: Bingbot\nAllow: /\n");
        assert!(!ok(&r, "/"));
        assert!(!ok(&r, "/article"));
    }

    #[test]
    fn a_search_engine_group_alone_still_applies() {
        // No `*` group at all: RFC 9309 alone would allow everything.
        let r = rules("User-agent: Googlebot\nDisallow: /drafts\nCrawl-delay: 2\n");
        assert!(!ok(&r, "/drafts/1"));
        assert!(ok(&r, "/"));
        assert_eq!(r.crawl_delay, Some(2.0));
    }

    #[test]
    fn our_own_group_overrides_search_engine_and_star_groups() {
        let r = rules(
            "User-agent: *\nDisallow: /\n\nUser-agent: Googlebot\nDisallow: /private\n\n\
             User-agent: drum-frontier\nAllow: /\nCrawl-delay: 1\n",
        );
        assert!(
            ok(&r, "/private/x"),
            "a site that names us gets exactly what it says"
        );
        assert_eq!(r.crawl_delay, Some(1.0));
    }

    #[test]
    fn largest_crawl_delay_among_applicable_groups_wins() {
        let r = rules("User-agent: *\nCrawl-delay: 1\n\nUser-agent: Googlebot\nCrawl-delay: 5\n\nUser-agent: Bingbot\nCrawl-delay: 3\n");
        assert_eq!(r.crawl_delay, Some(5.0));
    }

    #[test]
    fn a_group_naming_star_and_a_search_engine_applies_to_both() {
        let r = rules("User-agent: *\nUser-agent: Googlebot\nDisallow: /shared\n");
        assert!(!ok(&r, "/shared"));
        assert!(ok(&r, "/"));
    }

    #[test]
    fn empty_disallow_comments_and_junk() {
        let r = rules("# hi\nUser-agent: * # all\nDisallow:\nnonsense line\nSitemap: https://x/s.xml\nDisallow: /a # note\n");
        assert!(ok(&r, "/"));
        assert!(!ok(&r, "/a"));
    }

    #[test]
    fn non_ascii_patterns_match_encoded_paths() {
        let r = rules("User-agent: *\nDisallow: /café\nDisallow: /%e2%82%ac\n");
        assert!(!ok(&r, "/café/menu"));
        assert!(!ok(&r, "/€"));
        assert!(ok(&r, "/cafe"));
    }

    #[test]
    fn bad_crawl_delay_is_ignored() {
        assert_eq!(
            rules("User-agent: *\nCrawl-delay: soon\n").crawl_delay,
            None
        );
        assert_eq!(rules("User-agent: *\nCrawl-delay: -1\n").crawl_delay, None);
    }

    #[test]
    fn only_the_first_500_kib_is_read() {
        let mut body = String::from("User-agent: *\n");
        body.push_str(&"# padding\n".repeat(MAX_ROBOTS_BYTES / 10));
        body.push_str("Disallow: /late\n");
        assert!(ok(&rules(&body), "/late"));
    }

    #[test]
    fn pattern_matcher_edge_cases() {
        assert!(pattern_matches("/", "/anything"));
        assert!(pattern_matches("/a*", "/a"));
        assert!(pattern_matches("*", "/x"));
        assert!(pattern_matches("/a$", "/a"));
        assert!(!pattern_matches("/a$", "/ab"));
        assert!(pattern_matches("/*/b$", "/x/y/b"));
        assert!(!pattern_matches("/b", "/a/b"));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("robots-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[tokio::test]
    async fn cache_fetches_once_and_reuses_disk_across_instances() {
        let dir = temp_dir("cache");
        let url = Url::parse("https://Example.com/a/b").unwrap();
        let fetches = std::sync::atomic::AtomicU32::new(0);
        let fetch = |u: Url| {
            fetches.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            assert_eq!(u.as_str(), "https://example.com/robots.txt");
            async { RobotsFetch::Body("User-agent: *\nDisallow: /a\n".into()) }
        };
        let cache = RobotsCache::new(&dir, "drum-frontier").unwrap();
        assert!(!cache.get(&url, fetch).await.allowed(&url));
        assert!(!cache.get(&url, fetch).await.allowed(&url));
        assert_eq!(fetches.load(std::sync::atomic::Ordering::SeqCst), 1);

        // A new cache (new process) reads the disk copy instead of fetching.
        let cache2 = RobotsCache::new(&dir, "drum-frontier").unwrap();
        let r = cache2
            .get(&url, |_| async { panic!("should come from disk") })
            .await;
        assert!(!r.allowed(&url));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_outcomes_map_to_rfc_9309_behaviour() {
        let dir = temp_dir("outcomes");
        let cache = RobotsCache::new(&dir, "drum-frontier").unwrap();
        let a = Url::parse("https://a.example/x").unwrap();
        let b = Url::parse("https://b.example/x").unwrap();
        let r = cache.get(&a, |_| async { RobotsFetch::Unavailable }).await;
        assert!(r.allowed(&a));
        let r = cache.get(&b, |_| async { RobotsFetch::Unreachable }).await;
        assert!(r.is_disallow_all() && !r.allowed(&b));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod decide_tests {
    use super::*;

    fn d(body: &str, path: &str) -> RobotsDecision {
        RobotsRules::parse(body, "drum-frontier")
            .decide(&Url::parse(&format!("https://ex.com{path}")).unwrap())
    }

    #[test]
    fn reports_the_deciding_rule_and_group() {
        let body = "User-agent: *\nDisallow: /search\nAllow: /search/about\n\nUser-agent: Googlebot\nDisallow: /beta\n";
        assert_eq!(
            d(body, "/search?q=x"),
            RobotsDecision {
                allowed: false,
                rule: Some("Disallow: /search".into()),
                group: Some("*".into())
            }
        );
        assert_eq!(
            d(body, "/beta/1"),
            RobotsDecision {
                allowed: false,
                rule: Some("Disallow: /beta".into()),
                group: Some("googlebot".into())
            }
        );
        let ok = d(body, "/search/about");
        assert!(ok.allowed);
        assert_eq!(ok.rule.as_deref(), Some("Allow: /search/about"));
        assert_eq!(
            d(body, "/home"),
            RobotsDecision {
                allowed: true,
                rule: None,
                group: None
            }
        );
    }

    #[test]
    fn decide_agrees_with_allowed_and_explains_disallow_all() {
        let r = RobotsRules::disallow_all();
        let u = Url::parse("https://ex.com/x").unwrap();
        assert!(!r.decide(&u).allowed && !r.allowed(&u));
        assert!(r.decide(&u).rule.unwrap().contains("unreachable"));
        let ours = RobotsRules::parse("User-agent: drum-frontier\nDisallow: /p\n", "drum-frontier");
        assert_eq!(
            ours.decide(&Url::parse("https://ex.com/p").unwrap())
                .group
                .as_deref(),
            Some("drum-frontier")
        );
    }
}
