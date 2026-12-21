//! Async crawl pipeline: url_norm → DRUM → per-domain scheduler → polite
//! fetch → classify → links back into DRUM.
//!
//! ```text
//!            ┌────────────── links (with referrer domain) ──────────────┐
//!            ▼                                                          │
//! seeds → url_norm → DRUM (seen?) → Scheduler ──► worker: robots.txt ──► GET
//!                                   budgets per     (cached)           (conditional,
//!                                   domain, 1 in                        signed)
//!                                   flight per host                        │
//!                                                     pages.jsonl ◄── classify
//!                                                  escalate.jsonl ◄──┘
//! ```
//!
//! One coordinator task owns all state (DRUM, scheduler, delta store,
//! output files), so nothing is locked; up to `concurrency` worker tasks do
//! the network I/O and report back over a channel.
//!
//! Politeness, in order of precedence:
//! - robots.txt `Disallow` is always honoured (our own group, else the
//!   strictest of `*` and the Googlebot/Bingbot groups);
//! - `noindex` (meta robots or `X-Robots-Tag`, generic or addressed to
//!   our product token) is honoured: the page is written to `pages.jsonl`
//!   as a tombstone with `"noindex": true` and no text, and is not sent for
//!   rendering; its links are still followed unless it also says nofollow;
//! - each host gets at most one request at a time, then waits
//!   `max(politeness_floor, Crawl-delay)`; hosts asking for more than
//!   `max_crawl_delay` are skipped rather than crawled faster;
//! - `429`/`503` push the host back by `Retry-After` (capped);
//! - a domain that keeps serving bot walls is dropped after
//!   `soft_block_limit` such pages. Bot walls are recorded and escalated
//!   for a person (or a sanctioned browser setup) to look at; this crawler
//!   never tries to get past them.
//!
//! Redirects are not followed inline: the `Location` goes back through
//! url_norm, DRUM and the scheduler like any other link, so the target host
//! gets the same robots and politeness treatment.
//!
//! Files in `out_dir`: `pages.jsonl` and `escalate.jsonl` (rewritten each
//! run), `delta.tsv` and `robots/` (kept across runs), `frontier/` (the
//! run's DRUM store, reset each run so a re-crawl revisits pages and gets
//! `304`s).

pub mod classify;
pub mod delta;
pub mod injection;
#[cfg(test)]
pub(crate) mod legacy_scan;
pub mod robots;
pub mod scheduler;
pub mod signing;
pub mod stream;

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::redirect::Policy;
use tokio::sync::mpsc;
use url::Url;

use crate::drum::{Drum, DrumConfig};
use crate::url_norm::{normalize, resolve, NormalizedUrl};
use classify::{classify_page, Classified, PageClass};
use delta::{same_content, simhash, DeltaStore, Validators};
use robots::{RobotsCache, RobotsFetch, MAX_ROBOTS_BYTES};
use scheduler::{Admit, BudgetConfig, Poll, Priority, Scheduler, Task};
use signing::HttpSigner;
use stream::{Page, PageStream};

/// Which discovered links to follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// Only links into the seeds' registrable domains.
    SeedDomains,
    /// Any http(s) link, within budgets.
    All,
}

#[derive(Debug, Clone)]
pub struct CrawlConfig {
    pub out_dir: PathBuf,
    /// Sent on every request. Its first token (before `/` or a space) is the
    /// product token matched against robots.txt groups.
    pub user_agent: String,
    /// Requests in flight across all hosts.
    pub concurrency: usize,
    /// Stop after this many page requests (robots.txt fetches not counted).
    pub max_pages: Option<u64>,
    /// Links followed from a seed.
    pub max_depth: u32,
    pub follow: Follow,
    pub budget: BudgetConfig,
    /// Fetch order: scored URLs with a coverage bonus (default) or FIFO.
    pub priority: Priority,
    /// Minimum wait between requests to one host.
    pub politeness_floor: Duration,
    /// Hosts whose Crawl-delay exceeds this are skipped.
    pub max_crawl_delay: Duration,
    /// Cap on a `Retry-After` we will honour before moving on.
    pub max_retry_after: Duration,
    /// Bot-wall pages from one domain before it is dropped.
    pub soft_block_limit: u32,
    /// Extra wait for a host after a bot wall.
    pub soft_block_backoff: Duration,
    pub timeout: Duration,
    pub max_body_bytes: usize,
    /// Links taken from one page.
    pub max_links_per_page: usize,
    /// DRUM RAM ceiling (bucket count picked automatically).
    pub ram_mb: usize,
    /// Re-queue every URL fetched by earlier runs (from `delta.tsv`), so a
    /// re-crawl reaches pages behind hubs that answer `304` (a 304 has no
    /// body, so it yields no links). Follow policy and depth still apply.
    pub revisit_known: bool,
    pub signer: Option<HttpSigner>,
}

impl CrawlConfig {
    pub fn new(out_dir: impl Into<PathBuf>) -> CrawlConfig {
        CrawlConfig {
            out_dir: out_dir.into(),
            user_agent: format!("drum-frontier/{}", env!("CARGO_PKG_VERSION")),
            concurrency: 32,
            max_pages: None,
            max_depth: 10,
            follow: Follow::SeedDomains,
            budget: BudgetConfig::default(),
            priority: Priority::Score,
            politeness_floor: Duration::from_secs(1),
            max_crawl_delay: Duration::from_secs(60),
            max_retry_after: Duration::from_secs(600),
            soft_block_limit: 2,
            soft_block_backoff: Duration::from_secs(60),
            timeout: Duration::from_secs(20),
            max_body_bytes: 2 * 1024 * 1024,
            max_links_per_page: 1_000,
            ram_mb: 64,
            revisit_known: true,
            signer: None,
        }
    }

    /// The robots.txt product token: the user agent up to `/` or a space.
    pub fn product_token(&self) -> String {
        self.user_agent
            .split(['/', ' '])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }
}

/// What a crawl did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrawlStats {
    pub page_requests: u64,
    pub robots_fetches: u64,
    pub ok_html: u64,
    pub unchanged_304: u64,
    pub needs_js: u64,
    pub soft_blocked: u64,
    /// 200s whose text SimHash matched the previous crawl.
    pub same_content: u64,
    pub redirects: u64,
    pub not_html: u64,
    pub http_errors: u64,
    pub fetch_errors: u64,
    pub robots_disallowed: u64,
    pub skipped_crawl_delay: u64,
    pub links_seen: u64,
    pub urls_discovered: u64,
    pub deferred: u64,
    pub dropped_by_budget: u64,
    pub domains_blocked: u64,
    /// Pages that asked not to be indexed (written as tombstones).
    pub noindex: u64,
    /// Queued URLs replaced by better ones on budget-capped domains.
    pub displaced_by_priority: u64,
}

// ---- Worker ------------------------------------------------------------------

enum Outcome {
    Page {
        status: u16,
        page: Classified,
        etag: Option<String>,
        last_modified: Option<String>,
        links: Vec<NormalizedUrl>,
        simhash: u64,
    },
    Redirect(Option<NormalizedUrl>),
    NotHtml,
    HttpError {
        status: u16,
        retry_after: Option<Duration>,
    },
    FetchError(String),
    RobotsDisallowed,
    CrawlDelayTooLong,
}

struct Report {
    task: Task,
    outcome: Outcome,
    /// How long the host must now rest.
    host_delay: Duration,
    robots_fetched: bool,
}

struct Shared {
    cfg: CrawlConfig,
    client: reqwest::Client,
    robots_client: reqwest::Client,
    robots: RobotsCache,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Request headers we send, plus signature headers when signing.
fn request_headers(
    cfg: &CrawlConfig,
    url: &Url,
    extra: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let mut h = vec![
        ("user-agent".to_owned(), cfg.user_agent.clone()),
        (
            "accept".to_owned(),
            "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5".to_owned(),
        ),
    ];
    h.extend(extra);
    if let Some(signer) = &cfg.signer {
        // A signing failure is a configuration bug; send unsigned rather
        // than not at all, and say so once per request.
        match signer.sign("GET", url, &h, unix_now()) {
            Ok(sig) => h.extend(sig),
            Err(e) => eprintln!("warning: not signing {url}: {e}"),
        }
    }
    h
}

/// Extract a page from its response, reading at most `cap` bytes.
async fn read_page(mut resp: reqwest::Response, cap: usize) -> Result<Page, reqwest::Error> {
    let mut page = PageStream::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = cap - page.bytes();
        page.push(&chunk[..chunk.len().min(room)]);
        if page.bytes() >= cap {
            break;
        }
    }
    Ok(page.finish())
}

async fn read_capped(mut resp: reqwest::Response, cap: usize) -> Result<Vec<u8>, reqwest::Error> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = cap - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() >= cap {
            break;
        }
    }
    Ok(body)
}

async fn fetch_robots(shared: &Shared, url: Url) -> RobotsFetch {
    let headers = request_headers(&shared.cfg, &url, Vec::new());
    let mut req = shared.robots_client.get(url.as_str());
    for (k, v) in &headers {
        req = req.header(k, v);
    }
    let Ok(Ok(resp)) = tokio::time::timeout(shared.cfg.timeout, req.send()).await else {
        return RobotsFetch::Unreachable;
    };
    let status = resp.status().as_u16();
    match status {
        200..=299 => match read_capped(resp, MAX_ROBOTS_BYTES).await {
            Ok(body) => RobotsFetch::Body(String::from_utf8_lossy(&body).into_owned()),
            Err(_) => RobotsFetch::Unreachable,
        },
        429 => RobotsFetch::Unreachable,
        400..=499 => RobotsFetch::Unavailable,
        _ => RobotsFetch::Unreachable,
    }
}

async fn fetch(shared: Arc<Shared>, task: Task, prior: Option<Validators>) -> Report {
    let cfg = &shared.cfg;
    let report = |outcome, host_delay, robots_fetched| Report {
        task: task.clone(),
        outcome,
        host_delay,
        robots_fetched,
    };
    let url = match Url::parse(&task.url) {
        Ok(u) => u,
        Err(e) => return report(Outcome::FetchError(e.to_string()), Duration::ZERO, false),
    };

    let mut robots_fetched = false;
    let rules = shared
        .robots
        .get(&url, |robots_url| {
            robots_fetched = true;
            let shared = Arc::clone(&shared);
            async move { fetch_robots(&shared, robots_url).await }
        })
        .await;
    let crawl_delay = rules.crawl_delay.map(Duration::from_secs_f64);
    let delay = crawl_delay.unwrap_or_default().max(cfg.politeness_floor);
    // If we made no request, the host need not rest.
    let idle_delay = if robots_fetched {
        delay
    } else {
        Duration::ZERO
    };
    if crawl_delay.is_some_and(|d| d > cfg.max_crawl_delay) {
        return report(Outcome::CrawlDelayTooLong, idle_delay, robots_fetched);
    }
    if !rules.allowed(&url) {
        return report(Outcome::RobotsDisallowed, idle_delay, robots_fetched);
    }

    let mut conditional = Vec::new();
    if let Some(p) = &prior {
        if let Some(etag) = &p.etag {
            conditional.push(("if-none-match".to_owned(), etag.clone()));
        }
        if let Some(lm) = &p.last_modified {
            conditional.push(("if-modified-since".to_owned(), lm.clone()));
        }
    }
    let headers = request_headers(cfg, &url, conditional);
    let mut req = shared.client.get(url.as_str());
    for (k, v) in &headers {
        req = req.header(k, v);
    }
    let resp = match tokio::time::timeout(cfg.timeout, req.send()).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return report(Outcome::FetchError(e.to_string()), delay, robots_fetched),
        Err(_) => return report(Outcome::FetchError("timeout".into()), delay, robots_fetched),
    };

    let status = resp.status().as_u16();
    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let header = |name: &str| {
        resp_headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };

    let outcome = match status {
        304 => Outcome::Page {
            status,
            page: Classified::unchanged(&resp_headers, &cfg.product_token()),
            etag: prior.as_ref().and_then(|p| p.etag.clone()),
            last_modified: prior.as_ref().and_then(|p| p.last_modified.clone()),
            links: Vec::new(),
            simhash: prior.as_ref().map_or(0, |p| p.simhash),
        },
        301 | 302 | 303 | 307 | 308 => {
            Outcome::Redirect(header("location").and_then(|loc| resolve(url.as_str(), &loc).ok()))
        }
        200..=299 => {
            let ctype = header("content-type")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let is_html =
                ctype.is_empty() || ctype.contains("text/html") || ctype.contains("xhtml");
            if !is_html {
                Outcome::NotHtml
            } else {
                match tokio::time::timeout(cfg.timeout, read_page(resp, cfg.max_body_bytes)).await
                {
                    Ok(Ok(page)) => {
                        let page = classify_page(status, &resp_headers, &page, &cfg.product_token())
                            .into_classified(page.content);
                        let base = page
                            .base
                            .as_deref()
                            .and_then(|b| resolve(url.as_str(), b).ok())
                            .map_or_else(|| url.to_string(), |n| n.as_str().to_owned());
                        let links = page
                            .links
                            .iter()
                            .take(cfg.max_links_per_page)
                            .filter_map(|href| resolve(&base, href).ok())
                            .collect();
                        Outcome::Page {
                            status,
                            simhash: simhash(&page.text),
                            etag: header("etag"),
                            last_modified: header("last-modified"),
                            links,
                            page,
                        }
                    }
                    Ok(Err(e)) => Outcome::FetchError(e.to_string()),
                    Err(_) => Outcome::FetchError("timeout reading body".into()),
                }
            }
        }
        _ => Outcome::HttpError {
            status,
            retry_after: header("retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs),
        },
    };
    report(outcome, delay, robots_fetched)
}

// ---- Coordinator ---------------------------------------------------------------

struct Coordinator {
    cfg: CrawlConfig,
    drum: Drum,
    sched: Scheduler,
    delta: DeltaStore,
    pages: BufWriter<File>,
    escalate: BufWriter<File>,
    seed_domains: HashSet<String>,
    soft_blocks: HashMap<String, u32>,
    stats: CrawlStats,
    fresh: Vec<(u64, String)>,
}

impl Coordinator {
    /// Offer a URL to DRUM; genuinely new ones are admitted on flush.
    fn offer(&mut self, n: &NormalizedUrl, depth: u32) -> io::Result<()> {
        // DRUM carries the scheduling payload, so nothing about pending
        // URLs is held anywhere else.
        let payload = format!("{}\t{}\t{}\t{depth}", n.as_str(), n.host(), n.budget_key());
        let fresh = &mut self.fresh;
        self.drum
            .insert(n.key(), &payload, &mut |k, p| fresh.push((k, p.to_owned())))?;
        self.admit_fresh();
        Ok(())
    }

    fn flush_drum(&mut self) -> io::Result<()> {
        let fresh = &mut self.fresh;
        tokio::task::block_in_place(|| self.drum.flush(&mut |k, p| fresh.push((k, p.to_owned()))))?;
        self.admit_fresh();
        Ok(())
    }

    fn admit_fresh(&mut self) {
        let now = Instant::now();
        for (key, payload) in self.fresh.drain(..) {
            let mut f = payload.split('\t');
            let (Some(url), Some(host), Some(domain), Some(depth)) =
                (f.next(), f.next(), f.next(), f.next())
            else {
                continue;
            };
            self.stats.urls_discovered += 1;
            let task = Task {
                url: url.to_owned(),
                key,
                host: host.to_owned(),
                domain: domain.to_owned(),
                depth: depth.parse().unwrap_or(0),
            };
            match self.sched.push(task, now) {
                Admit::Queued => {}
                Admit::Deferred => self.stats.deferred += 1,
                Admit::Dropped => self.stats.dropped_by_budget += 1,
            }
        }
    }

    fn follow(&mut self, from: &Task, links: Vec<NormalizedUrl>) -> io::Result<()> {
        let now = Instant::now();
        let depth = from.depth + 1;
        tokio::task::block_in_place(|| {
            for n in links {
                self.stats.links_seen += 1;
                let domain = n.budget_key().to_owned();
                if self.cfg.follow == Follow::SeedDomains && !self.seed_domains.contains(&domain) {
                    continue;
                }
                if depth > self.cfg.max_depth || self.sched.is_blocked(&domain) {
                    continue;
                }
                self.sched.note_link(&from.domain, &domain, now);
                self.offer(&n, depth)?;
            }
            Ok(())
        })
    }

    fn handle(&mut self, r: Report) -> io::Result<()> {
        let now = Instant::now();
        let mut delay = r.host_delay;
        if r.robots_fetched {
            self.stats.robots_fetches += 1;
        }
        let task = r.task;
        match r.outcome {
            Outcome::RobotsDisallowed => self.stats.robots_disallowed += 1,
            Outcome::CrawlDelayTooLong => {
                self.stats.skipped_crawl_delay += 1 + self.sched.drop_host(&task.host) as u64;
            }
            Outcome::FetchError(e) => {
                self.stats.page_requests += 1;
                self.stats.fetch_errors += 1;
                eprintln!("  fetch error {}: {e}", task.url);
            }
            Outcome::NotHtml => {
                self.stats.page_requests += 1;
                self.stats.not_html += 1;
            }
            Outcome::HttpError {
                status,
                retry_after,
            } => {
                self.stats.page_requests += 1;
                self.stats.http_errors += 1;
                if status == 429 || status == 503 {
                    let wait = retry_after.unwrap_or(Duration::from_secs(60));
                    delay = delay.max(wait.min(self.cfg.max_retry_after));
                }
            }
            Outcome::Redirect(target) => {
                self.stats.page_requests += 1;
                self.stats.redirects += 1;
                if let Some(t) = target {
                    // Same depth: a redirect is not a new hop.
                    let hop = Task {
                        depth: task.depth.saturating_sub(1),
                        ..task.clone()
                    };
                    self.follow(&hop, vec![t])?;
                }
            }
            Outcome::Page {
                status,
                page,
                etag,
                last_modified,
                links,
                simhash: sh,
            } => {
                self.stats.page_requests += 1;
                let prior = self.delta.get(task.key).cloned();
                let fetched = unix_now();
                let mut changed = None;
                match page.class {
                    PageClass::OkHtml => {
                        self.stats.ok_html += 1;
                        if let Some(p) = prior.as_ref().filter(|p| p.simhash != 0) {
                            let same = same_content(p.simhash, sh);
                            self.stats.same_content += u64::from(same);
                            changed = Some(!same);
                        }
                        self.delta.put(
                            task.key,
                            Validators {
                                etag,
                                last_modified,
                                simhash: sh,
                                fetched,
                                url: task.url.clone(),
                                depth: task.depth,
                            },
                        )?;
                    }
                    PageClass::Unchanged304 => {
                        self.stats.unchanged_304 += 1;
                        changed = Some(false);
                        if let Some(p) = prior {
                            self.delta.put(task.key, Validators { fetched, ..p })?;
                        }
                    }
                    PageClass::NeedsJs => {
                        self.stats.needs_js += 1;
                        // Remembered (with validators) so re-crawls revisit
                        // it; bot walls are deliberately not.
                        self.delta.put(
                            task.key,
                            Validators {
                                etag,
                                last_modified,
                                simhash: 0,
                                fetched,
                                url: task.url.clone(),
                                depth: task.depth,
                            },
                        )?;
                    }
                    PageClass::SoftBlocked => {
                        self.stats.soft_blocked += 1;
                        delay = delay.max(self.cfg.soft_block_backoff);
                        let n = self.soft_blocks.entry(task.domain.clone()).or_insert(0);
                        *n += 1;
                        if *n >= self.cfg.soft_block_limit && !self.sched.is_blocked(&task.domain) {
                            self.sched.block_domain(&task.domain);
                            self.stats.domains_blocked += 1;
                        }
                    }
                }
                if page.noindex {
                    self.stats.noindex += 1;
                }
                self.write_page(&task, status, &page, sh, changed, fetched)?;
                // Rendering a page only to withhold its text is wasted work;
                // bot walls are still recorded.
                let render_wanted = !(page.noindex && page.class == PageClass::NeedsJs);
                if page.class.escalate() && render_wanted {
                    self.write_escalation(&task, status, &page, fetched)?;
                }
                if page.class == PageClass::OkHtml {
                    self.follow(&task, links)?;
                }
            }
        }
        self.sched.complete(&task.host, now, delay);
        Ok(())
    }

    fn write_page(
        &mut self,
        t: &Task,
        status: u16,
        p: &Classified,
        sh: u64,
        changed: Option<bool>,
        fetched: u64,
    ) -> io::Result<()> {
        let mut s = String::with_capacity(256 + p.text.len());
        s.push_str("{\"url\":");
        json_str(&mut s, &t.url);
        s.push_str(&format!(
            ",\"status\":{status},\"class\":\"{}\",\"title\":",
            p.class.as_str()
        ));
        match &p.title {
            Some(title) => json_str(&mut s, title),
            None => s.push_str("null"),
        }
        s.push_str(&format!(
            ",\"text_chars\":{},\"simhash\":\"{sh:016x}\",\"changed\":{},\"depth\":{},\"fetched\":{fetched},\"noindex\":{},\"text\":",
            p.text_chars,
            changed.map_or("null".to_owned(), |c| c.to_string()),
            t.depth,
            p.noindex
        ));
        // A noindex row is a tombstone: downstream drops any stored copy.
        json_str(&mut s, if p.noindex { "" } else { &p.text });
        s.push_str("}\n");
        self.pages.write_all(s.as_bytes())
    }

    fn write_escalation(
        &mut self,
        t: &Task,
        status: u16,
        p: &Classified,
        fetched: u64,
    ) -> io::Result<()> {
        let mut s = String::from("{\"url\":");
        json_str(&mut s, &t.url);
        s.push_str(&format!(
            ",\"class\":\"{}\",\"status\":{status},\"reasons\":[",
            p.class.as_str()
        ));
        for (i, r) in p.reasons.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            json_str(&mut s, r);
        }
        s.push_str(&format!("],\"text_chars\":{},\"title\":", p.text_chars));
        match &p.title {
            Some(title) => json_str(&mut s, title),
            None => s.push_str("null"),
        }
        s.push_str(&format!(",\"fetched\":{fetched}}}\n"));
        self.escalate.write_all(s.as_bytes())
    }
}

/// Append `v` as a JSON string literal.
fn json_str(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn build_clients(cfg: &CrawlConfig) -> reqwest::Result<(reqwest::Client, reqwest::Client)> {
    let base = || {
        reqwest::Client::builder()
            .connect_timeout(cfg.timeout)
            .timeout(cfg.timeout)
            .pool_max_idle_per_host(1)
    };
    // Pages: no automatic redirects (they go back through the frontier).
    // robots.txt: RFC 9309 asks crawlers to follow at least five.
    Ok((
        base().redirect(Policy::none()).build()?,
        base().redirect(Policy::limited(5)).build()?,
    ))
}

/// Crawl from `seeds` until the frontier is empty or `max_pages` is reached.
/// Needs a multi-threaded tokio runtime.
pub async fn crawl(cfg: CrawlConfig, seeds: &[String]) -> io::Result<CrawlStats> {
    fs::create_dir_all(&cfg.out_dir)?;
    let frontier_dir = cfg.out_dir.join("frontier");
    match fs::remove_dir_all(&frontier_dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let (client, robots_client) = build_clients(&cfg).map_err(io::Error::other)?;
    let shared = Arc::new(Shared {
        robots: RobotsCache::new(cfg.out_dir.join("robots"), &cfg.product_token())?,
        client,
        robots_client,
        cfg: cfg.clone(),
    });

    let mut co = Coordinator {
        drum: Drum::open(&frontier_dir, DrumConfig::auto(cfg.ram_mb))?,
        sched: Scheduler::new(cfg.budget).with_priority(cfg.priority),
        delta: DeltaStore::open(cfg.out_dir.join("delta.tsv"))?,
        pages: BufWriter::new(File::create(cfg.out_dir.join("pages.jsonl"))?),
        escalate: BufWriter::new(File::create(cfg.out_dir.join("escalate.jsonl"))?),
        seed_domains: HashSet::new(),
        soft_blocks: HashMap::new(),
        stats: CrawlStats::default(),
        fresh: Vec::new(),
        cfg: cfg.clone(),
    };

    for s in seeds {
        match normalize(s) {
            Ok(n) => {
                co.seed_domains.insert(n.budget_key().to_owned());
                co.offer(&n, 0)?;
            }
            Err(e) => eprintln!("  skipping seed {s:?}: {e}"),
        }
    }
    if cfg.revisit_known {
        let known: Vec<(String, u32)> = co
            .delta
            .iter()
            .filter(|(_, v)| !v.url.is_empty() && v.depth <= cfg.max_depth)
            .map(|(_, v)| (v.url.clone(), v.depth))
            .collect();
        for (url, depth) in known {
            let Ok(n) = normalize(&url) else { continue };
            if cfg.follow == Follow::SeedDomains && !co.seed_domains.contains(n.budget_key()) {
                continue;
            }
            co.offer(&n, depth)?;
        }
    }
    co.flush_drum()?;

    let (tx, mut rx) = mpsc::unbounded_channel::<Report>();
    let mut flush_tick = tokio::time::interval(Duration::from_millis(500));
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut dispatched: u64 = 0;

    loop {
        let limit_hit = cfg.max_pages.is_some_and(|m| dispatched >= m);
        let mut wake = None;
        while !limit_hit && co.sched.in_flight() < cfg.concurrency.max(1) {
            if cfg.max_pages.is_some_and(|m| dispatched >= m) {
                break;
            }
            match co.sched.poll(Instant::now()) {
                Poll::Ready(task) => {
                    dispatched += 1;
                    let prior = co.delta.get(task.key).cloned();
                    let (shared, tx) = (Arc::clone(&shared), tx.clone());
                    tokio::spawn(async move {
                        let _ = tx.send(fetch(shared, task, prior).await);
                    });
                }
                Poll::Wait(t) => {
                    wake = Some(t);
                    break;
                }
                Poll::Idle => break,
            }
        }

        if co.sched.in_flight() == 0 {
            if limit_hit {
                break;
            }
            if co.sched.queued() == 0 {
                if co.drum.pending() == 0 {
                    break; // frontier exhausted
                }
                co.flush_drum()?;
                continue;
            }
        }

        let sleep_to = wake.map_or_else(
            || tokio::time::Instant::now() + Duration::from_secs(3600),
            tokio::time::Instant::from_std,
        );
        tokio::select! {
            Some(report) = rx.recv() => co.handle(report)?,
            _ = tokio::time::sleep_until(sleep_to), if wake.is_some() => {}
            _ = flush_tick.tick(), if co.drum.pending() > 0 => co.flush_drum()?,
        }
    }

    co.stats.displaced_by_priority = co.sched.stats().displaced;
    co.pages.flush()?;
    co.escalate.flush()?;
    co.delta.flush()?;
    Ok(co.stats)
}

#[cfg(test)]
mod tests;
