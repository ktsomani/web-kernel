//! `crawl --state-dir`: a multi-hop crawl over the disk-backed
//! [`frontier`](crate::frontier).
//!
//! ```text
//!  seeds ─► Frontier ─► next(): robots.txt, sitemap or page ─► task: one request
//!              ▲                                                     │
//!              │   one step: finish lease + offer links + budgets    ▼
//!              └────────── + output length, in one atomic write ◄─ result ─► pages.jsonl
//! ```
//!
//! One coordinator owns the frontier and the output file; tasks only do
//! network I/O. The length of `pages.jsonl` is committed in the same atomic
//! write as the step that produced the line, and a longer file is cut back
//! on start. A crash at any point therefore neither loses a page nor writes
//! one twice.
//!
//! Politeness: one request at a time per host, then the larger of one
//! second and its `Crawl-delay`; a limit per IP address across hosts; hosts
//! that answer `429`/`503` wait as long as they ask. Redirects are not
//! followed but queued, so their target gets its own robots.txt check,
//! budget and turn. Bot walls are recorded and never retried, and a domain
//! that keeps showing them is left alone.
//!
//! Failures are only held against a host while we are online. When a
//! request fails and no server has answered for a moment, the crawler
//! checks whether it can still reach servers that answered before; if not,
//! the URL goes back uncharged and the crawl pauses (5 s, doubling to 60 s),
//! then sends one request at a time until one is answered. An outage thus
//! neither burns tries nor gives up on healthy hosts.

use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::{self, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::redirect::Policy;
use serde_json::{json, Map, Value};
use tokio::task::{AbortHandle, JoinError, JoinSet};
use url::Url;

use crate::census::{error_kind, open_dns};
use crate::crawl::classify::{classify_page, PageClass};
use crate::crawl::robots::{RobotsRules, MAX_ROBOTS_BYTES};
use crate::crawl::signing::HttpSigner;
use crate::crawl::stream::{Page, PageStream};
use crate::frontier::sitemap::{robots_sitemaps, Sitemap, SitemapReader};
use crate::frontier::{
    rules, unix_ms, Entry, Frontier, FrontierConfig, FrontierStats, Meta, Offer, SlotId, Source,
    Turn,
};
use crate::politeness::upstream::DnsMode;
use crate::politeness::{CachedResolver, DnsCache, IpLimiter, IpLimits, IpPermit};
use crate::shingle::fingerprint_stripped;
use crate::url_norm::{normalize, resolve, NormalizedUrl};

pub const PAGES_FILE: &str = "pages.jsonl";

#[derive(Debug, Clone)]
pub struct DeepConfig {
    pub state_dir: PathBuf,
    pub seeds: Vec<String>,
    /// Page requests in this run.
    pub max_pages: Option<u64>,
    /// Link hops from a seed.
    pub max_depth: u32,
    /// Requests in flight.
    pub concurrency: usize,
    pub frontier: FrontierConfig,
    /// Fetch every known page again, conditionally.
    pub recrawl: bool,
    /// Follow links only within the seeds' registrable domains.
    pub seed_domains_only: bool,
    /// Its first token is our robots.txt product token.
    pub user_agent: String,
    pub signer: Option<HttpSigner>,
    pub dns_mode: DnsMode,
    pub ip: IpLimits,
    /// Least time between two requests to a host.
    pub host_delay: Duration,
    /// Hosts asking for a longer `Crawl-delay` are skipped.
    pub max_crawl_delay: Duration,
    pub request_timeout: Duration,
    pub max_body_bytes: usize,
    /// How long to wait for running requests after a stop signal.
    pub drain: Duration,
    /// Print a live progress line to stderr.
    pub progress: bool,
    /// Accept loopback addresses. For tests; not on the command line.
    pub allow_private_addresses: bool,
}

impl DeepConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> DeepConfig {
        DeepConfig {
            state_dir: state_dir.into(),
            seeds: Vec::new(),
            max_pages: None,
            max_depth: 10,
            concurrency: 128,
            frontier: FrontierConfig::default(),
            recrawl: false,
            seed_domains_only: false,
            user_agent: format!(
                "web-kernel/{} (+https://github.com/ktsomani/web-kernel)",
                env!("CARGO_PKG_VERSION")
            ),
            signer: None,
            dns_mode: DnsMode::default(),
            ip: IpLimits::default(),
            host_delay: Duration::from_secs(1),
            max_crawl_delay: Duration::from_secs(60),
            request_timeout: Duration::from_secs(15),
            max_body_bytes: 1 << 20,
            drain: Duration::from_secs(10),
            progress: true,
            allow_private_addresses: false,
        }
    }
}

/// What one run did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeepStats {
    pub generation: u64,
    pub page_requests: u64,
    pub robots_requests: u64,
    pub sitemap_requests: u64,
    pub ok_html: u64,
    pub unchanged_304: u64,
    pub redirects: u64,
    pub near_duplicates: u64,
    pub canonical_duplicates: u64,
    pub needs_js: u64,
    pub soft_blocked: u64,
    pub http_errors: u64,
    pub fetch_errors: u64,
    pub retries: u64,
    pub hosts_dropped: u64,
    /// Requests cut short by the stop signal; they resume next time.
    pub interrupted: u64,
    /// Pauses because our own network was down.
    pub network_pauses: u64,
    pub frontier: FrontierStats,
}

/// Links taken from one page.
const MAX_LINKS: usize = 300;
const MAX_REDIRECTS: u8 = 5;
/// Sitemap indexes may point to further files, once.
const MAX_SITEMAP_NESTING: u32 = 1;
/// Failures in a row after which a host is given up.
const MAX_HOST_FAILURES: u32 = 5;
const MAX_ROBOTS_FAILURES: u32 = 3;
/// Bot walls after which a host is left alone.
const MAX_WALLS: u32 = 3;
const ROBOTS_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_RETRY_AFTER: u64 = 600;
const OFFLINE_PAUSE: Duration = Duration::from_secs(5);
const MAX_OFFLINE_PAUSE: Duration = Duration::from_secs(60);
/// Servers to try when checking whether we are online.
const KNOWN_GOOD: usize = 8;

// ---- Network ---------------------------------------------------------------------

struct Net {
    client: reqwest::Client,
    dns: Arc<DnsCache>,
    ips: IpLimiter,
    user_agent: String,
    signer: Option<HttpSigner>,
    max_body_bytes: usize,
    /// When a server last answered, and some that did.
    answered: Mutex<(Option<Instant>, VecDeque<SocketAddr>)>,
    /// The last online check: when, and its result. One at a time.
    checked: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

/// A response whose body is still to be read; holds its address's slot.
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: reqwest::Response,
    _permit: IpPermit,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }

    /// Read up to `cap` bytes while `sink` returns `true`.
    async fn read(mut self, cap: usize, mut sink: impl FnMut(&[u8]) -> bool) {
        let mut room = cap;
        while let Ok(Some(chunk)) = self.body.chunk().await {
            let n = chunk.len().min(room);
            room -= n;
            if !sink(&chunk[..n]) || room == 0 {
                break;
            }
        }
    }
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// What a page request produced.
struct Got {
    status: u16,
    headers: Vec<(String, String)>,
    /// Set for `2xx` HTML.
    page: Option<Box<Page>>,
}

enum RobotsAnswer {
    Body(String),
    /// A `4xx`: no restrictions.
    Missing,
    /// Network error, `429` or `5xx`: assume everything is disallowed.
    Unreachable,
}

enum Outcome {
    Robots(RobotsAnswer),
    Page(Result<Got, &'static str>),
    Sitemap(Result<Sitemap, &'static str>),
    /// It failed, and we cannot reach any server: our network is down.
    Offline,
}

impl Net {
    /// One signed `GET`, under the address's limits. Redirects come back as
    /// responses.
    async fn get(&self, url: &Url, extra: Vec<(String, String)>) -> Result<Response, &'static str> {
        let host = url.host_str().ok_or("error")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let ip = self.dns.lookup(host).await.map_err(|e| e.label())?[0];
        let permit = self.ips.acquire(ip).await;
        let mut headers = vec![
            ("user-agent".to_owned(), self.user_agent.clone()),
            (
                "accept".to_owned(),
                "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5".to_owned(),
            ),
        ];
        headers.extend(extra);
        if let Some(signer) = &self.signer {
            match signer.sign("GET", url, &headers, unix_ms() / 1000) {
                Ok(sig) => headers.extend(sig),
                Err(e) => eprintln!("warning: not signing {url}: {e}"),
            }
        }
        let mut req = self.client.get(url.as_str());
        for (k, v) in &headers {
            req = req.header(k, v);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                self.ips.report(ip, None);
                return Err(error_kind(&e));
            }
        };
        let status = resp.status().as_u16();
        self.ips.report(ip, Some(status));
        if let Some(port) = url.port_or_known_default() {
            let mut a = self.answered.lock().unwrap();
            a.0 = Some(Instant::now());
            let addr = SocketAddr::new(ip, port);
            if !a.1.contains(&addr) {
                a.1.push_back(addr);
                if a.1.len() > KNOWN_GOOD {
                    a.1.pop_front();
                }
            }
        }
        Ok(Response {
            status,
            headers: resp
                .headers()
                .iter()
                .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                .collect(),
            body: resp,
            _permit: permit,
        })
    }

    /// Can we reach servers that answered before? True if one answered
    /// after `since` (a failed request's start), and assumed until one has.
    async fn online(&self, since: Instant) -> bool {
        let (last, good) = {
            let a = self.answered.lock().unwrap();
            (a.0, a.1.iter().copied().collect::<Vec<_>>())
        };
        if last.is_none_or(|t| t > since) {
            return true;
        }
        let mut checked = self.checked.lock().await;
        if let Some((at, ok)) = *checked {
            if at.elapsed() < Duration::from_secs(2) {
                return ok;
            }
        }
        let mut tries = JoinSet::new();
        for addr in good.into_iter().rev().take(3) {
            tries.spawn(async move {
                let c = tokio::net::TcpStream::connect(addr);
                matches!(
                    tokio::time::timeout(Duration::from_secs(3), c).await,
                    Ok(Ok(_))
                )
            });
        }
        let mut ok = false;
        while let Some(r) = tries.join_next().await {
            if r.unwrap_or(false) {
                ok = true;
                break;
            }
        }
        *checked = Some((Instant::now(), ok));
        ok
    }

    async fn page(&self, url: &str, known: Option<Meta>) -> Result<Got, &'static str> {
        let url = Url::parse(url).map_err(|_| "error")?;
        let mut extra = Vec::new();
        if let Some(m) = known {
            extra.extend(m.etag.map(|v| ("if-none-match".to_owned(), v)));
            extra.extend(m.last_modified.map(|v| ("if-modified-since".to_owned(), v)));
        }
        let resp = self.get(&url, extra).await?;
        let (status, headers) = (resp.status, resp.headers.clone());
        let html = resp
            .header("content-type")
            .is_none_or(|t| t.to_ascii_lowercase().contains("html"));
        let page = if (200..300).contains(&status) && html {
            let mut stream = PageStream::new();
            resp.read(self.max_body_bytes, |chunk| {
                stream.push(chunk);
                true
            })
            .await;
            Some(Box::new(stream.finish()))
        } else {
            None
        };
        Ok(Got {
            status,
            headers,
            page,
        })
    }

    /// RFC 9309 asks crawlers to follow at least five redirects here.
    async fn robots(&self, origin: &str) -> RobotsAnswer {
        let Ok(mut url) = Url::parse(&format!("{origin}/robots.txt")) else {
            return RobotsAnswer::Unreachable;
        };
        for _ in 0..=MAX_REDIRECTS {
            let Ok(resp) = self.get(&url, Vec::new()).await else {
                return RobotsAnswer::Unreachable;
            };
            match resp.status {
                200..=299 => {
                    let mut body = Vec::new();
                    resp.read(MAX_ROBOTS_BYTES, |c| {
                        body.extend_from_slice(c);
                        true
                    })
                    .await;
                    return RobotsAnswer::Body(String::from_utf8_lossy(&body).into_owned());
                }
                300..=399 => match resp.header("location").and_then(|l| url.join(l).ok()) {
                    Some(next) if matches!(next.scheme(), "http" | "https") => url = next,
                    _ => return RobotsAnswer::Missing,
                },
                429 => return RobotsAnswer::Unreachable,
                400..=499 => return RobotsAnswer::Missing,
                _ => return RobotsAnswer::Unreachable,
            }
        }
        // Too many redirects count as "unavailable", like a 404.
        RobotsAnswer::Missing
    }

    async fn sitemap(&self, url: &str) -> Result<Sitemap, &'static str> {
        let url = Url::parse(url).map_err(|_| "error")?;
        let resp = self.get(&url, Vec::new()).await?;
        match resp.status {
            200..=299 => {}
            429 | 500..=599 => return Err("unavailable"),
            _ => return Ok(Sitemap::default()),
        }
        let mut reader = SitemapReader::default();
        // The reader caps decompressed bytes; this caps compressed ones.
        resp.read(crate::frontier::sitemap::MAX_BYTES, |c| reader.push(c))
            .await;
        Ok(reader.finish())
    }
}

// ---- Output ----------------------------------------------------------------------

/// `pages.jsonl`, whose committed length lives in the frontier.
struct Output {
    file: File,
    len: u64,
}

const PAGES_LEN: &str = "pages_len";

impl Output {
    fn open(cfg: &DeepConfig, frontier: &Frontier) -> io::Result<Output> {
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(cfg.state_dir.join(PAGES_FILE))?;
        // Lines past the committed length belong to steps that never
        // happened. A shorter file means someone moved the old one away.
        let len = frontier.counter(PAGES_LEN)?.min(file.metadata()?.len());
        file.set_len(len)?;
        file.seek(SeekFrom::End(0))?;
        Ok(Output { file, len })
    }

    fn write(&mut self, line: Map<String, Value>) -> io::Result<()> {
        let line = format!("{}\n", Value::Object(line));
        self.file.write_all(line.as_bytes())?;
        self.len += line.len() as u64;
        Ok(())
    }
}

// ---- Coordinator -----------------------------------------------------------------

/// A running task: the entry it fetches (none for robots.txt) and its host.
struct Running {
    entry: Option<Box<Entry>>,
    slot: SlotId,
    origin: String,
    abort: AbortHandle,
}

struct Crawler {
    cfg: DeepConfig,
    token: String,
    net: Arc<Net>,
    frontier: Frontier,
    out: Output,
    jobs: JoinSet<Outcome>,
    running: HashMap<tokio::task::Id, Running>,
    seed_domains: HashSet<String>,
    /// Failures in a row, failed robots.txt fetches, and bot walls, by host.
    failures: HashMap<String, u32>,
    robots_failures: HashMap<String, u32>,
    walls: HashMap<String, u32>,
    /// While offline: until when to start nothing, and the pause so far.
    offline: Option<(Instant, Duration)>,
    stats: DeepStats,
}

/// Crawl until the frontier is empty, `max_pages` is reached, or `stop`
/// resolves. Run it again on the same directory to continue.
pub async fn crawl(cfg: DeepConfig, stop: impl Future<Output = ()>) -> io::Result<DeepStats> {
    std::fs::create_dir_all(&cfg.state_dir)?;
    let mut frontier = Frontier::open(&cfg.state_dir.join("frontier"), cfg.frontier.clone())?;
    let out = Output::open(&cfg, &frontier)?;
    if cfg.recrawl {
        let n = frontier.begin_recrawl()?;
        if cfg.progress {
            eprintln!("recrawl {}: {n} known pages queued", frontier.generation());
        }
    }

    let (dns, _) = open_dns(cfg.dns_mode, 50_000, Duration::from_secs(5)).await?;
    let dns = Arc::new(dns.allow_private(cfg.allow_private_addresses));
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(cfg.request_timeout)
        .redirect(Policy::none())
        .dns_resolver(Arc::new(CachedResolver(Arc::clone(&dns))))
        .pool_max_idle_per_host(1)
        .pool_idle_timeout(Duration::from_secs(10))
        .build()
        .map_err(io::Error::other)?;
    let mut c = Crawler {
        token: cfg
            .user_agent
            .split(['/', ' '])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase(),
        net: Arc::new(Net {
            client,
            dns,
            ips: IpLimiter::new(cfg.ip),
            user_agent: cfg.user_agent.clone(),
            signer: cfg.signer.clone(),
            max_body_bytes: cfg.max_body_bytes,
            answered: Mutex::new((None, VecDeque::new())),
            checked: tokio::sync::Mutex::new(None),
        }),
        frontier,
        out,
        jobs: JoinSet::new(),
        running: HashMap::new(),
        seed_domains: HashSet::new(),
        failures: HashMap::new(),
        robots_failures: HashMap::new(),
        walls: HashMap::new(),
        offline: None,
        stats: DeepStats::default(),
        cfg,
    };
    for seed in std::mem::take(&mut c.cfg.seeds) {
        match normalize(&seed) {
            Ok(u) => {
                c.seed_domains.insert(u.budget_key().to_owned());
                c.frontier.offer(&u, 0, 1.0, Source::Seed)?;
            }
            Err(e) => eprintln!("warning: skipping seed {seed}: {e}"),
        }
    }
    c.run(stop).await?;
    c.stats.generation = c.frontier.generation();
    c.stats.frontier = c.frontier.stats;
    Ok(c.stats)
}

impl Crawler {
    async fn run(&mut self, stop: impl Future<Output = ()>) -> io::Result<()> {
        const HOUSEKEEPING: Duration = Duration::from_secs(5);
        tokio::pin!(stop);
        let started = Instant::now();
        let mut drain_until: Option<Instant> = None;
        let mut next_sync = started + HOUSEKEEPING;
        loop {
            let mut wake = next_sync;
            let mut idle = drain_until.is_some();
            while !idle && self.jobs.len() < self.cfg.concurrency.max(1) {
                if self
                    .cfg
                    .max_pages
                    .is_some_and(|m| self.stats.page_requests >= m)
                {
                    idle = true;
                    break;
                }
                // Offline: wait, then send one request at a time.
                if let Some((until, _)) = self.offline {
                    if Instant::now() < until {
                        wake = wake.min(until);
                        break;
                    }
                    if !self.jobs.is_empty() {
                        break;
                    }
                }
                match self.frontier.next(Instant::now())? {
                    Turn::Fetch(entry) => self.start(entry)?,
                    Turn::Robots { slot, origin } => self.start_robots(slot, origin),
                    Turn::Wait(at) => {
                        wake = at.map_or(wake, |at| at.min(wake));
                        break;
                    }
                    Turn::Empty => idle = true,
                }
            }
            if idle && self.jobs.is_empty() {
                break;
            }
            if let Some(until) = drain_until {
                if Instant::now() >= until {
                    break;
                }
                wake = wake.min(until);
            }
            tokio::select! {
                biased;
                () = &mut stop, if drain_until.is_none() => {
                    if self.cfg.progress {
                        eprintln!("\nstopping: waiting for {} running requests", self.jobs.len());
                    }
                    drain_until = Some(Instant::now() + self.cfg.drain);
                }
                Some(done) = self.jobs.join_next_with_id(), if !self.jobs.is_empty() => self.finished(done)?,
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            let now = Instant::now();
            if now >= next_sync {
                next_sync = now + HOUSEKEEPING;
                self.expire()?;
                self.out.file.sync_data()?;
                self.frontier.sync()?;
                self.net.ips.prune_idle();
                if self.cfg.progress {
                    self.progress(started);
                }
            }
        }
        // Whatever is still running did not happen: its leases go back.
        self.stats.interrupted = self.jobs.len() as u64;
        self.jobs.shutdown().await;
        self.frontier.recover_leases()?;
        self.out.file.sync_all()?;
        self.frontier.sync()?;
        if self.cfg.progress {
            self.progress(started);
            eprintln!();
        }
        Ok(())
    }

    fn progress(&self, started: Instant) {
        let s = &self.stats;
        eprint!(
            "\r{} requests | {:.1}/s | ok {} | 304 {} | errors {} | queued {} | over budget {} | running {}   ",
            s.page_requests,
            s.page_requests as f64 / started.elapsed().as_secs_f64().max(0.001),
            s.ok_html,
            s.unchanged_304,
            s.http_errors + s.fetch_errors,
            self.frontier.stats.queued,
            self.frontier.stats.over_budget,
            self.jobs.len(),
        );
    }

    // ---- Starting requests -----------------------------------------------------------

    /// A task must end before its lease does.
    fn task_limit(&self) -> Duration {
        self.cfg.frontier.lease_time.mul_f32(0.75)
    }

    fn start(&mut self, entry: Box<Entry>) -> io::Result<()> {
        let (net, limit, url) = (Arc::clone(&self.net), self.task_limit(), entry.url.clone());
        let abort = if entry.sitemap {
            self.stats.sitemap_requests += 1;
            self.jobs.spawn(async move {
                let since = Instant::now();
                let r = tokio::time::timeout(limit, net.sitemap(&url)).await;
                let r = r.unwrap_or(Err("timeout"));
                if r.is_err() && !net.online(since).await {
                    return Outcome::Offline;
                }
                Outcome::Sitemap(r)
            })
        } else {
            self.stats.page_requests += 1;
            let known = if self.frontier.generation() > 1 {
                self.frontier.meta(entry.id)?
            } else {
                None
            };
            self.jobs.spawn(async move {
                let since = Instant::now();
                let r = tokio::time::timeout(limit, net.page(&url, known)).await;
                let r = r.unwrap_or(Err("timeout"));
                // A host is not to blame for our own outage.
                if matches!(r, Err(kind) if kind != "blocked_ip") && !net.online(since).await {
                    return Outcome::Offline;
                }
                Outcome::Page(r)
            })
        };
        let running = Running {
            slot: entry.slot,
            origin: String::new(),
            entry: Some(entry),
            abort: abort.clone(),
        };
        self.running.insert(abort.id(), running);
        Ok(())
    }

    fn start_robots(&mut self, slot: SlotId, origin: String) {
        self.stats.robots_requests += 1;
        let (net, limit, from) = (Arc::clone(&self.net), self.task_limit(), origin.clone());
        let abort = self.jobs.spawn(async move {
            let since = Instant::now();
            let r = tokio::time::timeout(limit, net.robots(&from)).await;
            let r = r.unwrap_or(RobotsAnswer::Unreachable);
            if matches!(r, RobotsAnswer::Unreachable) && !net.online(since).await {
                return Outcome::Offline;
            }
            Outcome::Robots(r)
        });
        let running = Running {
            entry: None,
            slot,
            origin,
            abort: abort.clone(),
        };
        self.running.insert(abort.id(), running);
    }

    /// Abort fetches whose lease ran out; the URLs are queued again.
    fn expire(&mut self) -> io::Result<()> {
        for id in self.frontier.expire_leases(Instant::now())? {
            let task = self
                .running
                .iter()
                .find(|(_, r)| r.entry.as_ref().is_some_and(|e| e.id == id))
                .map(|(t, _)| *t);
            if let Some(r) = task.and_then(|t| self.running.remove(&t)) {
                r.abort.abort();
                self.frontier
                    .release(r.slot, Instant::now(), Duration::from_secs(60))?;
            }
        }
        self.frontier.commit()
    }

    // ---- Handling results ------------------------------------------------------------

    /// Apply one result to the frontier and the output, as one atomic step.
    fn finished(&mut self, done: Result<(tokio::task::Id, Outcome), JoinError>) -> io::Result<()> {
        let (id, outcome) = match done {
            Ok((id, o)) => (id, Some(o)),
            Err(e) => (e.id(), None),
        };
        let Some(run) = self.running.remove(&id) else {
            return Ok(()); // its lease expired
        };
        if matches!(outcome, Some(Outcome::Offline)) {
            return self.offline(run);
        }
        if self.offline.take().is_some() && self.cfg.progress {
            eprintln!("\nnetwork is back");
        }
        let delay = match (outcome, &run.entry) {
            (Some(Outcome::Offline), _) => unreachable!("handled above"),
            (Some(Outcome::Robots(r)), _) => self.robots(run.slot, &run.origin, r)?,
            (Some(Outcome::Page(r)), Some(e)) => self.page(e, r)?,
            (Some(Outcome::Sitemap(r)), Some(e)) => self.sitemap(e, r)?,
            // The task panicked: a failed try.
            (_, Some(e)) => {
                self.frontier.retry(e)?;
                self.cfg.host_delay
            }
            (_, None) => self.cfg.host_delay,
        };
        self.frontier.release(run.slot, Instant::now(), delay)?;
        self.frontier.commit_counter(PAGES_LEN, self.out.len)
    }

    /// Nothing was asked of the server: put the URL back as it was, and
    /// pause the crawl.
    fn offline(&mut self, run: Running) -> io::Result<()> {
        if let Some(e) = &run.entry {
            self.frontier.put_back(e)?;
            if e.sitemap {
                self.stats.sitemap_requests -= 1;
            } else {
                self.stats.page_requests -= 1;
            }
        } else {
            self.stats.robots_requests -= 1;
        }
        let now = Instant::now();
        let pause = match self.offline {
            Some((until, _)) if now < until => None, // other requests of the same outage
            Some((_, last)) => Some((last * 2).min(MAX_OFFLINE_PAUSE)),
            None => Some(OFFLINE_PAUSE),
        };
        if let Some(pause) = pause {
            self.stats.network_pauses += 1;
            self.offline = Some((now + pause, pause));
            if self.cfg.progress {
                eprintln!(
                    "\nno server reachable: is the network down? Pausing {} s",
                    pause.as_secs()
                );
            }
        }
        self.frontier.release(run.slot, now, Duration::ZERO)?;
        self.frontier.commit_counter(PAGES_LEN, self.out.len)
    }

    /// The pause a host gets after an ordinary response.
    fn pause(&mut self, slot: SlotId) -> Duration {
        let asked = self.frontier.crawl_delay(slot).unwrap_or(0.0);
        self.cfg.host_delay.max(Duration::from_secs_f64(asked))
    }

    fn drop_host(&mut self, slot: SlotId) -> io::Result<()> {
        self.stats.hosts_dropped += 1;
        self.frontier.drop_host(slot)?;
        Ok(())
    }

    fn robots(&mut self, slot: SlotId, origin: &str, answer: RobotsAnswer) -> io::Result<Duration> {
        let body = match answer {
            RobotsAnswer::Unreachable => {
                let n = self.robots_failures.entry(origin.to_owned()).or_default();
                *n += 1;
                if *n >= MAX_ROBOTS_FAILURES {
                    self.robots_failures.remove(origin);
                    self.drop_host(slot)?;
                    return Ok(self.cfg.host_delay);
                }
                return Ok(self.cfg.host_delay * 10 * *n);
            }
            RobotsAnswer::Missing => String::new(),
            RobotsAnswer::Body(b) => b,
        };
        self.robots_failures.remove(origin);
        let rules = RobotsRules::parse(&body, &self.token);
        let too_slow = rules
            .crawl_delay
            .is_some_and(|d| d > self.cfg.max_crawl_delay.as_secs_f64());
        if too_slow {
            self.drop_host(slot)?;
            return Ok(self.cfg.host_delay);
        }
        self.frontier
            .set_rules(slot, rules, Instant::now(), ROBOTS_TTL);
        for line in robots_sitemaps(&body) {
            let Ok(u) = resolve(origin, &line) else {
                continue;
            };
            if normalize(origin).is_ok_and(|o| o.budget_key() == u.budget_key()) {
                self.frontier.offer(&u, 0, 0.0, Source::SitemapFile)?;
            }
        }
        Ok(self.pause(slot))
    }

    fn sitemap(
        &mut self,
        entry: &Entry,
        result: Result<Sitemap, &'static str>,
    ) -> io::Result<Duration> {
        let found = match result {
            Ok(s) => s,
            Err(_) => {
                self.stats.retries += u64::from(self.frontier.retry(entry)?);
                return Ok(self.pause(entry.slot) * 10);
            }
        };
        let own = |loc: &str| {
            resolve(&entry.url, loc)
                .ok()
                .filter(|u| u.budget_key() == entry.domain)
        };
        if entry.depth < MAX_SITEMAP_NESTING {
            for u in found.children.iter().filter_map(|l| own(l)) {
                self.frontier
                    .offer(&u, entry.depth + 1, 0.0, Source::SitemapFile)?;
            }
        }
        for u in found.pages.iter().filter_map(|l| own(l)) {
            if self.cfg.max_depth == 0 {
                break;
            }
            if self.frontier.offer(&u, 1, 0.0, Source::Sitemap)? == Offer::OverBudget {
                break;
            }
        }
        self.frontier.finish(entry)?;
        Ok(self.pause(entry.slot))
    }

    fn line(&self, entry: &Entry) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("url".into(), json!(entry.url));
        m.insert("fetched_at".into(), json!(unix_ms() / 1000));
        m.insert("crawl".into(), json!(self.frontier.generation()));
        m.insert("depth".into(), json!(entry.depth));
        m.insert("tier".into(), json!(entry.tier));
        m
    }

    /// A failure that may pass: try again later, or record it and, if the
    /// host keeps failing, give the host up.
    fn failed(&mut self, entry: &Entry, what: Value, wait: Duration) -> io::Result<Duration> {
        let n = self.failures.entry(entry.host.clone()).or_default();
        *n += 1;
        let give_up = *n >= MAX_HOST_FAILURES;
        if !give_up && self.frontier.retry(entry)? {
            self.stats.retries += 1;
            return Ok(wait);
        }
        if give_up {
            self.failures.remove(&entry.host);
            self.drop_host(entry.slot)?;
            self.frontier.finish(entry)?;
        }
        let mut line = self.line(entry);
        match &what {
            Value::String(_) => self.stats.fetch_errors += 1,
            _ => self.stats.http_errors += 1,
        }
        let key = if what.is_string() { "error" } else { "status" };
        line.insert(key.into(), what);
        self.out.write(line)?;
        Ok(wait)
    }

    fn page(&mut self, entry: &Entry, result: Result<Got, &'static str>) -> io::Result<Duration> {
        let pause = self.pause(entry.slot);
        let backoff = pause * 5 * 2u32.pow(entry.attempts.into());
        let got = match result {
            Ok(g) => g,
            Err(kind @ ("blocked_ip" | "dns_nxdomain")) => {
                // There is no such server for us, now or in a minute.
                self.drop_host(entry.slot)?;
                self.frontier.finish(entry)?;
                self.stats.fetch_errors += 1;
                let mut line = self.line(entry);
                line.insert("error".into(), json!(kind));
                self.out.write(line)?;
                return Ok(pause);
            }
            Err(kind) => return self.failed(entry, json!(kind), backoff),
        };
        match got.status {
            429 | 503 => {
                let asked =
                    header(&got.headers, "retry-after").and_then(|v| v.trim().parse::<u64>().ok());
                let wait =
                    asked.map_or(backoff * 2, |s| Duration::from_secs(s.min(MAX_RETRY_AFTER)));
                return self.failed(entry, json!(got.status), wait.max(pause));
            }
            500..=599 => return self.failed(entry, json!(got.status), backoff),
            _ => {}
        }
        self.failures.remove(&entry.host);

        let mut line = self.line(entry);
        line.insert("status".into(), json!(got.status));
        match got.status {
            304 => {
                self.stats.unchanged_304 += 1;
                line.insert("class".into(), json!(PageClass::Unchanged304.as_str()));
                if let Some(mut m) = self.frontier.meta(entry.id)? {
                    m.last_fetched_at = unix_ms();
                    line.insert("content_hash".into(), json!(m.content_hash));
                    self.frontier.put_meta(entry.id, &m);
                }
                self.frontier.record_page(&entry.domain, None)?;
            }
            300..=399 => {
                self.stats.redirects += 1;
                // The page is somewhere else; so is its place in the budget.
                self.frontier.refund(&entry.domain)?;
                let to = header(&got.headers, "location")
                    .and_then(|l| rules::canonical(resolve(&entry.url, l).ok()?).ok());
                if let Some(u) = to {
                    line.insert("location".into(), json!(u.as_str()));
                    if entry.redirects < MAX_REDIRECTS && self.in_scope(&u) {
                        let source = Source::Redirect {
                            tier: entry.tier,
                            redirects: entry.redirects + 1,
                        };
                        self.frontier.offer(&u, entry.depth, entry.cash, source)?;
                    }
                }
            }
            200..=299 => match got.page {
                Some(page) => return self.html(entry, got.status, &got.headers, *page, line),
                None => {
                    line.insert("class".into(), json!("NOT_HTML"));
                }
            },
            _ => self.stats.http_errors += 1,
        }
        self.frontier.finish(entry)?;
        self.out.write(line)?;
        Ok(pause)
    }

    fn in_scope(&self, u: &NormalizedUrl) -> bool {
        !self.cfg.seed_domains_only || self.seed_domains.contains(u.budget_key())
    }

    fn html(
        &mut self,
        entry: &Entry,
        status: u16,
        headers: &[(String, String)],
        page: Page,
        mut line: Map<String, Value>,
    ) -> io::Result<Duration> {
        let pause = self.pause(entry.slot);
        let verdict = classify_page(status, headers, &page, &self.token);
        line.insert("class".into(), json!(verdict.class.as_str()));
        if !verdict.reasons.is_empty() {
            line.insert("reasons".into(), json!(verdict.reasons));
        }
        if verdict.class == PageClass::SoftBlocked {
            self.stats.soft_blocked += 1;
            let n = self.walls.entry(entry.host.clone()).or_default();
            *n += 1;
            if *n >= MAX_WALLS {
                // First: it commits, and this step is not complete yet.
                self.drop_host(entry.slot)?;
            }
            self.frontier.finish(entry)?;
            self.out.write(line)?;
            return Ok(pause);
        }

        // Is this page another one under a second address?
        let mut duplicate = false;
        let canonical = page
            .content
            .resolved_canonical(&entry.url)
            .and_then(|c| rules::canonical(normalize(&c).ok()?).ok());
        if let Some(c) = canonical.filter(|c| c.key() != entry.id) {
            line.insert("canonical".into(), json!(c.as_str()));
            // Sites that name their homepage as the canonical URL of every
            // page are common; believing them would hide the site.
            let to_root =
                Url::parse(c.as_str()).is_ok_and(|u| u.path() == "/" && u.query().is_none());
            if c.budget_key() == entry.domain && !to_root {
                duplicate = self.frontier.absorb_canonical(&c)?;
                self.stats.canonical_duplicates += u64::from(duplicate);
            }
        }

        let print = fingerprint_stripped(&page.content.text, &page.stripped);
        let ok = verdict.class == PageClass::OkHtml;
        let near = self.frontier.record_page(
            &entry.domain,
            print.as_ref().filter(|_| ok).map(|p| &p.sketch),
        )?;
        self.stats.near_duplicates += u64::from(near);
        match verdict.class {
            PageClass::NeedsJs => self.stats.needs_js += 1,
            _ => self.stats.ok_html += 1,
        }

        let hash = print.map(|p| p.content_hash).unwrap_or_default();
        let before = self.frontier.meta(entry.id)?;
        let meta = Meta {
            url: entry.url.clone(),
            etag: header(headers, "etag").map(str::to_owned),
            last_modified: header(headers, "last-modified").map(str::to_owned),
            content_hash: hash.clone(),
            last_fetched_at: unix_ms(),
            depth: entry.depth,
        };
        self.frontier.put_meta(entry.id, &meta);
        line.insert("content_hash".into(), json!(hash));
        if before.is_some_and(|b| b.content_hash == hash) {
            line.insert("same_content".into(), json!(true));
        }
        for (key, set) in [
            ("duplicate", duplicate),
            ("near_duplicate", near),
            ("noindex", verdict.directives.noindex),
        ] {
            if set {
                line.insert(key.into(), json!(true));
            }
        }

        let follow = !duplicate && !verdict.directives.nofollow && entry.depth < self.cfg.max_depth;
        if follow {
            let queued = self.links(entry, &page)?;
            line.insert("links_queued".into(), json!(queued));
        }
        self.frontier.finish(entry)?;

        // `noindex` pages are tombstones: fetched, but not kept.
        if !verdict.directives.noindex {
            line.insert("title".into(), json!(page.content.title));
            if !duplicate {
                line.insert("text".into(), json!(page.content.text));
            }
        }
        self.out.write(line)?;
        Ok(pause)
    }

    /// Offer a page's links, splitting its cash among them: a share each,
    /// two for links to another domain. Returns how many were queued.
    fn links(&mut self, entry: &Entry, page: &Page) -> io::Result<u64> {
        let mut seen = HashSet::from([entry.id]);
        let links: Vec<NormalizedUrl> = page
            .content
            .resolved_links(&entry.url)
            .iter()
            .filter_map(|l| rules::canonical(normalize(l).ok()?).ok())
            .filter(|u| {
                rules::reject(u.as_str()).is_none() && self.in_scope(u) && seen.insert(u.key())
            })
            .take(MAX_LINKS)
            .collect();
        let weight = |u: &NormalizedUrl| {
            if u.budget_key() == entry.domain {
                1.0
            } else {
                2.0
            }
        };
        let total: f32 = links.iter().map(weight).sum();
        let mut queued = 0;
        for u in &links {
            let source = Source::Link {
                from_domain: &entry.domain,
            };
            let cash = entry.cash * weight(u) / total;
            let offer = self.frontier.offer(u, entry.depth + 1, cash, source)?;
            queued += u64::from(matches!(offer, Offer::Queued { .. }));
        }
        Ok(queued)
    }
}

#[cfg(test)]
mod tests;
