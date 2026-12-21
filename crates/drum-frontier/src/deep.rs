//! `crawl --state-dir`: a multi-hop crawl over the disk-backed
//! [`frontier`](crate::frontier).
//!
//! ```text
//!  seeds ─► Frontier ─► next(): robots.txt, sitemap or page ─► task: one request
//!              ▲                                                     │
//!              │   one step: finish lease + offer links + budgets    ▼
//!              └────────── + output record, in one atomic write ◄─ result
//!                                     │
//!                                     └─► writer thread ─► Parquet, WARC, JSON lines
//! ```
//!
//! One coordinator owns the frontier; tasks only do network I/O, and a
//! writer thread the output (see [`sink`](crate::sink)). Each output record
//! is committed in the same atomic write as the step that produced it and
//! kept until a file holding it is on disk, so a crash at any point neither
//! loses a page nor writes one twice.
//!
//! With JavaScript rendering on, a page that is only a script shell is
//! rendered in headless Chromium (see [`js_tier`](crate::js_tier)) before
//! it is recorded, within a budget per domain. It keeps its host's turn
//! meanwhile. Bot challenges are never sent there.
//!
//! Politeness: one request at a time per host, then the larger of one
//! second and its `Crawl-delay`; a limit per IP address across hosts; hosts
//! that answer `429`/`503` wait as long as they ask. Redirects are not
//! followed but queued, so their target gets its own robots.txt check,
//! budget and turn. Bot walls are recorded and never retried, and a domain
//! that keeps showing them is left alone. So is a host that answers `403`
//! five times running, and its network is then asked less often.
//!
//! Failures are only held against a host while we are online. When a
//! request fails and no server has answered for a moment, the crawler
//! checks whether it can still reach servers that answered before; if not,
//! the URL goes back uncharged and the crawl pauses (5 s, doubling to 60 s),
//! then sends one request at a time until one is answered. An outage thus
//! neither burns tries nor gives up on healthy hosts.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flate2::write::MultiGzDecoder;
use serde_json::{json, Map, Value};
use tokio::task::{AbortHandle, JoinError, JoinSet};
use url::Url;

use crate::census::open_dns;
use crate::crawl::classify::{classify_page, PageClass, TINY_TEXT_CHARS};
use crate::crawl::robots::{RobotsRules, MAX_ROBOTS_BYTES};
use crate::crawl::signing::HttpSigner;
use crate::crawl::stream::{Page, PageStream};
use crate::frontier::sitemap::{robots_sitemaps, Sitemap, SitemapReader};
use crate::frontier::{
    rules, unix_ms, Entry, Frontier, FrontierConfig, FrontierStats, Meta, Offer, SavedRobots,
    SlotId, Source, Turn,
};
use crate::http::{Dial, HttpClient, Sockets, Timing};
use crate::js_tier::{JsConfig, JsTier, PAGE_DEADLINE};
use crate::politeness::upstream::DnsMode;
use crate::politeness::{DnsCache, IpLimiter, IpLimits, IpPermit};
use crate::shingle::fingerprint_stripped;
use crate::sink::{warc, Ack, OutFormat, Position, Record, Sink};
use crate::telemetry::{Latencies, Snapshot};
use crate::url_norm::{normalize, resolve, NormalizedUrl};

mod ai;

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
    /// How long a fetched robots.txt is used, across runs. RFC 9309 advises
    /// no more than 24 hours.
    pub robots_ttl: Duration,
    pub request_timeout: Duration,
    /// How long an unused connection is kept for its host's next turn.
    pub idle_timeout: Duration,
    pub max_body_bytes: usize,
    /// How long to wait for running requests after a stop signal.
    pub drain: Duration,
    /// Print telemetry to stderr every five seconds.
    pub progress: bool,
    pub out_format: OutFormat,
    /// Render JavaScript shells in headless Chromium, if there is one.
    pub js_fallback: bool,
    /// Renderings per registrable domain and crawl.
    pub max_js_per_domain: u32,
    /// Browser processes.
    pub js_workers: usize,
    /// The browser to use; looked for when not given.
    pub chrome: Option<PathBuf>,
    /// Memory in use, for telemetry.
    pub rss_now: fn() -> Option<u64>,
    /// Crawl a local test farm: every host name leads to this address.
    pub farm: Option<SocketAddr>,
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
            robots_ttl: Duration::from_secs(24 * 3600),
            request_timeout: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(15),
            max_body_bytes: 1 << 20,
            drain: Duration::from_secs(10),
            progress: true,
            out_format: OutFormat::default(),
            js_fallback: false,
            max_js_per_domain: 10,
            js_workers: 2,
            chrome: None,
            rss_now: || None,
            farm: None,
            allow_private_addresses: false,
        }
    }
}

/// What one run did.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct DeepStats {
    pub generation: u64,
    pub page_requests: u64,
    pub robots_requests: u64,
    /// Hosts whose saved robots.txt was still good.
    pub robots_reused: u64,
    pub sitemap_requests: u64,
    pub ok_html: u64,
    pub unchanged_304: u64,
    pub redirects: u64,
    pub near_duplicates: u64,
    pub canonical_duplicates: u64,
    /// Script shells recorded as such: not rendered, or no better for it.
    pub needs_js: u64,
    /// Pages rendered, and of these the ones that then had real text.
    pub js_rendered: u64,
    pub js_rescued: u64,
    pub js_failed: u64,
    pub js_over_budget: u64,
    pub conditional_requests: u64,
    pub soft_blocked: u64,
    pub http_errors: u64,
    pub fetch_errors: u64,
    pub retries: u64,
    pub hosts_dropped: u64,
    /// Requests cut short by the stop signal; they resume next time.
    pub interrupted: u64,
    /// Pauses because our own network was down.
    pub network_pauses: u64,
    pub peak_sockets: u64,
    pub frontier: FrontierStats,
    /// Telemetry at the end of the run.
    pub last: Snapshot,
}

/// Links taken from one page.
const MAX_LINKS: usize = 300;
const MAX_REDIRECTS: u8 = 5;
/// Sitemap indexes may point to further files, once.
const MAX_SITEMAP_NESTING: u32 = 1;
/// Failures in a row after which a host is given up.
const MAX_HOST_FAILURES: u32 = 5;
const MAX_ROBOTS_FAILURES: u32 = 3;
/// `401`, `403` or `451` in a row after which a host is left alone.
const MAX_REFUSALS: u32 = 5;
/// Hosts of one network that did so before the others there are asked less
/// often, by this factor: one hoster often stands behind many names.
const REFUSING_HOSTS: u32 = 2;
const REFUSED_SLOWDOWN: u32 = 10;
/// Bot walls after which a host is left alone.
const MAX_WALLS: u32 = 3;
const MAX_RETRY_AFTER: u64 = 600;
const OFFLINE_PAUSE: Duration = Duration::from_secs(5);
const MAX_OFFLINE_PAUSE: Duration = Duration::from_secs(60);
/// Hosts asking for a longer pause than this are not rendered: the page is
/// a second visit, and its turn would take too long.
const MAX_RENDER_WAIT: Duration = Duration::from_secs(20);
/// Servers to try when checking whether we are online.
const KNOWN_GOOD: usize = 8;

// ---- Network ---------------------------------------------------------------------

struct Net {
    http: HttpClient,
    dns: Arc<DnsCache>,
    dial: Dial,
    ips: IpLimiter,
    user_agent: String,
    signer: Option<HttpSigner>,
    max_body_bytes: usize,
    /// Keep whole exchanges for WARC.
    warc: bool,
    latencies: Arc<Mutex<Latencies>>,
    /// When a server last answered, and some that did.
    answered: Mutex<(Option<Instant>, VecDeque<SocketAddr>)>,
    /// The last online check: when, and its result. One at a time.
    checked: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

/// Times one request and puts it in the histograms when it is over.
struct Meter {
    timing: Timing,
    start: Instant,
    latencies: Arc<Mutex<Latencies>>,
}

impl Drop for Meter {
    fn drop(&mut self) {
        self.timing.total = self.timing.dns + self.timing.dns_wait + self.start.elapsed();
        self.latencies.lock().unwrap().record(&self.timing);
    }
}

/// A response whose body is still to be read; holds its address's slot.
struct Response {
    inner: crate::http::Response,
    ip: IpAddr,
    sent: Vec<(String, String)>,
    at_ms: u64,
    meter: Meter,
    _permit: IpPermit,
}

/// What reading a body left behind.
struct Raw {
    /// The first [`warc::MAX_BODY`] bytes as sent, if asked for.
    bytes: Vec<u8>,
    whole: bool,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        header(&self.inner.headers, name)
    }

    /// Pass up to `cap` decoded bytes to `sink` while it returns `true`.
    async fn read(
        &mut self,
        cap: usize,
        keep_raw: bool,
        mut sink: impl FnMut(&[u8]) -> bool,
    ) -> Result<Raw, &'static str> {
        let gzip = self
            .header("content-encoding")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        let mut gz = gzip.then(|| MultiGzDecoder::new(Vec::new()));
        let mut raw = Raw {
            bytes: Vec::new(),
            whole: true,
        };
        let mut room = cap;
        let mut give = |data: &[u8]| {
            let n = data.len().min(room);
            room -= n;
            (n == 0 || sink(&data[..n])) && room > 0
        };
        'body: while let Some(chunk) = self.inner.chunk().await? {
            if keep_raw {
                let n = chunk.len().min(warc::MAX_BODY - raw.bytes.len());
                raw.bytes.extend_from_slice(&chunk[..n]);
                raw.whole &= n == chunk.len();
            }
            // Small pieces: a compression bomb must not get far past `cap`.
            for piece in chunk.chunks(4_096) {
                let more = match &mut gz {
                    None => give(piece),
                    Some(gz) => gz.write_all(piece).is_ok() && give(&std::mem::take(gz.get_mut())),
                };
                if !more {
                    raw.whole = false;
                    break 'body;
                }
            }
        }
        if let Some(gz) = gz.as_mut().filter(|_| raw.whole) {
            let _ = gz.try_finish();
            give(&std::mem::take(gz.get_mut()));
        }
        Ok(raw)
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
    ip: IpAddr,
    timing: Timing,
    /// WARC records of the exchange, if wanted.
    warc: Vec<u8>,
    /// `page` is the rendered one, or why rendering failed.
    rendered: Option<Result<(), &'static str>>,
}

impl Got {
    fn tier(&self) -> &'static str {
        if self.rendered == Some(Ok(())) {
            "cdp"
        } else {
            "http"
        }
    }
}

enum RobotsAnswer {
    /// The file, and what it says about AI.
    Body(String, Vec<String>),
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
        let dns_cached = self.dns.is_cached(host);
        let asked = Instant::now();
        let (answer, dns_wait) = self.dns.lookup_timed(host).await;
        let ip = answer.map_err(|e| e.label())?[0];
        let dns = asked.elapsed().saturating_sub(dns_wait);
        let permit = self.ips.acquire(ip).await;
        let mut headers = vec![
            ("user-agent".to_owned(), self.user_agent.clone()),
            (
                "accept".to_owned(),
                "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5".to_owned(),
            ),
            ("accept-encoding".to_owned(), "gzip".to_owned()),
        ];
        headers.extend(extra);
        if let Some(signer) = &self.signer {
            match signer.sign("GET", url, &headers, unix_ms() / 1000) {
                Ok(sig) => headers.extend(sig),
                Err(e) => eprintln!("warning: not signing {url}: {e}"),
            }
        }
        let (start, at_ms) = (Instant::now(), unix_ms());
        let resp = match self.http.get(url, &headers).await {
            Ok(r) => r,
            Err(kind) => {
                self.ips.report(ip, None);
                return Err(kind);
            }
        };
        let status = resp.status;
        self.ips.report(ip, Some(status));
        if let Some(port) = url.port_or_known_default() {
            let mut a = self.answered.lock().unwrap();
            a.0 = Some(Instant::now());
            let addr = self.dial.address(ip, port);
            if !a.1.contains(&addr) {
                a.1.push_back(addr);
                if a.1.len() > KNOWN_GOOD {
                    a.1.pop_front();
                }
            }
        }
        let meter = Meter {
            timing: Timing {
                dns,
                dns_wait,
                dns_cached,
                ..resp.timing
            },
            start,
            latencies: Arc::clone(&self.latencies),
        };
        Ok(Response {
            ip: resp.peer.unwrap_or(ip),
            inner: resp,
            sent: headers,
            at_ms,
            meter,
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
        let mut resp = self.get(&url, extra).await?;
        let status = resp.inner.status;
        let html = resp
            .header("content-type")
            .is_none_or(|t| t.to_ascii_lowercase().contains("html"));
        let wanted = (200..300).contains(&status) && html;
        let mut raw = Raw {
            bytes: Vec::new(),
            whole: true,
        };
        let page = if wanted {
            let mut stream = PageStream::new();
            raw = resp
                .read(self.max_body_bytes, self.warc, |chunk| {
                    stream.push(chunk);
                    true
                })
                .await?;
            Some(Box::new(stream.finish()))
        } else {
            if self.warc && html {
                raw = resp.read(warc::MAX_BODY, true, |_| true).await?;
            }
            None
        };
        // The meter stops here; its copy says how long it took.
        let mut timing = resp.meter.timing;
        timing.total = timing.dns + timing.dns_wait + resp.meter.start.elapsed();
        let warc = if self.warc {
            warc::exchange(&warc::Exchange {
                url: &url,
                ip: resp.ip,
                at_ms: resp.at_ms,
                request_headers: &resp.sent,
                status,
                response_headers: &resp.inner.headers,
                body: &raw.bytes,
                body_is: match (html, raw.whole) {
                    (false, _) => warc::Body::Skipped,
                    (true, true) => warc::Body::Whole,
                    (true, false) => warc::Body::Cut,
                },
            })
        } else {
            Vec::new()
        };
        Ok(Got {
            status,
            headers: std::mem::take(&mut resp.inner.headers),
            page,
            ip: resp.ip,
            timing,
            warc,
            rendered: None,
        })
    }

    /// RFC 9309 asks crawlers to follow at least five redirects here.
    async fn robots(&self, origin: &str) -> RobotsAnswer {
        let Ok(mut url) = Url::parse(&format!("{origin}/robots.txt")) else {
            return RobotsAnswer::Unreachable;
        };
        for _ in 0..=MAX_REDIRECTS {
            let Ok(mut resp) = self.get(&url, Vec::new()).await else {
                return RobotsAnswer::Unreachable;
            };
            match resp.inner.status {
                200..=299 => {
                    let mut body = Vec::new();
                    let read = resp.read(MAX_ROBOTS_BYTES, false, |c| {
                        body.extend_from_slice(c);
                        true
                    });
                    // Half a file may lack the rules that matter.
                    if read.await.is_err() {
                        return RobotsAnswer::Unreachable;
                    }
                    let body = String::from_utf8_lossy(&body).into_owned();
                    let signals = ai::in_robots(&body, &url);
                    return RobotsAnswer::Body(body, signals);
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
        let mut resp = self.get(&url, Vec::new()).await?;
        match resp.inner.status {
            200..=299 => {}
            429 | 500..=599 => return Err("unavailable"),
            _ => return Ok(Sitemap::default()),
        }
        let mut reader = SitemapReader::default();
        // The reader caps decompressed bytes; this caps compressed ones.
        let _ = resp
            .read(crate::frontier::sitemap::MAX_BYTES, false, |c| {
                reader.push(c)
            })
            .await;
        Ok(reader.finish())
    }
}

// ---- Output ----------------------------------------------------------------------

/// The saved counters that make up a [`Position`].
const POSITION: [&str; 4] = ["pages_len", "parquet_files", "warc_file", "warc_len"];

fn position(f: &Frontier) -> io::Result<Position> {
    let [a, b, c, d] = POSITION.map(|n| f.counter(n));
    Ok(Position {
        jsonl_bytes: a?,
        parquet_files: b?,
        warc_file: c?,
        warc_bytes: d?,
    })
}

/// The /24 of an IPv4 address or the /48 of an IPv6 one.
fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            IpAddr::from([a, b, c, 0, 0, 0, 0, 0])
        }
    }
}

/// Milliseconds with two decimals.
fn ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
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
    /// `None` once finished.
    sink: Option<Sink>,
    /// Committed records on their way to the writer. While there are any,
    /// the disk is behind and no new request starts.
    backlog: VecDeque<(u64, Record)>,
    /// The last record made, and the last one safely on disk.
    record_seq: u64,
    durable_seq: u64,
    js: Option<Arc<JsTier>>,
    sockets: Sockets,
    /// What each host's robots.txt says about AI, if anything.
    ai: HashMap<String, Vec<String>>,
    started: Instant,
    draining: bool,
    jobs: JoinSet<Outcome>,
    running: HashMap<tokio::task::Id, Running>,
    seed_domains: HashSet<String>,
    /// Failures in a row, failed robots.txt fetches, and bot walls, by host.
    failures: HashMap<String, u32>,
    robots_failures: HashMap<String, u32>,
    walls: HashMap<String, u32>,
    refusals: HashMap<String, u32>,
    /// Hosts given up for refusing us, by network.
    refusing: HashMap<IpAddr, u32>,
    /// While offline: until when to start nothing, and the pause so far.
    offline: Option<(Instant, Duration)>,
    stats: DeepStats,
}

/// Crawl until the frontier is empty, `max_pages` is reached, or `stop`
/// resolves. Run it again on the same directory to continue.
pub async fn crawl(cfg: DeepConfig, stop: impl Future<Output = ()>) -> io::Result<DeepStats> {
    std::fs::create_dir_all(&cfg.state_dir)?;
    let mut frontier = Frontier::open(&cfg.state_dir.join("frontier"), cfg.frontier.clone())?;
    if cfg.recrawl {
        let n = frontier.begin_recrawl()?;
        if cfg.progress {
            eprintln!("recrawl {}: {n} known pages queued", frontier.generation());
        }
    }

    let dns_timeout = Duration::from_secs(5);
    let dns = Arc::new(match cfg.farm {
        // This lifts the address check and the per-host delay's floor, so
        // it must not be able to reach anyone else.
        Some(at) if !at.ip().is_loopback() => {
            return Err(io::Error::other(
                "a test farm must be on a loopback address",
            ));
        }
        Some(_) => DnsCache::new(1, dns_timeout).made_up(),
        None => {
            let (dns, _) = open_dns(cfg.dns_mode, 50_000, dns_timeout).await?;
            dns.allow_private(cfg.allow_private_addresses)
        }
    });
    let dial = Dial { farm: cfg.farm };
    let sockets = Sockets::default();
    let js = if cfg.js_fallback {
        start_js(&cfg, &dns, &sockets).await
    } else {
        None
    };
    let sink = Sink::start(&cfg.state_dir, cfg.out_format, position(&frontier)?)?;
    let durable_seq = frontier.counter("outbox_through")?;
    let mut c = Crawler {
        token: cfg
            .user_agent
            .split(['/', ' '])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase(),
        net: Arc::new(Net {
            http: HttpClient::new(
                Arc::clone(&dns),
                sockets.clone(),
                dial,
                cfg.request_timeout,
                cfg.idle_timeout,
            )?,
            dns,
            dial,
            ips: IpLimiter::new(cfg.ip),
            user_agent: cfg.user_agent.clone(),
            signer: cfg.signer.clone(),
            max_body_bytes: cfg.max_body_bytes,
            warc: cfg.out_format.warc(),
            latencies: Arc::default(),
            answered: Mutex::new((None, VecDeque::new())),
            checked: tokio::sync::Mutex::new(None),
        }),
        frontier,
        sink: Some(sink),
        backlog: VecDeque::new(),
        record_seq: durable_seq,
        durable_seq,
        js,
        sockets,
        ai: HashMap::new(),
        started: Instant::now(),
        draining: false,
        jobs: JoinSet::new(),
        running: HashMap::new(),
        seed_domains: HashSet::new(),
        failures: HashMap::new(),
        robots_failures: HashMap::new(),
        walls: HashMap::new(),
        refusals: HashMap::new(),
        refusing: HashMap::new(),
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
    let result = c.run(stop).await;
    if let Some(sink) = c.sink.take() {
        // The writer's own error says more than "the channel closed".
        sink.finish().await?;
    }
    result?;
    c.stats.last = c.snapshot();
    c.stats.peak_sockets = c.sockets.peak() as u64;
    c.stats.generation = c.frontier.generation();
    c.stats.frontier = c.frontier.stats;
    Ok(c.stats)
}

/// Rendering is a bonus: without a browser the crawl goes on.
async fn start_js(cfg: &DeepConfig, dns: &Arc<DnsCache>, sockets: &Sockets) -> Option<Arc<JsTier>> {
    let js = JsConfig {
        workers: cfg.js_workers,
        chrome: cfg.chrome.clone(),
        profiles: cfg.state_dir.join("chrome-profiles"),
        page_deadline: PAGE_DEADLINE,
        max_html_bytes: cfg.max_body_bytes,
        user_agent: cfg.user_agent.clone(),
        signer: cfg.signer.clone(),
        dial: Dial { farm: cfg.farm },
    };
    match JsTier::start(js, Arc::clone(dns), sockets.clone()).await {
        Ok(js) => {
            if cfg.progress {
                eprintln!("JavaScript rendering with {}", js.chrome().display());
            }
            Some(Arc::new(js))
        }
        Err(e) => {
            eprintln!("warning: --enable-js-fallback: {e}; crawling over plain HTTP only");
            None
        }
    }
}

fn writer_gone() -> io::Error {
    io::Error::other("the output writer stopped")
}

impl Crawler {
    async fn run(&mut self, stop: impl Future<Output = ()>) -> io::Result<()> {
        const HOUSEKEEPING: Duration = Duration::from_secs(5);
        tokio::pin!(stop);
        let mut drain_until: Option<Instant> = None;
        let mut next_sync = self.started + HOUSEKEEPING;
        self.replay().await?;
        loop {
            let mut wake = next_sync;
            let mut idle = drain_until.is_some();
            while !idle && self.backlog.is_empty() && self.jobs.len() < self.cfg.concurrency.max(1)
            {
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
                    Turn::Robots { slot, origin } => self.start_robots(slot, origin)?,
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
            let sink = self.sink.as_mut().ok_or_else(writer_gone)?;
            let records = sink.records.clone();
            tokio::select! {
                biased;
                () = &mut stop, if drain_until.is_none() => {
                    if self.cfg.progress {
                        eprintln!("stopping: waiting for {} running requests", self.jobs.len());
                    }
                    self.draining = true;
                    drain_until = Some(Instant::now() + self.cfg.drain);
                }
                Some(done) = self.jobs.join_next_with_id(), if !self.jobs.is_empty() => self.finished(done)?,
                permit = records.reserve(), if !self.backlog.is_empty() => {
                    let permit = permit.map_err(|_| writer_gone())?;
                    if let Some(record) = self.backlog.pop_front() {
                        permit.send(record);
                    }
                }
                ack = sink.acks.recv() => {
                    self.written(ack.ok_or_else(writer_gone)?)?;
                }
                () = tokio::time::sleep_until(wake.into()) => {}
            }
            let now = Instant::now();
            if now >= next_sync {
                next_sync = now + HOUSEKEEPING;
                self.expire()?;
                self.frontier.sync()?;
                self.net.ips.prune_idle();
                if self.cfg.progress {
                    eprintln!("{}", self.snapshot());
                }
            }
        }
        // Whatever is still running did not happen: its leases go back.
        self.stats.interrupted = self.jobs.len() as u64;
        self.jobs.shutdown().await;
        if let Some(js) = &self.js {
            js.close().await;
        }
        self.frontier.recover_leases()?;
        self.frontier.sync()?;
        if let Some(sink) = self.sink.take() {
            for record in self.backlog.drain(..) {
                if sink.records.send(record).await.is_err() {
                    break; // `finish` says why
                }
            }
            if let Some(ack) = sink.finish().await? {
                self.written(ack)?;
            }
        }
        self.frontier.sync()
    }

    /// Send the writer what an earlier run committed but did not see
    /// written.
    async fn replay(&mut self) -> io::Result<()> {
        let sink = self.sink.as_ref().ok_or_else(writer_gone)?;
        while let Some((seq, bytes)) = self.frontier.next_outbox(self.record_seq)? {
            let record = Record::decode(&bytes)?;
            sink.records
                .send((seq, record))
                .await
                .map_err(|_| writer_gone())?;
            self.record_seq = seq;
        }
        Ok(())
    }

    /// Records are safely in files: forget them, and remember where the
    /// files end.
    fn written(&mut self, ack: Ack) -> io::Result<()> {
        self.durable_seq = ack.through;
        self.frontier.clear_outbox(ack.through)?;
        let at = ack.at;
        let ends = [
            at.jsonl_bytes,
            at.parquet_files,
            at.warc_file,
            at.warc_bytes,
        ];
        for (name, n) in POSITION.into_iter().zip(ends) {
            self.frontier.set_counter(name, n);
        }
        self.frontier.commit()
    }

    /// Add a record to the current step, and have it written after that.
    fn write(&mut self, line: Map<String, Value>, warc: Vec<u8>) {
        let record = Record { line, warc };
        self.record_seq = self.frontier.put_outbox(record.encode());
        self.backlog.push_back((self.record_seq, record));
    }

    fn snapshot(&self) -> Snapshot {
        let s = &self.stats;
        let f = &self.frontier.stats;
        let (front_queue, back_queue, active_hosts) = self.frontier.depths();
        let l = self.net.latencies.lock().unwrap();
        Snapshot {
            elapsed: self.started.elapsed(),
            page_requests: s.page_requests,
            ok_html: s.ok_html,
            errors: s.http_errors + s.fetch_errors,
            tier1_pages: (s.ok_html + s.needs_js + s.soft_blocked).saturating_sub(s.js_rendered),
            tier2_pages: s.js_rendered,
            js_rescued: s.js_rescued,
            js_failed: s.js_failed,
            js_over_budget: s.js_over_budget,
            conditional_requests: s.conditional_requests,
            unchanged_304: s.unchanged_304,
            front_queue,
            back_queue,
            active_hosts,
            budget_rejected: f.over_budget,
            trap_rejected: f.rejected,
            running: self.jobs.len() as u64,
            unwritten: self.record_seq - self.durable_seq,
            sockets: self.sockets.open() as u64,
            rss_bytes: (self.cfg.rss_now)(),
            dns: l.dns.percentiles(),
            dns_wait: l.dns_wait.percentiles(),
            dns_hits: self.net.dns.hits.load(Ordering::Relaxed),
            dns_misses: self.net.dns.lookups.load(Ordering::Relaxed),
            dns_expired: self.net.dns.expired.load(Ordering::Relaxed),
            tls: l.tls.percentiles(),
            ttfb: l.ttfb.percentiles(),
            total: l.total.percentiles(),
            render: l.render.percentiles(),
        }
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
            let conditional = |m: &Meta| m.etag.is_some() || m.last_modified.is_some();
            self.stats.conditional_requests += u64::from(known.as_ref().is_some_and(conditional));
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

    /// Use the host's saved robots.txt, or fetch it.
    fn start_robots(&mut self, slot: SlotId, origin: String) -> io::Result<()> {
        if let Some((saved, left)) = self.frontier.saved_robots(slot, self.cfg.robots_ttl)? {
            self.stats.robots_reused += 1;
            self.apply_robots(slot, &origin, saved, left)?;
            // No request was made, so the host is still due.
            self.frontier
                .release(slot, Instant::now(), Duration::ZERO)?;
            return self.frontier.commit();
        }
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
        Ok(())
    }

    /// Should this page be rendered? If so, it is charged to its domain.
    fn escalate(&mut self, entry: &Entry, got: &Got) -> io::Result<bool> {
        let on = !self.draining && self.js.as_ref().is_some_and(|js| js.is_on());
        let Some(page) = got.page.as_ref().filter(|_| on && got.rendered.is_none()) else {
            return Ok(false);
        };
        let verdict = classify_page(got.status, &got.headers, page, &self.token);
        if verdict.class != PageClass::NeedsJs
            || verdict.directives.noindex
            || self.pause(entry.slot) > MAX_RENDER_WAIT
        {
            return Ok(false);
        }
        let max = self.cfg.max_js_per_domain;
        let paid = self.frontier.take_js_budget(&entry.domain, max)?;
        self.stats.js_over_budget += u64::from(!paid);
        Ok(paid)
    }

    /// Render a page we have as a shell. Its host stays busy meanwhile, and
    /// gets its usual pause first: this is another visit.
    fn start_render(&mut self, entry: Box<Entry>, mut got: Got) -> io::Result<()> {
        let Some(js) = self.js.clone() else {
            return Err(io::Error::other("rendering is off"));
        };
        self.frontier.renew(&entry);
        let (pause, limit) = (self.pause(entry.slot), self.task_limit());
        let rules = self.frontier.rules(entry.slot);
        let (net, url) = (Arc::clone(&self.net), entry.url.clone());
        let abort = self.jobs.spawn(async move {
            let work = async {
                tokio::time::sleep(pause).await;
                let url = Url::parse(&url).map_err(|_| "error")?;
                js.render(&url, rules).await
            };
            let r = tokio::time::timeout(limit, work).await;
            got.rendered = Some(match r.unwrap_or(Err("js_busy")) {
                Ok(r) => {
                    net.latencies.lock().unwrap().render.record(r.took);
                    got.page = Some(Box::new(Page::parse(&r.html)));
                    Ok(())
                }
                Err(kind) => Err(kind),
            });
            Outcome::Page(Ok(got))
        });
        let running = Running {
            slot: entry.slot,
            origin: String::new(),
            entry: Some(entry),
            abort: abort.clone(),
        };
        self.running.insert(abort.id(), running);
        self.frontier.commit()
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
            eprintln!("network is back");
        }
        if let (Some(Outcome::Page(Ok(got))), Some(e)) = (&outcome, &run.entry) {
            if self.escalate(e, got)? {
                let (Some(Outcome::Page(Ok(got))), Some(e)) = (outcome, run.entry) else {
                    unreachable!("matched above");
                };
                return self.start_render(e, got);
            }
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
        self.frontier.commit()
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
                    "no server reachable: is the network down? Pausing {} s",
                    pause.as_secs()
                );
            }
        }
        self.frontier.release(run.slot, now, Duration::ZERO)?;
        self.frontier.commit()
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
        let (body, signals) = match answer {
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
            RobotsAnswer::Missing => (String::new(), Vec::new()),
            RobotsAnswer::Body(body, signals) => (body, signals),
        };
        self.robots_failures.remove(origin);
        let robots = SavedRobots {
            fetched_at: unix_ms(),
            body,
            signals,
        };
        self.frontier.save_robots(slot, &robots);
        self.apply_robots(slot, origin, robots, self.cfg.robots_ttl)
    }

    /// Follow this robots.txt for `ttl`. Returns the pause the host gets
    /// after a request.
    fn apply_robots(
        &mut self,
        slot: SlotId,
        origin: &str,
        robots: SavedRobots,
        ttl: Duration,
    ) -> io::Result<Duration> {
        let host = origin.split_once("://").map_or(origin, |(_, h)| h);
        if robots.signals.is_empty() {
            self.ai.remove(host);
        } else {
            self.ai.insert(host.to_owned(), robots.signals);
        }
        let rules = RobotsRules::parse(&robots.body, &self.token);
        let too_slow = rules
            .crawl_delay
            .is_some_and(|d| d > self.cfg.max_crawl_delay.as_secs_f64());
        if too_slow {
            self.drop_host(slot)?;
            return Ok(self.cfg.host_delay);
        }
        self.frontier.set_rules(slot, rules, Instant::now(), ttl);
        for line in robots_sitemaps(&robots.body) {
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

    fn line(&self, entry: &Entry, got: Option<&Got>) -> Map<String, Value> {
        let mut signals = self.ai.get(&entry.host).cloned().unwrap_or_default();
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| m.insert(k.to_owned(), v);
        put("url", json!(entry.url));
        put("host", json!(entry.host));
        put("fetched_at", json!(unix_ms() / 1000));
        put("crawl", json!(self.frontier.generation()));
        put("depth", json!(entry.depth));
        put("tier", json!(entry.tier));
        put("render_tier", json!(got.map_or("http", Got::tier)));
        put("js_rescued", json!(false));
        if let Some(g) = got {
            put("status", json!(g.status));
            if let Some(t) = header(&g.headers, "content-type") {
                put("content_type", json!(t));
            }
            put("dns_ms", json!(ms(g.timing.dns)));
            if let Some(tls) = g.timing.tls {
                put("tls_ms", json!(ms(tls)));
            }
            put("ttfb_ms", json!(ms(g.timing.ttfb)));
            put("total_ms", json!(ms(g.timing.total)));
            if let Some(Err(why)) = g.rendered {
                put("js_error", json!(why));
            }
            signals.extend(ai::in_page(&g.headers, g.page.as_deref()));
        }
        put("ai_signals", json!(signals));
        m
    }

    /// A failure that may pass: try again later, or record it and, if the
    /// host keeps failing, give the host up.
    fn failed(
        &mut self,
        entry: &Entry,
        got: Result<Got, &'static str>,
        wait: Duration,
    ) -> io::Result<Duration> {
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
        let mut line = self.line(entry, got.as_ref().ok());
        match got {
            Ok(got) => {
                self.stats.http_errors += 1;
                self.write(line, got.warc);
            }
            Err(kind) => {
                self.stats.fetch_errors += 1;
                line.insert("error".into(), json!(kind));
                self.write(line, Vec::new());
            }
        }
        Ok(wait)
    }

    fn page(&mut self, entry: &Entry, result: Result<Got, &'static str>) -> io::Result<Duration> {
        let pause = self.pause(entry.slot);
        let backoff = pause * 5 * 2u32.pow(entry.attempts.into());
        let mut got = match result {
            Ok(g) => g,
            Err(kind @ ("blocked_ip" | "dns_nxdomain")) => {
                // There is no such server for us, now or in a minute.
                self.drop_host(entry.slot)?;
                self.frontier.finish(entry)?;
                self.stats.fetch_errors += 1;
                let mut line = self.line(entry, None);
                line.insert("error".into(), json!(kind));
                self.write(line, Vec::new());
                return Ok(pause);
            }
            Err(kind) => return self.failed(entry, Err(kind), backoff),
        };
        match got.status {
            429 | 503 => {
                let asked =
                    header(&got.headers, "retry-after").and_then(|v| v.trim().parse::<u64>().ok());
                let wait =
                    asked.map_or(backoff * 2, |s| Duration::from_secs(s.min(MAX_RETRY_AFTER)));
                return self.failed(entry, Ok(got), wait.max(pause));
            }
            500..=599 => return self.failed(entry, Ok(got), backoff),
            _ => {}
        }
        self.failures.remove(&entry.host);

        let net = network(got.ip);
        match got.status {
            401 | 403 | 451 => {
                let n = self.refusals.entry(entry.host.clone()).or_default();
                *n += 1;
                if *n >= MAX_REFUSALS {
                    self.refusals.remove(&entry.host);
                    *self.refusing.entry(net).or_default() += 1;
                    // First: it commits, and this step is not complete yet.
                    self.drop_host(entry.slot)?;
                }
            }
            200..=299 | 304 => drop(self.refusals.remove(&entry.host)),
            _ => {}
        }
        let refused = self
            .refusing
            .get(&net)
            .is_some_and(|n| *n >= REFUSING_HOSTS);
        let pause = if refused {
            pause * REFUSED_SLOWDOWN
        } else {
            pause
        };

        let mut line = self.line(entry, Some(&got));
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
            200..=299 => match got.page.take() {
                Some(page) => return Ok(self.html(entry, got, *page, line)?.max(pause)),
                None => {
                    line.insert("class".into(), json!("NOT_HTML"));
                }
            },
            _ => self.stats.http_errors += 1,
        }
        self.frontier.finish(entry)?;
        self.write(line, got.warc);
        Ok(pause)
    }

    fn in_scope(&self, u: &NormalizedUrl) -> bool {
        !self.cfg.seed_domains_only || self.seed_domains.contains(u.budget_key())
    }

    fn html(
        &mut self,
        entry: &Entry,
        got: Got,
        page: Page,
        mut line: Map<String, Value>,
    ) -> io::Result<Duration> {
        let pause = self.pause(entry.slot);
        let headers = &got.headers;
        let verdict = classify_page(got.status, headers, &page, &self.token);
        match got.rendered {
            None => {}
            Some(Err(_)) => self.stats.js_failed += 1,
            Some(Ok(())) => {
                // By the measure that made it a shell in the first place.
                let rescued =
                    verdict.class == PageClass::OkHtml && verdict.text_chars >= TINY_TEXT_CHARS;
                self.stats.js_rendered += 1;
                self.stats.js_rescued += u64::from(rescued);
                line.insert("js_rescued".into(), json!(rescued));
            }
        }
        line.insert("text_len".into(), json!(verdict.text_chars));
        let out_links = page.content.resolved_links(&entry.url).len();
        line.insert("out_links".into(), json!(out_links));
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
            self.write(line, got.warc);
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
        let (cluster, near) = self.frontier.cluster_page(
            &entry.domain,
            print.as_ref().filter(|_| ok).map(|p| &p.sketch),
        )?;
        if let Some(id) = cluster {
            line.insert("simhash_cluster".into(), json!(format!("{id:016x}")));
        }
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
        self.write(line, got.warc);
        Ok(pause)
    }

    /// Offer a page's links, splitting its cash among them: a share each,
    /// two for links to another domain. Returns how many were queued.
    fn links(&mut self, entry: &Entry, page: &Page) -> io::Result<u64> {
        let (mut seen, mut traps) = (HashSet::from([entry.id]), 0);
        let links: Vec<NormalizedUrl> = page
            .content
            .resolved_links(&entry.url)
            .iter()
            .filter_map(|l| rules::canonical(normalize(l).ok()?).ok())
            .filter(|u| {
                if !self.in_scope(u) || !seen.insert(u.key()) {
                    return false;
                }
                let trap = rules::reject(u.as_str()).is_some();
                traps += u64::from(trap);
                !trap
            })
            .take(MAX_LINKS)
            .collect();
        self.frontier.stats.rejected += traps;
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
