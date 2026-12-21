//! `census`: a polite one-pass survey of many sites' front doors (a Tranco
//! top list), built to run from one laptop in bounded memory.
//!
//! Per domain, strictly in sequence: `robots.txt` (https, http fallback on
//! TLS/connect failure), optionally `GET /llms.txt` (4 KiB, validated), then `GET /` only if
//! our own robots policy allows it, signed with RFC 9421 / Web Bot Auth
//! when a key is given. Redirects are followed one hop at a time, each under
//! its own address's limits. A homepage is extracted while it streams in and
//! its HTML never held. Each response is reduced to a compact record right
//! away (status taxonomy, 402 protocol, soft blocks and JS shells, hidden
//! prompt-injection text, CDN, a MinHash sketch) and the HTML is dropped.
//!
//! ```text
//! tranco.csv ─(stream)─► global Semaphore(200) ─► task per domain
//!                                                   │ DnsCache (bounded, +/- TTL, SSRF guard)
//!                                                   │ IpLimiter (per-IP in-flight, spacing, 429/503 backoff)
//!                                                   ▼
//!                                  robots.txt → [llms.txt] → GET / (capped, signed)
//!                                                   │ reduce: signals + shingle
//!                                                   ▼
//!                         mpsc ─► writer thread ─► results.jsonl (flush / 50)
//!                         atomics ─► telemetry.jsonl (5 s), progress line (2 s)
//! ```
//!
//! Memory is bounded by construction: at most `concurrency` bodies of at
//! most 512 KiB exist at once, the DNS cache and the resume set are capped
//! or compact (8 bytes per finished domain), and the CSV is never loaded.
//!
//! Resuming: an existing `results.jsonl` is scanned on start, a torn last
//! line from a crash is cut off, and finished domains are skipped.

pub mod report;
pub mod signals;

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use reqwest::redirect::Policy;
use serde_json::{json, Map, Value};
use tokio::sync::Semaphore;
use url::Url;
use xxhash_rust::xxh3::xxh3_64;

use crate::crawl::robots::RobotsRules;
use crate::crawl::signing::HttpSigner;
use crate::crawl::stream::{Page, PageStream};
use crate::politeness::upstream::{DnsMode, Upstream};
use crate::politeness::{CachedResolver, DnsCache, IpLimiter, IpLimits, IpPermit};
use crate::shingle::{fingerprint_stripped, sketch_to_hex};
use crate::url_norm::normalize;
use signals::{
    bot_verdicts, cdn_fingerprint, classify_402_page, header_content_usage, robots_content_usage, robots_is_html,
    robots_signals, stream_verdict,
};

pub const RESULTS_FILE: &str = "results.jsonl";
pub const TELEMETRY_FILE: &str = "telemetry.jsonl";

#[derive(Debug, Clone)]
pub struct CensusConfig {
    /// Tranco-style CSV: `rank,domain` per line.
    pub input: PathBuf,
    /// Only the first `limit` rows.
    pub limit: Option<u64>,
    pub out_dir: PathBuf,
    /// Domains in flight at once (a global semaphore).
    pub concurrency: usize,
    pub ip: IpLimits,
    pub probe_llms_txt: bool,
    /// Its first token is our robots.txt product token.
    pub user_agent: String,
    pub signer: Option<HttpSigner>,
    pub connect_timeout: Duration,
    /// Per DNS attempt (one retry on timeout or resolver error).
    pub dns_timeout: Duration,
    /// System resolver, or public ones over DoH / UDP.
    pub dns_mode: DnsMode,
    pub request_timeout: Duration,
    pub max_redirects: usize,
    pub robots_cap: usize,
    pub body_cap: usize,
    pub dns_cache_entries: usize,
    /// Hard ceiling for one domain's whole visit.
    pub domain_deadline: Duration,
    pub telemetry_every: Duration,
    pub progress_every: Duration,
    /// Print the live progress line to stderr.
    pub progress: bool,
    /// Current and peak resident memory, from the OS.
    pub rss_now: fn() -> Option<u64>,
    pub rss_peak: fn() -> Option<u64>,
    /// Let DNS answers point at loopback/private addresses. Only for tests
    /// against a local fixture server; never exposed on the command line.
    pub allow_private_addresses: bool,
}

fn no_rss() -> Option<u64> {
    None
}

impl CensusConfig {
    pub fn new(input: impl Into<PathBuf>, out_dir: impl Into<PathBuf>) -> CensusConfig {
        CensusConfig {
            input: input.into(),
            limit: None,
            out_dir: out_dir.into(),
            concurrency: 200,
            ip: IpLimits::default(),
            probe_llms_txt: false,
            user_agent: format!(
                "web-kernel/{} (+https://github.com/ktsomani/web-kernel)",
                env!("CARGO_PKG_VERSION")
            ),
            signer: None,
            connect_timeout: Duration::from_secs(3),
            dns_timeout: Duration::from_secs(5),
            dns_mode: DnsMode::default(),
            request_timeout: Duration::from_secs(6),
            max_redirects: 3,
            robots_cap: 256 * 1024,
            body_cap: 512 * 1024,
            dns_cache_entries: 50_000,
            domain_deadline: Duration::from_secs(90),
            telemetry_every: Duration::from_secs(5),
            progress_every: Duration::from_secs(2),
            progress: true,
            rss_now: no_rss,
            rss_peak: no_rss,
            allow_private_addresses: false,
        }
    }

    pub fn product_token(&self) -> String {
        self.user_agent
            .split(['/', ' '])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    }
}

/// What a run did.
#[derive(Debug, Clone, Default)]
pub struct CensusSummary {
    pub surveyed: u64,
    pub skipped_done: u64,
    pub elapsed: Duration,
    pub unique_ips: usize,
    pub ip_backoff_events: u64,
    pub peak_rss_bytes: Option<u64>,
    pub dns_degraded_events: u64,
    pub nx_deferred: u64,
    pub nx_recovered: u64,
}

// ---- Checkpoint -----------------------------------------------------------------

/// Resume key for a domain.
pub fn domain_key(domain: &str) -> u64 {
    xxh3_64(domain.trim().trim_end_matches('.').to_ascii_lowercase().as_bytes())
}

/// Domains already in `results.jsonl`, as [`domain_key`]s. A torn final
/// line (the process died mid-write) is truncated away so appends start on
/// a clean line. A missing file is an empty set.
pub fn load_completed(path: &Path) -> io::Result<HashSet<u64>> {
    let mut done = HashSet::new();
    let file = match OpenOptions::new().read(true).write(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(done),
        Err(e) => return Err(e),
    };
    let mut reader = BufReader::with_capacity(1 << 16, &file);
    let mut line = Vec::with_capacity(2048);
    let mut good_end: u64 = 0;
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        if line.last() != Some(&b'\n') {
            break; // torn tail
        }
        good_end += n as u64;
        if let Ok(v) = serde_json::from_slice::<Value>(&line) {
            if let Some(d) = v.get("domain").and_then(Value::as_str) {
                done.insert(domain_key(d));
            }
        }
    }
    drop(reader);
    if file.metadata()?.len() != good_end {
        file.set_len(good_end)?;
    }
    Ok(done)
}

/// One `rank,domain` row. Header lines and blanks give `None`; a bare
/// domain gets `fallback_rank`.
pub fn parse_row(line: &str, fallback_rank: u64) -> Option<(u64, String)> {
    let line = line.trim().trim_start_matches('\u{feff}');
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (rank, domain) = match line.split_once(',') {
        Some((r, d)) => (r.trim().parse().ok()?, d.trim()),
        None => (fallback_rank, line),
    };
    let domain = domain.trim_matches('"').trim_end_matches('.').to_ascii_lowercase();
    (!domain.is_empty() && !domain.contains(['/', ' ', ','])).then_some((rank, domain))
}

// ---- Shared state ---------------------------------------------------------------

#[derive(Default)]
struct Counters {
    done: AtomicU64,
    http_200: AtomicU64,
    http_403: AtomicU64,
    http_402: AtomicU64,
    soft_block: AtomicU64,
    errors: AtomicU64,
    /// NXDOMAIN answers held back for the end-of-run re-check.
    nx_deferred: AtomicU64,
    /// Of those, names that resolved on the re-check.
    nx_recovered: AtomicU64,
}

struct Shared {
    cfg: CensusConfig,
    token: String,
    client: reqwest::Client,
    dns: Arc<DnsCache>,
    /// The mode in use: `cfg.dns_mode`, or `system` after a fallback.
    dns_mode: DnsMode,
    ips: IpLimiter,
    bufs: BufPool,
    counters: Counters,
    nx_pending: std::sync::Mutex<Vec<(u64, String)>>,
}

impl Shared {
    fn new(cfg: CensusConfig, dns: DnsCache, dns_mode: DnsMode) -> io::Result<Shared> {
        let dns = Arc::new(dns.allow_private(cfg.allow_private_addresses));
        let client = reqwest::Client::builder()
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            // `Shared::open` follows redirects itself, one polite hop at a time.
            .redirect(Policy::none())
            .dns_resolver(Arc::new(CachedResolver(Arc::clone(&dns))))
            // Few idle sockets: a home router's NAT table is the real limit.
            .pool_max_idle_per_host(1)
            // robots.txt, llms.txt and / go out back to back on one kept-alive
            // socket (fewer TIME_WAITs, which Windows runs out of first); 5 s
            // later it is closed, so idle TLS state never piles up.
            .pool_idle_timeout(Duration::from_secs(5))
            .build()
            .map_err(io::Error::other)?;
        Ok(Shared {
            token: cfg.product_token(),
            ips: IpLimiter::new(cfg.ip),
            cfg,
            client,
            dns,
            dns_mode,
            bufs: BufPool::default(),
            counters: Counters::default(),
            nx_pending: std::sync::Mutex::new(Vec::new()),
        })
    }
}

/// The DNS cache over the configured upstream. If public resolvers cannot
/// be reached at all (a network that blocks them), say so and use the
/// system's rather than record every domain as unresolvable.
pub(crate) async fn open_dns(mode: DnsMode, entries: usize, timeout: Duration) -> io::Result<(DnsCache, DnsMode)> {
    let cache = || DnsCache::new(entries, timeout);
    if mode != DnsMode::System {
        let upstream = Upstream::new(mode, timeout).map_err(io::Error::other)?;
        for probe in ["cloudflare.com", "wikipedia.org", "example.com"] {
            if upstream.query(probe, timeout).await.result.is_ok() {
                return Ok((cache().with_upstream(upstream), mode));
            }
        }
        eprintln!(
            "warning: public DNS over {} is unreachable from here; using the system resolver",
            mode.as_str()
        );
    }
    Ok((cache(), DnsMode::System))
}

/// Survey one domain and hand its record to the writer. With `defer_nx`,
/// an NXDOMAIN is not written but kept for the re-check at the end: a
/// resolver that fails under load answers NXDOMAIN for real names, and a
/// written record would never be retried.
async fn finish(shared: Arc<Shared>, rank: u64, domain: String, tx: tokio::sync::mpsc::Sender<String>, defer_nx: bool) {
    let rec = survey(&shared, rank, &domain).await;
    let c = &shared.counters;
    let outcome = rec.get("outcome").and_then(Value::as_str).unwrap_or("");
    if outcome == "dns_nxdomain" && defer_nx {
        c.nx_deferred.fetch_add(1, Ordering::Relaxed);
        shared.nx_pending.lock().unwrap().push((rank, domain));
        return;
    }
    if !defer_nx && outcome != "dns_nxdomain" {
        c.nx_recovered.fetch_add(1, Ordering::Relaxed);
    }
    if rec.get("home_status").and_then(Value::as_u64) == Some(200) {
        c.http_200.fetch_add(1, Ordering::Relaxed);
    }
    match outcome {
        "http_403" => {
            c.http_403.fetch_add(1, Ordering::Relaxed);
        }
        "http_402" => {
            c.http_402.fetch_add(1, Ordering::Relaxed);
        }
        "challenge" | "js_shell" => {
            c.soft_block.fetch_add(1, Ordering::Relaxed);
        }
        o if TRANSPORT_ERRORS.contains(&o) => {
            c.errors.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }
    let _ = tx.send(Value::Object(rec).to_string()).await;
    c.done.fetch_add(1, Ordering::Relaxed);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Network-level failure kinds (counted in `error_rate`).
pub const TRANSPORT_ERRORS: &[&str] = &[
    "dns_nxdomain",
    "dns_timeout",
    "dns_error",
    "blocked_ip",
    "tls",
    "timeout",
    "reset",
    "refused",
    "unreachable",
    "connect",
    "too_many_redirects",
    "body",
    "error",
    "domain_timeout",
    "local_socket",
];

// ---- HTTP -----------------------------------------------------------------------

struct Fetched<'a> {
    status: u16,
    headers: Vec<(String, String)>,
    final_url: Url,
    body: PooledBuf<'a>,
}

struct Home {
    status: u16,
    headers: Vec<(String, String)>,
    final_url: Url,
    page: Page,
    /// Body bytes read.
    bytes: usize,
    /// The body was cut at the cap or by a network error.
    truncated: bool,
}

pub(crate) fn error_kind(e: &reqwest::Error) -> &'static str {
    let mut chain = e.to_string().to_ascii_lowercase();
    let mut src = std::error::Error::source(e);
    while let Some(s) = src {
        chain.push_str(" | ");
        chain.push_str(&s.to_string().to_ascii_lowercase());
        src = s.source();
    }
    if ["10048", "10055", "address already in use", "no buffer space", "lacked sufficient buffer"]
        .iter()
        .any(|w| chain.contains(w))
    {
        // Our own machine ran out of ephemeral ports / socket buffers.
        "local_socket"
    } else if chain.contains("dns: refusing") {
        "blocked_ip"
    } else if chain.contains("dns: no such host") {
        "dns_nxdomain"
    } else if chain.contains("dns:") {
        "dns_error"
    } else if e.is_timeout() || chain.contains("timed out") {
        "timeout"
    } else if e.is_redirect() {
        "too_many_redirects"
    } else if ["certificate", "tls", "handshake", "alert", "ssl", "corrupt message"]
        .iter()
        .any(|w| chain.contains(w))
    {
        "tls"
    } else if chain.contains("reset") || chain.contains("forcibly closed") || chain.contains("aborted") {
        "reset"
    } else if chain.contains("refused") || chain.contains("actively refused") {
        "refused"
    } else if chain.contains("unreachable") {
        "unreachable"
    } else if e.is_connect() {
        "connect"
    } else if e.is_body() || e.is_decode() {
        "body"
    } else {
        "error"
    }
}

impl Shared {
    fn headers(&self, method: &str, url: &Url, sign: bool) -> Vec<(String, String)> {
        let mut h = vec![
            ("user-agent".to_owned(), self.cfg.user_agent.clone()),
            (
                "accept".to_owned(),
                "text/html,application/xhtml+xml;q=0.9,text/plain;q=0.8,*/*;q=0.5".to_owned(),
            ),
        ];
        if sign {
            if let Some(signer) = &self.cfg.signer {
                match signer.sign(method, url, &h, unix_now()) {
                    Ok(sig) => h.extend(sig),
                    Err(e) => eprintln!("warning: not signing {url}: {e}"),
                }
            }
        }
        h
    }

    /// The address a URL's host is reached at: DNS through the cache, then
    /// the SSRF guard. Literal addresses take the same path, which the HTTP
    /// client's resolver hook would never see.
    async fn address(&self, url: &Url) -> Result<IpAddr, &'static str> {
        let host = url.host_str().ok_or("error")?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        match self.dns.lookup(host).await {
            Ok(ips) => Ok(ips[0]),
            Err(e) => Err(e.label()),
        }
    }

    /// `GET` a URL, following up to `max_redirects` redirects. Every hop
    /// resolves, passes the SSRF guard, waits for *its own* address's slot,
    /// spacing and backoff, is signed for its own URL, and reports its
    /// status to the limiter. The request timeout covers all hops together
    /// but not the time spent waiting politely.
    async fn open(&self, start: &Url) -> Result<Opened, &'static str> {
        let mut url = start.clone();
        let mut left = self.cfg.request_timeout;
        let mut hops = 0;
        loop {
            let ip = self.address(&url).await?;
            let permit = self.ips.acquire(ip).await;
            let sent = Instant::now();
            let mut req = self.client.get(url.as_str()).timeout(left);
            for (k, v) in self.headers("GET", &url, true) {
                req = req.header(k, v);
            }
            let mut resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    self.ips.report(ip, None);
                    return Err(error_kind(&e));
                }
            };
            let status = resp.status().as_u16();
            self.ips.report(ip, Some(status));
            let location = resp
                .headers()
                .get("location")
                .filter(|_| matches!(status, 301 | 302 | 303 | 307 | 308))
                .and_then(|v| url.join(v.to_str().ok()?).ok());
            let Some(next) = location else {
                let headers = resp
                    .headers()
                    .iter()
                    .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
                    .collect();
                return Ok(Opened {
                    status,
                    headers,
                    url,
                    resp,
                    _permit: permit,
                });
            };
            if hops == self.cfg.max_redirects {
                return Err("too_many_redirects");
            }
            if !matches!(next.scheme(), "http" | "https") {
                return Err("error");
            }
            // Finish a small redirect body so the connection can be reused.
            if resp.content_length().is_some_and(|n| n <= SMALL_REDIRECT_BODY) {
                while let Ok(Some(_)) = resp.chunk().await {}
            }
            drop(resp);
            drop(permit);
            left = left.saturating_sub(sent.elapsed());
            if left.is_zero() {
                return Err("timeout");
            }
            hops += 1;
            url = next;
        }
    }

    /// A small text resource (robots.txt, llms.txt) in a reused buffer.
    async fn fetch(&self, url: &Url, cap: usize) -> Result<Fetched<'_>, &'static str> {
        let mut opened = self.open(url).await?;
        let mut body = self.bufs.take();
        opened.read(cap, |chunk| body.extend_from_slice(chunk)).await;
        Ok(Fetched {
            status: opened.status,
            headers: opened.headers,
            final_url: opened.url,
            body,
        })
    }

    /// A homepage, extracted while it arrives. Error pages are counted, not
    /// parsed; a `402` is searched for its payment protocol.
    async fn fetch_page(&self, url: &Url) -> Result<Home, &'static str> {
        let mut opened = self.open(url).await?;
        let parse = matches!(opened.status, 200..=299 | 402);
        let mut stream = PageStream::new();
        let mut bytes = 0;
        let truncated = opened
            .read(self.cfg.body_cap, |chunk| {
                bytes += chunk.len();
                if parse {
                    stream.push(chunk);
                }
            })
            .await;
        Ok(Home {
            status: opened.status,
            headers: opened.headers,
            final_url: opened.url,
            page: stream.finish(),
            bytes,
            truncated,
        })
    }
}

/// Redirect bodies up to this size are read to keep the connection alive.
const SMALL_REDIRECT_BODY: u64 = 4 * 1024;

/// The final response of a redirect chain, holding its address's slot.
struct Opened {
    status: u16,
    headers: Vec<(String, String)>,
    url: Url,
    resp: reqwest::Response,
    _permit: IpPermit,
}

impl Opened {
    /// Hand at most `cap` body bytes to `sink`; past that, or on an error,
    /// stop reading (dropping the response closes the connection) and
    /// return `true`.
    async fn read(&mut self, cap: usize, mut sink: impl FnMut(&[u8])) -> bool {
        let mut room = cap;
        loop {
            match self.resp.chunk().await {
                Ok(Some(chunk)) if chunk.len() > room => {
                    sink(&chunk[..room]);
                    return true;
                }
                Ok(Some(chunk)) => {
                    sink(&chunk);
                    room -= chunk.len();
                }
                Ok(None) => return false,
                // Headers arrived; keep what the body gave so far.
                Err(_) => return true,
            }
        }
    }
}

/// Body buffers shared by all tasks: cleared on return, and shrunk so one
/// large robots.txt does not pin its size for the rest of the run. Tasks
/// move between threads at every await, so these are pooled, not
/// thread-local.
#[derive(Default)]
struct BufPool {
    free: std::sync::Mutex<Vec<Vec<u8>>>,
}

/// Capacity a returned buffer may keep.
const BUF_KEEP: usize = 64 * 1024;

impl BufPool {
    fn take(&self) -> PooledBuf<'_> {
        PooledBuf {
            buf: self.free.lock().unwrap().pop().unwrap_or_default(),
            pool: self,
        }
    }
}

struct PooledBuf<'a> {
    buf: Vec<u8>,
    pool: &'a BufPool,
}

impl std::ops::Deref for PooledBuf<'_> {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.buf
    }
}

impl std::ops::DerefMut for PooledBuf<'_> {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl Drop for PooledBuf<'_> {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        buf.clear();
        buf.shrink_to(BUF_KEEP);
        self.pool.free.lock().unwrap().push(buf);
    }
}

// ---- One domain -----------------------------------------------------------------

/// Survey one domain; always returns a record.
async fn survey(shared: &Shared, rank: u64, domain: &str) -> Map<String, Value> {
    let mut rec = Map::new();
    rec.insert("rank".into(), json!(rank));
    rec.insert("domain".into(), json!(domain));
    rec.insert("ts".into(), json!(unix_now()));
    // DNS is outside the per-domain deadline: a lookup parked while the
    // resolver is degraded must not turn into a false `domain_timeout`.
    let outcome = match resolve_domain(shared, domain, &mut rec).await {
        Err(o) => o,
        Ok(host) => {
            match tokio::time::timeout(shared.cfg.domain_deadline, visit(shared, &host, &mut rec)).await {
                Ok(o) => o,
                Err(_) => "domain_timeout".to_owned(),
            }
        }
    };
    rec.insert("outcome".into(), json!(outcome));
    rec
}

/// Validate the domain and resolve it: `host[:port]`, or the outcome label
/// when that fails.
async fn resolve_domain(
    shared: &Shared,
    domain: &str,
    rec: &mut Map<String, Value>,
) -> Result<String, String> {
    let root = match normalize(&format!("https://{domain}/")) {
        Ok(u) => u,
        Err(_) => return Err("invalid_domain".into()),
    };
    // `host[:port]`: the port only appears for non-default ports (tests).
    let host = match Url::parse(root.as_str()) {
        Ok(u) => match (u.host_str(), u.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_owned(),
            _ => return Err("invalid_domain".into()),
        },
        Err(_) => return Err("invalid_domain".into()),
    };
    let dns_name = root.host().to_owned();

    // DNS once, up front; the requests below find it in the cache.
    let ips = match shared.dns.lookup(&dns_name).await {
        Ok(ips) => ips,
        Err(e) => {
            rec.insert("dns".into(), json!(e.label()));
            return Err(e.label().into());
        }
    };
    rec.insert("dns".into(), json!("ok"));
    rec.insert("ip".into(), json!(ips[0].to_string()));
    Ok(host)
}

/// robots.txt, llms.txt and the homepage, one after another.
async fn visit(shared: &Shared, host: &str, rec: &mut Map<String, Value>) -> String {
    // robots.txt, with an http:// fallback for broken TLS / no :443.
    let mut scheme = "https";
    let robots_url = |scheme: &str| Url::parse(&format!("{scheme}://{host}/robots.txt")).expect("valid host");
    let mut robots = shared.fetch(&robots_url(scheme), shared.cfg.robots_cap).await;
    if let Err(kind) = robots {
        if matches!(kind, "tls" | "connect" | "refused" | "reset" | "unreachable") {
            scheme = "http";
            robots = shared.fetch(&robots_url(scheme), shared.cfg.robots_cap).await;
        }
    }
    rec.insert("scheme".into(), json!(scheme));

    // Our own policy (RFC 9309 plus search-engine groups when we have
    // none); unreachable / 429 / 5xx = complete disallow.
    let gate: Option<RobotsRules> = match &robots {
        Err(kind) => {
            rec.insert("robots_error".into(), json!(kind));
            None
        }
        Ok(r) => {
            rec.insert("robots_status".into(), json!(r.status));
            match r.status {
                200..=299 => {
                    let body = String::from_utf8_lossy(&r.body);
                    rec.insert("robots_bytes".into(), json!(r.body.len()));
                    let root_url = Url::parse(&format!("{scheme}://{host}/")).expect("valid host");
                    let soft_404 = robots_is_html(&r.headers, &body);
                    // Always written: its presence also tells the report
                    // that this record checked everything below.
                    rec.insert("robots_soft_404".into(), json!(soft_404));
                    if !soft_404 {
                        record_robots(&body, &root_url, rec);
                    }
                    // A web page has no rules, so this allows everything;
                    // one with stray rule lines is still obeyed.
                    Some(RobotsRules::parse(&body, &shared.token))
                }
                429 => None,
                400..=499 => Some(RobotsRules::allow_all()),
                _ => None,
            }
        }
    };
    let Some(gate) = gate else {
        rec.insert("home_skipped".into(), json!("robots_unreachable"));
        return match robots {
            Err(kind) => kind.to_owned(),
            Ok(_) => "robots_unreachable".to_owned(),
        };
    };

    // Optional llms.txt probe (only where robots allows it).
    if shared.cfg.probe_llms_txt {
        let llms = Url::parse(&format!("{scheme}://{host}/llms.txt")).expect("valid host");
        if gate.allowed(&llms) {
            let verdict = match shared.fetch(&llms, signals::LLMS_TXT_READ).await {
                Ok(r) => signals::llms_txt_verdict(r.status, &r.final_url, &r.headers, &r.body),
                Err(kind) => Err(kind),
            };
            rec.insert("llms_txt".into(), json!(verdict.is_ok()));
            if let Err(why) = verdict {
                // `status` (usually 404) is the normal case; record the rest.
                if why != "status" {
                    rec.insert("llms_txt_reject".into(), json!(why));
                }
            }
        }
    }

    let home_url = Url::parse(&format!("{scheme}://{host}/")).expect("valid host");
    if !gate.allowed(&home_url) {
        rec.insert("home_skipped".into(), json!("robots_disallow"));
        return "robots_disallow".into();
    }
    let home = match shared.fetch_page(&home_url).await {
        Ok(h) => h,
        Err(kind) => {
            rec.insert("home_error".into(), json!(kind));
            return kind.into();
        }
    };
    analyze_home(home, rec)
}

/// What a real robots.txt says about AI crawlers.
fn record_robots(body: &str, root: &Url, rec: &mut Map<String, Value>) {
    let sig = robots_signals(body);
    if sig.cf_managed {
        rec.insert("cf_managed".into(), json!(true));
    }
    if !sig.content_signal.is_empty() {
        rec.insert("content_signal".into(), json!(sig.content_signal));
    }
    if let Some(usage) = robots_content_usage(body, root) {
        rec.insert("content_usage_robots".into(), json!(usage));
    }
    if !sig.licenses.is_empty() {
        rec.insert("rsl_license".into(), json!(sig.licenses));
    }
    let verdicts = bot_verdicts(body, root);
    let blocked: Vec<&str> = verdicts.iter().filter(|v| v.blocked).map(|v| v.bot).collect();
    let named: Vec<&str> = verdicts.iter().filter(|v| v.named).map(|v| v.bot).collect();
    rec.insert("bots_blocked".into(), json!(blocked));
    rec.insert("bots_named".into(), json!(named));
}

/// Reduce the homepage response to fields and an outcome.
fn analyze_home(mut home: Home, rec: &mut Map<String, Value>) -> String {
    let status = home.status;
    rec.insert("home_status".into(), json!(status));
    let domain = rec.get("domain").and_then(Value::as_str).unwrap_or("");
    if let Some(h) = home.final_url.host_str() {
        if !domain.starts_with(h) {
            rec.insert("final_host".into(), json!(h));
        }
    }
    let (cdn, server) = cdn_fingerprint(&home.headers);
    if let Some(c) = cdn {
        rec.insert("cdn".into(), json!(c));
    }
    if let Some(s) = server {
        rec.insert("server".into(), json!(s));
    }
    if let Some(usage) = header_content_usage(&home.headers) {
        rec.insert("content_usage_header".into(), json!(usage));
    }
    rec.insert("raw_bytes".into(), json!(home.bytes));
    if home.truncated {
        rec.insert("truncated".into(), json!(true));
    }

    if status == 402 {
        let kind = classify_402_page(&home.headers, &home.page);
        rec.insert("pay402".into(), json!(kind));
        if kind == "other" {
            // Header names only, to identify new payment schemes later.
            const COMMON: &[&str] = &["date", "content-type", "content-length", "connection", "server", "vary", "cache-control", "set-cookie", "strict-transport-security", "x-cache", "via", "age", "expires", "pragma", "content-encoding", "transfer-encoding", "alt-svc", "x-amz-cf-pop", "x-amz-cf-id", "cf-ray", "nel", "report-to", "keep-alive", "accept-ranges", "etag", "last-modified"];
            let names: Vec<&str> = home
                .headers
                .iter()
                .map(|(k, _)| k.as_str())
                .filter(|k| !COMMON.contains(k))
                .take(16)
                .collect();
            rec.insert("h402".into(), json!(names));
        }
        return "http_402".into();
    }
    if !(200..300).contains(&status) {
        return match status {
            300..=399 => "http_3xx".into(),
            403 | 404 | 410 | 429 | 451 => format!("http_{status}"),
            400..=499 => "http_4xx".into(),
            _ => "http_5xx".into(),
        };
    }

    let final_url = home.final_url.as_str();
    rec.insert("links".into(), json!(home.page.content.links.len()));
    if let Some(canonical) = home.page.content.resolved_canonical(final_url) {
        // Only when it says something: another URL than the one fetched.
        if normalize(final_url).map_or(true, |u| u.as_str() != canonical) {
            rec.insert("canonical".into(), json!(canonical.chars().take(200).collect::<String>()));
        }
    }
    if let Some(hit) = &home.page.injection {
        rec.insert(
            "injection".into(),
            json!({"phrase": hit.phrase, "location": hit.location, "snippet": hit.snippet}),
        );
    }
    let stripped = std::mem::take(&mut home.page.stripped);
    let mut page = stream_verdict(status, &home.headers, home.page);
    if home.truncated && page.class != "ok" && page.class != "challenge" && page.text.len() < signals::SHELL_MAX_TEXT_BYTES {
        // The cap cut the page before its text: we cannot tell a shell
        // from a big server-rendered page with a huge <head>.
        page.class = "truncated";
    }
    rec.insert("text_bytes".into(), json!(page.text.len()));
    rec.insert("page_class".into(), json!(page.class));
    if !page.reasons.is_empty() {
        rec.insert("reasons".into(), json!(page.reasons));
    }
    if let Some(fp) = fingerprint_stripped(&page.text, &stripped) {
        rec.insert("content_hash".into(), json!(fp.content_hash));
        rec.insert("minhash".into(), json!(sketch_to_hex(&fp.sketch)));
        rec.insert("token_count".into(), json!(fp.token_count));
        if fp.from_html {
            rec.insert("fp_from_html".into(), json!(true));
        }
    }
    let preview_src = if page.text.trim().is_empty() {
        page.title.clone().unwrap_or_default()
    } else {
        page.text.clone()
    };
    let preview: String = preview_src.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(100).collect();
    if !preview.is_empty() {
        rec.insert("preview".into(), json!(preview));
    }
    page.class.into()
}

// ---- Run ------------------------------------------------------------------------

fn telemetry_line(shared: &Shared, t0: Instant, concurrency: usize, sem: &Semaphore) -> Value {
    let c = &shared.counters;
    let done = c.done.load(Ordering::Relaxed);
    let elapsed = t0.elapsed().as_secs_f64();
    json!({
        "elapsed_s": (elapsed * 10.0).round() / 10.0,
        "completed_domains": done,
        "domains_per_sec": if elapsed > 0.0 { ((done as f64 / elapsed) * 100.0).round() / 100.0 } else { 0.0 },
        "active_tasks": concurrency - sem.available_permits(),
        "rss_mb": (shared.cfg.rss_now)().map(|b| b / (1024 * 1024)),
        "peak_rss_mb": (shared.cfg.rss_peak)().map(|b| b / (1024 * 1024)),
        "unique_ips_seen": shared.ips.unique_ips(),
        "ip_slots_live": shared.ips.live_slots(),
        "ip_backoff_events": shared.ips.backoff_events(),
        "dns_cache_entries": shared.dns.len(),
        "dns_retries": shared.dns.retries.load(Ordering::Relaxed),
        "dns_mode": shared.dns_mode.as_str(),
        "dns_degraded": shared.dns.is_degraded(),
        "dns_degraded_events": shared.dns.degraded_events.load(Ordering::Relaxed),
        "dns_degraded_s": shared.dns.degraded_ms.load(Ordering::Relaxed) / 1000,
        "nx_deferred": c.nx_deferred.load(Ordering::Relaxed),
        "nx_recovered": c.nx_recovered.load(Ordering::Relaxed),
        "error_rate": if done > 0 { ((c.errors.load(Ordering::Relaxed) as f64 / done as f64) * 10_000.0).round() / 10_000.0 } else { 0.0 },
    })
}

fn progress_line(shared: &Shared, t0: Instant, total: Option<u64>, skipped: u64) -> String {
    let c = &shared.counters;
    let done = c.done.load(Ordering::Relaxed);
    let dps = done as f64 / t0.elapsed().as_secs_f64().max(1e-3);
    let total = total.map_or("?".to_owned(), |t| t.saturating_sub(skipped).to_string());
    let rss = (shared.cfg.rss_now)().map_or("?".to_owned(), |b| (b / (1024 * 1024)).to_string());
    format!(
        "{done}/{total} | {dps:.1} dom/s | RSS {rss} MB | 200 {} / 403 {} / 402 {} / soft-block {} | ip-backoffs {}",
        c.http_200.load(Ordering::Relaxed),
        c.http_403.load(Ordering::Relaxed),
        c.http_402.load(Ordering::Relaxed),
        c.soft_block.load(Ordering::Relaxed),
        shared.ips.backoff_events(),
    )
}

fn count_rows(path: &Path, limit: Option<u64>) -> io::Result<u64> {
    let mut n = 0;
    for (i, line) in BufReader::new(File::open(path)?).lines().enumerate() {
        if parse_row(&line?, i as u64 + 1).is_some() {
            n += 1;
            if limit.is_some_and(|l| n >= l) {
                break;
            }
        }
    }
    Ok(n)
}

/// Run the census. Needs a multi-threaded tokio runtime.
pub async fn run(cfg: CensusConfig) -> io::Result<CensusSummary> {
    fs::create_dir_all(&cfg.out_dir)?;
    let results_path = cfg.out_dir.join(RESULTS_FILE);
    let done_before = load_completed(&results_path)?;
    let total = Some(count_rows(&cfg.input, cfg.limit)?);

    let concurrency = cfg.concurrency.max(1);
    let (dns, dns_mode) = open_dns(cfg.dns_mode, cfg.dns_cache_entries, cfg.dns_timeout).await?;
    let shared = Arc::new(Shared::new(cfg, dns, dns_mode)?);

    // Writer thread: the only owner of results.jsonl.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(1024);
    let file = OpenOptions::new().create(true).append(true).open(&results_path)?;
    let writer = std::thread::spawn(move || -> io::Result<()> {
        let mut w = BufWriter::with_capacity(1 << 16, file);
        let mut n: u64 = 0;
        while let Some(line) = rx.blocking_recv() {
            w.write_all(line.as_bytes())?;
            w.write_all(b"\n")?;
            n += 1;
            if n.is_multiple_of(50) {
                w.flush()?;
            }
        }
        w.flush()
    });

    let sem = Arc::new(Semaphore::new(concurrency));
    let t0 = Instant::now();
    let skipped_count = done_before.len() as u64;

    // Telemetry + progress ticker.
    let ticker = {
        let shared = Arc::clone(&shared);
        let sem = Arc::clone(&sem);
        let mut tele = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(shared.cfg.out_dir.join(TELEMETRY_FILE))?,
        );
        tokio::spawn(async move {
            let mut next_tele = Instant::now() + shared.cfg.telemetry_every;
            let mut next_prog = Instant::now() + shared.cfg.progress_every;
            loop {
                let wake = next_tele.min(next_prog);
                tokio::time::sleep_until(wake.into()).await;
                let now = Instant::now();
                if now >= next_prog {
                    next_prog += shared.cfg.progress_every;
                    if shared.cfg.progress {
                        eprint!("\r{}   ", progress_line(&shared, t0, total, skipped_count));
                    }
                }
                if now >= next_tele {
                    next_tele += shared.cfg.telemetry_every;
                    shared.ips.prune_idle();
                    let line = telemetry_line(&shared, t0, concurrency, &sem);
                    let _ = writeln!(tele, "{line}");
                    let _ = tele.flush();
                }
            }
        })
    };

    let mut skipped = 0u64;
    let mut admitted = 0u64;
    let reader = BufReader::new(File::open(&shared.cfg.input)?);
    for (i, line) in reader.lines().enumerate() {
        let Some((rank, domain)) = parse_row(&line?, i as u64 + 1) else {
            continue;
        };
        if shared.cfg.limit.is_some_and(|l| admitted + skipped >= l) {
            break;
        }
        if done_before.contains(&domain_key(&domain)) {
            skipped += 1;
            continue;
        }
        admitted += 1;
        let permit = Arc::clone(&sem).acquire_owned().await.expect("never closed");
        let shared = Arc::clone(&shared);
        let tx = tx.clone();
        tokio::spawn(async move {
            finish(shared, rank, domain, tx, true).await;
            drop(permit);
        });
    }
    // Wait for every task: they each hold a permit until done.
    drop(sem.acquire_many(concurrency as u32).await.expect("never closed"));

    // Re-check every NXDOMAIN from scratch (our cache entry dropped), now
    // that the resolver has had time to recover; only these answers are
    // written.
    let pending = std::mem::take(&mut *shared.nx_pending.lock().unwrap());
    shared.dns.set_recheck_mode(true);
    for (rank, domain) in pending {
        shared.dns.forget(&domain);
        let permit = Arc::clone(&sem).acquire_owned().await.expect("never closed");
        let shared = Arc::clone(&shared);
        let tx = tx.clone();
        tokio::spawn(async move {
            finish(shared, rank, domain, tx, false).await;
            drop(permit);
        });
    }
    drop(tx);
    let _all = sem.acquire_many(concurrency as u32).await.expect("never closed");
    ticker.abort();
    tokio::task::spawn_blocking(move || writer.join())
        .await
        .map_err(io::Error::other)?
        .map_err(|_| io::Error::other("results writer panicked"))??;

    // Final telemetry snapshot and progress line.
    {
        let line = telemetry_line(&shared, t0, concurrency, &sem);
        let mut tele = OpenOptions::new()
            .create(true)
            .append(true)
            .open(shared.cfg.out_dir.join(TELEMETRY_FILE))?;
        writeln!(tele, "{line}")?;
    }
    if shared.cfg.progress {
        eprintln!("\r{}   ", progress_line(&shared, t0, total, skipped_count.min(skipped)));
    }

    Ok(CensusSummary {
        surveyed: shared.counters.done.load(Ordering::Relaxed),
        skipped_done: skipped,
        elapsed: t0.elapsed(),
        unique_ips: shared.ips.unique_ips(),
        ip_backoff_events: shared.ips.backoff_events(),
        peak_rss_bytes: (shared.cfg.rss_peak)(),
        dns_degraded_events: shared.dns.degraded_events.load(Ordering::Relaxed),
        nx_deferred: shared.counters.nx_deferred.load(Ordering::Relaxed),
        nx_recovered: shared.counters.nx_recovered.load(Ordering::Relaxed),
    })
}

#[cfg(test)]
mod tests;
