//! BUbiNG-style two-level politeness for `census` (Boldi et al., 2014):
//! a host is polite to a *server*, and many hosts share one server.
//!
//! - **Host level** is structural: `census` handles one domain in one task
//!   that issues its 2-3 requests strictly one after another.
//! - **IP level** is [`IpLimiter`]: per resolved address, at most
//!   `max_inflight` requests at once, dispatches at least `delay` apart,
//!   and an exponential backoff (1 s, 2 s, 4 s ... capped) after a `429` or
//!   `503`, so 3,000 parked domains on one shared-hosting box, or one
//!   anycast edge address, get a trickle rather than a burst.
//!
//! [`DnsCache`] resolves each name once, through public resolvers or the
//! system's ([`upstream`]), and keeps positive and negative answers for a TTL in a bounded map, so a
//! dead name is never asked twice. It is also the HTTP client's resolver
//! ([`CachedResolver`]): every connection, redirect hops included, uses the
//! cached answer and passes the SSRF guard ([`forbidden_ip`]) first.

pub mod upstream;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use xxhash_rust::xxh3::xxh3_64;

use crate::net_guard::forbidden_ip;
use upstream::{Reply, Upstream};

// ---- DNS --------------------------------------------------------------------

/// Why a name did not resolve to a usable address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFailure {
    /// The name does not exist (or has no addresses).
    NxDomain,
    /// The lookup did not answer in time.
    Timeout,
    /// Any other resolver error.
    Error(String),
    /// Every address is one we must not connect to (loopback, private ...).
    Forbidden(&'static str),
}

impl DnsFailure {
    /// Short label for `results.jsonl`.
    pub fn label(&self) -> &'static str {
        match self {
            DnsFailure::NxDomain => "dns_nxdomain",
            DnsFailure::Timeout => "dns_timeout",
            DnsFailure::Error(_) => "dns_error",
            DnsFailure::Forbidden(_) => "blocked_ip",
        }
    }
}

impl std::fmt::Display for DnsFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnsFailure::NxDomain => write!(f, "dns: no such host"),
            DnsFailure::Timeout => write!(f, "dns: timeout"),
            DnsFailure::Error(e) => write!(f, "dns: {e}"),
            DnsFailure::Forbidden(why) => write!(f, "dns: refusing {why} address"),
        }
    }
}

impl std::error::Error for DnsFailure {}

type Answer = Result<Arc<[IpAddr]>, DnsFailure>;

struct DnsEntry {
    answer: Answer,
    expires: Instant,
    seq: u64,
}

struct DnsInner {
    map: HashMap<String, DnsEntry>,
    /// Insertion order for eviction: (seq, name). Stale pairs (the name
    /// was re-inserted since) are skipped.
    order: VecDeque<(u64, String)>,
    seq: u64,
}

/// Bounded positive + negative DNS cache over an [`Upstream`].
pub struct DnsCache {
    /// See [`made_up`](Self::made_up).
    made_up: bool,
    inner: Mutex<DnsInner>,
    cap: usize,
    /// Per attempt, counted from when a resolver slot is free.
    timeout: Duration,
    /// Concurrent system lookups. getaddrinfo runs on blocking threads and
    /// the OS stub resolver (Windows especially) drops answers when 200 of
    /// them land at once; a few dozen in flight is plenty.
    slots: Semaphore,
    upstream: Upstream,
    allow_private: bool,
    health: Mutex<Health>,
    /// Held by the one task that probes a degraded resolver.
    prober: tokio::sync::Mutex<()>,
    /// Probe names; empty = names that resolved earlier in this run.
    canaries: Vec<String>,
    probe_backoff_base: Duration,
    /// Re-check pass: the names asked are mostly real NXDOMAINs, so only
    /// timeouts/errors count against the resolver, and canaries are probed
    /// every [`RECHECK_PROBE_EVERY`] lookups instead.
    recheck: std::sync::atomic::AtomicBool,
    recheck_count: AtomicU64,
    pub degraded_events: AtomicU64,
    /// Milliseconds spent with the resolver marked degraded.
    pub degraded_ms: AtomicU64,
    pub lookups: AtomicU64,
    pub hits: AtomicU64,
    /// Lookups of names whose record had run out of time.
    pub expired: AtomicU64,
    /// Second attempts after a timeout or resolver error.
    pub retries: AtomicU64,
}

/// Resolver health over the last [`HEALTH_WINDOW`] upstream answers. When
/// at least [`DEGRADED_BAD_SHARE`] of them failed (NXDOMAIN, timeout,
/// error) the resolver itself is presumed broken: a home ISP resolver that
/// rate-limits answers NXDOMAIN for everything, which once wrote about
/// 21,800 false "no such host" records in 15 s. Normal Tranco traffic fails 15-30%
/// (infrastructure names without an apex record).
struct Health {
    window: VecDeque<bool>,
    bad: usize,
    degraded_since: Option<Instant>,
    backoff: Duration,
    recent_ok: VecDeque<String>,
}

pub const HEALTH_WINDOW: usize = 200;
/// Answers needed before the share is trusted.
pub const HEALTH_MIN: usize = 100;
pub const DEGRADED_BAD_SHARE: f64 = 0.7;
/// Longest pause between probes of a degraded resolver.
pub const PROBE_BACKOFF_CAP: Duration = Duration::from_secs(60);
/// A failed answer seen while degraded is retried after recovery this many
/// times before it is believed.
const DEGRADED_RETRIES: usize = 4;

/// In re-check mode, probe the canaries after this many lookups.
pub const RECHECK_PROBE_EVERY: u64 = 250;

/// Lookups in flight at once.
pub const MAX_CONCURRENT_LOOKUPS: usize = 64;
/// Bounds on how long an answer is kept, whatever its record TTL says. The
/// floor covers one domain's visit (robots.txt, llms.txt, homepage) even
/// for CDN names with 20 s TTLs; the ceiling bounds how stale a wrong or
/// moved address can get.
pub const MIN_TTL: Duration = Duration::from_secs(60);
pub const MAX_TTL: Duration = Duration::from_secs(3600);
/// For answers without a TTL: the system resolver gives none, and a
/// negative answer may lack an SOA record.
pub const DEFAULT_TTL: Duration = Duration::from_secs(300);
/// How long a timeout or resolver error is remembered.
pub const TRANSIENT_TTL: Duration = Duration::from_secs(30);

impl DnsCache {
    /// `cap` entries at most, over the system resolver until
    /// [`with_upstream`](Self::with_upstream). Addresses and NXDOMAINs are
    /// kept for their record's TTL within [`MIN_TTL`]..[`MAX_TTL`]; a
    /// timeout or resolver error is retried once, then kept for
    /// [`TRANSIENT_TTL`].
    pub fn new(cap: usize, timeout: Duration) -> DnsCache {
        DnsCache {
            made_up: false,
            inner: Mutex::new(DnsInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                seq: 0,
            }),
            cap: cap.max(1),
            timeout,
            slots: Semaphore::new(MAX_CONCURRENT_LOOKUPS),
            upstream: Upstream::system(),
            allow_private: false,
            health: Mutex::new(Health {
                window: VecDeque::with_capacity(HEALTH_WINDOW),
                bad: 0,
                degraded_since: None,
                backoff: Duration::from_secs(5),
                recent_ok: VecDeque::new(),
            }),
            prober: tokio::sync::Mutex::new(()),
            canaries: Vec::new(),
            probe_backoff_base: Duration::from_secs(5),
            recheck: std::sync::atomic::AtomicBool::new(false),
            recheck_count: AtomicU64::new(0),
            degraded_events: AtomicU64::new(0),
            degraded_ms: AtomicU64::new(0),
            lookups: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            retries: AtomicU64::new(0),
        }
    }

    /// Ask `upstream` instead of the system resolver.
    pub fn with_upstream(mut self, upstream: Upstream) -> DnsCache {
        self.upstream = upstream;
        self
    }

    /// Test farm: answer every name with a loopback address of its own and
    /// ask nobody. Per-address limits then still tell the sites apart.
    pub fn made_up(mut self) -> DnsCache {
        self.made_up = true;
        self
    }

    /// Fixed probe names and first probe pause (tests).
    pub fn with_probe(mut self, canaries: &[&str], backoff: Duration) -> DnsCache {
        self.canaries = canaries.iter().map(|c| c.to_string()).collect();
        self.probe_backoff_base = backoff;
        self.health.lock().unwrap().backoff = backoff;
        self
    }

    /// Enter or leave re-check mode (see the `recheck` field).
    pub fn set_recheck_mode(&self, on: bool) {
        self.recheck.store(on, Ordering::Relaxed);
        let mut h = self.health.lock().unwrap();
        h.window.clear();
        h.bad = 0;
    }

    fn mark_degraded(&self) {
        let mut h = self.health.lock().unwrap();
        if h.degraded_since.is_none() {
            h.degraded_since = Some(Instant::now());
            self.degraded_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Whether at least two of three canary names resolve right now.
    async fn canaries_ok(&self) -> bool {
        let names: Vec<String> = {
            let h = self.health.lock().unwrap();
            if self.canaries.is_empty() {
                h.recent_ok.iter().rev().step_by(7).take(3).cloned().collect()
            } else {
                self.canaries.clone()
            }
        };
        if names.is_empty() {
            return true; // nothing to compare against yet
        }
        let mut ok = 0;
        for n in &names {
            let _slot = self.slots.acquire().await.expect("never closed");
            let answer = self.upstream.query(n, self.timeout).await.result;
            ok += usize::from(answer.is_ok_and(|ips| !ips.is_empty()));
        }
        ok >= 2.min(names.len())
    }

    pub fn is_degraded(&self) -> bool {
        self.health.lock().unwrap().degraded_since.is_some()
    }

    /// Record one upstream answer; trips the breaker on a failure flood.
    pub fn record_health(&self, ok: bool) {
        let mut h = self.health.lock().unwrap();
        h.window.push_back(!ok);
        if !ok {
            h.bad += 1;
        }
        if h.window.len() > HEALTH_WINDOW && h.window.pop_front() == Some(true) {
            h.bad -= 1;
        }
        if h.degraded_since.is_none()
            && h.window.len() >= HEALTH_MIN
            && h.bad as f64 >= DEGRADED_BAD_SHARE * h.window.len() as f64
        {
            h.degraded_since = Some(Instant::now());
            self.degraded_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Keep a name that really resolved as a future canary. Separate from
    /// [`record_health`](Self::record_health): in the re-check pass an
    /// NXDOMAIN is healthy, but as a canary it would fail every probe and
    /// park the census for good.
    fn remember_canary(&self, host: &str) {
        let mut h = self.health.lock().unwrap();
        h.recent_ok.push_back(host.to_owned());
        if h.recent_ok.len() > 64 {
            h.recent_ok.pop_front();
        }
    }

    /// Return at once if the resolver is healthy; otherwise wait while one
    /// task probes it with backoff (5 s doubling to 60 s) until at least
    /// two of three canary names resolve. Every caller waits, so the census
    /// stops dispatching new domains until DNS works again.
    async fn wait_healthy(&self) {
        loop {
            if !self.is_degraded() {
                return;
            }
            let Ok(_probe) = self.prober.try_lock() else {
                tokio::time::sleep(Duration::from_millis(250)).await;
                continue;
            };
            let pause = self.health.lock().unwrap().backoff;
            tokio::time::sleep(pause).await;
            let healthy = self.canaries_ok().await;
            let mut h = self.health.lock().unwrap();
            if healthy {
                if let Some(since) = h.degraded_since.take() {
                    self.degraded_ms
                        .fetch_add(since.elapsed().as_millis() as u64, Ordering::Relaxed);
                }
                h.window.clear();
                h.bad = 0;
                // A canary answered from the OS cache can fake a recovery:
                // keep part of the backoff so a re-trip waits longer.
                h.backoff = (h.backoff / 2).max(self.probe_backoff_base);
            } else {
                h.backoff = (h.backoff * 2).min(PROBE_BACKOFF_CAP);
            }
        }
    }

    /// Drop a cached answer so the next lookup asks upstream again.
    pub fn forget(&self, host: &str) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.inner.lock().unwrap().map.remove(&host);
    }

    /// Skip the SSRF guard (local fixture tests only).
    pub fn allow_private(mut self, yes: bool) -> DnsCache {
        self.allow_private = yes;
        self
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether [`lookup`](Self::lookup) would answer without asking anyone.
    pub fn is_cached(&self, host: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        self.made_up || host.parse::<IpAddr>().is_ok() || self.cached(&host).is_some()
    }

    fn cached(&self, host: &str) -> Option<Answer> {
        let inner = self.inner.lock().unwrap();
        let e = inner.map.get(host)?;
        (e.expires > Instant::now()).then(|| e.answer.clone())
    }

    /// Store an answer with its record TTL, if known (also used by tests
    /// to seed the cache).
    pub fn insert(&self, host: &str, answer: Answer, ttl: Option<Duration>) {
        let ttl = match &answer {
            Err(DnsFailure::Timeout | DnsFailure::Error(_)) => TRANSIENT_TTL,
            _ => ttl.unwrap_or(DEFAULT_TTL).clamp(MIN_TTL, MAX_TTL),
        };
        let mut inner = self.inner.lock().unwrap();
        inner.seq += 1;
        let seq = inner.seq;
        inner.map.insert(
            host.to_owned(),
            DnsEntry {
                answer,
                expires: Instant::now() + ttl,
                seq,
            },
        );
        inner.order.push_back((seq, host.to_owned()));
        while inner.map.len() > self.cap {
            let Some((s, name)) = inner.order.pop_front() else {
                break;
            };
            if inner.map.get(&name).is_some_and(|e| e.seq == s) {
                inner.map.remove(&name);
            }
        }
        // Keep the order queue from growing without bound on re-inserts.
        if inner.order.len() > self.cap * 2 {
            let DnsInner { map, order, .. } = &mut *inner;
            order.retain(|(s, n)| map.get(n).is_some_and(|e| e.seq == *s));
        }
    }

    async fn resolve_once(&self, host: &str, waited: &mut Duration) -> (Answer, Option<Duration>) {
        let start = Instant::now();
        let _slot = self.slots.acquire().await.expect("never closed");
        *waited += start.elapsed();
        let Reply { result, ttl } = self.upstream.query(host, self.timeout).await;
        (result.and_then(|ips| usable(ips, self.allow_private)), ttl)
    }

    /// Resolve `host`: usable addresses, IPv4 first, or why there are none.
    pub async fn lookup(&self, host: &str) -> Answer {
        self.lookup_timed(host).await.0
    }

    /// [`lookup`](Self::lookup), and how much of its time was spent waiting
    /// for a free lookup slot or for a sick resolver to recover, before
    /// anyone was asked.
    pub async fn lookup_timed(&self, host: &str) -> (Answer, Duration) {
        let mut waited = Duration::ZERO;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if self.made_up {
            let [a, b, c, ..] = xxh3_64(host.as_bytes()).to_le_bytes();
            return (Ok(Arc::from([IpAddr::from([127, a, b, c | 1])])), waited);
        }
        if let Some(a) = self.cached(&host) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return (a, waited);
        }
        self.lookups.fetch_add(1, Ordering::Relaxed);
        if self.inner.lock().unwrap().map.contains_key(&host) {
            self.expired.fetch_add(1, Ordering::Relaxed);
        }
        let (answer, ttl) = match host.parse::<IpAddr>() {
            Ok(ip) => (usable(vec![ip], self.allow_private), None),
            Err(_) => {
                let mut attempt = 0;
                loop {
                    let start = Instant::now();
                    self.wait_healthy().await;
                    waited += start.elapsed();
                    let (mut answer, mut ttl) = self.resolve_once(&host, &mut waited).await;
                    if matches!(answer, Err(DnsFailure::Timeout | DnsFailure::Error(_))) {
                        self.retries.fetch_add(1, Ordering::Relaxed);
                        (answer, ttl) = self.resolve_once(&host, &mut waited).await;
                    }
                    let failed = matches!(
                        answer,
                        Err(DnsFailure::NxDomain | DnsFailure::Timeout | DnsFailure::Error(_))
                    );
                    if answer.is_ok() {
                        self.remember_canary(&host);
                    }
                    let recheck = self.recheck.load(Ordering::Relaxed);
                    if recheck {
                        // NXDOMAIN is the expected answer here; only errors
                        // count, plus a canary probe every so often.
                        let errored = matches!(answer, Err(DnsFailure::Timeout | DnsFailure::Error(_)));
                        self.record_health(!errored);
                        let n = self.recheck_count.fetch_add(1, Ordering::Relaxed) + 1;
                        if n.is_multiple_of(RECHECK_PROBE_EVERY) && !self.canaries_ok().await {
                            self.mark_degraded();
                        }
                    } else {
                        self.record_health(!failed);
                    }
                    attempt += 1;
                    // An answer from a resolver that just went bad is not
                    // believed: wait for recovery and ask again.
                    if failed && self.is_degraded() && attempt < DEGRADED_RETRIES {
                        continue;
                    }
                    break (answer, ttl);
                }
            }
        };
        self.insert(&host, answer.clone(), ttl);
        (answer, waited)
    }
}

/// Drop forbidden addresses, de-duplicate, put IPv4 first (a home laptop
/// often has no working IPv6 route).
fn usable(mut ips: Vec<IpAddr>, allow_private: bool) -> Answer {
    if ips.is_empty() {
        return Err(DnsFailure::NxDomain);
    }
    let first_reason = forbidden_ip(ips[0]);
    ips.retain(|ip| allow_private || forbidden_ip(*ip).is_none());
    if ips.is_empty() {
        return Err(DnsFailure::Forbidden(first_reason.unwrap_or("reserved")));
    }
    ips.sort_by_key(|ip| (ip.is_ipv6(), *ip));
    ips.dedup();
    Ok(ips.into())
}

fn classify_dns_error(e: &std::io::Error) -> DnsFailure {
    let msg = e.to_string().to_ascii_lowercase();
    // getaddrinfo wording: glibc "Name or service not known", macOS
    // "nodename nor servname provided", Windows "No such host is known".
    if msg.contains("not known")
        || msg.contains("no such host")
        || msg.contains("nodename nor servname")
        || msg.contains("no address associated")
        || msg.contains("11001")
    {
        DnsFailure::NxDomain
    } else {
        DnsFailure::Error(e.to_string())
    }
}

/// The HTTP client's resolver: answers from [`DnsCache`].
pub struct CachedResolver(pub Arc<DnsCache>);

impl reqwest::dns::Resolve for CachedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let cache = Arc::clone(&self.0);
        let host = name.as_str().to_owned();
        Box::pin(async move {
            match cache.lookup(&host).await {
                Ok(ips) => {
                    // The port is replaced by the connector with the URL's.
                    let addrs: Vec<SocketAddr> =
                        ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
                    Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
                }
                Err(e) => Err(Box::new(e) as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

// ---- Per-IP limiter -----------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub struct IpLimits {
    /// Requests in flight to one address.
    pub max_inflight: usize,
    /// Minimum gap between two dispatches to one address.
    pub delay: Duration,
    /// First backoff after a 429/503; doubles on each further one.
    pub backoff_base: Duration,
    pub backoff_cap: Duration,
    /// An address still backing off is forgotten after this long without a
    /// request (its backoff level resets). Healthy idle addresses go as
    /// soon as their spacing has passed.
    pub evict_backoff_after: Duration,
}

impl Default for IpLimits {
    fn default() -> Self {
        IpLimits {
            max_inflight: 4,
            delay: Duration::from_millis(75),
            backoff_base: Duration::from_secs(1),
            backoff_cap: Duration::from_secs(10),
            evict_backoff_after: Duration::from_secs(60),
        }
    }
}

struct SlotState {
    next_dispatch: Instant,
    /// Current backoff step; zero when the address is healthy.
    backoff: Duration,
}

struct IpSlot {
    sem: Arc<Semaphore>,
    state: Mutex<SlotState>,
}

/// Per-address concurrency, spacing and adaptive backoff.
pub struct IpLimiter {
    limits: IpLimits,
    slots: Mutex<HashMap<IpAddr, Arc<IpSlot>>>,
    /// Hashes of every address ever seen (slots are pruned when idle).
    seen: Mutex<HashSet<u64>>,
    backoff_events: AtomicU64,
}

/// Held while a request to one address is in flight.
pub struct IpPermit {
    _permit: OwnedSemaphorePermit,
}

impl IpLimiter {
    pub fn new(limits: IpLimits) -> IpLimiter {
        IpLimiter {
            limits: IpLimits {
                max_inflight: limits.max_inflight.max(1),
                ..limits
            },
            slots: Mutex::new(HashMap::new()),
            seen: Mutex::new(HashSet::new()),
            backoff_events: AtomicU64::new(0),
        }
    }

    pub fn limits(&self) -> IpLimits {
        self.limits
    }

    fn slot(&self, ip: IpAddr) -> Arc<IpSlot> {
        let mut slots = self.slots.lock().unwrap();
        if let Some(s) = slots.get(&ip) {
            return Arc::clone(s);
        }
        self.seen
            .lock()
            .unwrap()
            .insert(xxh3_64(ip.to_string().as_bytes()));
        let s = Arc::new(IpSlot {
            sem: Arc::new(Semaphore::new(self.limits.max_inflight)),
            state: Mutex::new(SlotState {
                next_dispatch: Instant::now(),
                backoff: Duration::ZERO,
            }),
        });
        slots.insert(ip, Arc::clone(&s));
        s
    }

    /// Wait for a free slot on `ip` and for its next dispatch time.
    pub async fn acquire(&self, ip: IpAddr) -> IpPermit {
        let slot = self.slot(ip);
        let permit = Arc::clone(&slot.sem)
            .acquire_owned()
            .await
            .expect("limiter semaphores are never closed");
        let at = {
            let mut st = slot.state.lock().unwrap();
            let at = st.next_dispatch.max(Instant::now());
            st.next_dispatch = at + self.limits.delay;
            at
        };
        tokio::time::sleep_until(at.into()).await;
        IpPermit { _permit: permit }
    }

    /// Tell the limiter how a request to `ip` went (an HTTP status, or
    /// `None` for a transport error). `429`/`503` back the address off
    /// exponentially; any other answer resets the backoff.
    pub fn report(&self, ip: IpAddr, status: Option<u16>) {
        let slot = self.slot(ip);
        let mut st = slot.state.lock().unwrap();
        match status {
            Some(429 | 503) => {
                st.backoff = if st.backoff.is_zero() {
                    self.limits.backoff_base
                } else {
                    (st.backoff * 2).min(self.limits.backoff_cap)
                };
                let until = Instant::now() + st.backoff;
                if until > st.next_dispatch {
                    st.next_dispatch = until;
                }
                self.backoff_events.fetch_add(1, Ordering::Relaxed);
            }
            Some(_) => st.backoff = Duration::ZERO,
            None => {}
        }
    }

    /// Current backoff step for `ip` (zero if healthy or unknown).
    pub fn backoff_of(&self, ip: IpAddr) -> Duration {
        let slots = self.slots.lock().unwrap();
        slots
            .get(&ip)
            .map_or(Duration::ZERO, |s| s.state.lock().unwrap().backoff)
    }

    pub fn backoff_events(&self) -> u64 {
        self.backoff_events.load(Ordering::Relaxed)
    }

    pub fn unique_ips(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    /// Slots currently held in memory.
    pub fn live_slots(&self) -> usize {
        self.slots.lock().unwrap().len()
    }

    /// Forget addresses nobody is using, so memory tracks the servers in
    /// play (a few hundred at 200 domains in flight) rather than every one
    /// ever contacted (~60K over a 100K-domain census). A healthy entry
    /// goes once its spacing has passed (forgetting it loses nothing); one
    /// still backing off is kept until `evict_backoff_after` past its last
    /// scheduled dispatch.
    pub fn prune_idle(&self) {
        let now = Instant::now();
        let grace = self.limits.delay + Duration::from_secs(5);
        let backoff_grace = self.limits.evict_backoff_after;
        self.slots.lock().unwrap().retain(|_, s| {
            if Arc::strong_count(s) > 1 || s.sem.available_permits() < self.limits.max_inflight {
                return true;
            }
            let st = s.state.lock().unwrap();
            let keep_for = if st.backoff.is_zero() { grace } else { backoff_grace };
            st.next_dispatch + keep_for > now
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn enforces_max_inflight_per_ip() {
        let lim = Arc::new(IpLimiter::new(IpLimits {
            max_inflight: 2,
            delay: Duration::ZERO,
            ..IpLimits::default()
        }));
        let now = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let (lim, now, peak) = (Arc::clone(&lim), Arc::clone(&now), Arc::clone(&peak));
            tasks.push(tokio::spawn(async move {
                let _p = lim.acquire(ip("203.0.113.7")).await;
                let n = now.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(n, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(30)).await;
                now.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(lim.unique_ips(), 1);
    }

    #[tokio::test]
    async fn spaces_dispatches_to_one_ip() {
        let lim = IpLimiter::new(IpLimits {
            max_inflight: 4,
            delay: Duration::from_millis(60),
            ..IpLimits::default()
        });
        let t0 = Instant::now();
        for _ in 0..3 {
            drop(lim.acquire(ip("203.0.113.8")).await);
        }
        // Three dispatches: at 0, 60 and 120 ms.
        assert!(t0.elapsed() >= Duration::from_millis(115), "{:?}", t0.elapsed());
    }

    #[tokio::test]
    async fn backoff_on_429_is_exponential_and_isolated() {
        let lim = IpLimiter::new(IpLimits {
            max_inflight: 4,
            delay: Duration::ZERO,
            backoff_base: Duration::from_millis(200),
            backoff_cap: Duration::from_millis(500),
            ..IpLimits::default()
        });
        let (bad, good) = (ip("198.51.100.1"), ip("198.51.100.2"));

        lim.report(bad, Some(429));
        assert_eq!(lim.backoff_of(bad), Duration::from_millis(200));

        // An unrelated address is not held up.
        let t = Instant::now();
        drop(lim.acquire(good).await);
        assert!(t.elapsed() < Duration::from_millis(100), "{:?}", t.elapsed());

        // The throttled one waits out its backoff.
        let t = Instant::now();
        drop(lim.acquire(bad).await);
        assert!(t.elapsed() >= Duration::from_millis(180), "{:?}", t.elapsed());

        lim.report(bad, Some(503));
        assert_eq!(lim.backoff_of(bad), Duration::from_millis(400));
        lim.report(bad, Some(429));
        assert_eq!(lim.backoff_of(bad), Duration::from_millis(500), "capped");
        assert_eq!(lim.backoff_events(), 3);

        lim.report(bad, Some(200));
        assert_eq!(lim.backoff_of(bad), Duration::ZERO);
        assert_eq!(lim.backoff_of(good), Duration::ZERO);
    }

    #[tokio::test]
    async fn prune_keeps_unique_count() {
        let lim = IpLimiter::new(IpLimits {
            delay: Duration::ZERO,
            ..IpLimits::default()
        });
        drop(lim.acquire(ip("192.0.2.200")).await);
        lim.report(ip("198.51.100.9"), Some(429));
        assert_eq!(lim.live_slots(), 2);
        lim.prune_idle(); // both are recent or backing off
        assert_eq!(lim.live_slots(), 2);
        assert_eq!(lim.unique_ips(), 2);
    }

    #[tokio::test]
    async fn idle_backed_off_ips_are_evicted() {
        let lim = IpLimiter::new(IpLimits {
            delay: Duration::ZERO,
            backoff_base: Duration::from_millis(20),
            evict_backoff_after: Duration::from_millis(30),
            ..IpLimits::default()
        });
        // A healthy address stays only for its short grace; a backed-off
        // one that nobody asks for again must not stay forever.
        lim.report(ip("198.51.100.20"), Some(503));
        assert_eq!(lim.live_slots(), 1);
        tokio::time::sleep(Duration::from_millis(80)).await;
        lim.prune_idle();
        assert_eq!(lim.live_slots(), 0, "idle backoff entry evicted");
        assert_eq!(lim.unique_ips(), 1, "still counted as seen");
        // Many distinct idle addresses: the live map stays at what is in use.
        for i in 0..1_000u32 {
            let a = IpAddr::from(std::net::Ipv4Addr::from(0x0A00_0000 + i));
            lim.report(a, Some(429));
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
        lim.prune_idle();
        assert_eq!(lim.live_slots(), 0);
        assert_eq!(lim.unique_ips(), 1_001);
    }

    #[test]
    fn usable_filters_and_orders() {
        let a = usable(vec![ip("2001:4860::1"), ip("10.0.0.1"), ip("8.8.8.8"), ip("8.8.8.8")], false).unwrap();
        assert_eq!(&*a, &[ip("8.8.8.8"), ip("2001:4860::1")]);
        assert_eq!(
            usable(vec![ip("127.0.0.1")], false),
            Err(DnsFailure::Forbidden("loopback"))
        );
        assert_eq!(usable(vec![], false), Err(DnsFailure::NxDomain));
        assert!(usable(vec![ip("127.0.0.1")], true).is_ok());
    }

    #[tokio::test]
    async fn breaker_trips_on_failure_flood_and_recovers() {
        let c = DnsCache::new(100, Duration::from_secs(1))
            .with_probe(&["127.0.0.1", "127.0.0.2", "127.0.0.3"], Duration::from_millis(20));
        // Normal Tranco mix: a quarter of names have no address.
        for i in 0..300 {
            c.record_health(i % 4 != 0);
        }
        assert!(!c.is_degraded());
        // The resolver starts saying NXDOMAIN to everything.
        for _ in 0..150 {
            c.record_health(false);
        }
        assert!(c.is_degraded());
        assert_eq!(c.degraded_events.load(Ordering::Relaxed), 1);
        // Waiters block until the canaries resolve, then the window resets.
        tokio::time::timeout(Duration::from_secs(2), c.wait_healthy())
            .await
            .expect("recovers once canaries answer");
        assert!(!c.is_degraded());
        assert!(c.degraded_ms.load(Ordering::Relaxed) >= 15);
        c.record_health(false);
        assert!(!c.is_degraded(), "one failure after recovery does not re-trip");
    }

    #[tokio::test]
    async fn recheck_mode_tolerates_an_nxdomain_flood() {
        let c = DnsCache::new(100, Duration::from_secs(1));
        c.set_recheck_mode(true);
        // In re-check mode callers record "not an error" for NXDOMAIN.
        for _ in 0..300 {
            c.record_health(true);
        }
        assert!(!c.is_degraded());
        // Real resolver errors still trip it.
        for _ in 0..150 {
            c.record_health(false);
        }
        assert!(c.is_degraded());
    }

    /// The whole re-check pass against a local DNS server: far more
    /// NXDOMAINs than one probe interval, no trip, no hang.
    #[tokio::test]
    async fn recheck_pass_of_real_nxdomains_never_trips() {
        let good = std::net::Ipv4Addr::new(93, 184, 216, 34);
        let dns = upstream::tests::server(move |n| {
            Some(if n.starts_with("ok") { (0, vec![good], 300) } else { (3, vec![], 300) })
        })
        .await;
        let c = DnsCache::new(5_000, Duration::from_secs(2))
            .with_upstream(Upstream::udp(&[dns], Duration::from_secs(2)).unwrap())
            .with_probe(&[], Duration::from_millis(20));
        for i in 0..30 {
            assert!(c.lookup(&format!("ok{i}.test")).await.is_ok());
        }
        c.set_recheck_mode(true);
        let pass = async {
            for i in 0..RECHECK_PROBE_EVERY * 3 {
                let a = c.lookup(&format!("gone{i}.test")).await;
                assert_eq!(a, Err(DnsFailure::NxDomain));
            }
        };
        tokio::time::timeout(Duration::from_secs(30), pass)
            .await
            .expect("the pass must not park itself");
        assert_eq!(c.degraded_events.load(Ordering::Relaxed), 0);
    }

    /// Answers live as long as their records say, within the clamp.
    #[tokio::test]
    async fn entries_expire_with_their_record_ttl() {
        let ip = std::net::Ipv4Addr::new(93, 184, 216, 34);
        let dns = upstream::tests::server(move |n| {
            Some(match n {
                "short.test" => (0, vec![ip], 5),
                "normal.test" => (0, vec![ip], 900),
                "long.test" => (0, vec![ip], 86_400),
                "gone.test" => (3, vec![], 120),
                _ => (2, vec![], 0),
            })
        })
        .await;
        let t = Duration::from_secs(2);
        let c = DnsCache::new(100, t).with_upstream(Upstream::udp(&[dns], t).unwrap());
        for (name, secs) in [
            ("short.test", 60),
            ("normal.test", 900),
            ("long.test", 3600),
            ("gone.test", 120),
            ("broken.test", 30),
        ] {
            let _ = c.lookup(name).await;
            let left = c.inner.lock().unwrap().map[name].expires - Instant::now();
            let want = Duration::from_secs(secs);
            assert!(left <= want && left > want - Duration::from_secs(2), "{name}: {left:?}");
        }
        // Within its TTL an answer comes from the cache; after it, from DNS.
        let asked = || c.lookups.load(Ordering::Relaxed);
        let before = asked();
        assert!(c.lookup("normal.test").await.is_ok());
        assert_eq!(asked(), before);
        c.inner.lock().unwrap().map.get_mut("normal.test").unwrap().expires = Instant::now();
        assert!(c.lookup("normal.test").await.is_ok());
        assert_eq!(asked(), before + 1);
        // No TTL known: the system resolver's answers.
        c.insert("os.test", Ok(vec![IpAddr::from(ip)].into()), None);
        let left = c.inner.lock().unwrap().map["os.test"].expires - Instant::now();
        assert!(left > Duration::from_secs(298) && left <= DEFAULT_TTL);
    }

    /// Every address is checked, however it was obtained.
    #[tokio::test]
    async fn private_answers_from_public_dns_are_refused() {
        use std::net::Ipv4Addr;
        let dns = upstream::tests::server(|n| {
            Some((
                0,
                match n {
                    "rebind.test" => vec![Ipv4Addr::new(127, 0, 0, 1)],
                    _ => vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(93, 184, 216, 34)],
                },
                60,
            ))
        })
        .await;
        let t = Duration::from_secs(2);
        let c = DnsCache::new(10, t).with_upstream(Upstream::udp(&[dns], t).unwrap());
        assert_eq!(c.lookup("rebind.test").await, Err(DnsFailure::Forbidden("loopback")));
        let mixed = c.lookup("mixed.test").await.unwrap();
        assert_eq!(&*mixed, [IpAddr::from([93, 184, 216, 34])]);
    }

    #[tokio::test]
    async fn degraded_resolver_holds_callers_until_canaries_answer() {
        let c = Arc::new(
            DnsCache::new(100, Duration::from_millis(200))
                .with_probe(&["nonexistent.invalid", "also.invalid", "127.0.0.1"], Duration::from_millis(20)),
        );
        for _ in 0..HEALTH_MIN {
            c.record_health(false);
        }
        assert!(c.is_degraded());
        // Only one of three canaries resolves: still degraded, so a lookup
        // stays parked instead of returning a bogus NXDOMAIN.
        let c2 = Arc::clone(&c);
        let parked = tokio::spawn(async move { c2.lookup("example.invalid").await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!parked.is_finished(), "lookup waits while the resolver is degraded");
        parked.abort();
    }

    #[tokio::test]
    async fn dns_cache_is_bounded_and_caches_negatives() {
        let c = DnsCache::new(3, Duration::from_secs(1));
        for i in 0..5 {
            c.insert(&format!("h{i}.test"), Err(DnsFailure::NxDomain), None);
        }
        assert_eq!(c.len(), 3);
        // Oldest evicted, newest kept.
        assert!(c.cached("h0.test").is_none());
        assert_eq!(c.cached("h4.test"), Some(Err(DnsFailure::NxDomain)));
        // A cached negative answer is served without a lookup.
        assert_eq!(c.lookup("H4.test.").await, Err(DnsFailure::NxDomain));
        assert_eq!(c.lookups.load(Ordering::Relaxed), 0);
        assert_eq!(c.hits.load(Ordering::Relaxed), 1);
        // Literal IPs skip the resolver but still pass the SSRF guard.
        assert_eq!(
            c.lookup("169.254.169.254").await,
            Err(DnsFailure::Forbidden("link-local (cloud metadata lives here)"))
        );
    }
}
