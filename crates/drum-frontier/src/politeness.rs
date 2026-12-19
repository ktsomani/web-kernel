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
//! [`DnsCache`] resolves each name once through the system resolver and
//! keeps positive and negative answers for a TTL in a bounded map, so a
//! dead name is never asked twice. It is also the HTTP client's resolver
//! ([`CachedResolver`]): every connection, redirect hops included, uses the
//! cached answer and passes the SSRF guard ([`forbidden_ip`]) first.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use xxhash_rust::xxh3::xxh3_64;

use crate::net_guard::forbidden_ip;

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

/// Bounded positive + negative DNS cache over the system resolver.
pub struct DnsCache {
    inner: Mutex<DnsInner>,
    cap: usize,
    positive_ttl: Duration,
    negative_ttl: Duration,
    /// Per attempt, counted from when a resolver slot is free.
    timeout: Duration,
    /// Concurrent system lookups. getaddrinfo runs on blocking threads and
    /// the OS stub resolver (Windows especially) drops answers when 200 of
    /// them land at once; a few dozen in flight is plenty.
    slots: Semaphore,
    allow_private: bool,
    pub lookups: AtomicU64,
    pub hits: AtomicU64,
    /// Second attempts after a timeout or resolver error.
    pub retries: AtomicU64,
}

/// System lookups in flight at once.
pub const MAX_CONCURRENT_LOOKUPS: usize = 64;
/// How long a timeout or resolver error is remembered.
pub const TRANSIENT_TTL: Duration = Duration::from_secs(30);

impl DnsCache {
    /// `cap` entries at most; the system resolver gives no TTLs, so fixed
    /// ones are used. A census visits each name once, so five minutes
    /// covers its robots/llms/homepage/redirect lookups. Only NXDOMAIN and
    /// forbidden answers are cached for the long negative TTL; a timeout or
    /// resolver error is cached for [`TRANSIENT_TTL`] and retried once first.
    pub fn new(cap: usize, timeout: Duration) -> DnsCache {
        DnsCache::with_ttls(cap, timeout, Duration::from_secs(300), Duration::from_secs(600))
    }

    pub fn with_ttls(
        cap: usize,
        timeout: Duration,
        positive_ttl: Duration,
        negative_ttl: Duration,
    ) -> DnsCache {
        DnsCache {
            inner: Mutex::new(DnsInner {
                map: HashMap::new(),
                order: VecDeque::new(),
                seq: 0,
            }),
            cap: cap.max(1),
            positive_ttl,
            negative_ttl,
            timeout,
            slots: Semaphore::new(MAX_CONCURRENT_LOOKUPS),
            allow_private: false,
            lookups: AtomicU64::new(0),
            hits: AtomicU64::new(0),
            retries: AtomicU64::new(0),
        }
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

    fn cached(&self, host: &str) -> Option<Answer> {
        let inner = self.inner.lock().unwrap();
        let e = inner.map.get(host)?;
        (e.expires > Instant::now()).then(|| e.answer.clone())
    }

    /// Store an answer (also used by tests to seed the cache).
    pub fn insert(&self, host: &str, answer: Answer) {
        let ttl = match &answer {
            Ok(_) => self.positive_ttl,
            Err(DnsFailure::Timeout | DnsFailure::Error(_)) => TRANSIENT_TTL,
            Err(_) => self.negative_ttl,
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

    async fn resolve_once(&self, host: &str) -> Answer {
        let _slot = self.slots.acquire().await.expect("never closed");
        match tokio::time::timeout(self.timeout, tokio::net::lookup_host((host, 0))).await {
            Err(_) => Err(DnsFailure::Timeout),
            Ok(Err(e)) => Err(classify_dns_error(&e)),
            Ok(Ok(addrs)) => usable(addrs.map(|a| a.ip()).collect(), self.allow_private),
        }
    }

    /// Resolve `host`: usable addresses, IPv4 first, or why there are none.
    pub async fn lookup(&self, host: &str) -> Answer {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(a) = self.cached(&host) {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return a;
        }
        self.lookups.fetch_add(1, Ordering::Relaxed);
        let answer = match host.parse::<IpAddr>() {
            Ok(ip) => usable(vec![ip], self.allow_private),
            Err(_) => {
                let mut answer = self.resolve_once(&host).await;
                if matches!(answer, Err(DnsFailure::Timeout | DnsFailure::Error(_))) {
                    self.retries.fetch_add(1, Ordering::Relaxed);
                    answer = self.resolve_once(&host).await;
                }
                answer
            }
        };
        self.insert(&host, answer.clone());
        answer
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
    async fn dns_cache_is_bounded_and_caches_negatives() {
        let c = DnsCache::new(3, Duration::from_secs(1));
        for i in 0..5 {
            c.insert(&format!("h{i}.test"), Err(DnsFailure::NxDomain));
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
