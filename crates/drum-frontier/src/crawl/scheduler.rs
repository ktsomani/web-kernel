//! Per-domain scheduling with STAR/BEAST-style budgets (after IRLbot).
//!
//! - **Budgets are per registrable domain** (`a.example.com` and
//!   `b.example.com` share one). A domain starts with `base` pages; each
//!   *distinct other domain* linking to it adds `per_referrer` more (STAR:
//!   reputation from in-degree), never beyond the hard cap `max_pages`.
//!   Spam farms and infinite calendars can mint URLs without limit, but not
//!   referring domains.
//! - **Over-budget URLs are deferred, not dropped** (BEAST): they wait in a
//!   bounded per-domain queue and are admitted if the budget later grows.
//!   Past the hard cap, or when the deferred queue is full, they are dropped.
//! - **Politeness is per host**: each host has its own FIFO, at most one
//!   request in flight, and a "not before" time set after each response.
//!   Ready hosts sit in a min-heap by that time, so a slow host only ever
//!   holds its own slot and never blocks the others.
//!
//! The scheduler is synchronous and takes `now` as an argument, so it is
//! deterministic and testable; the async crawler drives it.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// One URL to fetch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Task {
    pub url: String,
    pub key: u64,
    /// Politeness unit: the URL's host.
    pub host: String,
    /// Budget unit: registrable domain, or the host when there is none.
    pub domain: String,
    /// Links followed from a seed to reach this URL.
    pub depth: u32,
}

/// Per-domain page budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    /// Pages any domain gets with no inbound links (seeds included).
    pub base: u32,
    /// Extra pages per distinct referring domain.
    pub per_referrer: u32,
    /// Hard cap per domain, whatever its reputation.
    pub max_pages: u32,
    /// Over-budget URLs kept per domain in case its budget grows.
    pub max_deferred: usize,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        BudgetConfig {
            base: 50,
            per_referrer: 25,
            max_pages: 500,
            max_deferred: 1_000,
        }
    }
}

impl BudgetConfig {
    /// A flat budget: every domain gets exactly `max_pages`.
    pub fn flat(max_pages: u32) -> Self {
        BudgetConfig {
            base: max_pages,
            per_referrer: 0,
            max_pages,
            max_deferred: 0,
        }
    }

    fn budget(&self, referrers: usize) -> u32 {
        let earned = self
            .per_referrer
            .saturating_mul(referrers.min(u32::MAX as usize) as u32);
        self.base.saturating_add(earned).min(self.max_pages)
    }

    /// Referrers beyond this add nothing, so we stop counting them.
    fn useful_referrers(&self) -> usize {
        if self.per_referrer == 0 {
            0
        } else {
            (self.max_pages.saturating_sub(self.base)).div_ceil(self.per_referrer) as usize
        }
    }
}

/// What happened to a pushed URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    /// Within budget: queued on its host.
    Queued,
    /// Over the current budget: held until the domain earns more.
    Deferred,
    /// Hard cap reached, deferred queue full, or domain blocked: dropped.
    Dropped,
}

/// What the crawler should do next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Poll {
    /// Fetch this now. Its host is marked in flight until [`Scheduler::complete`].
    Ready(Task),
    /// Nothing is ready before this time.
    Wait(Instant),
    /// No queued work at all (there may still be requests in flight).
    Idle,
}

#[derive(Debug, Default)]
struct Domain {
    admitted: u32,
    referrers: HashSet<String>,
    deferred: VecDeque<Task>,
    blocked: bool,
    hosts: HashSet<String>,
}

#[derive(Debug)]
struct Host {
    queue: VecDeque<Task>,
    in_flight: bool,
    not_before: Instant,
    in_heap: bool,
    domain: String,
}

/// Counters since creation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SchedulerStats {
    pub queued: u64,
    pub deferred: u64,
    pub promoted: u64,
    pub dropped_over_cap: u64,
    pub dropped_blocked: u64,
}

pub struct Scheduler {
    budget: BudgetConfig,
    domains: HashMap<String, Domain>,
    hosts: HashMap<String, Host>,
    ready: BinaryHeap<Reverse<(Instant, u64, String)>>,
    seq: u64,
    queued_now: usize,
    in_flight: usize,
    stats: SchedulerStats,
}

impl Scheduler {
    pub fn new(budget: BudgetConfig) -> Scheduler {
        Scheduler {
            budget,
            domains: HashMap::new(),
            hosts: HashMap::new(),
            ready: BinaryHeap::new(),
            seq: 0,
            queued_now: 0,
            in_flight: 0,
            stats: SchedulerStats::default(),
        }
    }

    pub fn stats(&self) -> SchedulerStats {
        self.stats
    }

    /// URLs waiting in host queues (not deferred, not in flight).
    pub fn queued(&self) -> usize {
        self.queued_now
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// Current page budget of `domain`.
    pub fn budget_of(&self, domain: &str) -> u32 {
        let refs = self.domains.get(domain).map_or(0, |d| d.referrers.len());
        self.budget.budget(refs)
    }

    /// Pages admitted (queued, in flight or done) for `domain`.
    pub fn admitted(&self, domain: &str) -> u32 {
        self.domains.get(domain).map_or(0, |d| d.admitted)
    }

    /// Record that a page on `from_domain` links to `to_domain`. Distinct
    /// referring domains raise `to_domain`'s budget and may admit deferred
    /// URLs.
    pub fn note_link(&mut self, from_domain: &str, to_domain: &str, now: Instant) {
        if from_domain == to_domain {
            return;
        }
        let useful = self.budget.useful_referrers();
        let d = self.domains.entry(to_domain.to_owned()).or_default();
        if d.referrers.len() < useful && d.referrers.insert(from_domain.to_owned()) {
            self.promote(to_domain, now);
        }
    }

    /// Offer a URL. Callers deduplicate first (DRUM): the scheduler assumes
    /// every task is new.
    pub fn push(&mut self, task: Task, now: Instant) -> Admit {
        let budget = self.budget;
        let d = self.domains.entry(task.domain.clone()).or_default();
        if d.blocked {
            self.stats.dropped_blocked += 1;
            return Admit::Dropped;
        }
        if d.admitted >= budget.max_pages {
            self.stats.dropped_over_cap += 1;
            return Admit::Dropped;
        }
        if d.admitted >= budget.budget(d.referrers.len()) {
            if d.deferred.len() < budget.max_deferred {
                d.deferred.push_back(task);
                self.stats.deferred += 1;
                return Admit::Deferred;
            }
            self.stats.dropped_over_cap += 1;
            return Admit::Dropped;
        }
        d.admitted += 1;
        self.enqueue(task, now);
        self.stats.queued += 1;
        Admit::Queued
    }

    fn promote(&mut self, domain: &str, now: Instant) {
        let budget = self.budget;
        loop {
            let Some(d) = self.domains.get_mut(domain) else {
                return;
            };
            if d.blocked || d.admitted >= budget.budget(d.referrers.len()) {
                return;
            }
            let Some(task) = d.deferred.pop_front() else {
                return;
            };
            d.admitted += 1;
            self.stats.promoted += 1;
            self.enqueue(task, now);
        }
    }

    fn enqueue(&mut self, task: Task, now: Instant) {
        let host = task.host.clone();
        self.domains
            .entry(task.domain.clone())
            .or_default()
            .hosts
            .insert(host.clone());
        let h = self.hosts.entry(host.clone()).or_insert_with(|| Host {
            queue: VecDeque::new(),
            in_flight: false,
            not_before: now,
            in_heap: false,
            domain: task.domain.clone(),
        });
        h.queue.push_back(task);
        self.queued_now += 1;
        if !h.in_flight && !h.in_heap {
            h.in_heap = true;
            let at = h.not_before;
            self.seq += 1;
            self.ready.push(Reverse((at, self.seq, host)));
        }
    }

    /// The next fetch whose host is idle and past its politeness delay.
    pub fn poll(&mut self, now: Instant) -> Poll {
        while let Some(Reverse((at, _, host))) = self.ready.peek() {
            if *at > now {
                return Poll::Wait(*at);
            }
            let host = host.clone();
            self.ready.pop();
            let Some(h) = self.hosts.get_mut(&host) else {
                continue;
            };
            h.in_heap = false;
            if h.in_flight {
                continue;
            }
            let Some(task) = h.queue.pop_front() else {
                continue;
            };
            h.in_flight = true;
            self.queued_now -= 1;
            self.in_flight += 1;
            return Poll::Ready(task);
        }
        Poll::Idle
    }

    /// A fetch on `host` finished; it may be contacted again after `delay`.
    pub fn complete(&mut self, host: &str, now: Instant, delay: Duration) {
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if h.in_flight {
            h.in_flight = false;
            self.in_flight -= 1;
        }
        h.not_before = now + delay;
        if !h.queue.is_empty() && !h.in_heap {
            h.in_heap = true;
            self.seq += 1;
            self.ready
                .push(Reverse((h.not_before, self.seq, host.to_owned())));
        }
    }

    /// Drop everything queued for `host` (e.g. its Crawl-delay is beyond
    /// what we will wait). Returns how many URLs were dropped.
    pub fn drop_host(&mut self, host: &str) -> usize {
        let Some(h) = self.hosts.get_mut(host) else {
            return 0;
        };
        let n = h.queue.len();
        h.queue.clear();
        self.queued_now -= n;
        n
    }

    /// Stop crawling `domain` (e.g. it keeps serving bot walls): drop its
    /// queued and deferred URLs and refuse new ones.
    pub fn block_domain(&mut self, domain: &str) -> usize {
        let d = self.domains.entry(domain.to_owned()).or_default();
        d.blocked = true;
        let mut n = d.deferred.len();
        d.deferred.clear();
        let hosts: Vec<String> = d.hosts.iter().cloned().collect();
        for host in hosts {
            n += self.drop_host(&host);
        }
        self.stats.dropped_blocked += n as u64;
        n
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        self.domains.get(domain).is_some_and(|d| d.blocked)
    }

    /// The domain a host belongs to, if it has been seen.
    pub fn domain_of(&self, host: &str) -> Option<&str> {
        self.hosts.get(host).map(|h| h.domain.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task(host: &str, domain: &str, n: u32) -> Task {
        Task {
            url: format!("https://{host}/{n}"),
            key: u64::from(n) ^ xxhash_rust::xxh3::xxh3_64(host.as_bytes()),
            host: host.into(),
            domain: domain.into(),
            depth: 0,
        }
    }

    fn ready(p: Poll) -> Task {
        match p {
            Poll::Ready(t) => t,
            other => panic!("expected Ready, got {other:?}"),
        }
    }

    #[test]
    fn one_request_in_flight_per_host() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        for n in 0..3 {
            s.push(task("a.com", "a.com", n), t0);
        }
        assert_eq!(ready(s.poll(t0)).url, "https://a.com/0");
        // Same host is busy: nothing else ready even though it has work.
        assert_eq!(s.poll(t0), Poll::Idle);
        assert_eq!(s.in_flight(), 1);
        s.complete("a.com", t0, Duration::ZERO);
        assert_eq!(ready(s.poll(t0)).url, "https://a.com/1");
    }

    #[test]
    fn slow_host_does_not_block_others() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        s.push(task("slow.com", "slow.com", 0), t0);
        s.push(task("slow.com", "slow.com", 1), t0);
        s.push(task("fast.org", "fast.org", 0), t0);
        s.push(task("fast.org", "fast.org", 1), t0);
        let first = ready(s.poll(t0));
        let second = ready(s.poll(t0));
        assert_ne!(first.host, second.host, "both hosts run in parallel");
        // fast.org finishes repeatedly while slow.com is still in flight.
        let fast = if first.host == "fast.org" {
            first
        } else {
            second
        };
        s.complete(&fast.host, t0, Duration::ZERO);
        assert_eq!(ready(s.poll(t0)).url, "https://fast.org/1");
    }

    #[test]
    fn politeness_delay_is_per_host() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        s.push(task("a.com", "a.com", 0), t0);
        s.push(task("a.com", "a.com", 1), t0);
        s.push(task("b.com", "b.com", 0), t0);
        ready(s.poll(t0));
        ready(s.poll(t0));
        s.complete("a.com", t0, Duration::from_secs(2));
        // b.com has nothing left; a.com must wait 2 s.
        assert_eq!(s.poll(t0), Poll::Wait(t0 + Duration::from_secs(2)));
        assert_eq!(
            s.poll(t0 + Duration::from_millis(1999)),
            Poll::Wait(t0 + Duration::from_secs(2))
        );
        assert_eq!(
            ready(s.poll(t0 + Duration::from_secs(2))).url,
            "https://a.com/1"
        );
    }

    #[test]
    fn subdomains_share_a_budget_but_not_a_politeness_slot() {
        let mut s = Scheduler::new(BudgetConfig::flat(3));
        let t0 = Instant::now();
        assert_eq!(s.push(task("a.ex.com", "ex.com", 0), t0), Admit::Queued);
        assert_eq!(s.push(task("b.ex.com", "ex.com", 0), t0), Admit::Queued);
        assert_eq!(s.push(task("c.ex.com", "ex.com", 0), t0), Admit::Queued);
        assert_eq!(s.push(task("d.ex.com", "ex.com", 0), t0), Admit::Dropped);
        // Three hosts, three parallel slots.
        let hosts: HashSet<String> = (0..3).map(|_| ready(s.poll(t0)).host).collect();
        assert_eq!(hosts.len(), 3);
    }

    #[test]
    fn hard_cap_stops_an_infinite_calendar() {
        let mut s = Scheduler::new(BudgetConfig {
            base: 10,
            per_referrer: 10,
            max_pages: 25,
            max_deferred: 5,
        });
        let t0 = Instant::now();
        let mut admitted = 0;
        for n in 0..100_000 {
            if s.push(task("cal.com", "cal.com", n), t0) == Admit::Queued {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 10);
        assert_eq!(s.stats().deferred, 5);
        // Even unbounded reputation cannot exceed the hard cap.
        for r in 0..1000 {
            s.note_link(&format!("ref{r}.org"), "cal.com", t0);
        }
        assert_eq!(
            s.admitted("cal.com"),
            15,
            "only the 5 deferred could be promoted"
        );
        assert_eq!(s.budget_of("cal.com"), 25);
        for n in 200_000..200_100 {
            s.push(task("cal.com", "cal.com", n), t0);
        }
        assert_eq!(s.admitted("cal.com"), 25);
    }

    #[test]
    fn star_referrers_raise_the_budget_and_promote_deferred() {
        let mut s = Scheduler::new(BudgetConfig {
            base: 2,
            per_referrer: 3,
            max_pages: 100,
            max_deferred: 100,
        });
        let t0 = Instant::now();
        for n in 0..10 {
            s.push(task("site.com", "site.com", n), t0);
        }
        assert_eq!(s.admitted("site.com"), 2);
        // Self-links and repeat referrers earn nothing.
        s.note_link("site.com", "site.com", t0);
        s.note_link("blog.net", "site.com", t0);
        s.note_link("blog.net", "site.com", t0);
        assert_eq!(s.budget_of("site.com"), 5);
        assert_eq!(s.admitted("site.com"), 5);
        assert_eq!(s.stats().promoted, 3);
        // Promoted URLs keep their original order.
        let urls: Vec<String> = (0..5)
            .map(|_| {
                let t = ready(s.poll(t0));
                s.complete(&t.host, t0, Duration::ZERO);
                t.url
            })
            .collect();
        assert_eq!(
            urls,
            (0..5)
                .map(|n| format!("https://site.com/{n}"))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn blocking_a_domain_drops_its_work() {
        let mut s = Scheduler::new(BudgetConfig {
            base: 2,
            per_referrer: 0,
            max_pages: 2,
            max_deferred: 0,
        });
        let t0 = Instant::now();
        s.push(task("w.wall.com", "wall.com", 0), t0);
        s.push(task("x.wall.com", "wall.com", 0), t0);
        s.push(task("ok.org", "ok.org", 0), t0);
        assert_eq!(s.block_domain("wall.com"), 2);
        assert!(s.is_blocked("wall.com"));
        assert_eq!(
            s.push(task("y.wall.com", "wall.com", 0), t0),
            Admit::Dropped
        );
        assert_eq!(ready(s.poll(t0)).host, "ok.org");
        assert_eq!(s.poll(t0), Poll::Idle);
        assert_eq!(s.queued(), 0);
    }

    #[test]
    fn drop_host_keeps_counts_consistent() {
        let mut s = Scheduler::new(BudgetConfig::flat(10));
        let t0 = Instant::now();
        for n in 0..4 {
            s.push(task("a.com", "a.com", n), t0);
        }
        let t = ready(s.poll(t0));
        assert_eq!(s.drop_host("a.com"), 3);
        assert_eq!(s.queued(), 0);
        s.complete(&t.host, t0, Duration::ZERO);
        assert_eq!(s.poll(t0), Poll::Idle);
        assert_eq!(s.in_flight(), 0);
    }
}
