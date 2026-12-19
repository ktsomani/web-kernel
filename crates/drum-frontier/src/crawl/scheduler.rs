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
//! - **Politeness is per host**: each host has its own queue, at most one
//!   request in flight, and a "not before" time set after each response.
//!   Hosts wait in a min-heap by that time, so a slow host only ever holds
//!   its own slot and never blocks the others.
//! - **Prioritization** ([`Priority::Score`], the default): within a host,
//!   URLs come out by [`url_priority`] (shallow, clean URLs first; likely
//!   traps such as pagination, sort/session parameters and date archives
//!   last). Across hosts, the hosts whose wait is over compete on their best
//!   URL's score plus a coverage bonus that shrinks with each page already
//!   fetched from the host, so under a page cap a site's first page beats
//!   another site's tenth. [`Priority::Fifo`] keeps arrival order.
//!
//! The scheduler is synchronous and takes `now` as an argument, so it is
//! deterministic and testable; the async crawler drives it.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// How the scheduler orders work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Priority {
    /// Score URLs and favour hosts with fewer pages fetched.
    #[default]
    Score,
    /// Arrival order within a host; hosts in order of readiness.
    Fifo,
}

/// Bonus for a host nothing has been fetched from yet.
const NEW_HOST_BONUS: i64 = 300;
/// Coverage bonus lost per page already fetched from a host (capped at 10).
const PER_FETCHED_PENALTY: i64 = 50;

/// Query keys and path pieces that usually mean pagination, faceting,
/// session state or other near-duplicate URL spaces.
const TRAP_QUERY_KEYS: &[&str] = &[
    "page",
    "p",
    "pg",
    "offset",
    "start",
    "sort",
    "order",
    "orderby",
    "dir",
    "filter",
    "sid",
    "sessionid",
    "session",
    "phpsessid",
    "jsessionid",
    "replytocom",
    "share",
    "print",
    "c",
    "o",
    "view",
    "lang",
    "ref",
    "from",
];

/// Fetch order score for `url` found `depth` links from a seed; higher goes
/// first. Heuristics, in score points:
///
/// - start at 1000, minus 100 per link hop;
/// - +50 for a site root (`/`);
/// - -30 per query parameter (up to 3);
/// - -20 for paths deeper than 4 segments, -40 deeper than 8;
/// - -200 if it looks like a crawl trap: a trap query key (`page=`,
///   `sort=`, `sessionid=`, ...), a `/page/N` path, or a date archive path
///   (`/2026/12/`, `/2026/12/18/`).
pub fn url_priority(url: &str, depth: u32) -> i64 {
    let mut score = 1000 - 100 * i64::from(depth.min(9));
    let Ok(u) = url::Url::parse(url) else {
        return score;
    };
    let segs: Vec<&str> = u
        .path_segments()
        .map_or(Vec::new(), |s| s.filter(|x| !x.is_empty()).collect());
    if segs.is_empty() {
        score += 50;
    }
    match segs.len() {
        n if n > 8 => score -= 40,
        n if n > 4 => score -= 20,
        _ => {}
    }
    let keys: Vec<String> = u
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    score -= 30 * keys.len().min(3) as i64;
    if is_trap(&segs, &keys) {
        score -= 200;
    }
    score
}

/// Whether `url` looks like a crawl trap: a trap query key (`page=`,
/// `sort=`, `sessionid=`, ...), a `/page/N` path, or a date archive path.
pub fn looks_like_trap(url: &str) -> bool {
    trap_reason(url).is_some()
}

/// Why `url` looks like a crawl trap, if it does (same rules as
/// [`looks_like_trap`] and the scheduler's priority penalty).
pub fn trap_reason(url: &str) -> Option<String> {
    let u = url::Url::parse(url).ok()?;
    let segs: Vec<&str> = u
        .path_segments()
        .map_or(Vec::new(), |s| s.filter(|x| !x.is_empty()).collect());
    let keys: Vec<String> = u
        .query_pairs()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    trap_why(&segs, &keys)
}

fn is_trap(segs: &[&str], keys: &[String]) -> bool {
    trap_why(segs, keys).is_some()
}

fn trap_why(segs: &[&str], keys: &[String]) -> Option<String> {
    if let Some(k) = keys.iter().find(|k| TRAP_QUERY_KEYS.contains(&k.as_str())) {
        return Some(format!("trap query parameter `{k}=`"));
    }
    if segs
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case("page") && w[1].bytes().all(|b| b.is_ascii_digit()))
    {
        return Some("pagination path `/page/N`".to_owned());
    }
    let is_year = |s: &str| {
        s.len() == 4 && s.bytes().all(|b| b.is_ascii_digit()) && s.starts_with(['1', '2'])
    };
    let is_2digits =
        |s: &str| s.len() <= 2 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if segs.windows(2).any(|w| is_year(w[0]) && is_2digits(w[1])) {
        return Some("date archive path `/YYYY/MM`".to_owned());
    }
    None
}

/// A queued URL: higher score first, then arrival order.
#[derive(Debug)]
struct Queued {
    score: i64,
    seq: u64,
    task: Task,
}

impl PartialEq for Queued {
    fn eq(&self, other: &Self) -> bool {
        self.score == other.score && self.seq == other.seq
    }
}
impl Eq for Queued {}
impl PartialOrd for Queued {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Queued {
    fn cmp(&self, other: &Self) -> Ordering {
        self.score
            .cmp(&other.score)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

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
    queue: BinaryHeap<Queued>,
    in_flight: bool,
    not_before: Instant,
    /// In `waiting` or `ready` (exactly one entry across both).
    scheduled: bool,
    /// Requests started on this host.
    fetched: u32,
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
    /// Queued URLs displaced by a better URL of the same capped domain.
    pub displaced: u64,
}

pub struct Scheduler {
    budget: BudgetConfig,
    priority: Priority,
    domains: HashMap<String, Domain>,
    hosts: HashMap<String, Host>,
    /// Hosts with work, waiting for their politeness time.
    waiting: BinaryHeap<Reverse<(Instant, u64, String)>>,
    /// Hosts whose time has come, best score first (ties: earliest).
    ready: BinaryHeap<(i64, Reverse<u64>, String)>,
    seq: u64,
    queued_now: usize,
    in_flight: usize,
    stats: SchedulerStats,
}

impl Scheduler {
    pub fn new(budget: BudgetConfig) -> Scheduler {
        Scheduler {
            budget,
            priority: Priority::default(),
            domains: HashMap::new(),
            hosts: HashMap::new(),
            waiting: BinaryHeap::new(),
            ready: BinaryHeap::new(),
            seq: 0,
            queued_now: 0,
            in_flight: 0,
            stats: SchedulerStats::default(),
        }
    }

    pub fn with_priority(mut self, priority: Priority) -> Scheduler {
        self.priority = priority;
        self
    }

    /// A host's claim on the next free slot: its best URL's score plus the
    /// coverage bonus. Zero for FIFO, so readiness order alone decides.
    fn host_score(&self, h: &Host) -> i64 {
        if self.priority == Priority::Fifo {
            return 0;
        }
        let best = h.queue.peek().map_or(i64::MIN / 2, |q| q.score);
        let coverage = if h.fetched == 0 {
            NEW_HOST_BONUS
        } else {
            -PER_FETCHED_PENALTY * i64::from(h.fetched.min(10))
        };
        best + coverage
    }

    fn schedule(&mut self, host: &str) {
        let Some(h) = self.hosts.get_mut(host) else {
            return;
        };
        if h.in_flight || h.scheduled || h.queue.is_empty() {
            return;
        }
        h.scheduled = true;
        self.seq += 1;
        self.waiting
            .push(Reverse((h.not_before, self.seq, host.to_owned())));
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
        if d.admitted >= budget.budget(d.referrers.len()) {
            // Budget (or hard cap) full: under prioritization a better URL
            // displaces the domain's worst URL that has not been fetched
            // yet, so a capped domain gets its best pages rather than its
            // first ones. The admitted count does not change.
            if self.priority == Priority::Score && self.displace_worst(&task, now) {
                self.stats.queued += 1;
                return Admit::Queued;
            }
            let d = self.domains.entry(task.domain.clone()).or_default();
            if d.admitted >= budget.max_pages {
                self.stats.dropped_over_cap += 1;
                return Admit::Dropped;
            }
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

    /// If `task` scores higher than the lowest-scoring queued (unfetched)
    /// URL of its domain, swap them: the displaced URL goes to the deferred
    /// queue (or is dropped if that is full) and `task` takes its slot. The
    /// domain's admitted count does not change.
    fn displace_worst(&mut self, task: &Task, now: Instant) -> bool {
        let score = url_priority(&task.url, task.depth);
        let Some(d) = self.domains.get(&task.domain) else {
            return false;
        };
        let mut worst: Option<(String, i64, u64)> = None;
        for host in &d.hosts {
            if let Some(h) = self.hosts.get(host) {
                for q in h.queue.iter() {
                    let worse = worst
                        .as_ref()
                        .is_none_or(|(_, s, seq)| (q.score, Reverse(q.seq)) < (*s, Reverse(*seq)));
                    if worse {
                        worst = Some((host.clone(), q.score, q.seq));
                    }
                }
            }
        }
        let Some((host, worst_score, worst_seq)) = worst else {
            return false;
        };
        if score <= worst_score {
            return false;
        }
        let h = self.hosts.get_mut(&host).expect("host listed for domain");
        let mut items = std::mem::take(&mut h.queue).into_vec();
        let i = items
            .iter()
            .position(|q| q.seq == worst_seq)
            .expect("worst item is queued");
        let evicted = items.swap_remove(i).task;
        h.queue = BinaryHeap::from(items);
        self.queued_now -= 1;
        self.stats.displaced += 1;

        let max_deferred = self.budget.max_deferred;
        let d = self.domains.get_mut(&task.domain).expect("domain exists");
        if d.deferred.len() < max_deferred {
            d.deferred.push_back(evicted);
            self.stats.deferred += 1;
        } else {
            self.stats.dropped_over_cap += 1;
        }
        self.enqueue(task.clone(), now);
        true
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
        let score = match self.priority {
            Priority::Score => url_priority(&task.url, task.depth),
            Priority::Fifo => 0,
        };
        self.seq += 1;
        let seq = self.seq;
        let h = self.hosts.entry(host.clone()).or_insert_with(|| Host {
            queue: BinaryHeap::new(),
            in_flight: false,
            not_before: now,
            scheduled: false,
            fetched: 0,
            domain: task.domain.clone(),
        });
        h.queue.push(Queued { score, seq, task });
        self.queued_now += 1;
        self.schedule(&host);
    }

    /// The best fetch whose host is idle and past its politeness delay.
    pub fn poll(&mut self, now: Instant) -> Poll {
        // Hosts whose wait is over join the ready set with their current score.
        while let Some(Reverse((at, seq, _))) = self.waiting.peek() {
            if *at > now {
                break;
            }
            let seq = *seq;
            let Some(Reverse((_, _, host))) = self.waiting.pop() else {
                break;
            };
            let Some(h) = self.hosts.get(&host) else {
                continue;
            };
            let score = self.host_score(h);
            self.ready.push((score, Reverse(seq), host));
        }
        while let Some((_, _, host)) = self.ready.pop() {
            let Some(h) = self.hosts.get_mut(&host) else {
                continue;
            };
            h.scheduled = false;
            if h.in_flight {
                continue;
            }
            let Some(q) = h.queue.pop() else {
                continue;
            };
            h.in_flight = true;
            h.fetched += 1;
            self.queued_now -= 1;
            self.in_flight += 1;
            return Poll::Ready(q.task);
        }
        match self.waiting.peek() {
            Some(Reverse((at, _, _))) => Poll::Wait(*at),
            None => Poll::Idle,
        }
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
        self.schedule(host);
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

    fn at(host: &str, path: &str, depth: u32) -> Task {
        Task {
            url: format!("https://{host}{path}"),
            key: xxhash_rust::xxh3::xxh3_64(format!("{host}{path}").as_bytes()),
            host: host.into(),
            domain: host.into(),
            depth,
        }
    }

    #[test]
    fn url_priority_heuristics() {
        let p = url_priority;
        assert!(
            p("https://a.com/", 0) > p("https://a.com/about", 0),
            "site root first"
        );
        assert!(
            p("https://a.com/about", 0) > p("https://a.com/about", 1),
            "shallower first"
        );
        assert!(
            p("https://a.com/x", 1) > p("https://a.com/x?id=3", 1),
            "query strings cost"
        );
        assert!(
            p("https://a.com/a/b/c/d/e/f", 1) < p("https://a.com/a/b", 1),
            "very deep paths cost"
        );
        for trap in [
            "https://a.com/list?page=7",
            "https://a.com/shop?sort=price&dir=asc",
            "https://a.com/x?sessionid=abc",
            "https://a.com/blog/page/12",
            "https://a.com/2026/12/18/post",
            "https://a.com/post?replytocom=99",
        ] {
            assert!(
                p(trap, 1) <= p("https://a.com/x", 1) - 200,
                "{trap} should rank as a trap"
            );
        }
        assert!(
            p("https://a.com/2026-plan", 1) > p("https://a.com/2026/12/", 1),
            "a year in a slug is not a date archive"
        );
        assert_eq!(p("not a url", 2), 800);
    }

    #[test]
    fn within_a_host_best_urls_come_first() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        for (path, depth) in [
            ("/list?page=2", 1),
            ("/deep/a/b/c/d/e", 2),
            ("/about", 1),
            ("/", 0),
        ] {
            s.push(at("a.com", path, depth), t0);
        }
        let mut order = Vec::new();
        while let Poll::Ready(t) = s.poll(t0) {
            order.push(t.url.trim_start_matches("https://a.com").to_owned());
            s.complete("a.com", t0, Duration::ZERO);
        }
        assert_eq!(order, ["/", "/about", "/deep/a/b/c/d/e", "/list?page=2"]);
    }

    #[test]
    fn fifo_keeps_arrival_order() {
        let mut s = Scheduler::new(BudgetConfig::flat(100)).with_priority(Priority::Fifo);
        let t0 = Instant::now();
        for (path, depth) in [("/list?page=2", 1), ("/about", 1), ("/", 0)] {
            s.push(at("a.com", path, depth), t0);
        }
        let mut order = Vec::new();
        while let Poll::Ready(t) = s.poll(t0) {
            order.push(t.url.trim_start_matches("https://a.com").to_owned());
            s.complete("a.com", t0, Duration::ZERO);
        }
        assert_eq!(order, ["/list?page=2", "/about", "/"]);
    }

    #[test]
    fn coverage_bonus_favours_hosts_with_fewer_pages() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        // big.com already has three pages fetched.
        for i in 0..4 {
            s.push(at("big.com", &format!("/p{i}"), 1), t0);
        }
        for _ in 0..3 {
            let t = ready(s.poll(t0));
            s.complete(&t.host, t0, Duration::ZERO);
        }
        // Now a new site arrives with a deeper (worse-scored) page.
        s.push(at("new.org", "/some/where", 2), t0);
        assert_eq!(
            ready(s.poll(t0)).host,
            "new.org",
            "a site's first page beats another's fourth"
        );
        assert_eq!(ready(s.poll(t0)).host, "big.com");
    }

    #[test]
    fn fifo_across_hosts_follows_readiness() {
        let mut s = Scheduler::new(BudgetConfig::flat(100)).with_priority(Priority::Fifo);
        let t0 = Instant::now();
        for i in 0..2 {
            s.push(at("big.com", &format!("/p{i}"), 1), t0);
        }
        let t = ready(s.poll(t0));
        s.complete(&t.host, t0, Duration::ZERO);
        s.push(at("new.org", "/", 0), t0);
        assert_eq!(
            ready(s.poll(t0)).host,
            "big.com",
            "FIFO: big.com was scheduled first"
        );
    }

    #[test]
    fn prioritisation_never_breaks_politeness() {
        let mut s = Scheduler::new(BudgetConfig::flat(100));
        let t0 = Instant::now();
        s.push(at("a.com", "/", 0), t0);
        s.push(at("a.com", "/about", 1), t0);
        s.push(at("b.com", "/x?page=9", 3), t0);
        let first = ready(s.poll(t0));
        assert_eq!(first.url, "https://a.com/");
        // a.com is in flight: the much worse b.com URL still goes next.
        assert_eq!(ready(s.poll(t0)).host, "b.com");
        assert_eq!(s.poll(t0), Poll::Idle);
        s.complete("a.com", t0, Duration::from_secs(1));
        assert_eq!(
            s.poll(t0),
            Poll::Wait(t0 + Duration::from_secs(1)),
            "delay still applies"
        );
        assert_eq!(
            ready(s.poll(t0 + Duration::from_secs(1))).url,
            "https://a.com/about"
        );
    }

    #[test]
    fn a_capped_domain_keeps_its_best_urls_not_its_first() {
        let mut s = Scheduler::new(BudgetConfig::flat(2));
        let t0 = Instant::now();
        assert_eq!(s.push(at("a.com", "/list?page=2", 1), t0), Admit::Queued);
        assert_eq!(s.push(at("a.com", "/cal/2026/12/", 1), t0), Admit::Queued);
        // Full. A clean page displaces the worst queued URL.
        assert_eq!(s.push(at("a.com", "/about", 1), t0), Admit::Queued);
        // Worse than everything queued: deferred... here dropped (flat has no deferral).
        assert_eq!(
            s.push(at("a.com", "/x?sort=a&page=3", 1), t0),
            Admit::Dropped
        );
        assert_eq!(s.admitted("a.com"), 2, "the hard cap still holds");
        assert_eq!(s.queued(), 2);
        assert_eq!(s.stats().displaced, 1);
        let mut got = Vec::new();
        while let Poll::Ready(t) = s.poll(t0) {
            got.push(t.url.trim_start_matches("https://a.com").to_owned());
            s.complete("a.com", t0, Duration::ZERO);
        }
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], "/about");
    }

    #[test]
    fn fetched_urls_are_never_displaced() {
        let mut s = Scheduler::new(BudgetConfig::flat(1));
        let t0 = Instant::now();
        s.push(at("a.com", "/list?page=2", 1), t0);
        let t = ready(s.poll(t0)); // fetched: no longer queued
        s.complete(&t.host, t0, Duration::ZERO);
        assert_eq!(s.push(at("a.com", "/", 0), t0), Admit::Dropped);
        assert_eq!(s.stats().displaced, 0);
    }

    #[test]
    fn fifo_never_displaces() {
        let mut s = Scheduler::new(BudgetConfig::flat(1)).with_priority(Priority::Fifo);
        let t0 = Instant::now();
        s.push(at("a.com", "/list?page=2", 1), t0);
        assert_eq!(s.push(at("a.com", "/", 0), t0), Admit::Dropped);
        assert_eq!(ready(s.poll(t0)).url, "https://a.com/list?page=2");
    }
}

#[cfg(test)]
mod trap_tests {
    use super::*;

    #[test]
    fn trap_reasons_name_the_rule() {
        assert_eq!(
            trap_reason("https://a.com/l?Sort=asc").unwrap(),
            "trap query parameter `sort=`"
        );
        assert!(trap_reason("https://a.com/blog/page/3")
            .unwrap()
            .contains("/page/N"));
        assert!(trap_reason("https://a.com/2026/12/x")
            .unwrap()
            .contains("date archive"));
    }

    #[test]
    fn looks_like_trap_matches_url_priority() {
        for (url, trap) in [
            ("https://a.com/list?page=7", true),
            ("https://a.com/blog/page/12", true),
            ("https://a.com/2026/12/18/post", true),
            ("https://a.com/x?sessionid=1", true),
            ("https://a.com/about", false),
            ("https://a.com/2026-plan", false),
            ("not a url", false),
        ] {
            assert_eq!(looks_like_trap(url), trap, "{url}");
            assert_eq!(trap_reason(url).is_some(), trap, "{url}");
            if trap {
                assert!(url_priority(url, 1) <= url_priority("https://a.com/x", 1) - 200);
            }
        }
    }
}
