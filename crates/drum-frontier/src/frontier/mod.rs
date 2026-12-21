//! A Mercator-style two-level URL frontier (Heydon & Najork, 1999) that
//! survives a crash.
//!
//! ```text
//!  offer(url) ─► rules ─► seen? (Bloom, then disk) ─► BEAST budget ─► tier by OPIC cash
//!                                                                          │
//!   front queues, on disk: [T0 seeds, sitemaps] [T1 cross-domain, rich] [T2 shallow] [T3 deep]
//!                                └─────────── weighted refill, per host ───────────┘
//!                                                        ▼
//!   back queues, in memory: ≤ N active hosts, one FIFO each ─► min-heap on next_allowed_at
//!                                                        ▼
//!                           next() ─► lease on disk ─► fetch ─► finish / retry
//! ```
//!
//! - **Front queues** hold every pending URL on disk, ordered by tier, host
//!   and arrival. A URL leaves them only when it is popped for fetching, in
//!   the same atomic write that records its **lease**, so the copies in
//!   memory can vanish at any moment without losing anything. Leases still
//!   there at startup, or older than the lease time, go back to the queue.
//! - **Back queues** decide *when*. A host is either in the heap or has one
//!   request in flight, never both. Its next allowed time is also on disk,
//!   so neither eviction nor a restart lets it be asked early.
//! - **Budgets** (after IRLbot's BEAST) count per registrable domain,
//!   because subdomains are free to invent. A domain earns more only through
//!   links from other domains, and only while its pages are not
//!   near-duplicates of each other.
//! - **OPIC** (Abiteboul et al., 2003), simplified: a fetched page splits its
//!   cash among its links, double shares to other domains. Cash that reaches
//!   a pending URL can move it to a better tier.
//!
//! One task owns the frontier; nothing here locks or waits.

pub mod bloom;
pub mod pathq;
pub mod rules;
pub mod sitemap;
mod store;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fjall::OwnedWriteBatch as WriteBatch;
use url::Url;
use xxhash_rust::xxh3::xxh3_64;

use crate::crawl::robots::RobotsRules;
use crate::crawl::scheduler::looks_like_trap;
use crate::shingle::{jaccard, Sketch};
use crate::url_norm::{normalize, NormalizedUrl};
use bloom::Bloom;
use pathq::{Item, PathQueue};
use store::{
    counter_value, io_err, DomainRec, FrontKey, HostRec, Lease, Reader, Record, Seen, Store,
};
pub use store::{Meta, SavedRobots};

pub const TIERS: usize = 4;
/// URLs taken from each tier per round of refilling a host's queue, and the
/// odds with which a free slot is offered to each tier's hosts.
const TIER_WEIGHTS: [usize; TIERS] = [8, 4, 2, 1];
/// URLs loaded into a host's queue at once.
const REFILL: usize = 60;
/// Links this many hops from a seed still count as shallow.
const SHALLOW_DEPTH: u32 = 3;
/// A URL is rich with this many times the average link's cash.
const RICH_FACTOR: f32 = 4.0;
/// Tries per URL, counting the first.
pub const MAX_ATTEMPTS: u8 = 3;
/// Sitemap files per domain.
const MAX_SITEMAPS: u32 = 10;
/// Budget growth per referring domain (a share of the default) and its cap.
const EXPAND_PER_REFERRER: f64 = 0.25;
const MAX_EXPANSION: f64 = 10.0;
const MAX_REFERRERS: usize = 36;
/// Near-duplicates allowed before a domain's budget falls back to the
/// default, and the pages needed to judge.
const MAX_DUPLICATE_RATE: f64 = 0.2;
const MIN_PAGES_TO_JUDGE: u32 = 5;
const SKETCHES_PER_DOMAIN: usize = 16;
const DUPLICATE_JACCARD: f64 = 0.75;
/// Host and domain records cached in memory.
const CACHED_RECORDS: usize = 50_000;

#[derive(Debug, Clone)]
pub struct FrontierConfig {
    /// Hosts taking turns in memory. With 1,024 at laptop speeds a host came
    /// round about every 30 s, after its connection had been closed; with
    /// 200, four requests in five reuse one. Fewer hosts also means going
    /// through sites one after another rather than all at once.
    pub active_hosts: usize,
    /// URLs a domain may have fetched per crawl before it earns more.
    pub domain_budget: u32,
    pub lease_time: Duration,
    /// Expected number of URLs, to size the Bloom filter.
    pub expected_urls: usize,
}

impl Default for FrontierConfig {
    fn default() -> Self {
        FrontierConfig {
            active_hosts: 200,
            domain_budget: 100,
            lease_time: Duration::from_secs(120),
            expected_urls: 10_000_000,
        }
    }
}

/// Where an offered URL was found.
#[derive(Debug, Clone, Copy)]
pub enum Source<'a> {
    Seed,
    Sitemap,
    /// A sitemap file itself, listed in robots.txt (depth 0) or an index.
    SitemapFile,
    /// A link on a page of this domain.
    Link {
        from_domain: &'a str,
    },
    /// The target of a redirect; keeps the source's tier.
    Redirect {
        tier: u8,
        redirects: u8,
    },
    /// A page known from an earlier crawl.
    Recrawl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offer {
    Queued {
        tier: u8,
    },
    /// Already pending, fetched, or being fetched.
    Known,
    OverBudget,
    Rejected(&'static str),
}

/// A back queue: its index, and a stamp that differs for every host that
/// ever used it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SlotId(usize, u64);

/// A leased URL.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub id: u64,
    pub url: String,
    /// `host[:port]`.
    pub host: String,
    /// What its budget counts under.
    pub domain: String,
    pub tier: u8,
    pub depth: u32,
    pub cash: f32,
    /// A sitemap file rather than a page.
    pub sitemap: bool,
    /// Tries before this one.
    pub attempts: u8,
    pub redirects: u8,
    pub slot: SlotId,
}

#[derive(Debug)]
pub enum Turn {
    /// Fetch this URL, then [`Frontier::finish`] or [`Frontier::retry`] it
    /// and [`Frontier::release`] its slot.
    Fetch(Box<Entry>),
    /// The host's robots.txt is not known: fetch it from this origin, then
    /// [`Frontier::set_rules`] and release the slot.
    Robots { slot: SlotId, origin: String },
    /// Nothing may be fetched before this time (or before a release).
    Wait(Option<Instant>),
    /// Nothing is pending and nothing is in flight.
    Empty,
}

struct Slot {
    stamp: u64,
    host: u64,
    queue: PathQueue,
    /// Sequence numbers in `queue` that moved or were cancelled on disk.
    stale: HashSet<u64>,
    next_allowed_at: Instant,
    rules: Option<(Arc<RobotsRules>, Instant)>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FrontierStats {
    pub queued: u64,
    pub over_budget: u64,
    pub rejected: u64,
    pub robots_disallowed: u64,
    pub promoted: u64,
    pub leases_recovered: u64,
}

pub struct Frontier {
    cfg: FrontierConfig,
    store: Store,
    generation: u64,
    seq: u64,
    bloom: Bloom,
    slots: Vec<Option<Slot>>,
    free: Vec<usize>,
    stamps: u64,
    by_host: HashMap<u64, usize>,
    heap: BinaryHeap<Reverse<(Instant, SlotId)>>,
    in_flight: usize,
    /// Where the search for the next host to activate resumes, per tier.
    cursors: [u64; TIERS],
    credits: [usize; TIERS],
    /// No inactive host has pending URLs.
    dry: bool,
    hosts: Cache<HostRec>,
    domains: Cache<DomainRec>,
    /// Writes of the current step; all or none reach the disk.
    batch: WriteBatch,
    /// URL ids already decided in the current step.
    touched: HashSet<u64>,
    /// Running mean of the cash a link receives.
    mean_cash: f32,
    /// URLs in `front`.
    pending: u64,
    /// The last sequence number used in the outbox.
    outbox_seq: u64,
    /// When each lease of this process was taken.
    leased: HashMap<u64, Instant>,
    pub stats: FrontierStats,
}

/// Write-back cache of records by id.
struct Cache<T> {
    map: HashMap<u64, T>,
    dirty: HashSet<u64>,
}

impl<T: Record> Cache<T> {
    fn new() -> Cache<T> {
        Cache {
            map: HashMap::new(),
            dirty: HashSet::new(),
        }
    }

    fn flush(&mut self, batch: &mut WriteBatch, ks: &fjall::Keyspace) {
        for id in self.dirty.drain() {
            batch.insert(ks, id.to_be_bytes(), self.map[&id].to_vec());
        }
        if self.map.len() > CACHED_RECORDS {
            self.map.clear();
        }
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn id_of(s: &str) -> u64 {
    xxh3_64(s.as_bytes())
}

/// Sitemap files are tracked apart from pages at the same URL.
fn url_id(url: &str, sitemap: bool) -> u64 {
    if sitemap {
        id_of(&format!("sitemap {url}"))
    } else {
        id_of(url)
    }
}

fn scheme(https: bool) -> &'static str {
    if https {
        "https"
    } else {
        "http"
    }
}

impl Frontier {
    /// Open or create a frontier. Leases left by a process that died are
    /// queued again.
    pub fn open(dir: &Path, cfg: FrontierConfig) -> io::Result<Frontier> {
        let store = Store::open(dir)?;
        let mut bloom = Bloom::new(cfg.expected_urls.max(2 * store.seen.approximate_len()));
        for kv in store.seen.iter() {
            let key = kv.key().map_err(io_err)?;
            bloom.insert(Reader(&key).u64());
        }
        let n = cfg.active_hosts.max(1);
        let pending = match store.counter("pending")? {
            Some(n) => n,
            // Written before this was counted.
            None => store.front.iter().count() as u64,
        };
        let outbox_seq = match store.outbox.last_key_value() {
            Some(kv) => Reader(&kv.key().map_err(io_err)?).u64(),
            None => 0,
        }
        .max(store.counter("outbox_through")?.unwrap_or(0));
        let mut f = Frontier {
            pending,
            outbox_seq,
            generation: store.counter("generation")?.unwrap_or(1),
            seq: store.counter("seq")?.unwrap_or(0),
            slots: (0..n).map(|_| None).collect(),
            free: (0..n).rev().collect(),
            stamps: 0,
            by_host: HashMap::new(),
            heap: BinaryHeap::new(),
            in_flight: 0,
            cursors: [0; TIERS],
            credits: TIER_WEIGHTS,
            dry: false,
            hosts: Cache::new(),
            domains: Cache::new(),
            batch: store.batch(),
            touched: HashSet::new(),
            mean_cash: f32::from_bits(store.counter("mean_cash")?.unwrap_or(0) as u32),
            leased: HashMap::new(),
            stats: FrontierStats::default(),
            bloom,
            store,
            cfg,
        };
        f.recover_leases()?;
        f.continue_recrawl()?;
        Ok(f)
    }

    /// Which crawl this is: 1, plus one per recrawl.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// A counter saved with [`commit_counter`](Self::commit_counter).
    pub fn counter(&self, name: &str) -> io::Result<u64> {
        Ok(self.store.counter(name)?.unwrap_or(0))
    }

    /// Save a counter as part of the current step.
    pub fn set_counter(&mut self, name: &str, n: u64) {
        self.batch.insert(&self.store.state, name, counter_value(n));
    }

    // ---- Outbox ------------------------------------------------------------------

    /// Keep an output record until [`clear_outbox`](Self::clear_outbox).
    /// Part of the current step. Returns its sequence number.
    pub fn put_outbox(&mut self, record: Vec<u8>) -> u64 {
        self.outbox_seq += 1;
        self.batch
            .insert(&self.store.outbox, self.outbox_seq.to_be_bytes(), record);
        self.outbox_seq
    }

    /// The first record after sequence number `after`.
    pub fn next_outbox(&self, after: u64) -> io::Result<Option<(u64, Vec<u8>)>> {
        let from = (after + 1).to_be_bytes();
        let Some(kv) = self.store.outbox.range(from..).next() else {
            return Ok(None);
        };
        let (k, v) = kv.into_inner().map_err(io_err)?;
        Ok(Some((Reader(&k).u64(), v.to_vec())))
    }

    /// Records up to `through` are safely written: forget them. Part of the
    /// current step.
    pub fn clear_outbox(&mut self, through: u64) -> io::Result<()> {
        let from = self.counter("outbox_through")? + 1;
        for seq in from..=through {
            self.batch.remove(&self.store.outbox, seq.to_be_bytes());
        }
        self.set_counter("outbox_through", through);
        Ok(())
    }

    // ---- Gauges ------------------------------------------------------------------

    /// URLs waiting on disk only, URLs in the per-host queues in memory,
    /// and the hosts these belong to.
    pub fn depths(&self) -> (u64, u64, u64) {
        let slots = || self.slots.iter().flatten();
        let back: usize = slots()
            .map(|s| s.queue.len().saturating_sub(s.stale.len()))
            .sum();
        let back = back as u64;
        (
            self.pending.saturating_sub(back),
            back,
            slots().count() as u64,
        )
    }

    // ---- JavaScript budget -------------------------------------------------------

    /// Take one of a domain's `max` renderings per crawl. Part of the step.
    pub fn take_js_budget(&mut self, domain: &str, max: u32) -> io::Result<bool> {
        let name = format!("js/{}/{domain}", self.generation);
        let used = self.counter(&name)?;
        if used >= max.into() {
            return Ok(false);
        }
        self.set_counter(&name, used + 1);
        Ok(true)
    }

    /// Write the current step: everything since the last commit, atomically.
    pub fn commit(&mut self) -> io::Result<()> {
        self.hosts.flush(&mut self.batch, &self.store.hosts);
        self.domains.flush(&mut self.batch, &self.store.domains);
        self.touched.clear();
        if self.batch.is_empty() {
            return Ok(());
        }
        let mean = u64::from(self.mean_cash.to_bits());
        self.batch
            .insert(&self.store.state, "seq", counter_value(self.seq));
        self.batch
            .insert(&self.store.state, "mean_cash", counter_value(mean));
        self.batch
            .insert(&self.store.state, "pending", counter_value(self.pending));
        std::mem::replace(&mut self.batch, self.store.batch())
            .commit()
            .map_err(io_err)
    }

    /// Make everything committed so far survive a power cut as well.
    pub fn sync(&self) -> io::Result<()> {
        self.store.sync()
    }

    pub fn meta(&self, id: u64) -> io::Result<Option<Meta>> {
        self.store.get(&self.store.meta, id)
    }

    /// Remember a fetch for later conditional requests. Part of the step.
    pub fn put_meta(&mut self, id: u64, meta: &Meta) {
        self.batch
            .insert(&self.store.meta, id.to_be_bytes(), meta.to_vec());
    }

    // ---- Records -----------------------------------------------------------------

    fn host(&mut self, id: u64) -> io::Result<&mut HostRec> {
        if !self.hosts.map.contains_key(&id) {
            let rec = self.store.get(&self.store.hosts, id)?.unwrap_or_default();
            self.hosts.map.insert(id, rec);
        }
        Ok(self.hosts.map.get_mut(&id).expect("just inserted"))
    }

    /// A domain's record, with its counts restarted if they are from an
    /// earlier generation.
    fn domain(&mut self, id: u64) -> io::Result<&mut DomainRec> {
        if !self.domains.map.contains_key(&id) {
            let rec = self.store.get(&self.store.domains, id)?.unwrap_or_default();
            self.domains.map.insert(id, rec);
        }
        self.domains.dirty.insert(id);
        let d = self.domains.map.get_mut(&id).expect("just inserted");
        if d.generation != self.generation {
            d.generation = self.generation;
            d.admitted = d.pending;
            (d.pages, d.duplicates, d.sitemaps) = (0, 0, 0);
            d.sketches.clear();
        }
        Ok(d)
    }

    fn seen(&self, id: u64) -> io::Result<Option<Seen>> {
        if !self.bloom.may_contain(id) {
            return Ok(None);
        }
        self.store.get(&self.store.seen, id)
    }

    fn set_seen(&mut self, id: u64, s: Seen) {
        self.bloom.insert(id);
        self.batch
            .insert(&self.store.seen, id.to_be_bytes(), s.to_vec());
    }

    fn set_done(&mut self, id: u64) {
        let generation = self.generation;
        self.set_seen(id, Seen::Done { generation });
    }

    // ---- Offering URLs --------------------------------------------------------------

    /// Offer a URL. It is queued if it is new, not a trap, and within its
    /// domain's budget. Part of the current step: call [`commit`](Self::commit).
    pub fn offer(
        &mut self,
        url: &NormalizedUrl,
        depth: u32,
        cash: f32,
        source: Source,
    ) -> io::Result<Offer> {
        let sitemap = matches!(source, Source::SitemapFile);
        let Ok(url) = rules::canonical(url.clone()) else {
            return Ok(Offer::Rejected("invalid"));
        };
        if !sitemap {
            if let Some(why) = rules::reject(url.as_str()) {
                self.stats.rejected += 1;
                return Ok(Offer::Rejected(why));
            }
        }
        let id = url_id(url.as_str(), sitemap);
        if !self.touched.insert(id) {
            return Ok(Offer::Known);
        }
        let domain_id = id_of(url.budget_key());
        let referrer = match source {
            Source::Link { from_domain } if from_domain != url.budget_key() => {
                Some(id_of(from_domain) as u32)
            }
            _ => None,
        };
        let d = self.domain(domain_id)?;
        if d.name.is_empty() {
            d.name = url.budget_key().to_owned();
        }
        if let Some(r) = referrer {
            if d.referrers.len() < MAX_REFERRERS && !d.referrers.contains(&r) {
                d.referrers.push(r);
            }
        }

        match self.seen(id)? {
            Some(Seen::Pending { key, cash: had }) => {
                self.add_cash(id, key, had + cash)?;
                return Ok(Offer::Known);
            }
            Some(Seen::Leased) => return Ok(Offer::Known),
            Some(Seen::Done { generation }) if generation == self.generation => {
                return Ok(Offer::Known);
            }
            _ => {}
        }

        let parsed = Url::parse(url.as_str()).map_err(io::Error::other)?;
        let name = match parsed.port() {
            Some(p) => format!("{}:{p}", url.host()),
            None => url.host().to_owned(),
        };
        let path = match parsed.query() {
            Some(q) => format!("{}?{q}", parsed.path()),
            None => parsed.path().to_owned(),
        };
        // Queues keep a URL in parts. If the parts do not make the same URL
        // again, it would be tracked under one name and fetched under
        // another, perhaps twice.
        if format!("{}://{name}{path}", parsed.scheme()) != url.as_str() {
            self.stats.rejected += 1;
            return Ok(Offer::Rejected("spelling"));
        }
        let host_id = id_of(&name);
        let generation = self.generation;
        let h = self.host(host_id)?;
        if h.dropped == generation {
            return Ok(Offer::Rejected("host_dropped"));
        }
        if h.name.is_empty() {
            (h.name, h.domain) = (name, domain_id);
            self.hosts.dirty.insert(host_id);
        }

        // Turned away here if its host's rules are at hand, rather than when
        // its turn comes: until then it would hold a place in the budget
        // that a page we may read could need.
        let rules = self
            .by_host
            .get(&host_id)
            .and_then(|&i| self.slots[i].as_ref()?.rules.as_ref())
            .map(|(r, _)| Arc::clone(r));
        if !sitemap && rules.is_some_and(|r| !r.allowed(&parsed)) {
            self.set_done(id);
            self.stats.robots_disallowed += 1;
            return Ok(Offer::Rejected("robots"));
        }

        let default = self.cfg.domain_budget;
        let d = self.domain(domain_id)?;
        if sitemap {
            if d.sitemaps >= MAX_SITEMAPS {
                return Ok(Offer::OverBudget);
            }
            d.sitemaps += 1;
        } else {
            if d.admitted >= budget(d, default) {
                // Not marked seen: it may be offered again once there is room.
                self.stats.over_budget += 1;
                return Ok(Offer::OverBudget);
            }
            d.admitted += 1;
            d.pending += 1;
        }

        // Pages that come without a link start with an average link's cash.
        let cash = match source {
            Source::Sitemap | Source::Recrawl => cash.max(self.mean_cash),
            _ => cash,
        };
        let (tier, redirects) = match source {
            Source::Seed | Source::Sitemap | Source::SitemapFile | Source::Recrawl => (0, 0),
            Source::Redirect { tier, redirects } => (tier, redirects),
            Source::Link { .. } => {
                let tier = self.tier(url.as_str(), depth, cash, referrer.is_some());
                self.mean_cash = if self.mean_cash == 0.0 {
                    cash
                } else {
                    self.mean_cash + (cash - self.mean_cash) / 1_000.0
                };
                (tier, 0)
            }
        };
        let item = Item {
            path,
            https: parsed.scheme() == "https",
            sitemap,
            tier,
            seq: 0,
            depth,
            cash,
            attempts: 0,
            redirects,
        };
        self.enqueue(id, host_id, item);
        self.stats.queued += 1;
        Ok(Offer::Queued { tier })
    }

    fn is_rich(&self, cash: f32) -> bool {
        self.mean_cash > 0.0 && cash >= RICH_FACTOR * self.mean_cash
    }

    fn tier(&self, url: &str, depth: u32, cash: f32, cross_domain: bool) -> u8 {
        if looks_like_trap(url) {
            3 // pagination, sorting, date archives: allowed, but last
        } else if cross_domain || self.is_rich(cash) {
            1
        } else if depth <= SHALLOW_DEPTH {
            2
        } else {
            3
        }
    }

    /// Append an item to its front queue under a fresh sequence number.
    fn enqueue(&mut self, id: u64, host: u64, mut item: Item) {
        self.seq += 1;
        item.seq = self.seq;
        let key = FrontKey {
            tier: item.tier,
            host,
            seq: item.seq,
        };
        self.batch
            .insert(&self.store.front, key.to_bytes(), item.to_vec());
        self.pending += 1;
        let cash = item.cash;
        self.set_seen(id, Seen::Pending { key, cash });
        if !self.by_host.contains_key(&host) {
            self.dry = false;
        }
    }

    /// More cash for a pending URL; enough of it moves the URL to tier 1.
    fn add_cash(&mut self, id: u64, key: FrontKey, cash: f32) -> io::Result<()> {
        if key.tier > 1 && self.is_rich(cash) {
            if let Some(mut item) = self.take_pending(key)? {
                item.tier = 1;
                item.cash = cash;
                self.enqueue(id, key.host, item);
                self.stats.promoted += 1;
            }
            return Ok(());
        }
        self.set_seen(id, Seen::Pending { key, cash });
        Ok(())
    }

    /// Remove a pending URL from disk and disown any copy in memory.
    fn take_pending(&mut self, key: FrontKey) -> io::Result<Option<Item>> {
        let Some(v) = self.store.front.get(key.to_bytes()).map_err(io_err)? else {
            return Ok(None);
        };
        self.batch.remove(&self.store.front, key.to_bytes());
        self.pending = self.pending.saturating_sub(1);
        if let Some(&i) = self.by_host.get(&key.host) {
            self.slot(i).stale.insert(key.seq);
        }
        Ok(Some(Item::decode(&mut Reader(&v))))
    }

    /// The page at `canonical` was just read under another URL: do not
    /// fetch it again. Returns `true` if it had been fetched before, which
    /// makes this page a duplicate of it.
    pub fn absorb_canonical(&mut self, canonical: &NormalizedUrl) -> io::Result<bool> {
        let Ok(canonical) = rules::canonical(canonical.clone()) else {
            return Ok(false);
        };
        let id = canonical.key();
        if !self.touched.insert(id) {
            return Ok(false);
        }
        let withdrawn = match self.seen(id)? {
            Some(Seen::Leased) => return Ok(true),
            Some(Seen::Done { generation }) if generation == self.generation => return Ok(true),
            Some(Seen::Pending { key, .. }) => self.take_pending(key)?.is_some(),
            _ => false,
        };
        if withdrawn {
            let d = self.domain(id_of(canonical.budget_key()))?;
            d.pending = d.pending.saturating_sub(1);
            d.admitted = d.admitted.saturating_sub(1);
        }
        self.set_done(id);
        Ok(false)
    }

    // ---- Budgets ---------------------------------------------------------------------

    /// Count a fetched page. Returns whether it is a near-duplicate of one
    /// of the domain's recent pages.
    pub fn record_page(&mut self, domain: &str, sketch: Option<&Sketch>) -> io::Result<bool> {
        Ok(self.cluster_page(domain, sketch)?.1)
    }

    /// [`record_page`](Self::record_page), with the page's near-duplicate
    /// cluster: an id made from the sketch of the cluster's first page.
    pub fn cluster_page(
        &mut self,
        domain: &str,
        sketch: Option<&Sketch>,
    ) -> io::Result<(Option<u64>, bool)> {
        let d = self.domain(id_of(domain))?;
        d.pages += 1;
        let Some(sketch) = sketch else {
            return Ok((None, false));
        };
        let cluster = |s: &Sketch| {
            let bytes: Vec<u8> = s.iter().flat_map(|h| h.to_le_bytes()).collect();
            Some(xxh3_64(&bytes))
        };
        let first = d
            .sketches
            .iter()
            .find(|s| jaccard(s, sketch) >= DUPLICATE_JACCARD);
        if let Some(first) = first {
            let id = cluster(first);
            d.duplicates += 1;
            return Ok((id, true));
        }
        if d.sketches.len() == SKETCHES_PER_DOMAIN {
            d.sketches.remove(0);
        }
        d.sketches.push(*sketch);
        Ok((cluster(sketch), false))
    }

    /// `(budget, admitted)` of a domain.
    pub fn budget_of(&mut self, domain: &str) -> io::Result<(u32, u32)> {
        let default = self.cfg.domain_budget;
        let d = self.domain(id_of(domain))?;
        Ok((budget(d, default), d.admitted))
    }

    /// An entry turned out not to be a page (a redirect): give its place in
    /// the budget back.
    pub fn refund(&mut self, domain: &str) -> io::Result<()> {
        let d = self.domain(id_of(domain))?;
        d.admitted = d.admitted.saturating_sub(1);
        Ok(())
    }

    // ---- Back queues -------------------------------------------------------------------

    fn slot(&mut self, i: usize) -> &mut Slot {
        self.slots[i].as_mut().expect("slot in use")
    }

    /// The slot, unless it has gone to another host since.
    fn same_slot(&mut self, id: SlotId) -> Option<&mut Slot> {
        self.slots[id.0].as_mut().filter(|s| s.stamp == id.1)
    }

    /// What to do now. Commits the current step first.
    pub fn next(&mut self, now: Instant) -> io::Result<Turn> {
        self.commit()?;
        loop {
            self.activate(now)?;
            let Some(&Reverse((at, id))) = self.heap.peek() else {
                return Ok(if self.in_flight > 0 {
                    Turn::Wait(None)
                } else {
                    Turn::Empty
                });
            };
            if at > now {
                return Ok(Turn::Wait(Some(at)));
            }
            self.heap.pop();
            let i = id.0;
            if self.slot(i).queue.is_empty() && !self.refill(i)? {
                self.deactivate(i);
                continue;
            }
            let slot = self.slot(i);
            let known = slot.rules.as_ref().filter(|(_, until)| *until > now);
            let Some(rules) = known.map(|(r, _)| Arc::clone(r)) else {
                let (host, https) = (slot.host, slot.queue.peek_https());
                let origin = format!("{}://{}", scheme(https), self.host(host)?.name);
                self.in_flight += 1;
                return Ok(Turn::Robots { slot: id, origin });
            };
            if let Some(entry) = self.lease(id, &rules)? {
                self.in_flight += 1;
                return Ok(Turn::Fetch(Box::new(entry)));
            }
            // All of the queue was stale or disallowed: no request was
            // made, so the host is still due.
            let at = self.slot(i).next_allowed_at;
            self.heap.push(Reverse((at, id)));
        }
    }

    /// Pop the first allowed URL of a queue and lease it, atomically.
    fn lease(&mut self, slot: SlotId, rules: &RobotsRules) -> io::Result<Option<Entry>> {
        let host = self.slot(slot.0).host;
        let h = self.host(host)?.clone();
        let domain = self.domain(h.domain)?.name.clone();
        while let Some(item) = self.slot(slot.0).queue.pop() {
            if self.slot(slot.0).stale.remove(&item.seq) {
                continue;
            }
            let url = format!("{}://{}{}", scheme(item.https), h.name, item.path);
            let id = url_id(&url, item.sitemap);
            let key = FrontKey {
                tier: item.tier,
                host,
                seq: item.seq,
            };
            self.batch.remove(&self.store.front, key.to_bytes());
            self.pending = self.pending.saturating_sub(1);
            let allowed = item.sitemap || Url::parse(&url).is_ok_and(|u| rules.allowed(&u));
            if !allowed {
                self.set_done(id);
                let d = self.domain(h.domain)?;
                d.pending = d.pending.saturating_sub(1);
                d.admitted = d.admitted.saturating_sub(1);
                self.stats.robots_disallowed += 1;
                continue;
            }
            self.set_seen(id, Seen::Leased);
            let lease = Lease {
                since_ms: unix_ms(),
                host,
                item,
            };
            self.batch
                .insert(&self.store.leases, id.to_be_bytes(), lease.to_vec());
            self.commit()?;
            self.leased.insert(id, Instant::now());
            let item = lease.item;
            return Ok(Some(Entry {
                id,
                url,
                host: h.name,
                domain,
                tier: item.tier,
                depth: item.depth,
                cash: item.cash,
                sitemap: item.sitemap,
                attempts: item.attempts,
                redirects: item.redirects,
                slot,
            }));
        }
        self.commit()?;
        Ok(None)
    }

    /// Load a host's next URLs, most from the better tiers but some from
    /// each. `false` if it has none.
    fn refill(&mut self, i: usize) -> io::Result<bool> {
        let host = self.slot(i).host;
        let mut tiers: [Vec<Item>; TIERS] = Default::default();
        for (tier, found) in tiers.iter_mut().enumerate() {
            let prefix = FrontKey::host_prefix(tier as u8, host);
            for kv in self.store.front.prefix(prefix).take(REFILL) {
                let v = kv.value().map_err(io_err)?;
                found.push(Item::decode(&mut Reader(&v)));
            }
        }
        let slot = self.slot(i);
        slot.stale.clear();
        let mut tiers = tiers.map(Vec::into_iter);
        while slot.queue.len() < REFILL && tiers.iter().any(|t| t.len() > 0) {
            for (tier, weight) in tiers.iter_mut().zip(TIER_WEIGHTS) {
                tier.by_ref()
                    .take(weight)
                    .for_each(|it| slot.queue.push(&it));
            }
        }
        Ok(!slot.queue.is_empty())
    }

    /// Give free slots to hosts with pending URLs.
    fn activate(&mut self, now: Instant) -> io::Result<()> {
        while !self.dry && !self.free.is_empty() {
            let Some(host) = self.choose_host()? else {
                self.dry = true;
                break;
            };
            let wait = self.host(host)?.next_allowed_ms.saturating_sub(unix_ms());
            let at = now + Duration::from_millis(wait);
            let i = self.free.pop().expect("checked above");
            self.stamps += 1;
            self.slots[i] = Some(Slot {
                stamp: self.stamps,
                host,
                queue: PathQueue::default(),
                stale: HashSet::new(),
                next_allowed_at: at,
                rules: None,
            });
            self.by_host.insert(host, i);
            self.heap.push(Reverse((at, SlotId(i, self.stamps))));
        }
        Ok(())
    }

    /// An inactive host with pending URLs, taking turns between tiers by
    /// weight.
    fn choose_host(&mut self) -> io::Result<Option<u64>> {
        // One pass over tiers with credit left, then one over all.
        for round in 0..2 {
            for t in 0..TIERS {
                if self.credits[t] == 0 {
                    continue;
                }
                if let Some(host) = self.waiting_host(t)? {
                    self.credits[t] -= 1;
                    return Ok(Some(host));
                }
                if round == 0 {
                    self.credits[t] = 0;
                }
            }
            self.credits = TIER_WEIGHTS;
        }
        Ok(None)
    }

    /// The next host after this tier's cursor, wrapping around, that has
    /// URLs in the tier and no slot yet.
    fn waiting_host(&mut self, tier: usize) -> io::Result<Option<u64>> {
        let key = |tier: usize, host: u64| {
            FrontKey {
                tier: tier as u8,
                host,
                seq: 0,
            }
            .to_bytes()
        };
        let start = self.cursors[tier];
        for (mut from, until) in [(start, None), (0, Some(start))] {
            loop {
                let mut range = self.store.front.range(key(tier, from)..key(tier + 1, 0));
                let Some(kv) = range.next() else { break };
                let host = FrontKey::from_bytes(&kv.key().map_err(io_err)?).host;
                if until.is_some_and(|u| host >= u) {
                    break;
                }
                if !self.by_host.contains_key(&host) {
                    self.cursors[tier] = host.wrapping_add(1);
                    return Ok(Some(host));
                }
                let Some(after) = host.checked_add(1) else {
                    break;
                };
                from = after;
            }
        }
        Ok(None)
    }

    fn deactivate(&mut self, i: usize) {
        if let Some(s) = self.slots[i].take() {
            self.by_host.remove(&s.host);
            self.free.push(i);
        }
    }

    /// The request a [`Turn`] asked for is over. The host may be asked
    /// again after `delay`.
    pub fn release(&mut self, slot: SlotId, now: Instant, delay: Duration) -> io::Result<()> {
        let Some(s) = self.same_slot(slot) else {
            return Ok(());
        };
        s.next_allowed_at = now + delay;
        let (at, host) = (s.next_allowed_at, s.host);
        self.in_flight -= 1;
        self.heap.push(Reverse((at, slot)));
        self.host(host)?.next_allowed_ms = unix_ms() + delay.as_millis() as u64;
        self.hosts.dirty.insert(host);
        Ok(())
    }

    pub fn rules(&mut self, slot: SlotId) -> Option<Arc<RobotsRules>> {
        let s = self.same_slot(slot)?;
        Some(Arc::clone(&s.rules.as_ref()?.0))
    }

    /// The host's robots.txt, good for `ttl`.
    pub fn set_rules(&mut self, slot: SlotId, rules: RobotsRules, now: Instant, ttl: Duration) {
        if let Some(s) = self.same_slot(slot) {
            s.rules = Some((Arc::new(rules), now + ttl));
        }
    }

    /// Keep the host's robots.txt for later turns and runs. Part of the
    /// current step.
    pub fn save_robots(&mut self, slot: SlotId, robots: &SavedRobots) {
        if let Some(host) = self.same_slot(slot).map(|s| s.host) {
            self.batch
                .insert(&self.store.robots, host.to_be_bytes(), robots.to_vec());
        }
    }

    /// The host's saved robots.txt and how much longer it is good for, if
    /// it was fetched less than `ttl` ago.
    pub fn saved_robots(
        &mut self,
        slot: SlotId,
        ttl: Duration,
    ) -> io::Result<Option<(SavedRobots, Duration)>> {
        let Some(host) = self.same_slot(slot).map(|s| s.host) else {
            return Ok(None);
        };
        let saved: Option<SavedRobots> = self.store.get(&self.store.robots, host)?;
        Ok(saved.and_then(|r| {
            // A time in the future means the clock was set back: too old.
            let age = Duration::from_millis(unix_ms().checked_sub(r.fetched_at)?);
            let left = ttl.checked_sub(age).filter(|d| !d.is_zero())?;
            Some((r, left))
        }))
    }

    /// The delay the host's robots.txt asks for, in seconds.
    pub fn crawl_delay(&mut self, slot: SlotId) -> Option<f64> {
        self.same_slot(slot)?.rules.as_ref()?.0.crawl_delay
    }

    /// Give up on a host for this crawl and forget its pending URLs. Its
    /// slot still has to be released.
    pub fn drop_host(&mut self, slot: SlotId) -> io::Result<usize> {
        self.commit()?;
        let Some(s) = self.same_slot(slot) else {
            return Ok(0);
        };
        s.queue = PathQueue::default();
        let host = s.host;
        let generation = self.generation;
        let h = self.host(host)?;
        h.dropped = generation;
        let (name, domain) = (h.name.clone(), h.domain);
        self.hosts.dirty.insert(host);
        let (mut dropped, mut pages) = (0, 0);
        for tier in 0..TIERS {
            let prefix = FrontKey::host_prefix(tier as u8, host);
            let found: Vec<_> = self.store.front.prefix(prefix).collect();
            for kv in found {
                let (k, v) = kv.into_inner().map_err(io_err)?;
                let item = Item::decode(&mut Reader(&v));
                let url = format!("{}://{name}{}", scheme(item.https), item.path);
                self.batch.remove(&self.store.front, k);
                self.pending = self.pending.saturating_sub(1);
                self.set_done(url_id(&url, item.sitemap));
                pages += u32::from(!item.sitemap);
                dropped += 1;
            }
        }
        let d = self.domain(domain)?;
        d.pending = d.pending.saturating_sub(pages);
        Ok(dropped)
    }

    // ---- Leases --------------------------------------------------------------------------

    /// Whether this process still holds the lease on an entry. After it
    /// expired, the result of the fetch must be thrown away.
    pub fn holds(&self, entry: &Entry) -> bool {
        self.leased.contains_key(&entry.id)
    }

    /// The URL is dealt with. Part of the current step.
    pub fn finish(&mut self, entry: &Entry) -> io::Result<()> {
        self.end_lease(entry.id, entry.sitemap, id_of(&entry.domain))
    }

    fn end_lease(&mut self, id: u64, sitemap: bool, domain: u64) -> io::Result<()> {
        self.leased.remove(&id);
        self.batch.remove(&self.store.leases, id.to_be_bytes());
        self.set_done(id);
        if !sitemap {
            let d = self.domain(domain)?;
            d.pending = d.pending.saturating_sub(1);
        }
        Ok(())
    }

    /// The fetch failed for a reason that may pass: queue the URL again, or
    /// finish it after [`MAX_ATTEMPTS`]. Returns whether it was queued.
    pub fn retry(&mut self, entry: &Entry) -> io::Result<bool> {
        self.retry_id(entry.id)
    }

    /// Queue a leased URL again without counting a try: the request never
    /// reached its server (our own network was down).
    pub fn put_back(&mut self, entry: &Entry) -> io::Result<()> {
        if let Some(lease) = self.store.get::<Lease>(&self.store.leases, entry.id)? {
            self.requeue(entry.id, lease);
        }
        Ok(())
    }

    /// Start the lease time again: the URL is still being worked on.
    pub fn renew(&mut self, entry: &Entry) {
        if let Some(since) = self.leased.get_mut(&entry.id) {
            *since = Instant::now();
        }
    }

    fn retry_id(&mut self, id: u64) -> io::Result<bool> {
        let Some(mut lease) = self.store.get::<Lease>(&self.store.leases, id)? else {
            return Ok(false);
        };
        lease.item.attempts += 1;
        if lease.item.attempts >= MAX_ATTEMPTS {
            let domain = self.host(lease.host)?.domain;
            self.end_lease(id, lease.item.sitemap, domain)?;
            return Ok(false);
        }
        self.requeue(id, lease);
        Ok(true)
    }

    fn requeue(&mut self, id: u64, lease: Lease) {
        self.leased.remove(&id);
        self.batch.remove(&self.store.leases, id.to_be_bytes());
        self.enqueue(id, lease.host, lease.item);
    }

    /// Take back leases older than the lease time, as failed tries. Returns
    /// their ids; the caller aborts those fetches and releases their slots.
    pub fn expire_leases(&mut self, now: Instant) -> io::Result<Vec<u64>> {
        self.commit()?;
        let late: Vec<u64> = self
            .leased
            .iter()
            .filter(|(_, since)| now.duration_since(**since) >= self.cfg.lease_time)
            .map(|(id, _)| *id)
            .collect();
        for &id in &late {
            self.retry_id(id)?;
            self.stats.leases_recovered += 1;
        }
        self.commit()?;
        Ok(late)
    }

    /// Queue again every lease on disk. Only one process can have the store
    /// open, so at startup they all belong to one that is gone; at shutdown
    /// they are the fetches that were cut short. Not the URLs' fault, so it
    /// costs them no try.
    pub fn recover_leases(&mut self) -> io::Result<usize> {
        self.commit()?;
        let found: Vec<_> = self.store.leases.iter().collect();
        let n = found.len();
        for kv in found {
            let (k, v) = kv.into_inner().map_err(io_err)?;
            self.requeue(Reader(&k).u64(), Lease::decode(&mut Reader(&v)));
        }
        self.stats.leases_recovered += n as u64;
        self.commit()?;
        Ok(n)
    }

    // ---- Recrawl ---------------------------------------------------------------------------

    /// Start a new generation: every page fetched before is queued again,
    /// budgets restart, and URLs never fetched stay pending. Returns the
    /// number of pages queued.
    pub fn begin_recrawl(&mut self) -> io::Result<usize> {
        self.commit()?;
        self.generation += 1;
        let generation = counter_value(self.generation);
        self.batch
            .insert(&self.store.state, "generation", generation);
        self.batch
            .insert(&self.store.state, "recrawl_from", counter_value(0));
        self.commit()?;
        self.continue_recrawl()
    }

    /// Queue known pages from where `begin_recrawl` got to, in steps, so a
    /// crash in the middle resumes there.
    fn continue_recrawl(&mut self) -> io::Result<usize> {
        const STEP: usize = 1_000;
        let mut queued = 0;
        while let Some(from) = self.store.counter("recrawl_from")? {
            let page: Vec<_> = self
                .store
                .meta
                .range(from.to_be_bytes()..)
                .take(STEP)
                .collect();
            let full = page.len() == STEP;
            let mut next = None;
            for kv in page {
                let (k, v) = kv.into_inner().map_err(io_err)?;
                next = Reader(&k).u64().checked_add(1);
                let m = Meta::decode(&mut Reader(&v));
                if let Ok(u) = normalize(&m.url) {
                    let offer = self.offer(&u, m.depth, 0.0, Source::Recrawl)?;
                    queued += usize::from(matches!(offer, Offer::Queued { .. }));
                }
            }
            match next.filter(|_| full) {
                Some(n) => self
                    .batch
                    .insert(&self.store.state, "recrawl_from", counter_value(n)),
                None => self.batch.remove(&self.store.state, "recrawl_from"),
            }
            self.commit()?;
        }
        Ok(queued)
    }
}

/// BEAST: the default, plus a share of it per referring domain, unless the
/// domain's pages keep repeating each other.
fn budget(d: &DomainRec, default: u32) -> u32 {
    let duplicates = f64::from(d.duplicates) / f64::from(d.pages.max(1));
    if d.pages < MIN_PAGES_TO_JUDGE || duplicates > MAX_DUPLICATE_RATE {
        return default;
    }
    let factor = 1.0 + EXPAND_PER_REFERRER * d.referrers.len() as f64;
    (f64::from(default) * factor.min(MAX_EXPANSION)) as u32
}

#[cfg(test)]
mod tests;
