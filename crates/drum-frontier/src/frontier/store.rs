//! The frontier on disk: one `fjall` database, one keyspace per kind of
//! record, small hand-packed values.
//!
//! | keyspace | key | value |
//! |---|---|---|
//! | `front`   | tier, host id, sequence | a pending URL (path, depth, cash, ...) |
//! | `leases`  | URL id | a URL being fetched, and since when |
//! | `seen`    | URL id | pending (and where), leased or done |
//! | `hosts`   | host id | name, domain, when it may next be asked |
//! | `robots`  | host id | its robots.txt, and when it was fetched |
//! | `domains` | domain id | budget, referrers, recent page sketches |
//! | `meta`    | URL id | URL, validators and content hash of the last fetch |
//! | `outbox`  | sequence | output records not yet safely in a file |
//! | `state`   | name | counters |
//!
//! Every step of the crawl is one atomic batch over these keyspaces.

use std::io;
use std::path::Path;

use fjall::config::CompressionPolicy;
use fjall::{
    CompressionType, Database, Keyspace, KeyspaceCreateOptions, OwnedWriteBatch as WriteBatch,
    PersistMode,
};

use super::pathq::Item;
use crate::shingle::{Sketch, SKETCH_LEN};

pub(super) fn io_err(e: fjall::Error) -> io::Error {
    io::Error::other(format!("frontier store: {e}"))
}

pub(super) struct Store {
    pub db: Database,
    pub front: Keyspace,
    pub leases: Keyspace,
    pub seen: Keyspace,
    pub hosts: Keyspace,
    pub robots: Keyspace,
    pub domains: Keyspace,
    pub meta: Keyspace,
    pub outbox: Keyspace,
    pub state: Keyspace,
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<Store> {
        std::fs::create_dir_all(dir)?;
        let db = Database::builder(dir)
            .cache_size(32 << 20)
            .open()
            .map_err(io_err)?;
        let keyspace = |name: &str| {
            db.keyspace(name, || {
                KeyspaceCreateOptions::default()
                    .data_block_compression_policy(CompressionPolicy::all(CompressionType::Lz4))
                    .max_memtable_size(8 << 20)
            })
            .map_err(io_err)
        };
        Ok(Store {
            front: keyspace("front")?,
            leases: keyspace("leases")?,
            seen: keyspace("seen")?,
            hosts: keyspace("hosts")?,
            robots: keyspace("robots")?,
            domains: keyspace("domains")?,
            meta: keyspace("meta")?,
            outbox: keyspace("outbox")?,
            state: keyspace("state")?,
            db,
        })
    }

    pub fn batch(&self) -> WriteBatch {
        self.db.batch()
    }

    pub fn sync(&self) -> io::Result<()> {
        self.db.persist(PersistMode::SyncAll).map_err(io_err)
    }

    pub fn get<T: Record>(&self, ks: &Keyspace, id: u64) -> io::Result<Option<T>> {
        Ok(ks
            .get(id.to_be_bytes())
            .map_err(io_err)?
            .map(|v| T::decode(&mut Reader(&v))))
    }

    pub fn counter(&self, name: &str) -> io::Result<Option<u64>> {
        let v = self.state.get(name).map_err(io_err)?;
        Ok(v.map(|v| Reader(&v).uint()))
    }
}

pub(super) fn counter_value(n: u64) -> Vec<u8> {
    let mut w = Writer::default();
    w.uint(n);
    w.0
}

// ---- Codec ---------------------------------------------------------------------

/// Appends fields; integers as LEB128.
#[derive(Default)]
pub(super) struct Writer(pub Vec<u8>);

impl Writer {
    pub fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub fn uint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }
    pub fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn f32(&mut self, v: f32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    pub fn bytes(&mut self, v: &[u8]) {
        self.uint(v.len() as u64);
        self.0.extend_from_slice(v);
    }
}

/// Reads them back in order. Data that ends early reads as zeros and empty
/// strings: a damaged record loses fields, not the crawl.
pub(super) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.0.split_at(n.min(self.0.len()));
        self.0 = b;
        a
    }
    fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        let t = self.take(N);
        out[..t.len()].copy_from_slice(t);
        out
    }
    pub fn u8(&mut self) -> u8 {
        self.array::<1>()[0]
    }
    pub fn uint(&mut self) -> u64 {
        let mut v = 0;
        for shift in (0..64).step_by(7) {
            let b = self.u8();
            v |= u64::from(b & 0x7F) << shift;
            if b < 0x80 {
                break;
            }
        }
        v
    }
    pub fn u64(&mut self) -> u64 {
        u64::from_be_bytes(self.array())
    }
    pub fn f32(&mut self) -> f32 {
        f32::from_be_bytes(self.array())
    }
    pub fn bytes(&mut self) -> &'a [u8] {
        let n = self.uint() as usize;
        self.take(n)
    }
    pub fn string(&mut self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }
}

pub(super) trait Record {
    fn encode(&self, w: &mut Writer);
    fn decode(r: &mut Reader) -> Self;
    fn to_vec(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.encode(&mut w);
        w.0
    }
}

// ---- Keys ----------------------------------------------------------------------

/// Where a pending URL sits in `front`. Ordered by tier, then host, then
/// arrival, so "this host's next URLs in this tier" is one range read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FrontKey {
    pub tier: u8,
    pub host: u64,
    pub seq: u64,
}

impl FrontKey {
    pub fn to_bytes(self) -> [u8; 17] {
        let mut k = [0; 17];
        k[0] = self.tier;
        k[1..9].copy_from_slice(&self.host.to_be_bytes());
        k[9..].copy_from_slice(&self.seq.to_be_bytes());
        k
    }
    pub fn from_bytes(k: &[u8]) -> FrontKey {
        let mut r = Reader(k);
        FrontKey {
            tier: r.u8(),
            host: r.u64(),
            seq: r.u64(),
        }
    }
    /// All of a host's URLs in one tier.
    pub fn host_prefix(tier: u8, host: u64) -> [u8; 9] {
        let mut k = [0; 9];
        k[0] = tier;
        k[1..].copy_from_slice(&host.to_be_bytes());
        k
    }
}

// ---- Records -------------------------------------------------------------------

impl Record for Item {
    fn encode(&self, w: &mut Writer) {
        w.bytes(self.path.as_bytes());
        self.encode_rest(w);
    }
    fn decode(r: &mut Reader) -> Item {
        let path = r.string();
        Item::decode_rest(path, r)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Lease {
    pub since_ms: u64,
    pub host: u64,
    pub item: Item,
}

impl Record for Lease {
    fn encode(&self, w: &mut Writer) {
        w.uint(self.since_ms);
        w.u64(self.host);
        self.item.encode(w);
    }
    fn decode(r: &mut Reader) -> Lease {
        Lease {
            since_ms: r.uint(),
            host: r.u64(),
            item: Item::decode(r),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Seen {
    /// In `front`, under this key, with this much cash.
    Pending {
        key: FrontKey,
        cash: f32,
    },
    Leased,
    /// Finished in this crawl generation.
    Done {
        generation: u64,
    },
}

impl Record for Seen {
    fn encode(&self, w: &mut Writer) {
        match self {
            Seen::Pending { key, cash } => {
                w.u8(0);
                w.0.extend_from_slice(&key.to_bytes());
                w.f32(*cash);
            }
            Seen::Leased => w.u8(1),
            Seen::Done { generation } => {
                w.u8(2);
                w.uint(*generation);
            }
        }
    }
    fn decode(r: &mut Reader) -> Seen {
        match r.u8() {
            0 => Seen::Pending {
                key: FrontKey::from_bytes(&r.array::<17>()),
                cash: r.f32(),
            },
            1 => Seen::Leased,
            _ => Seen::Done {
                generation: r.uint(),
            },
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct HostRec {
    /// `host` or `host:port`.
    pub name: String,
    pub domain: u64,
    /// Unix milliseconds before which the host must not be asked again.
    pub next_allowed_ms: u64,
    /// The generation in which the host was given up on; 0 for none.
    pub dropped: u64,
}

impl Record for HostRec {
    fn encode(&self, w: &mut Writer) {
        w.bytes(self.name.as_bytes());
        w.u64(self.domain);
        w.uint(self.next_allowed_ms);
        w.uint(self.dropped);
    }
    fn decode(r: &mut Reader) -> HostRec {
        HostRec {
            name: r.string(),
            domain: r.u64(),
            next_allowed_ms: r.uint(),
            dropped: r.uint(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct DomainRec {
    pub name: String,
    pub generation: u64,
    /// URLs let into the frontier in this generation.
    pub admitted: u32,
    /// Of those, still pending or leased.
    pub pending: u32,
    /// Pages fetched, and how many were near-duplicates of recent ones.
    pub pages: u32,
    pub duplicates: u32,
    pub sitemaps: u32,
    /// Distinct domains linking here (hashes), up to a cap.
    pub referrers: Vec<u32>,
    /// Sketches of the latest distinct pages.
    pub sketches: Vec<Sketch>,
}

impl Record for DomainRec {
    fn encode(&self, w: &mut Writer) {
        w.bytes(self.name.as_bytes());
        w.uint(self.generation);
        for n in [
            self.admitted,
            self.pending,
            self.pages,
            self.duplicates,
            self.sitemaps,
        ] {
            w.uint(n.into());
        }
        w.uint(self.referrers.len() as u64);
        for r in &self.referrers {
            w.0.extend_from_slice(&r.to_be_bytes());
        }
        w.uint(self.sketches.len() as u64);
        for h in self.sketches.iter().flatten() {
            w.0.extend_from_slice(&h.to_be_bytes());
        }
    }
    fn decode(r: &mut Reader) -> DomainRec {
        DomainRec {
            name: r.string(),
            generation: r.uint(),
            admitted: r.uint() as u32,
            pending: r.uint() as u32,
            pages: r.uint() as u32,
            duplicates: r.uint() as u32,
            sitemaps: r.uint() as u32,
            referrers: (0..r.uint().min(1_000))
                .map(|_| u32::from_be_bytes(r.array()))
                .collect(),
            sketches: (0..r.uint().min(1_000))
                .map(|_| {
                    let mut s = [0; SKETCH_LEN];
                    for h in &mut s {
                        *h = u32::from_be_bytes(r.array());
                    }
                    s
                })
                .collect(),
        }
    }
}

/// What the last fetch of a URL returned; the basis of a conditional GET.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Meta {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub content_hash: String,
    /// Unix milliseconds.
    pub last_fetched_at: u64,
    pub depth: u32,
}

/// A host's robots.txt as fetched, so that a change of our user agent or
/// parser applies to saved ones too.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SavedRobots {
    /// Unix milliseconds.
    pub fetched_at: u64,
    /// Empty if the host has none.
    pub body: String,
    /// What it says about AI.
    pub signals: Vec<String>,
}

impl Record for SavedRobots {
    fn encode(&self, w: &mut Writer) {
        w.uint(self.fetched_at);
        w.bytes(self.body.as_bytes());
        w.uint(self.signals.len() as u64);
        self.signals.iter().for_each(|s| w.bytes(s.as_bytes()));
    }
    fn decode(r: &mut Reader) -> SavedRobots {
        SavedRobots {
            fetched_at: r.uint(),
            body: r.string(),
            signals: (0..r.uint().min(64)).map(|_| r.string()).collect(),
        }
    }
}

impl Record for Meta {
    fn encode(&self, w: &mut Writer) {
        w.bytes(self.url.as_bytes());
        w.bytes(self.etag.as_deref().unwrap_or("").as_bytes());
        w.bytes(self.last_modified.as_deref().unwrap_or("").as_bytes());
        w.bytes(self.content_hash.as_bytes());
        w.uint(self.last_fetched_at);
        w.uint(self.depth.into());
    }
    fn decode(r: &mut Reader) -> Meta {
        let some = |s: String| Some(s).filter(|s| !s.is_empty());
        Meta {
            url: r.string(),
            etag: some(r.string()),
            last_modified: some(r.string()),
            content_hash: r.string(),
            last_fetched_at: r.uint(),
            depth: r.uint() as u32,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round<T: Record + PartialEq + std::fmt::Debug>(v: T) {
        assert_eq!(T::decode(&mut Reader(&v.to_vec())), v);
    }

    #[test]
    fn records_round_trip() {
        round(SavedRobots {
            fetched_at: 1_797_900_000_000,
            body: "User-agent: *\nDisallow: /x\n".into(),
            signals: vec!["robots:blocks:GPTBot".into(), "robots:license".into()],
        });
        round(SavedRobots::default());
        let key = FrontKey {
            tier: 3,
            host: u64::MAX - 1,
            seq: 1 << 40,
        };
        assert_eq!(FrontKey::from_bytes(&key.to_bytes()), key);
        round(Seen::Pending { key, cash: 0.5 });
        round(Seen::Leased);
        round(Seen::Done { generation: 300 });
        round(Lease {
            since_ms: 1_797_000_000_000,
            host: 7,
            item: Item {
                path: "/é?q=1".into(),
                https: true,
                sitemap: false,
                tier: 2,
                seq: 9,
                depth: 300,
                cash: 1e-9,
                attempts: 2,
                redirects: 1,
            },
        });
        round(HostRec {
            name: "a.test:8080".into(),
            domain: 1,
            next_allowed_ms: 5,
            dropped: 2,
        });
        round(DomainRec {
            name: "a.test".into(),
            generation: 2,
            admitted: 100,
            pending: 50,
            pages: 40,
            duplicates: 3,
            sitemaps: 1,
            referrers: vec![1, u32::MAX],
            sketches: vec![[7; SKETCH_LEN]],
        });
        round(Meta {
            url: "https://a.test/".into(),
            etag: Some("\"x\"".into()),
            last_modified: None,
            content_hash: "ab".into(),
            last_fetched_at: 9,
            depth: 3,
        });
        // Damaged records decode to something harmless.
        assert_eq!(
            HostRec::decode(&mut Reader(&[200, 1, b'x'])).next_allowed_ms,
            0
        );
    }
}
