//! DRUM: Disk Repository with Update Management (after IRLbot, Lee et al.,
//! WWW 2008), used here as the crawler's "have we seen this URL?" set.
//!
//! # Layout
//!
//! The 64-bit URL hash space is split into `K` buckets (a power of two) by
//! the hash's top `log2(K)` bits. Each bucket has:
//!
//! - an in-memory write buffer of `(hash, url)` pairs, and
//! - a file `bucket_XX.bin`: every hash ever accepted for that bucket, as
//!   packed little-endian `u64`s in ascending order, without duplicates.
//!
//! # check+update
//!
//! When a bucket's buffer would exceed its share of the RAM ceiling (or on
//! [`Drum::flush`]) the bucket runs one sequential pass:
//!
//! 1. sort the buffer by hash in place, dropping repeats within the batch;
//! 2. stream-merge it against `bucket_XX.bin`, writing the union to
//!    `bucket_XX.bin.tmp`;
//! 3. `sync_all()` the temp file and rename it over `bucket_XX.bin`
//!    (then sync the directory, on Unix);
//! 4. only then hand the genuinely unseen URLs to the caller's callback,
//!    and clear the buffer, so URL strings live no longer than one batch.
//!
//! A crash at any point leaves either the old or the new bucket file, never
//! a torn one; a leftover `.tmp` is removed on the next [`Drum::open`].
//! Because URLs are reported only after their hashes are durable, a crash
//! between the rename and the callback loses those reports rather than
//! repeating them (at-most-once). URLs still buffered when the process
//! stops are not on disk and were not reported: call [`Drum::flush`] before
//! shutting down.
//!
//! # Memory
//!
//! All buffered data lives in two allocations per bucket: a `Vec` of
//! 16-byte entries and one `String` arena holding the URL bytes. Their
//! *capacities* are charged against the ceiling, as are the two I/O buffers
//! a merge uses, so [`DrumStats::peak_ram_bytes`] is a strict upper bound on
//! what DRUM holds and is always below [`DrumConfig::ram_limit_bytes`].
//! Sorting is in place (`sort_unstable`), so a merge allocates nothing else.
//!
//! A bucket's two buffers are allocated once, at its full share, split by
//! the average URL length seen so far, and are never grown in place.
//! Growing by doubling would be cheaper to start with, but every bucket
//! grows in step, and the allocator keeps each outgrown block, so the
//! process would hold about 1.4× the ceiling while DRUM's count said 1×.
//!
//! # Caveat
//!
//! Identity is the 64-bit hash: two different URLs with the same hash are
//! treated as one. At 10⁹ URLs the chance of any collision is about 3%;
//! the cost is one URL never crawled.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::mem::size_of;
use std::path::{Path, PathBuf};

/// Default number of buckets.
pub const DEFAULT_BUCKETS: usize = 64;
/// Largest supported bucket count.
pub const MAX_BUCKETS: usize = 4096;
/// Largest supported RAM ceiling: 512 MiB.
pub const MAX_RAM_BYTES: usize = 512 * 1024 * 1024;
/// Smallest per-bucket buffer budget that a configuration may yield.
pub const MIN_BUCKET_BYTES: usize = 4 * 1024;
/// Size of each of the two buffered-I/O buffers used during a merge.
pub const IO_BUF_BYTES: usize = 64 * 1024;
/// Per-bucket buffer that [`auto_buckets`] aims to give every bucket.
pub const AUTO_BUCKET_BYTES: usize = 4 * 1024 * 1024;

/// A bucket count suited to a RAM ceiling: the largest power of two, at
/// most [`DEFAULT_BUCKETS`], that leaves every bucket at least
/// [`AUTO_BUCKET_BYTES`] of buffer (and never less than 1).
///
/// Each merge pass ends in an `fsync`, so a bucket with a small buffer
/// spends its time syncing: on 1.1M real Common Crawl URLs, a 4 MiB ceiling
/// split 64 ways took 31 s against 4.7 s for one bucket, while with
/// buffers of 4 MiB or more every K stayed within ~6% of the best.
/// More buckets are still worth having once RAM allows, because a merge
/// briefly needs a second copy of its bucket file on disk; with K buckets
/// that headroom is 1/K of the store.
pub fn auto_buckets(ram_limit_bytes: usize) -> usize {
    let fit = (ram_limit_bytes / AUTO_BUCKET_BYTES).max(1);
    // Largest power of two <= fit.
    let pow2 = 1usize << (usize::BITS - 1 - fit.leading_zeros());
    pow2.min(DEFAULT_BUCKETS)
}

const META_FILE: &str = "drum.meta";
/// Set in `Entry::len` during a merge to mark a URL as unseen.
const NEW_FLAG: u32 = 1 << 31;
/// Average URL length assumed before any URL has been seen.
const DEFAULT_AVG_URL_BYTES: usize = 80;

/// How to size a [`Drum`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrumConfig {
    /// Number of buckets, `K`: a power of two in `1..=MAX_BUCKETS`.
    pub buckets: usize,
    /// Hard ceiling, in bytes, on memory held by DRUM's buffers and merge
    /// I/O buffers. At most [`MAX_RAM_BYTES`].
    pub ram_limit_bytes: usize,
}

impl Default for DrumConfig {
    fn default() -> Self {
        DrumConfig {
            buckets: DEFAULT_BUCKETS,
            ram_limit_bytes: 64 * 1024 * 1024,
        }
    }
}

impl DrumConfig {
    /// `K` buckets under a ceiling of `mb` MiB.
    pub fn new(buckets: usize, ram_mb: usize) -> Self {
        DrumConfig {
            buckets,
            ram_limit_bytes: ram_mb.saturating_mul(1024 * 1024),
        }
    }

    /// A ceiling of `mb` MiB with the bucket count from [`auto_buckets`].
    pub fn auto(ram_mb: usize) -> Self {
        let ram_limit_bytes = ram_mb.saturating_mul(1024 * 1024);
        DrumConfig {
            buckets: auto_buckets(ram_limit_bytes),
            ram_limit_bytes,
        }
    }

    /// Memory charged regardless of how much is buffered: merge I/O buffers
    /// plus per-bucket bookkeeping.
    fn fixed_overhead(&self) -> usize {
        2 * IO_BUF_BYTES + self.buckets * size_of::<Bucket>() + size_of::<Drum>()
    }

    fn validate(&self) -> io::Result<usize> {
        let k = self.buckets;
        if k == 0 || k > MAX_BUCKETS || !k.is_power_of_two() {
            return Err(invalid_input(format!(
                "bucket count must be a power of two in 1..={MAX_BUCKETS}, got {k}"
            )));
        }
        if self.ram_limit_bytes > MAX_RAM_BYTES {
            return Err(invalid_input(format!(
                "RAM ceiling {} bytes exceeds the maximum of {MAX_RAM_BYTES}",
                self.ram_limit_bytes
            )));
        }
        // "- 1" keeps the total strictly below the ceiling.
        let per_bucket = self
            .ram_limit_bytes
            .checked_sub(self.fixed_overhead() + 1)
            .map_or(0, |b| b / k);
        if per_bucket < MIN_BUCKET_BYTES {
            return Err(invalid_input(format!(
                "RAM ceiling of {} bytes leaves {per_bucket} bytes per bucket for {k} buckets; \
                 need at least {MIN_BUCKET_BYTES}",
                self.ram_limit_bytes
            )));
        }
        Ok(per_bucket)
    }
}

/// Counters since [`Drum::open`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DrumStats {
    /// URLs passed to [`Drum::insert`].
    pub submitted: u64,
    /// URLs reported as unseen.
    pub unique: u64,
    /// Repeats found inside a single batch, before touching disk.
    pub batch_duplicates: u64,
    /// URLs whose hash was already in the bucket file.
    pub disk_duplicates: u64,
    /// check+update passes run (one per bucket flush with a non-empty buffer).
    pub merge_passes: u64,
    /// Bytes written to bucket temp files across all passes.
    pub bytes_written: u64,
    /// Highest memory DRUM held at once: buffer capacities plus fixed
    /// overhead. Always below the configured ceiling.
    pub peak_ram_bytes: usize,
}

impl DrumStats {
    /// URLs found to be duplicates, in a batch or on disk.
    pub fn duplicates(&self) -> u64 {
        self.batch_duplicates + self.disk_duplicates
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    hash: u64,
    off: u32,
    /// URL byte length; the top bit is [`NEW_FLAG`].
    len: u32,
}

const ENTRY_BYTES: usize = size_of::<Entry>();

#[derive(Debug, Default)]
struct Bucket {
    entries: Vec<Entry>,
    arena: String,
}

impl Bucket {
    fn charged_bytes(&self) -> usize {
        self.entries.capacity() * ENTRY_BYTES + self.arena.capacity()
    }

    fn url(&self, e: &Entry) -> &str {
        let start = e.off as usize;
        &self.arena[start..start + (e.len & !NEW_FLAG) as usize]
    }
}

/// A disk-backed set of 64-bit URL hashes with batched check+update.
pub struct Drum {
    dir: PathBuf,
    shift: u32,
    bucket_budget: usize,
    fixed_overhead: usize,
    buckets: Vec<Bucket>,
    buffered_bytes: usize,
    /// Sum of submitted URL lengths, to size buffers by the average.
    url_bytes: u64,
    stats: DrumStats,
}

impl fmt::Debug for Drum {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Drum")
            .field("dir", &self.dir)
            .field("buckets", &self.buckets.len())
            .field("bucket_budget", &self.bucket_budget)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl Drum {
    /// Open (or create) a DRUM store in `dir`.
    ///
    /// Reopening keeps every hash accepted before. The bucket count is
    /// recorded in `drum.meta` and must match on reopen, since changing it
    /// would route hashes to the wrong files.
    pub fn open(dir: impl AsRef<Path>, config: DrumConfig) -> io::Result<Drum> {
        let bucket_budget = config.validate()?;
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        check_or_write_meta(&dir, config.buckets)?;

        for i in 0..config.buckets {
            let tmp = tmp_path(&dir, i);
            match fs::remove_file(&tmp) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            match fs::metadata(bucket_path(&dir, i)) {
                Ok(m) if m.len() % 8 != 0 => {
                    return Err(invalid_data(format!(
                        "{} is {} bytes, not a multiple of 8",
                        bucket_path(&dir, i).display(),
                        m.len()
                    )))
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }

        let fixed_overhead = config.fixed_overhead();
        let mut buckets = Vec::with_capacity(config.buckets);
        buckets.resize_with(config.buckets, Bucket::default);
        Ok(Drum {
            dir,
            shift: 64 - config.buckets.trailing_zeros(),
            bucket_budget,
            fixed_overhead,
            buckets,
            buffered_bytes: 0,
            url_bytes: 0,
            stats: DrumStats {
                peak_ram_bytes: fixed_overhead,
                ..DrumStats::default()
            },
        })
    }

    /// Which bucket a hash belongs to: its top `log2(K)` bits.
    pub fn bucket_of(&self, hash: u64) -> usize {
        bucket_index(hash, self.shift)
    }

    /// Number of buckets, `K`.
    pub fn bucket_count(&self) -> usize {
        self.buckets.len()
    }

    /// Bytes of buffer each bucket may hold before it must be merged.
    pub fn bucket_budget(&self) -> usize {
        self.bucket_budget
    }

    /// URLs buffered and not yet checked against disk.
    pub fn pending(&self) -> usize {
        self.buckets.iter().map(|b| b.entries.len()).sum()
    }

    pub fn stats(&self) -> DrumStats {
        self.stats
    }

    /// Path of bucket `i`'s hash file.
    pub fn bucket_file(&self, i: usize) -> PathBuf {
        bucket_path(&self.dir, i)
    }

    /// Total size of all bucket files: 8 bytes per unique hash stored.
    pub fn disk_bytes(&self) -> io::Result<u64> {
        let mut total = 0;
        for i in 0..self.buckets.len() {
            match fs::metadata(bucket_path(&self.dir, i)) {
                Ok(m) => total += m.len(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }

    /// Queue `url` (whose canonical hash is `hash`) for deduplication.
    ///
    /// If its bucket's buffer is full, that bucket is merged first and
    /// `on_new(hash, url)` is called for each URL in it that was never seen
    /// before, in ascending hash order. The `&str` borrows DRUM's buffer and
    /// is gone after the call: copy it if you need to keep it.
    ///
    /// On error the buffer is left intact (nothing reported, nothing lost
    /// from memory) and `url` is not queued; the call can be retried.
    pub fn insert<F>(&mut self, hash: u64, url: &str, on_new: &mut F) -> io::Result<()>
    where
        F: FnMut(u64, &str),
    {
        let b = self.bucket_of(hash);
        if !self.fits(b, url.len()) {
            if !self.buckets[b].entries.is_empty() {
                self.flush_bucket(b, on_new)?;
            }
            self.reshape(b, url.len())?;
        }
        self.url_bytes += url.len() as u64;
        let bucket = &mut self.buckets[b];
        let off = bucket.arena.len() as u32;
        bucket.arena.push_str(url);
        bucket.entries.push(Entry {
            hash,
            off,
            len: url.len() as u32,
        });
        self.stats.submitted += 1;
        Ok(())
    }

    /// Run check+update on every bucket with buffered URLs, reporting
    /// unseen ones to `on_new`. Call before shutdown.
    pub fn flush<F>(&mut self, on_new: &mut F) -> io::Result<()>
    where
        F: FnMut(u64, &str),
    {
        for b in 0..self.buckets.len() {
            self.flush_bucket(b, on_new)?;
        }
        Ok(())
    }

    /// Run check+update on bucket `b`.
    pub fn flush_bucket<F>(&mut self, b: usize, on_new: &mut F) -> io::Result<()>
    where
        F: FnMut(u64, &str),
    {
        let path = bucket_path(&self.dir, b);
        let tmp = tmp_path(&self.dir, b);
        let bucket = &mut self.buckets[b];
        if bucket.entries.is_empty() {
            return Ok(());
        }

        // Ties broken by arena offset, i.e. insertion order, so the first
        // occurrence of a repeated URL is the one kept.
        bucket.entries.sort_unstable_by_key(|e| (e.hash, e.off));

        let outcome = match merge(&path, &tmp, &mut bucket.entries) {
            Ok(o) => o,
            Err(e) => {
                for entry in &mut bucket.entries {
                    entry.len &= !NEW_FLAG;
                }
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        // The rename is the commit point: from here the hashes are on disk,
        // so the URLs are reported even if the directory sync fails (that
        // error is returned afterwards). A retry would see them as seen.
        let dir_synced = if outcome.new > 0 {
            sync_dir(&self.dir)
        } else {
            Ok(())
        };

        // Hashes are durable; now hand over the unseen URLs.
        for e in bucket.entries.iter().filter(|e| e.len & NEW_FLAG != 0) {
            on_new(e.hash, bucket.url(e));
        }
        bucket.entries.clear();
        bucket.arena.clear();

        self.stats.unique += outcome.new;
        self.stats.batch_duplicates += outcome.batch_duplicates;
        self.stats.disk_duplicates += outcome.disk_duplicates;
        self.stats.merge_passes += 1;
        self.stats.bytes_written += outcome.bytes_written;
        dir_synced
    }

    /// Whether bucket `b` can take one more URL of `len` bytes without
    /// allocating.
    fn fits(&self, b: usize, len: usize) -> bool {
        let bucket = &self.buckets[b];
        bucket.entries.len() < bucket.entries.capacity()
            && bucket.arena.len() + len <= bucket.arena.capacity()
    }

    /// How to split one bucket's budget between entries and URL bytes so
    /// both fill at about the same time, given the average URL length seen
    /// so far. The arena gets at least `min_arena` bytes.
    fn split(&self, min_arena: usize) -> Option<(usize, usize)> {
        let budget = self.bucket_budget;
        let avg = match self.stats.submitted {
            0 => DEFAULT_AVG_URL_BYTES,
            n => ((self.url_bytes / n) as usize).max(1),
        };
        let mut entries = budget / (ENTRY_BYTES + avg);
        let mut arena = budget - entries * ENTRY_BYTES;
        if arena < min_arena {
            arena = min_arena;
            entries = budget.checked_sub(arena)? / ENTRY_BYTES;
        }
        (entries > 0 && min_arena < NEW_FLAG as usize).then_some((entries, arena))
    }

    /// Give empty bucket `b` its buffers, sized to its full budget, so it
    /// can take a URL of `len` bytes. Buffers are allocated once and kept;
    /// they are only replaced when the observed average URL length has
    /// drifted enough to change the split by more than 25%, or `len` does
    /// not fit. Never growing a live buffer avoids the allocator keeping
    /// every outgrown block, which would hold far more than the budget.
    fn reshape(&mut self, b: usize, len: usize) -> io::Result<()> {
        let (entries, arena) = self.split(len).ok_or_else(|| {
            invalid_input(format!(
                "a {len}-byte URL cannot fit in a bucket budget of {} bytes",
                self.bucket_budget
            ))
        })?;
        let bucket = &mut self.buckets[b];
        debug_assert!(bucket.entries.is_empty() && bucket.arena.is_empty());
        let have = bucket.entries.capacity();
        if have > 0 && bucket.arena.capacity() >= len && have.abs_diff(entries) * 4 <= entries {
            return Ok(());
        }

        let before = bucket.charged_bytes();
        // Free first so old and new buffers never coexist.
        bucket.entries = Vec::new();
        bucket.arena = String::new();
        bucket.entries.reserve_exact(entries);
        bucket.arena.reserve_exact(arena);
        let after = bucket.charged_bytes();
        debug_assert!(
            after <= self.bucket_budget,
            "bucket {b}: {after} > {}",
            self.bucket_budget
        );

        self.buffered_bytes = self.buffered_bytes - before + after;
        self.stats.peak_ram_bytes = self
            .stats
            .peak_ram_bytes
            .max(self.buffered_bytes + self.fixed_overhead);
        Ok(())
    }
}

fn bucket_index(hash: u64, shift: u32) -> usize {
    // With K = 1 the shift is 64, which `>>` would reject.
    hash.checked_shr(shift).unwrap_or(0) as usize
}

struct MergeOutcome {
    new: u64,
    batch_duplicates: u64,
    disk_duplicates: u64,
    bytes_written: u64,
}

/// Merge sorted `entries` into the bucket file at `path` via `tmp`, marking
/// unseen entries with [`NEW_FLAG`]. Leaves `path` untouched if nothing is new.
fn merge(path: &Path, tmp: &Path, entries: &mut [Entry]) -> io::Result<MergeOutcome> {
    let mut disk = HashReader::open(path)?;
    let mut out = BufWriter::with_capacity(IO_BUF_BYTES, File::create(tmp)?);
    let mut outcome = MergeOutcome {
        new: 0,
        batch_duplicates: 0,
        disk_duplicates: 0,
        bytes_written: 0,
    };

    let mut next_disk = disk.next()?;
    let mut prev: Option<u64> = None;
    for e in entries.iter_mut() {
        if prev == Some(e.hash) {
            outcome.batch_duplicates += 1;
            continue;
        }
        prev = Some(e.hash);

        while let Some(d) = next_disk.filter(|&d| d < e.hash) {
            out.write_all(&d.to_le_bytes())?;
            next_disk = disk.next()?;
        }
        if next_disk == Some(e.hash) {
            // Written when the loop above moves past it.
            outcome.disk_duplicates += 1;
            continue;
        }
        out.write_all(&e.hash.to_le_bytes())?;
        e.len |= NEW_FLAG;
        outcome.new += 1;
    }
    while let Some(d) = next_disk {
        out.write_all(&d.to_le_bytes())?;
        next_disk = disk.next()?;
    }

    let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
    file.sync_all()?;
    outcome.bytes_written = file.metadata()?.len();
    drop(file);
    drop(disk);

    if outcome.new == 0 {
        fs::remove_file(tmp)?;
    } else {
        fs::rename(tmp, path)?;
    }
    Ok(outcome)
}

/// Sequential reader over a bucket file that checks the sort invariant.
struct HashReader {
    inner: Option<BufReader<File>>,
    remaining: u64,
    last: Option<u64>,
    path: PathBuf,
}

impl HashReader {
    fn open(path: &Path) -> io::Result<HashReader> {
        let (inner, remaining) = match File::open(path) {
            Ok(f) => {
                let len = f.metadata()?.len();
                if len % 8 != 0 {
                    return Err(invalid_data(format!(
                        "{} is {len} bytes, not a multiple of 8",
                        path.display()
                    )));
                }
                (Some(BufReader::with_capacity(IO_BUF_BYTES, f)), len / 8)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (None, 0),
            Err(e) => return Err(e),
        };
        Ok(HashReader {
            inner,
            remaining,
            last: None,
            path: path.to_path_buf(),
        })
    }

    fn next(&mut self) -> io::Result<Option<u64>> {
        let Some(r) = self.inner.as_mut().filter(|_| self.remaining > 0) else {
            return Ok(None);
        };
        let mut buf = [0u8; 8];
        r.read_exact(&mut buf)?;
        self.remaining -= 1;
        let h = u64::from_le_bytes(buf);
        if self.last.is_some_and(|l| l >= h) {
            return Err(invalid_data(format!(
                "{} is not strictly ascending",
                self.path.display()
            )));
        }
        self.last = Some(h);
        Ok(Some(h))
    }
}

fn bucket_path(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("bucket_{i:02}.bin"))
}

fn tmp_path(dir: &Path, i: usize) -> PathBuf {
    dir.join(format!("bucket_{i:02}.bin.tmp"))
}

fn check_or_write_meta(dir: &Path, buckets: usize) -> io::Result<()> {
    let path = dir.join(META_FILE);
    let expected = format!("drum v1\nbuckets {buckets}\n");
    match fs::read_to_string(&path) {
        Ok(found) if found == expected => Ok(()),
        Ok(found) => Err(invalid_input(format!(
            "{} describes a different store ({:?}); expected {buckets} buckets",
            path.display(),
            found.trim()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut f = File::create(&path)?;
            f.write_all(expected.as_bytes())?;
            f.sync_all()?;
            sync_dir(dir)
        }
        Err(e) => Err(e),
    }
}

/// Make a rename in `dir` durable. Windows offers no portable way to sync a
/// directory; NTFS journals the rename itself.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

fn invalid_input(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn invalid_data(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[cfg(test)]
mod tests;
