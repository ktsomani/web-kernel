use super::*;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use xxhash_rust::xxh3::xxh3_64;

/// Self-deleting directory under the system temp dir (no extra crates).
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        static N: AtomicU64 = AtomicU64::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!("drum-test-{}-{tag}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A config whose buckets each get roughly `per_bucket` bytes.
fn small_config(buckets: usize, per_bucket: usize) -> DrumConfig {
    let probe = DrumConfig {
        buckets,
        ram_limit_bytes: 0,
    };
    DrumConfig {
        buckets,
        ram_limit_bytes: probe.fixed_overhead() + 1 + buckets * per_bucket,
    }
}

fn h(url: &str) -> u64 {
    xxh3_64(url.as_bytes())
}

/// Insert all, flush, and return what was reported as new.
fn run(drum: &mut Drum, urls: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    let mut sink = |_: u64, u: &str| out.push(u.to_owned());
    for u in urls {
        drum.insert(h(u), u, &mut sink).unwrap();
    }
    drum.flush(&mut sink).unwrap();
    out.sort();
    out
}

fn read_bucket(path: &Path) -> Vec<u64> {
    match fs::read(path) {
        Ok(bytes) => bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => panic!("{e}"),
    }
}

// ---- Partitioning and configuration --------------------------------------

#[test]
fn buckets_use_top_bits() {
    let shift = 64 - 64u32.trailing_zeros(); // K = 64
    assert_eq!(bucket_index(0, shift), 0);
    assert_eq!(bucket_index((1 << 58) - 1, shift), 0);
    assert_eq!(bucket_index(1 << 58, shift), 1);
    assert_eq!(bucket_index(u64::MAX, shift), 63);
    // K = 1: everything in bucket 0, no shift overflow.
    assert_eq!(bucket_index(u64::MAX, 64), 0);
}

#[test]
fn bucket_of_matches_configured_k() {
    let dir = TempDir::new("k");
    let d = Drum::open(&dir.0, DrumConfig::new(16, 8)).unwrap();
    assert_eq!(d.bucket_count(), 16);
    assert_eq!(d.bucket_of(0xF000_0000_0000_0000), 15);
    assert_eq!(d.bucket_of(0x0FFF_FFFF_FFFF_FFFF), 0);
}

#[test]
fn rejects_bad_configs() {
    let dir = TempDir::new("cfg");
    for k in [0, 3, 48, 8192] {
        assert!(Drum::open(&dir.0, DrumConfig::new(k, 64)).is_err(), "K={k}");
    }
    let err = Drum::open(&dir.0, DrumConfig::new(64, 513)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    // 1 MiB cannot give 4096 buckets the minimum each.
    assert!(Drum::open(&dir.0, DrumConfig::new(4096, 1)).is_err());
}

#[test]
fn max_and_default_configs_are_accepted() {
    let dir = TempDir::new("max");
    assert!(Drum::open(dir.0.join("a"), DrumConfig::new(64, 512)).is_ok());
    let d = Drum::open(dir.0.join("b"), DrumConfig::default()).unwrap();
    assert_eq!(d.bucket_count(), DEFAULT_BUCKETS);
}

// ---- check+update semantics ----------------------------------------------

#[test]
fn reports_new_urls_once_across_batches() {
    let dir = TempDir::new("basic");
    let mut d = Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();

    assert_eq!(
        run(&mut d, &["https://a.com/", "https://b.com/"]),
        ["https://a.com/", "https://b.com/"]
    );
    assert_eq!(
        run(&mut d, &["https://b.com/", "https://c.com/"]),
        ["https://c.com/"]
    );
    assert!(run(&mut d, &["https://a.com/", "https://c.com/"]).is_empty());

    let s = d.stats();
    assert_eq!(s.submitted, 6);
    assert_eq!(s.unique, 3);
    assert_eq!(s.disk_duplicates, 3);
    assert_eq!(s.batch_duplicates, 0);
}

#[test]
fn duplicates_within_a_batch_keep_the_first() {
    let dir = TempDir::new("batch");
    let mut d = Drum::open(&dir.0, small_config(1, 8 * 1024)).unwrap();
    let mut got = Vec::new();
    let mut sink = |k: u64, u: &str| got.push((k, u.to_owned()));
    // Same hash, different payloads: insertion order decides the winner.
    d.insert(42, "first", &mut sink).unwrap();
    d.insert(7, "other", &mut sink).unwrap();
    d.insert(42, "second", &mut sink).unwrap();
    d.insert(42, "third", &mut sink).unwrap();
    assert_eq!(d.pending(), 4);
    d.flush(&mut sink).unwrap();

    // Reported in ascending hash order.
    assert_eq!(got, [(7, "other".to_owned()), (42, "first".to_owned())]);
    assert_eq!(d.stats().batch_duplicates, 2);
    assert_eq!(d.pending(), 0);
}

#[test]
fn flush_with_nothing_buffered_does_no_io() {
    let dir = TempDir::new("empty");
    let mut d = Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();
    d.flush(&mut |_, _| panic!("nothing to report")).unwrap();
    assert_eq!(d.stats().merge_passes, 0);
    assert_eq!(d.disk_bytes().unwrap(), 0);
}

#[test]
fn all_duplicate_batch_leaves_file_untouched() {
    let dir = TempDir::new("nochange");
    let mut d = Drum::open(&dir.0, small_config(1, 8 * 1024)).unwrap();
    run(&mut d, &["x", "y"]);
    let before = fs::metadata(d.bucket_file(0)).unwrap().modified().unwrap();
    assert!(run(&mut d, &["y", "x"]).is_empty());
    let after = fs::metadata(d.bucket_file(0)).unwrap().modified().unwrap();
    assert_eq!(before, after);
}

#[test]
fn state_survives_reopen() {
    let dir = TempDir::new("reopen");
    {
        let mut d = Drum::open(&dir.0, small_config(8, 8 * 1024)).unwrap();
        assert_eq!(run(&mut d, &["u1", "u2", "u3"]).len(), 3);
    }
    let mut d = Drum::open(&dir.0, small_config(8, 8 * 1024)).unwrap();
    assert_eq!(run(&mut d, &["u2", "u4", "u3", "u1"]), ["u4"]);
}

#[test]
fn bucket_files_are_sorted_unique_little_endian_and_correctly_routed() {
    let dir = TempDir::new("files");
    let mut d = Drum::open(&dir.0, small_config(8, 8 * 1024)).unwrap();
    let urls: Vec<String> = (0..3000)
        .map(|i| format!("https://site{}.com/{i}", i % 37))
        .collect();
    let refs: Vec<&str> = urls.iter().map(String::as_str).collect();
    run(&mut d, &refs);
    run(&mut d, &refs[..1000]); // re-submit some

    let mut total = 0;
    for b in 0..8 {
        let hashes = read_bucket(&d.bucket_file(b));
        assert!(
            hashes.windows(2).all(|w| w[0] < w[1]),
            "bucket {b} not strictly ascending"
        );
        assert!(
            hashes.iter().all(|&x| d.bucket_of(x) == b),
            "bucket {b} holds a foreign hash"
        );
        total += hashes.len();
    }
    assert_eq!(total, 3000);
    assert_eq!(d.disk_bytes().unwrap(), 8 * 3000);
    let raw = fs::read(d.bucket_file(0)).unwrap();
    assert_eq!(&raw[..8], &read_bucket(&d.bucket_file(0))[0].to_le_bytes());
}

#[test]
fn no_temp_files_remain_and_stale_ones_are_cleaned() {
    let dir = TempDir::new("tmp");
    {
        let mut d = Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();
        run(&mut d, &["a", "b", "c", "d", "e"]);
    }
    let names = || -> Vec<String> {
        fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect()
    };
    assert!(names().iter().all(|n| !n.ends_with(".tmp")));

    // Simulate a crash mid-merge: a half-written temp file.
    fs::write(dir.0.join("bucket_02.bin.tmp"), [1, 2, 3]).unwrap();
    let mut d = Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();
    assert!(names().iter().all(|n| !n.ends_with(".tmp")));
    assert!(run(&mut d, &["a", "b", "c", "d", "e"]).is_empty());
}

// ---- RAM ceiling ------------------------------------------------------------

#[test]
fn stays_strictly_under_ram_ceiling_and_matches_a_hashset() {
    let dir = TempDir::new("ram");
    let cfg = small_config(4, 6 * 1024);
    let mut d = Drum::open(&dir.0, cfg).unwrap();

    // Deterministic stream: ~50% repeats, mixed lengths.
    let mut model: HashSet<u64> = HashSet::new();
    let mut expected_new = Vec::new();
    let mut got = Vec::new();
    let mut sink = |_: u64, u: &str| got.push(u.to_owned());
    let mut x: u64 = 0x1234_5678;
    for _ in 0..40_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let id = x % 20_000;
        let url = format!(
            "https://h{}.example/{}{}",
            id % 97,
            id,
            "p".repeat((id % 50) as usize)
        );
        let k = h(&url);
        if model.insert(k) {
            expected_new.push(url.clone());
        }
        d.insert(k, &url, &mut sink).unwrap();
        assert!(
            d.stats().peak_ram_bytes < cfg.ram_limit_bytes,
            "peak {} >= ceiling {}",
            d.stats().peak_ram_bytes,
            cfg.ram_limit_bytes
        );
    }
    d.flush(&mut sink).unwrap();

    got.sort();
    expected_new.sort();
    assert_eq!(got, expected_new);
    let s = d.stats();
    assert_eq!(s.unique as usize, model.len());
    assert_eq!(s.submitted, 40_000);
    assert_eq!(s.unique + s.duplicates(), s.submitted);
    assert!(
        s.merge_passes > 40,
        "buffers should fill repeatedly, got {} passes",
        s.merge_passes
    );
    assert!(s.peak_ram_bytes < cfg.ram_limit_bytes);
    assert_eq!(d.disk_bytes().unwrap(), 8 * s.unique);
}

#[test]
fn each_bucket_stays_within_its_budget() {
    let dir = TempDir::new("budget");
    let mut d = Drum::open(&dir.0, small_config(2, 5000)).unwrap();
    let budget = d.bucket_budget();
    for i in 0..5000 {
        let u = format!("https://example.com/{i}");
        d.insert(h(&u), &u, &mut |_, _| {}).unwrap();
        for b in &d.buckets {
            assert!(b.charged_bytes() <= budget);
        }
    }
}

#[test]
fn oversized_url_is_refused_without_breaking_the_store() {
    let dir = TempDir::new("big");
    let mut d = Drum::open(&dir.0, small_config(1, 4096)).unwrap();
    let huge = "x".repeat(d.bucket_budget() + 1);
    let err = d.insert(1, &huge, &mut |_, _| {}).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(run(&mut d, &["still-works"]), ["still-works"]);
}

#[test]
fn buffers_are_allocated_once_for_steady_url_lengths() {
    let dir = TempDir::new("once");
    let mut d = Drum::open(&dir.0, small_config(1, 16 * 1024)).unwrap();
    let mut caps = HashSet::new();
    for i in 0..20_000 {
        let u = format!("https://example.com/item/{i:08}");
        d.insert(h(&u), &u, &mut |_, _| {}).unwrap();
        caps.insert((
            d.buckets[0].entries.capacity(),
            d.buckets[0].arena.capacity(),
        ));
    }
    assert!(d.stats().merge_passes > 20);
    // The first shape is from the default length guess; at most one
    // reshape once real lengths are known, then stable.
    assert!(caps.len() <= 2, "buffers reallocated {} times", caps.len());
}

#[test]
fn split_adapts_to_url_length_and_stays_in_budget() {
    let dir = TempDir::new("split");
    let mut d = Drum::open(&dir.0, small_config(1, 16 * 1024)).unwrap();
    let budget = d.bucket_budget();
    for len in [1, 80, 2048, budget - 16] {
        let (e, a) = d.split(len).unwrap();
        assert!(
            e >= 1 && a >= len && e * ENTRY_BYTES + a <= budget,
            "len {len}: {e} x 16 + {a}"
        );
    }
    assert!(d.split(budget).is_none());

    // Long URLs after short ones: the bucket reshapes instead of failing.
    run(&mut d, &["short-1", "short-2"]);
    let long = "L".repeat(budget / 2);
    assert_eq!(run(&mut d, &[&long]), std::slice::from_ref(&long));
    assert!(d.stats().peak_ram_bytes < small_config(1, 16 * 1024).ram_limit_bytes);
}

// ---- Failure handling -------------------------------------------------------

#[test]
fn failed_merge_keeps_the_buffer_for_retry() {
    let dir = TempDir::new("fail");
    let mut d = Drum::open(&dir.0, small_config(1, 8 * 1024)).unwrap();
    let mut got = Vec::new();
    let mut sink = |_: u64, u: &str| got.push(u.to_owned());
    d.insert(h("a"), "a", &mut sink).unwrap();
    d.insert(h("b"), "b", &mut sink).unwrap();

    // A directory where the bucket file should be makes the merge fail.
    fs::create_dir(d.bucket_file(0)).unwrap();
    assert!(d.flush(&mut sink).is_err());
    assert_eq!(d.pending(), 2);
    assert_eq!(d.stats().unique, 0);
    assert!(!tmp_path(&dir.0, 0).exists());

    fs::remove_dir(d.bucket_file(0)).unwrap();
    d.flush(&mut sink).unwrap();
    got.sort();
    assert_eq!(got, ["a", "b"]);
}

#[test]
fn reopening_with_a_different_k_is_refused() {
    let dir = TempDir::new("meta");
    Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();
    let err = Drum::open(&dir.0, small_config(8, 8 * 1024)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn truncated_bucket_file_is_refused_on_open() {
    let dir = TempDir::new("trunc");
    Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap();
    fs::write(dir.0.join("bucket_01.bin"), [0u8; 12]).unwrap();
    let err = Drum::open(&dir.0, small_config(4, 8 * 1024)).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn unsorted_bucket_file_is_detected_during_merge() {
    let dir = TempDir::new("unsorted");
    let mut d = Drum::open(&dir.0, small_config(1, 8 * 1024)).unwrap();
    let bad: Vec<u8> = [9u64, 3].iter().flat_map(|x| x.to_le_bytes()).collect();
    fs::write(d.bucket_file(0), bad).unwrap();
    d.insert(100, "u", &mut |_, _| {}).unwrap();
    let err = d.flush(&mut |_, _| {}).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(d.pending(), 1);
}

// ---- Bucket auto-sizing -----------------------------------------------------

#[test]
fn auto_buckets_gives_each_bucket_at_least_4_mib() {
    let mib = 1024 * 1024;
    for (ram_mb, k) in [
        (1, 1),
        (4, 1),
        (7, 1),
        (8, 2),
        (16, 4),
        (63, 8),
        (64, 16),
        (256, 64),
        (512, 64),
    ] {
        assert_eq!(auto_buckets(ram_mb * mib), k, "{ram_mb} MiB");
    }
    assert_eq!(auto_buckets(0), 1);
    for ram_mb in 1..=512 {
        let k = auto_buckets(ram_mb * mib);
        assert!(k.is_power_of_two() && k <= DEFAULT_BUCKETS);
        assert!(
            k == 1 || ram_mb * mib / k >= AUTO_BUCKET_BYTES,
            "{ram_mb} MiB -> {k}"
        );
    }
}

#[test]
fn auto_configs_open_at_every_supported_size() {
    let dir = TempDir::new("auto");
    for ram_mb in [1, 2, 8, 64, 512] {
        let cfg = DrumConfig::auto(ram_mb);
        assert!(
            Drum::open(dir.0.join(ram_mb.to_string()), cfg).is_ok(),
            "{ram_mb} MiB"
        );
    }
}
