//! `drum-frontier` command-line tool.
//!
//! ```text
//! drum-frontier bench-synth [--count N] [--ram-mb M] [--buckets K]
//!                           [--dup-ratio R] [--seed S] [--dir PATH] [--keep]
//! drum-frontier crawl URL... [--out DIR] [--sign-key bot.pem] ...   (needs --features crawl)
//! drum-frontier bench-cc FILE.gz [--ram-mb M] [--buckets K] [--limit N]
//!                        [--dir PATH] [--keep]      (needs --features bench-cc)
//! ```

// Off by default: it held more memory than the system allocator and was no
// faster (README, "v2 on a hostile web").
#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use drum_frontier::drum::auto_buckets;
use drum_frontier::drum::{Drum, DrumConfig, DrumStats, MAX_RAM_BYTES};
use drum_frontier::url_norm::normalize;

#[cfg(feature = "bench-cc")]
mod bench_cc;
#[cfg(feature = "census")]
mod census_cli;
#[cfg(feature = "crawl")]
mod crawl_cli;
#[cfg(feature = "deep")]
mod deep_cli;
#[cfg(feature = "serve")]
mod serve_cli;
mod sysmem;

use sysmem::peak_rss_bytes;

const TOP_USAGE: &str = "\
usage: drum-frontier <command> [options]

commands:
  bench-synth   DRUM on synthetic URLs with a known duplicate share
  crawl         polite async crawl from seed URLs
                (build with `--features crawl`)
  crawl --state-dir DIR
                deep crawl over a frontier on disk; stops and resumes
                (build with `--features deep`)
  serve         Live Inspector API: stream one URL's crawl stages as SSE
                (build with `--features serve`)
  bench-cc      DRUM vs SQLite on a Common Crawl CDX .gz file
                (build with `--features bench-cc`)
  census        polite one-pass survey of a Tranco list: robots.txt AI
                directives, blocks, 402s, soft blocks, near-duplicates
                (build with `--features census`)
  census-report summarize a census's results.jsonl into report.md
                (build with `--features census`)

Run `drum-frontier <command> --help` for a command's options.
";

const USAGE: &str = "\
usage: drum-frontier bench-synth [options]

Generate synthetic URLs with a known share of duplicates, push them through
url_norm + DRUM, and report throughput, unique count, disk size and memory.

options:
  --count N        URLs to generate                  (default 5000000)
  --ram-mb M       DRUM RAM ceiling in MiB, max 512  (default 64)
  --buckets K      bucket count, power of two, or `auto`  (default auto:
                   largest K giving each bucket >= 4 MiB, max 64)
  --dup-ratio R    share of duplicates, 0..1         (default 0.4)
  --seed S         generator seed                    (default 1)
  --dir PATH       store directory; must be empty or absent
                   (default: a new folder under the temp dir, removed after)
  --keep           keep the store directory afterwards
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("bench-synth") => match BenchOptions::parse(&args[1..]).and_then(|o| bench(&o)) {
            Ok(true) => ExitCode::SUCCESS,
            Ok(false) => ExitCode::FAILURE,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(2)
            }
        },
        #[cfg(feature = "bench-cc")]
        Some("bench-cc") => bench_cc::main(&args[1..]),
        #[cfg(feature = "bench-cc")]
        Some(bench_cc::WORKER_COMMAND) => bench_cc::worker_main(&args[1..]),
        // `--state-dir` selects the deep crawler; without it, `crawl` is
        // the single-run one with its own options and output files.
        Some("crawl") if args.iter().any(|a| a == "--state-dir") => {
            #[cfg(feature = "deep")]
            return deep_cli::main(&args[1..]);
            #[cfg(not(feature = "deep"))]
            {
                eprintln!(
                    "error: crawl --state-dir is not built in; rebuild with\n  \
                     cargo run --release --features deep -- crawl --state-dir DIR URL"
                );
                ExitCode::from(2)
            }
        }
        #[cfg(feature = "crawl")]
        Some("crawl") => crawl_cli::main(&args[1..]),
        #[cfg(feature = "serve")]
        Some("serve") => serve_cli::main(&args[1..]),
        #[cfg(feature = "census")]
        Some("census") => census_cli::main(&args[1..]),
        #[cfg(feature = "census")]
        Some("census-report") => census_cli::report_main(&args[1..]),
        #[cfg(not(feature = "census"))]
        Some("census" | "census-report") => {
            eprintln!(
                "error: census is not built in; rebuild with\n  \
                 cargo run --release --features census -- census --input tranco.csv"
            );
            ExitCode::from(2)
        }
        #[cfg(not(feature = "serve"))]
        Some("serve") => {
            eprintln!(
                "error: serve is not built in; rebuild with\n  \
                 cargo run --release --features serve -- serve"
            );
            ExitCode::from(2)
        }
        #[cfg(not(feature = "crawl"))]
        Some("crawl") => {
            eprintln!(
                "error: crawl is not built in; rebuild with\n  \
                 cargo run --release --features crawl -- crawl URL"
            );
            ExitCode::from(2)
        }
        #[cfg(not(feature = "bench-cc"))]
        Some("bench-cc") => {
            eprintln!(
                "error: bench-cc is not built in; rebuild with\n  \
                 cargo run --release --features bench-cc -- bench-cc FILE.gz"
            );
            ExitCode::from(2)
        }
        Some("-h" | "--help" | "help") => {
            print!("{TOP_USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown command `{other}`\n\n{TOP_USAGE}");
            ExitCode::from(2)
        }
        None => {
            eprint!("{TOP_USAGE}");
            ExitCode::from(2)
        }
    }
}

#[derive(Debug, Clone)]
struct BenchOptions {
    count: u64,
    ram_mb: usize,
    /// `None`: pick from the RAM ceiling with `auto_buckets`.
    buckets: Option<usize>,
    dup_ratio: f64,
    seed: u64,
    dir: Option<PathBuf>,
    keep: bool,
}

impl Default for BenchOptions {
    fn default() -> Self {
        BenchOptions {
            count: 5_000_000,
            ram_mb: 64,
            buckets: None,
            dup_ratio: 0.4,
            seed: 1,
            dir: None,
            keep: false,
        }
    }
}

impl BenchOptions {
    fn parse(args: &[String]) -> Result<BenchOptions, String> {
        let mut o = BenchOptions::default();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            if flag == "--keep" {
                o.keep = true;
                continue;
            }
            if flag == "-h" || flag == "--help" {
                return Err(USAGE.to_owned());
            }
            let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            let bad = |e: &dyn std::fmt::Display| format!("{flag} {value}: {e}");
            match flag.as_str() {
                "--count" => o.count = parse_count(value).map_err(|e| bad(&e))?,
                "--ram-mb" => o.ram_mb = value.parse().map_err(|e| bad(&e))?,
                "--buckets" => o.buckets = parse_buckets(value).map_err(|e| bad(&e))?,
                "--dup-ratio" => o.dup_ratio = value.parse().map_err(|e| bad(&e))?,
                "--seed" => o.seed = value.parse().map_err(|e| bad(&e))?,
                "--dir" => o.dir = Some(PathBuf::from(value)),
                _ => return Err(format!("unknown option `{flag}`\n\n{USAGE}")),
            }
        }
        if !(0.0..1.0).contains(&o.dup_ratio) {
            return Err(format!(
                "--dup-ratio must be in [0, 1), got {}",
                o.dup_ratio
            ));
        }
        if o.ram_mb * 1024 * 1024 > MAX_RAM_BYTES {
            return Err(format!("--ram-mb is at most {}", MAX_RAM_BYTES >> 20));
        }
        Ok(o)
    }
}

/// Accepts `5000000`, `5_000_000` or `5,000,000`.
fn parse_count(s: &str) -> Result<u64, std::num::ParseIntError> {
    s.chars()
        .filter(|c| *c != '_' && *c != ',')
        .collect::<String>()
        .parse()
}

/// `--buckets` value: `auto` (→ `None`) or a count.
fn parse_buckets(s: &str) -> Result<Option<usize>, std::num::ParseIntError> {
    if s.eq_ignore_ascii_case("auto") {
        Ok(None)
    } else {
        s.parse().map(Some)
    }
}

/// The bucket count to use: the one given, or [`auto_buckets`] for the ceiling.
fn resolve_buckets(buckets: Option<usize>, ram_mb: usize) -> usize {
    buckets.unwrap_or_else(|| auto_buckets(ram_mb.saturating_mul(1024 * 1024)))
}

/// Deterministic, dependency-free PRNG (SplitMix64).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..n`.
    fn below(&mut self, n: u64) -> u64 {
        ((self.next_u64() as u128 * n as u128) >> 64) as u64
    }

    fn chance(&mut self, p: f64) -> bool {
        ((self.next_u64() >> 11) as f64) < p * (1u64 << 53) as f64
    }
}

/// Synthetic URL number `idx`, written in one of four spellings that all
/// canonicalize to the same URL. Duplicates therefore exercise url_norm
/// (case, default port, fragment, tracking params, param order) and not
/// just byte-identical repeats.
fn write_url(buf: &mut String, idx: u64, spelling: u64) {
    buf.clear();
    let site = (idx.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40) % 50_000;
    let _ = match spelling {
        0 => write!(buf, "https://www.site{site}.com/c/{idx}/item?id={idx}&ref=feed"),
        1 => write!(buf, "HTTPS://WWW.SITE{site}.COM/c/{idx}/item?id={idx}&ref=feed"),
        2 => write!(
            buf,
            "https://www.site{site}.com/c/{idx}/item?utm_source=mail&id={idx}&fbclid=x{idx}&ref=feed"
        ),
        _ => write!(buf, "https://www.site{site}.com:443/c/{idx}/item?ref=feed&id={idx}#reviews"),
    };
}

struct BenchReport {
    elapsed: Duration,
    drum_time: Duration,
    expected_unique: u64,
    reported_unique: u64,
    stats: DrumStats,
    disk_bytes: u64,
    ram_limit: usize,
    peak_rss: Option<u64>,
}

fn run_bench(o: &BenchOptions, dir: &std::path::Path) -> Result<BenchReport, String> {
    let config = DrumConfig::new(resolve_buckets(o.buckets, o.ram_mb), o.ram_mb);
    let mut drum =
        Drum::open(dir, config).map_err(|e| format!("opening {}: {e}", dir.display()))?;

    let mut rng = SplitMix64(o.seed);
    let mut minted: u64 = 0; // distinct URLs generated so far
    let mut reported: u64 = 0;
    let mut on_new = |_: u64, _: &str| reported += 1;
    let mut buf = String::with_capacity(256);
    let mut drum_time = Duration::ZERO;

    let start = Instant::now();
    for _ in 0..o.count {
        let idx = if minted > 0 && rng.chance(o.dup_ratio) {
            rng.below(minted)
        } else {
            minted += 1;
            minted - 1
        };
        write_url(&mut buf, idx, rng.below(4));
        let url = normalize(&buf).map_err(|e| format!("generator produced {buf:?}: {e}"))?;

        let t = Instant::now();
        drum.insert(url.key(), url.as_str(), &mut on_new)
            .map_err(|e| format!("insert: {e}"))?;
        drum_time += t.elapsed();
    }
    let t = Instant::now();
    drum.flush(&mut on_new).map_err(|e| format!("flush: {e}"))?;
    drum_time += t.elapsed();
    let elapsed = start.elapsed();

    Ok(BenchReport {
        elapsed,
        drum_time,
        expected_unique: minted,
        reported_unique: reported,
        stats: drum.stats(),
        disk_bytes: drum.disk_bytes().map_err(|e| e.to_string())?,
        ram_limit: config.ram_limit_bytes,
        peak_rss: peak_rss_bytes(),
    })
}

/// Runs the benchmark and prints a report. `Ok(false)` if the result is wrong.
fn bench(o: &BenchOptions) -> Result<bool, String> {
    let (dir, temp) = match &o.dir {
        Some(d) => {
            if d.exists() && d.read_dir().map_err(|e| e.to_string())?.next().is_some() {
                return Err(format!("{} is not empty", d.display()));
            }
            (d.clone(), false)
        }
        None => {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let d = std::env::temp_dir().join(format!("drum-bench-{}-{nanos}", std::process::id()));
            (d, true)
        }
    };

    println!(
        "bench-synth: {} URLs, {:.0}% duplicates, K={}{}, RAM ceiling {} MiB",
        group(o.count),
        o.dup_ratio * 100.0,
        resolve_buckets(o.buckets, o.ram_mb),
        if o.buckets.is_none() { " (auto)" } else { "" },
        o.ram_mb
    );
    println!("  store: {}", dir.display());

    let result = run_bench(o, &dir);
    if !o.keep && (temp || result.is_ok()) {
        let _ = std::fs::remove_dir_all(&dir);
    }
    let r = result?;

    let secs = r.elapsed.as_secs_f64();
    let s = &r.stats;
    let ok = r.reported_unique == r.expected_unique
        && s.unique == r.expected_unique
        && r.disk_bytes == 8 * s.unique
        && s.peak_ram_bytes < r.ram_limit;

    println!();
    println!(
        "  elapsed            {secs:.2} s  (DRUM {:.2} s, generate+normalize {:.2} s)",
        r.drum_time.as_secs_f64(),
        secs - r.drum_time.as_secs_f64()
    );
    println!(
        "  throughput         {} URLs/s end to end",
        group((o.count as f64 / secs) as u64)
    );
    println!(
        "                     {} URLs/s inside DRUM",
        group((o.count as f64 / r.drum_time.as_secs_f64().max(1e-9)) as u64)
    );
    println!(
        "  unique             {}  (generator minted {}) {}",
        group(r.reported_unique),
        group(r.expected_unique),
        if r.reported_unique == r.expected_unique {
            "OK"
        } else {
            "MISMATCH"
        }
    );
    println!(
        "  duplicates         {}  ({} in-batch, {} on disk) = {:.1}%",
        group(s.duplicates()),
        group(s.batch_duplicates),
        group(s.disk_duplicates),
        100.0 * s.duplicates() as f64 / o.count.max(1) as f64
    );
    println!(
        "  merge passes       {}  ({} written in total)",
        group(s.merge_passes),
        human_bytes(s.bytes_written)
    );
    println!(
        "  disk size          {}  ({} bytes = 8 x unique)",
        human_bytes(r.disk_bytes),
        group(r.disk_bytes)
    );
    println!(
        "  DRUM peak RAM      {} bytes < {} ceiling ({} spare)",
        group(s.peak_ram_bytes as u64),
        group(r.ram_limit as u64),
        group((r.ram_limit - s.peak_ram_bytes.min(r.ram_limit)) as u64)
    );
    match r.peak_rss {
        Some(b) => println!("  process peak RSS   {}", human_bytes(b)),
        None => println!("  process peak RSS   unavailable on this platform"),
    }
    if o.keep {
        println!("\n  kept store at {}", dir.display());
    }
    if !ok {
        eprintln!("\nerror: result check failed");
    }
    Ok(ok)
}

fn group(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn human_bytes(b: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_of_one_url_canonicalize_together() {
        let mut buf = String::new();
        for idx in [0, 1, 99_999, u64::MAX / 3] {
            let mut keys = Vec::new();
            for s in 0..4 {
                write_url(&mut buf, idx, s);
                keys.push(normalize(&buf).unwrap().key());
            }
            assert!(keys.windows(2).all(|w| w[0] == w[1]), "idx {idx}: {keys:?}");
        }
    }

    #[test]
    fn small_bench_is_exact() {
        let o = BenchOptions {
            count: 60_000,
            ram_mb: 1,
            buckets: Some(8),
            ..BenchOptions::default()
        };
        let dir = std::env::temp_dir().join(format!("drum-bench-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let r = run_bench(&o, &dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(r.reported_unique, r.expected_unique);
        assert_eq!(r.stats.unique, r.expected_unique);
        assert_eq!(r.disk_bytes, 8 * r.expected_unique);
        assert!(r.stats.peak_ram_bytes < r.ram_limit);
        let dup_share = 1.0 - r.expected_unique as f64 / o.count as f64;
        assert!(
            (dup_share - 0.4).abs() < 0.01,
            "duplicate share {dup_share}"
        );
        assert!(r.stats.merge_passes > 8, "1 MiB should force many passes");
    }

    #[test]
    fn parses_options() {
        let args: Vec<String> = ["--count", "5,000,000", "--ram-mb", "64", "--keep"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let o = BenchOptions::parse(&args).unwrap();
        assert_eq!(o.count, 5_000_000);
        assert_eq!(o.ram_mb, 64);
        assert!(o.keep);
        assert!(BenchOptions::parse(&["--ram-mb".into(), "1024".into()]).is_err());
        assert!(BenchOptions::parse(&["--dup-ratio".into(), "1.5".into()]).is_err());
        assert!(BenchOptions::parse(&["--count".into()]).is_err());
        assert!(BenchOptions::parse(&["--bogus".into(), "1".into()]).is_err());
    }

    #[test]
    fn formats_numbers() {
        assert_eq!(group(0), "0");
        assert_eq!(group(1234567), "1,234,567");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(24 * 1024 * 1024), "24.0 MiB");
    }
}
