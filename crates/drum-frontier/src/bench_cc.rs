//! `bench-cc`: DRUM vs a SQLite baseline on a real Common Crawl CDX index file.
//!
//! The file is stream-decompressed (`flate2::MultiGzDecoder` behind
//! `BufReader`s, so memory stays constant however big it is). Each line's URL
//! goes through `url_norm`, and the identical stream of canonical
//! `(hash, url)` pairs is fed to:
//!
//! - **DRUM**, with the given RAM ceiling and bucket count;
//! - **SQLite**: one table `seen (h INTEGER PRIMARY KEY)` keyed on the same
//!   64-bit hash, `INSERT OR IGNORE`, WAL journal, `synchronous = FULL`
//!   (DRUM fsyncs every merge, so both are crash-safe per commit), commits
//!   every 100,000 rows, page cache capped at the same RAM ceiling, no mmap.
//!
//! A third run that only decompresses, parses and normalizes is the floor
//! both engines sit on. Every run is a separate child process of this binary
//! so each one's peak RSS is its own.
//!
//! # Getting a real CDX file (free, no account)
//!
//! Common Crawl index shards are ZipNum files: thousands of gzip members
//! back to back, one CDX record per line (`urlkey timestamp {json}`). A whole
//! shard is roughly 650 MB. Because each member is self-contained, the first
//! N bytes of a shard are also a valid input: bench-cc stops cleanly at the
//! cut-off member and says so.
//!
//! ```sh
//! # Crawl ids, newest first:
//! curl -s https://index.commoncrawl.org/collinfo.json | grep -o '"id": *"[^"]*"' | head -3
//!
//! CRAWL=CC-MAIN-2026-47
//! BASE=https://data.commoncrawl.org/cc-index/collections/$CRAWL/indexes
//!
//! # First 100 MB of shard 0:
//! curl -fL -r 0-104857599 -o cdx-00000-100mb.gz "$BASE/cdx-00000.gz"
//!
//! # Or the whole shard (~650 MB):
//! curl -fL -o cdx-00000.gz "$BASE/cdx-00000.gz"
//!
//! cargo run --release --features bench-cc -- bench-cc cdx-00000-100mb.gz --ram-mb 64
//! ```

use std::borrow::Cow;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::Instant;

use flate2::read::MultiGzDecoder;
use rusqlite::Connection;

use drum_frontier::drum::{Drum, DrumConfig, DEFAULT_BUCKETS, MAX_RAM_BYTES};
use drum_frontier::url_norm::normalize;

use crate::{group, peak_rss_bytes};

/// Hidden subcommand the parent uses to run one engine in a child process.
pub const WORKER_COMMAND: &str = "__bench-cc-worker";

const USAGE: &str = "\
usage: drum-frontier bench-cc FILE.gz [options]

Stream a gzipped Common Crawl CDX index file, normalize every URL, and
deduplicate the same stream with DRUM and with SQLite. Prints a Markdown table.

options:
  --ram-mb M     RAM ceiling for each engine, in MiB, max 512  (default 64)
                 DRUM: buffer ceiling. SQLite: page cache size.
  --buckets K    DRUM bucket count, power of two, or `auto`    (default auto:
                 largest K giving each bucket >= 4 MiB, max 64)
  --limit N      stop after N lines                             (default: all)
  --engines L    comma-separated: parse,drum,sqlite             (default: all)
  --dir PATH     where the stores go; must be empty or absent
                 (default: a new folder under the temp dir, removed after)
  --keep         keep the stores afterwards

Fetch a free 100 MB slice of a real index shard with:
  curl -fL -r 0-104857599 -o cdx-00000-100mb.gz \\
    https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-47/indexes/cdx-00000.gz
";

const SQLITE_COMMIT_EVERY: u64 = 100_000;
const READ_BUF_BYTES: usize = 256 * 1024;
const PROGRESS_EVERY: u64 = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Parse,
    Drum,
    Sqlite,
}

impl Engine {
    const ALL: [Engine; 3] = [Engine::Parse, Engine::Drum, Engine::Sqlite];

    fn name(self) -> &'static str {
        match self {
            Engine::Parse => "parse",
            Engine::Drum => "drum",
            Engine::Sqlite => "sqlite",
        }
    }

    fn from_name(s: &str) -> Result<Engine, String> {
        Engine::ALL
            .into_iter()
            .find(|e| e.name() == s)
            .ok_or_else(|| format!("unknown engine `{s}` (expected parse, drum or sqlite)"))
    }
}

// ---- Reading CDX ------------------------------------------------------------

/// What a pass over the input saw.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanSummary {
    /// Lines read (complete lines only).
    pub lines: u64,
    /// Lines with no recognisable URL field.
    pub no_url: u64,
    /// Why reading stopped before end of file, if it did (e.g. a partial
    /// download ending mid gzip member).
    pub stopped_early: Option<String>,
}

/// Stream every URL in a gzipped CDX file to `f`, in file order.
pub fn scan_gz_file(
    path: &Path,
    limit: Option<u64>,
    f: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<ScanSummary> {
    let file = File::open(path)?;
    scan_gz(BufReader::with_capacity(READ_BUF_BYTES, file), limit, f)
}

/// Stream every URL in gzipped CDX data to `f`. Handles concatenated gzip
/// members (Common Crawl's ZipNum shards). Memory use is two fixed buffers
/// plus the longest line.
pub fn scan_gz<R: Read>(
    compressed: R,
    limit: Option<u64>,
    mut f: impl FnMut(&str) -> io::Result<()>,
) -> io::Result<ScanSummary> {
    let mut lines_in = BufReader::with_capacity(READ_BUF_BYTES, MultiGzDecoder::new(compressed));
    let mut summary = ScanSummary::default();
    let mut line = Vec::with_capacity(4096);

    while limit.is_none_or(|n| summary.lines < n) {
        line.clear();
        match lines_in.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            // A truncated download ends mid member: keep what decoded cleanly.
            Err(e) if summary.lines > 0 => {
                summary.stopped_early = Some(e.to_string());
                break;
            }
            Err(e) => return Err(e),
        }
        summary.lines += 1;
        match extract_url(&line) {
            Some(url) => f(&url)?,
            None => summary.no_url += 1,
        }
    }
    Ok(summary)
}

/// The URL in one CDX line. Understands the Common Crawl index format
/// (`urlkey timestamp {"url": ..., ...}`), bare JSON lines (`{"url": ...}`),
/// and classic space-separated CDX (`urlkey timestamp original ...`).
pub fn extract_url(line: &[u8]) -> Option<Cow<'_, str>> {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if let Some(brace) = line.iter().position(|&b| b == b'{') {
        return json_string_field(&line[brace..], b"url");
    }
    let field = line
        .split(|&b| b == b' ')
        .filter(|f| !f.is_empty())
        .nth(2)?;
    std::str::from_utf8(field).ok().map(Cow::Borrowed)
}

/// The string value of top-level-looking key `key` in a JSON object. Only
/// what a CDX record needs: no nesting, but full string-escape handling.
fn json_string_field<'a>(json: &'a [u8], key: &[u8]) -> Option<Cow<'a, str>> {
    let mut from = 0;
    loop {
        let rel = find_quoted_key(&json[from..], key)?;
        let mut i = from + rel + key.len() + 2;
        i += count_ws(&json[i..]);
        if json.get(i) != Some(&b':') {
            from += rel + 1;
            continue;
        }
        i += 1;
        i += count_ws(&json[i..]);
        if json.get(i) != Some(&b'"') {
            return None;
        }
        return json_string(&json[i + 1..]);
    }
}

fn find_quoted_key(hay: &[u8], key: &[u8]) -> Option<usize> {
    let n = key.len() + 2;
    hay.windows(n)
        .position(|w| w[0] == b'"' && w[n - 1] == b'"' && &w[1..n - 1] == key)
}

fn count_ws(s: &[u8]) -> usize {
    s.iter().take_while(|b| b.is_ascii_whitespace()).count()
}

/// Decode a JSON string body (after the opening quote, up to the closing
/// one). Borrowed when it has no escapes, which is nearly always.
fn json_string(s: &[u8]) -> Option<Cow<'_, str>> {
    let end = s.iter().position(|&b| b == b'"' || b == b'\\')?;
    if s[end] == b'"' {
        return std::str::from_utf8(&s[..end]).ok().map(Cow::Borrowed);
    }
    let mut out = String::from(std::str::from_utf8(&s[..end]).ok()?);
    let mut i = end;
    loop {
        match *s.get(i)? {
            b'"' => return Some(Cow::Owned(out)),
            b'\\' => {
                let esc = *s.get(i + 1)?;
                i += 2;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{8}'),
                    b'f' => out.push('\u{c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = hex4(s.get(i..i + 4)?)?;
                        i += 4;
                        let c = if (0xD800..0xDC00).contains(&hi) {
                            if s.get(i..i + 2)? != b"\\u" {
                                return None;
                            }
                            let lo = hex4(s.get(i + 2..i + 6)?)?;
                            i += 6;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return None;
                            }
                            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?
                        } else {
                            char::from_u32(hi)?
                        };
                        out.push(c);
                    }
                    _ => return None,
                }
            }
            _ => {
                let run = s[i..].iter().position(|&b| b == b'"' || b == b'\\')?;
                out.push_str(std::str::from_utf8(&s[i..i + run]).ok()?);
                i += run;
            }
        }
    }
}

fn hex4(h: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()
}

// ---- Engines ----------------------------------------------------------------

/// SQLite baseline: a rowid table keyed on the URL hash.
struct SqliteSeen {
    conn: Connection,
    in_txn: u64,
    unique: u64,
}

impl SqliteSeen {
    fn open(dir: &Path, ram_mb: usize) -> rusqlite::Result<SqliteSeen> {
        let conn = Connection::open(dir.join("seen.sqlite"))?;
        let mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))?;
        assert_eq!(mode, "wal", "SQLite refused WAL mode");
        conn.execute_batch(&format!(
            "PRAGMA synchronous = FULL;
             PRAGMA cache_size = -{kib};
             PRAGMA mmap_size = 0;
             PRAGMA temp_store = FILE;
             CREATE TABLE seen (h INTEGER PRIMARY KEY);
             BEGIN;",
            kib = ram_mb * 1024
        ))?;
        Ok(SqliteSeen {
            conn,
            in_txn: 0,
            unique: 0,
        })
    }

    fn add(&mut self, hash: u64) -> rusqlite::Result<()> {
        // Same 64 bits, reinterpreted: SQLite integers are signed.
        let inserted = self
            .conn
            .prepare_cached("INSERT OR IGNORE INTO seen (h) VALUES (?1)")?
            .execute([hash as i64])?;
        self.unique += inserted as u64;
        self.in_txn += 1;
        if self.in_txn == SQLITE_COMMIT_EVERY {
            self.conn.execute_batch("COMMIT; BEGIN;")?;
            self.in_txn = 0;
        }
        Ok(())
    }

    /// Commit, checkpoint the WAL into the main file, close.
    fn finish(self) -> rusqlite::Result<u64> {
        self.conn.execute_batch("COMMIT;")?;
        let unique = self.unique;
        self.conn.close().map_err(|(_, e)| e)?;
        Ok(unique)
    }
}

enum Sink {
    Parse,
    Drum { drum: Drum, unique: u64 },
    Sqlite(SqliteSeen),
}

impl Sink {
    fn add(&mut self, hash: u64, url: &str) -> io::Result<()> {
        match self {
            Sink::Parse => Ok(()),
            Sink::Drum { drum, unique } => drum.insert(hash, url, &mut |_, _| *unique += 1),
            Sink::Sqlite(s) => s.add(hash).map_err(io::Error::other),
        }
    }

    fn finish(self) -> io::Result<Option<u64>> {
        match self {
            Sink::Parse => Ok(None),
            Sink::Drum {
                mut drum,
                mut unique,
            } => {
                drum.flush(&mut |_, _| unique += 1)?;
                Ok(Some(unique))
            }
            Sink::Sqlite(s) => s.finish().map(Some).map_err(io::Error::other),
        }
    }
}

/// One engine's run over the input.
#[derive(Debug, Clone, PartialEq)]
pub struct RunResult {
    pub lines: u64,
    /// URLs that passed `url_norm` and were fed to the engine.
    pub urls: u64,
    /// Lines with no URL, plus URLs `url_norm` refused.
    pub rejected: u64,
    pub unique: Option<u64>,
    pub secs: f64,
    pub peak_rss: Option<u64>,
    pub disk_bytes: u64,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub struct EngineParams {
    pub ram_mb: usize,
    pub buckets: usize,
    /// Whether `buckets` came from `auto_buckets` (for the report label).
    pub buckets_auto: bool,
    pub limit: Option<u64>,
}

/// Run `engine` over `input`, keeping its store in `dir`.
pub fn run_engine(
    engine: Engine,
    input: &Path,
    params: &EngineParams,
    dir: &Path,
) -> io::Result<RunResult> {
    fs::create_dir_all(dir)?;
    let start = Instant::now();
    let mut sink = match engine {
        Engine::Parse => Sink::Parse,
        Engine::Drum => Sink::Drum {
            drum: Drum::open(dir, DrumConfig::new(params.buckets, params.ram_mb))?,
            unique: 0,
        },
        Engine::Sqlite => {
            Sink::Sqlite(SqliteSeen::open(dir, params.ram_mb).map_err(io::Error::other)?)
        }
    };

    let (mut urls, mut bad_urls) = (0u64, 0u64);
    let summary = scan_gz_file(input, params.limit, |raw| {
        match normalize(raw) {
            Ok(n) => {
                urls += 1;
                sink.add(n.key(), n.as_str())?;
            }
            Err(_) => bad_urls += 1,
        }
        let seen = urls + bad_urls;
        if seen.is_multiple_of(PROGRESS_EVERY) {
            eprintln!(
                "    [{}] {} URLs, {:.0} s",
                engine.name(),
                group(seen),
                start.elapsed().as_secs_f64()
            );
        }
        Ok(())
    })?;
    let unique = sink.finish()?;
    let secs = start.elapsed().as_secs_f64();

    if let Some(why) = &summary.stopped_early {
        eprintln!(
            "    [{}] input ended early after {} lines: {why}",
            engine.name(),
            group(summary.lines)
        );
    }
    Ok(RunResult {
        lines: summary.lines,
        urls,
        rejected: summary.no_url + bad_urls,
        unique,
        secs,
        peak_rss: peak_rss_bytes(),
        disk_bytes: dir_bytes(dir)?,
        truncated: summary.stopped_early.is_some(),
    })
}

fn dir_bytes(dir: &Path) -> io::Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let meta = entry?.metadata()?;
        if meta.is_file() {
            total += meta.len();
        }
    }
    Ok(total)
}

// ---- Child-process protocol --------------------------------------------------

impl RunResult {
    fn to_line(&self) -> String {
        let opt = |v: Option<u64>| v.map_or("-".to_owned(), |v| v.to_string());
        format!(
            "RESULT lines={} urls={} rejected={} unique={} secs={} rss={} disk={} truncated={}",
            self.lines,
            self.urls,
            self.rejected,
            opt(self.unique),
            self.secs,
            opt(self.peak_rss),
            self.disk_bytes,
            u8::from(self.truncated)
        )
    }

    fn from_line(line: &str) -> Option<RunResult> {
        let rest = line.strip_prefix("RESULT ")?;
        let get = |k: &str| {
            rest.split_whitespace()
                .find_map(|kv| kv.strip_prefix(k)?.strip_prefix('='))
        };
        let num = |k: &str| get(k)?.parse::<u64>().ok();
        let opt = |k: &str| match get(k)? {
            "-" => Some(None),
            v => v.parse().ok().map(Some),
        };
        Some(RunResult {
            lines: num("lines")?,
            urls: num("urls")?,
            rejected: num("rejected")?,
            unique: opt("unique")?,
            secs: get("secs")?.parse().ok()?,
            peak_rss: opt("rss")?,
            disk_bytes: num("disk")?,
            truncated: num("truncated")? == 1,
        })
    }
}

/// Entry point of the hidden worker subcommand: run one engine, print one
/// `RESULT` line on stdout.
pub fn worker_main(args: &[String]) -> ExitCode {
    let run = || -> Result<RunResult, String> {
        let mut engine = None;
        let mut input = None;
        let mut dir = None;
        let mut params = EngineParams {
            ram_mb: 64,
            buckets: DEFAULT_BUCKETS,
            limit: None,
            buckets_auto: false,
        };
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--engine" => engine = Some(Engine::from_name(v)?),
                "--input" => input = Some(PathBuf::from(v)),
                "--dir" => dir = Some(PathBuf::from(v)),
                "--ram-mb" => params.ram_mb = v.parse().map_err(|e| format!("{flag}: {e}"))?,
                "--buckets" => params.buckets = v.parse().map_err(|e| format!("{flag}: {e}"))?,
                "--limit" => params.limit = Some(v.parse().map_err(|e| format!("{flag}: {e}"))?),
                _ => return Err(format!("unknown worker option {flag}")),
            }
        }
        let (Some(engine), Some(input), Some(dir)) = (engine, input, dir) else {
            return Err("worker needs --engine, --input and --dir".into());
        };
        run_engine(engine, &input, &params, &dir).map_err(|e| e.to_string())
    };
    match run() {
        Ok(r) => {
            println!("{}", r.to_line());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("worker error: {e}");
            ExitCode::from(2)
        }
    }
}

// ---- Parent: orchestrate and report --------------------------------------------

struct Options {
    input: PathBuf,
    params: EngineParams,
    engines: Vec<Engine>,
    dir: Option<PathBuf>,
    keep: bool,
}

fn parse_options(args: &[String]) -> Result<Options, String> {
    let mut input = None;
    let mut params = EngineParams {
        ram_mb: 64,
        buckets: DEFAULT_BUCKETS,
        limit: None,
        buckets_auto: false,
    };
    let mut buckets_arg = None;
    let mut engines = Engine::ALL.to_vec();
    let mut dir = None;
    let mut keep = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.to_owned()),
            "--keep" => keep = true,
            flag @ ("--ram-mb" | "--buckets" | "--limit" | "--engines" | "--dir") => {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                let bad = |e: &dyn std::fmt::Display| format!("{flag} {v}: {e}");
                match flag {
                    "--ram-mb" => params.ram_mb = v.parse().map_err(|e| bad(&e))?,
                    "--buckets" => buckets_arg = crate::parse_buckets(v).map_err(|e| bad(&e))?,
                    "--limit" => params.limit = Some(crate::parse_count(v).map_err(|e| bad(&e))?),
                    "--engines" => {
                        engines = v
                            .split(',')
                            .map(Engine::from_name)
                            .collect::<Result<_, _>>()?;
                    }
                    _ => dir = Some(PathBuf::from(v)),
                }
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`\n\n{USAGE}"))
            }
            path if input.is_none() => input = Some(PathBuf::from(path)),
            extra => return Err(format!("unexpected argument `{extra}`")),
        }
    }
    let input = input.ok_or_else(|| format!("missing input file\n\n{USAGE}"))?;
    if !input.is_file() {
        return Err(format!("{} is not a file", input.display()));
    }
    if params.ram_mb == 0 || params.ram_mb * 1024 * 1024 > MAX_RAM_BYTES {
        return Err(format!("--ram-mb must be in 1..={}", MAX_RAM_BYTES >> 20));
    }
    params.buckets = crate::resolve_buckets(buckets_arg, params.ram_mb);
    params.buckets_auto = buckets_arg.is_none();
    Ok(Options {
        input,
        params,
        engines,
        dir,
        keep,
    })
}

/// Entry point of `bench-cc`.
pub fn main(args: &[String]) -> ExitCode {
    match parse_options(args).and_then(|o| run_all(&o)) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) if e == USAGE => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run_all(o: &Options) -> Result<bool, String> {
    let base = match &o.dir {
        Some(d) => {
            if d.exists() && d.read_dir().map_err(|e| e.to_string())?.next().is_some() {
                return Err(format!("{} is not empty", d.display()));
            }
            d.clone()
        }
        None => std::env::temp_dir().join(format!("drum-bench-cc-{}", std::process::id())),
    };
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let input_len = fs::metadata(&o.input).map_err(|e| e.to_string())?.len();
    eprintln!(
        "bench-cc: {} ({}), RAM ceiling {} MiB per engine",
        o.input.display(),
        crate::human_bytes(input_len),
        o.params.ram_mb
    );

    let mut results = Vec::new();
    let mut failure = None;
    for &engine in &o.engines {
        eprintln!("  running {} ...", engine.name());
        let dir = base.join(engine.name());
        let mut cmd = Command::new(&exe);
        cmd.arg(WORKER_COMMAND)
            .args(["--engine", engine.name()])
            .arg("--input")
            .arg(&o.input)
            .arg("--dir")
            .arg(&dir)
            .args(["--ram-mb", &o.params.ram_mb.to_string()])
            .args(["--buckets", &o.params.buckets.to_string()]);
        if let Some(n) = o.params.limit {
            cmd.args(["--limit", &n.to_string()]);
        }
        let out = cmd
            .stderr(Stdio::inherit())
            .output()
            .map_err(|e| format!("starting worker: {e}"))?;
        let parsed = String::from_utf8_lossy(&out.stdout)
            .lines()
            .find_map(RunResult::from_line);
        match parsed {
            Some(r) if out.status.success() => results.push((engine, r)),
            _ => {
                failure = Some(format!("{} worker failed ({})", engine.name(), out.status));
                break;
            }
        }
    }
    if o.keep {
        eprintln!("  kept stores in {}", base.display());
    } else {
        let _ = fs::remove_dir_all(&base);
    }
    if let Some(f) = failure {
        return Err(f);
    }

    let (table, ok) = render_table(&o.input, &o.params, &results);
    println!("{table}");
    Ok(ok)
}

/// Markdown report. Returns `(text, all engines agree)`.
fn render_table(input: &Path, p: &EngineParams, results: &[(Engine, RunResult)]) -> (String, bool) {
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let name = input.file_name().map_or_else(
        || input.display().to_string(),
        |n| n.to_string_lossy().into_owned(),
    );
    let mut s = String::new();
    let _ = writeln!(s, "### DRUM vs SQLite on `{name}`\n");

    if let Some((_, first)) = results.first() {
        let _ = writeln!(
            s,
            "{} CDX lines read; {} URLs fed to each engine after `url_norm` ({} rejected). \
             RAM ceiling {} MiB per engine.{}\n",
            group(first.lines),
            group(first.urls),
            group(first.rejected),
            p.ram_mb,
            if first.truncated {
                " Input is a partial download: reading stopped at the last complete gzip member."
            } else {
                ""
            }
        );
    }

    let _ = writeln!(
        s,
        "| Engine | URLs processed | Unique URLs | Wall-clock (s) | URLs/s | Peak RSS (MiB) | On-disk (MiB) |"
    );
    let _ = writeln!(s, "|:--|--:|--:|--:|--:|--:|--:|");
    for (engine, r) in results {
        let label = match engine {
            Engine::Parse => "gunzip + parse + url_norm only (floor)".to_owned(),
            Engine::Drum => format!(
                "DRUM (K={}{}, {} MiB buffers)",
                p.buckets,
                if p.buckets_auto { " auto" } else { "" },
                p.ram_mb
            ),
            Engine::Sqlite => format!("SQLite (WAL, INTEGER PRIMARY KEY, {} MiB cache)", p.ram_mb),
        };
        let _ = writeln!(
            s,
            "| {label} | {} | {} | {:.2} | {} | {} | {:.1} |",
            group(r.urls),
            r.unique.map_or("—".to_owned(), group),
            r.secs,
            group((r.urls as f64 / r.secs.max(1e-9)) as u64),
            r.peak_rss
                .map_or("n/a".to_owned(), |b| format!("{:.1}", mib(b))),
            mib(r.disk_bytes)
        );
    }

    let uniques: Vec<u64> = results.iter().filter_map(|(_, r)| r.unique).collect();
    let same_input = results.windows(2).all(|w| w[0].1.urls == w[1].1.urls);
    let agree = uniques.windows(2).all(|w| w[0] == w[1]);
    let _ = writeln!(s);
    if !same_input {
        let _ = writeln!(
            s,
            "**Engines saw different inputs; results are not comparable.**"
        );
    } else if uniques.len() >= 2 && agree {
        let _ = writeln!(
            s,
            "Both engines found the same {} unique URLs.",
            group(uniques[0])
        );
    } else if !agree {
        let _ = writeln!(s, "**Unique counts differ between engines.**");
    }
    (s, same_input && agree)
}

#[cfg(test)]
mod tests;
