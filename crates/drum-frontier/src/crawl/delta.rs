//! Conditional re-fetching: per-URL validators and a content SimHash.
//!
//! For every URL fetched we keep the `ETag` and `Last-Modified` the server
//! sent and a 64-bit SimHash of the page's visible text. The next crawl sends
//! them back as `If-None-Match` / `If-Modified-Since`, so an unchanged page
//! costs a `304 Not Modified` and no body. When a server ignores validators
//! and sends the page again, the SimHash tells us whether it really changed
//! (dates, counters and ads move a few bits; real edits move many).
//!
//! Storage is an append-only text log (`delta.tsv`), one line per fetch
//! (key, ETag, Last-Modified, SimHash, fetch time, depth, URL),
//! compacted on open: no database. Memory is one entry per URL ever stored.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use xxhash_rust::xxh3::xxh3_64;

/// SimHashes closer than this many differing bits count as "unchanged".
pub const SIMHASH_SAME_BITS: u32 = 3;

/// What we remember about a URL between crawls.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    /// SimHash of the visible text; 0 if never extracted.
    pub simhash: u64,
    /// Unix seconds of the last fetch.
    pub fetched: u64,
    /// The canonical URL, so a re-crawl can revisit it even when the page
    /// that linked to it answers 304 (and so yields no links).
    pub url: String,
    /// Link depth from a seed when it was fetched.
    pub depth: u32,
}

/// URL key → validators, persisted as `delta.tsv`.
pub struct DeltaStore {
    path: PathBuf,
    map: HashMap<u64, Validators>,
    log: BufWriter<File>,
}

impl DeltaStore {
    /// Open (or create) the store at `path`, compacting its log.
    pub fn open(path: impl AsRef<Path>) -> io::Result<DeltaStore> {
        let path = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        match File::open(&path) {
            Ok(f) => {
                for line in BufReader::new(f).lines() {
                    // A torn last line after a crash is simply skipped.
                    if let Some((k, v)) = parse_line(&line?) {
                        map.insert(k, v);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        // Rewrite one line per URL, atomically.
        let tmp = path.with_extension("tsv.tmp");
        {
            let mut w = BufWriter::new(File::create(&tmp)?);
            for (k, v) in &map {
                w.write_all(format_line(*k, v).as_bytes())?;
            }
            w.into_inner()
                .map_err(io::IntoInnerError::into_error)?
                .sync_all()?;
        }
        fs::rename(&tmp, &path)?;

        let log = BufWriter::new(OpenOptions::new().append(true).open(&path)?);
        Ok(DeltaStore { path, map, log })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Every stored entry, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &Validators)> {
        self.map.iter().map(|(k, v)| (*k, v))
    }

    pub fn get(&self, key: u64) -> Option<&Validators> {
        self.map.get(&key)
    }

    /// Record validators for `key` (buffered; see [`DeltaStore::flush`]).
    pub fn put(&mut self, key: u64, v: Validators) -> io::Result<()> {
        self.log.write_all(format_line(key, &v).as_bytes())?;
        self.map.insert(key, v);
        Ok(())
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.log.flush()
    }
}

impl Drop for DeltaStore {
    fn drop(&mut self) {
        let _ = self.log.flush();
    }
}

/// Header values may not hold tabs or newlines in our format; values that
/// do are not stored (we lose a validator, never corrupt the log).
fn field(v: &Option<String>) -> &str {
    match v {
        Some(s) if !s.is_empty() && !s.contains(['\t', '\n', '\r']) => s,
        _ => "-",
    }
}

fn format_line(key: u64, v: &Validators) -> String {
    format!(
        "{key:016x}\t{}\t{}\t{:016x}\t{}\t{}\t{}\n",
        field(&v.etag),
        field(&v.last_modified),
        v.simhash,
        v.fetched,
        v.depth,
        if v.url.contains(['\t', '\n', '\r']) {
            ""
        } else {
            &v.url
        }
    )
}

fn parse_line(line: &str) -> Option<(u64, Validators)> {
    let mut f = line.split('\t');
    let key = u64::from_str_radix(f.next()?, 16).ok()?;
    let opt = |s: &str| (s != "-").then(|| s.to_owned());
    let etag = opt(f.next()?);
    let last_modified = opt(f.next()?);
    let simhash = u64::from_str_radix(f.next()?, 16).ok()?;
    let fetched = f.next()?.parse().ok()?;
    let depth = f.next()?.parse().ok()?;
    let url = f.next()?.to_owned();
    if f.next().is_some() {
        return None;
    }
    Some((
        key,
        Validators {
            etag,
            last_modified,
            simhash,
            fetched,
            url,
            depth,
        },
    ))
}

// ---- SimHash ----------------------------------------------------------------

/// 64-bit SimHash (Charikar) of `text` over 3-word shingles of lower-cased
/// alphanumeric words. Near-identical texts get hashes a few bits apart.
pub fn simhash(text: &str) -> u64 {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    if words.is_empty() {
        return 0;
    }
    let mut weights = [0i64; 64];
    let mut add = |h: u64| {
        for (bit, w) in weights.iter_mut().enumerate() {
            *w += if h >> bit & 1 == 1 { 1 } else { -1 };
        }
    };
    if words.len() < 3 {
        for w in &words {
            add(xxh3_64(w.as_bytes()));
        }
    } else {
        let mut buf = String::new();
        for s in words.windows(3) {
            buf.clear();
            buf.push_str(&s[0]);
            buf.push(' ');
            buf.push_str(&s[1]);
            buf.push(' ');
            buf.push_str(&s[2]);
            add(xxh3_64(buf.as_bytes()));
        }
    }
    weights.iter().enumerate().fold(
        0u64,
        |acc, (bit, &w)| if w > 0 { acc | 1 << bit } else { acc },
    )
}

/// Bits that differ between two SimHashes.
pub fn hamming(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Whether two SimHashes describe the same content.
pub fn same_content(a: u64, b: u64) -> bool {
    hamming(a, b) <= SIMHASH_SAME_BITS
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARTICLE: &str = "The city council met on Tuesday to discuss the new transit plan. \
        Members debated funding for three bus lines, a protected bike network, and \
        longer hours at the central station. A final vote is expected next month after \
        public hearings in every district, and residents can submit written comments \
        online until the end of the quarter. Officials said the plan would cut average \
        commute times by twelve minutes and reduce downtown traffic by a fifth.";

    #[test]
    fn simhash_is_deterministic_and_case_insensitive() {
        assert_eq!(simhash(ARTICLE), simhash(ARTICLE));
        assert_eq!(simhash(ARTICLE), simhash(&ARTICLE.to_uppercase()));
        assert_eq!(simhash(""), 0);
        assert_ne!(simhash("one"), 0);
    }

    #[test]
    fn small_edits_stay_close_big_changes_do_not() {
        let tweaked = ARTICLE.replace("Tuesday", "Wednesday");
        let other = "Recipe: whisk two eggs with flour, milk and a pinch of salt, rest the \
            batter for thirty minutes, then fry thin pancakes in butter over medium heat \
            and serve them warm with lemon and sugar or fresh berries and cream.";
        let d_small = hamming(simhash(ARTICLE), simhash(&tweaked));
        let d_big = hamming(simhash(ARTICLE), simhash(other));
        assert!(d_small < d_big, "small {d_small} vs big {d_big}");
        assert!(d_big > 16, "unrelated texts should be far apart: {d_big}");
        assert!(same_content(
            simhash(ARTICLE),
            simhash(&format!("  {ARTICLE}  "))
        ));
    }

    fn temp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("delta-test-{}-{tag}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn store_round_trips_and_compacts() {
        let dir = temp("rt");
        let path = dir.join("delta.tsv");
        let v1 = Validators {
            etag: Some("\"abc\"".into()),
            last_modified: Some("Tue, 15 Dec 2026 10:00:00 GMT".into()),
            simhash: 0xDEAD_BEEF,
            fetched: 1_800_000_000,
            url: "https://example.com/a?b=1".into(),
            depth: 2,
        };
        let v2 = Validators {
            etag: None,
            simhash: 7,
            ..v1.clone()
        };
        {
            let mut s = DeltaStore::open(&path).unwrap();
            s.put(1, v1.clone()).unwrap();
            s.put(2, v1.clone()).unwrap();
            s.put(1, v2.clone()).unwrap(); // later line wins
        }
        let s = DeltaStore::open(&path).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s.get(1), Some(&v2));
        assert_eq!(s.get(2), Some(&v1));
        assert_eq!(
            fs::read_to_string(&path).unwrap().lines().count(),
            2,
            "compacted"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsafe_values_and_torn_lines_are_skipped() {
        let dir = temp("unsafe");
        let path = dir.join("delta.tsv");
        {
            let mut s = DeltaStore::open(&path).unwrap();
            s.put(
                5,
                Validators {
                    etag: Some("bad\tetag".into()),
                    ..Validators::default()
                },
            )
            .unwrap();
        }
        // Simulate a crash mid-write.
        fs::write(
            &path,
            format!(
                "{}0000000000000009\t\"x",
                fs::read_to_string(&path).unwrap()
            ),
        )
        .unwrap();
        let s = DeltaStore::open(&path).unwrap();
        assert_eq!(s.get(5).unwrap().etag, None);
        assert_eq!(s.get(9), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
