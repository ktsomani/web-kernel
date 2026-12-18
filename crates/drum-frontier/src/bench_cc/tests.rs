use super::*;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::collections::HashSet;
use std::io::Write;

/// Gzip `lines` as `members` concatenated gzip members, like a ZipNum shard.
fn gzip_members(lines: &[String], members: usize) -> Vec<u8> {
    let per = lines.len().div_ceil(members.max(1)).max(1);
    let mut out = Vec::new();
    for chunk in lines.chunks(per) {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        for l in chunk {
            enc.write_all(l.as_bytes()).unwrap();
            enc.write_all(b"\n").unwrap();
        }
        out.extend(enc.finish().unwrap());
    }
    out
}

/// CDX lines in the Common Crawl index format, with duplicates in several
/// spellings, a few non-http records, and JSON escapes.
fn sample_lines(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| {
            let id = (i * 7919) % (n * 6 / 10 + 1); // ~40% repeats
            let site = id % 300;
            let url = match i % 7 {
                0 => format!("https://www.site{site}.com/p/{id}?utm_source=x&b=2&a=1"),
                1 => format!("HTTPS://WWW.SITE{site}.COM:443/p/{id}?a=1&b=2#top"),
                2 => format!("https:\\/\\/www.site{site}.com\\/p\\/{id}?a=1\\u0026b=2"),
                3 if i % 21 == 3 => format!("ftp://files.site{site}.com/{id}"),
                _ => format!("https://www.site{site}.com/p/{id}?a=1&b=2"),
            };
            format!(
                "com,site{site})/p/{id} 20261101000000 {{\"url\": \"{url}\", \"mime\": \"text/html\", \
                 \"status\": \"200\", \"length\": \"1234\"}}"
            )
        })
        .collect()
}

/// What a correct dedup over `lines` must find.
fn expected_unique(lines: &[String]) -> (u64, u64) {
    let mut seen = HashSet::new();
    let mut urls = 0;
    for l in lines {
        if let Some(raw) = extract_url(l.as_bytes()) {
            if let Ok(n) = normalize(&raw) {
                urls += 1;
                seen.insert(n.key());
            }
        }
    }
    (urls, seen.len() as u64)
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "bench-cc-test-{}-{tag}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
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

// ---- URL extraction -----------------------------------------------------------

#[test]
fn extracts_from_common_crawl_index_lines() {
    let line = br#"com,example)/a?b=1 20261101123456 {"url": "https://example.com/a?b=1", "mime": "text/html", "status": "200"}"#;
    assert_eq!(
        extract_url(line).as_deref(),
        Some("https://example.com/a?b=1")
    );
    // Borrowed when there is nothing to unescape.
    assert!(matches!(extract_url(line), Some(Cow::Borrowed(_))));
}

#[test]
fn extracts_from_bare_json_and_handles_crlf() {
    assert_eq!(
        extract_url(b"{\"mime\":\"x\",\"url\":\"http://a.org/\"}\r\n").as_deref(),
        Some("http://a.org/")
    );
}

#[test]
fn extracts_from_classic_cdx() {
    let line = b"org,example)/ 20240101000000 http://example.org/ text/html 200 ABCDEF - - 123 456 f.warc.gz";
    assert_eq!(extract_url(line).as_deref(), Some("http://example.org/"));
}

#[test]
fn decodes_json_escapes() {
    // Built from a backslash char so no tool or editor can pre-decode it.
    let bs = char::from(92u8).to_string();
    let line =
        r#"x 1 {"url": "https:~/~/ex.com~/a?q=~"x~"~u0026r=~u00e9~ud83d~ude00"}"#.replace('~', &bs);
    let want = format!(
        "https://ex.com/a?q=\"x\"&r={}{}",
        char::from_u32(0xE9).unwrap(),
        char::from_u32(0x1F600).unwrap()
    );
    assert_eq!(extract_url(line.as_bytes()).as_deref(), Some(want.as_str()));
}

#[test]
fn ignores_url_lookalikes() {
    // A value containing the text "url" and a key that merely ends in url.
    let line = br#"x 1 {"redirect_url": "http://wrong/", "note": "url", "url": "http://right/"}"#;
    assert_eq!(extract_url(line).as_deref(), Some("http://right/"));
}

#[test]
fn rejects_lines_without_a_url() {
    assert_eq!(extract_url(b""), None);
    assert_eq!(extract_url(b"just two"), None);
    assert_eq!(extract_url(br#"x 1 {"mime": "text/html"}"#), None);
    assert_eq!(extract_url(br#"x 1 {"url": 42}"#), None);
    assert_eq!(extract_url(br#"x 1 {"url": "unterminated"#), None);
    assert_eq!(extract_url(br#"x 1 {"url": "bad \q escape"}"#), None);
    assert_eq!(
        extract_url(br#"x 1 {"url": "lone \ud83d surrogate"}"#),
        None
    );
}

// ---- Streaming ----------------------------------------------------------------

#[test]
fn streams_concatenated_gzip_members() {
    let lines = sample_lines(5000);
    let gz = gzip_members(&lines, 37);
    let mut got = Vec::new();
    let s = scan_gz(&gz[..], None, |u| {
        got.push(u.to_owned());
        Ok(())
    })
    .unwrap();
    assert_eq!(s.lines, 5000);
    assert_eq!(s.no_url, 0);
    assert_eq!(s.stopped_early, None);
    assert_eq!(got.len(), 5000);
    assert_eq!(got[0], extract_url(lines[0].as_bytes()).unwrap());
}

#[test]
fn honours_the_line_limit() {
    let gz = gzip_members(&sample_lines(1000), 4);
    let mut n = 0;
    let s = scan_gz(&gz[..], Some(250), |_| {
        n += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!((s.lines, n), (250, 250));
}

#[test]
fn partial_download_stops_cleanly_at_the_cut() {
    let lines = sample_lines(4000);
    let gz = gzip_members(&lines, 20);
    let cut = &gz[..gz.len() * 6 / 10]; // like `curl -r 0-N`
    let s = scan_gz(cut, None, |_| Ok(())).unwrap();
    assert!(s.stopped_early.is_some());
    assert!(s.lines > 2000 && s.lines < 4000, "{}", s.lines);
    // Deterministic: every engine sees exactly the same prefix.
    assert_eq!(scan_gz(cut, None, |_| Ok(())).unwrap(), s);
}

#[test]
fn garbage_input_is_an_error_not_a_silent_empty_run() {
    assert!(scan_gz(&b"this is not gzip"[..], None, |_| Ok(())).is_err());
}

#[test]
fn callback_errors_propagate() {
    let gz = gzip_members(&sample_lines(10), 1);
    let err = scan_gz(&gz[..], None, |_| Err(io::Error::other("boom"))).unwrap_err();
    assert_eq!(err.to_string(), "boom");
}

// ---- Engines --------------------------------------------------------------------

#[test]
fn drum_and_sqlite_agree_with_a_hashset() {
    let lines = sample_lines(30_000);
    let (expected_urls, expected_unique) = expected_unique(&lines);
    let tmp = TempDir::new("agree");
    let input = tmp.0.join("in.gz");
    fs::write(&input, gzip_members(&lines, 50)).unwrap();
    // Small ceiling so DRUM merges many times.
    let params = EngineParams {
        ram_mb: 1,
        buckets: 8,
        limit: None,
        buckets_auto: false,
    };

    let parse = run_engine(Engine::Parse, &input, &params, &tmp.0.join("parse")).unwrap();
    let drum = run_engine(Engine::Drum, &input, &params, &tmp.0.join("drum")).unwrap();
    let sqlite = run_engine(Engine::Sqlite, &input, &params, &tmp.0.join("sqlite")).unwrap();

    for r in [&parse, &drum, &sqlite] {
        assert_eq!(r.lines, 30_000);
        assert_eq!(r.urls, expected_urls);
        assert_eq!(r.rejected, 30_000 - expected_urls);
        assert!(!r.truncated);
    }
    assert!(
        expected_urls < 30_000,
        "fixture should include rejected URLs"
    );
    assert_eq!(parse.unique, None);
    assert_eq!(drum.unique, Some(expected_unique));
    assert_eq!(sqlite.unique, Some(expected_unique));
    assert!(
        expected_unique < expected_urls * 3 / 4,
        "fixture should be duplicate-heavy"
    );

    // DRUM's store is 8 bytes per unique hash plus its small meta file.
    assert!(drum.disk_bytes >= 8 * expected_unique && drum.disk_bytes < 8 * expected_unique + 64);
    // SQLite checkpointed and removed its WAL on close.
    assert!(!tmp.0.join("sqlite").join("seen.sqlite-wal").exists());
    assert!(sqlite.disk_bytes > 8 * expected_unique);
}

#[test]
fn sqlite_store_really_holds_the_hashes() {
    let lines = sample_lines(3000);
    let (_, expected) = expected_unique(&lines);
    let tmp = TempDir::new("sqlite");
    let input = tmp.0.join("in.gz");
    fs::write(&input, gzip_members(&lines, 3)).unwrap();
    let params = EngineParams {
        ram_mb: 4,
        buckets: 4,
        limit: None,
        buckets_auto: false,
    };
    run_engine(Engine::Sqlite, &input, &params, &tmp.0.join("db")).unwrap();
    let conn = Connection::open(tmp.0.join("db").join("seen.sqlite")).unwrap();
    let rows: i64 = conn
        .query_row("SELECT count(*) FROM seen", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows as u64, expected);
    let mode: String = conn
        .query_row("PRAGMA journal_mode", [], |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
}

// ---- Reporting -------------------------------------------------------------------

#[test]
fn result_lines_round_trip() {
    let r = RunResult {
        lines: 10,
        urls: 9,
        rejected: 1,
        unique: Some(7),
        secs: 1.25,
        peak_rss: None,
        disk_bytes: 56,
        truncated: true,
    };
    assert_eq!(RunResult::from_line(&r.to_line()), Some(r.clone()));
    let none = RunResult { unique: None, ..r };
    assert_eq!(RunResult::from_line(&none.to_line()), Some(none));
    assert_eq!(RunResult::from_line("noise"), None);
}

#[test]
fn table_flags_disagreement() {
    let base = RunResult {
        lines: 10,
        urls: 9,
        rejected: 1,
        unique: Some(7),
        secs: 1.0,
        peak_rss: Some(10 << 20),
        disk_bytes: 56,
        truncated: false,
    };
    let p = EngineParams {
        ram_mb: 64,
        buckets: 64,
        limit: None,
        buckets_auto: false,
    };
    let input = Path::new("cdx-00000.gz");

    let (text, ok) = render_table(
        input,
        &p,
        &[(Engine::Drum, base.clone()), (Engine::Sqlite, base.clone())],
    );
    assert!(ok);
    assert!(text.contains("| Engine | URLs processed | Unique URLs | Wall-clock (s) | URLs/s | Peak RSS (MiB) | On-disk (MiB) |"));
    assert!(text.contains("Both engines found the same 7 unique URLs."));

    let off = RunResult {
        unique: Some(6),
        ..base.clone()
    };
    let (text, ok) = render_table(input, &p, &[(Engine::Drum, base), (Engine::Sqlite, off)]);
    assert!(!ok);
    assert!(text.contains("Unique counts differ"));
}

#[test]
fn parses_cli_options() {
    let tmp = TempDir::new("opts");
    let file = tmp.0.join("x.gz");
    fs::write(&file, b"").unwrap();
    let args = |a: &[&str]| -> Vec<String> {
        std::iter::once(file.to_string_lossy().into_owned())
            .chain(a.iter().map(|s| s.to_string()))
            .collect()
    };
    let o = parse_options(&args(&[
        "--ram-mb",
        "128",
        "--limit",
        "1,000",
        "--engines",
        "drum,sqlite",
    ]))
    .unwrap();
    assert_eq!(o.params.ram_mb, 128);
    assert_eq!((o.params.buckets, o.params.buckets_auto), (32, true));
    let fixed = parse_options(&args(&["--buckets", "64"])).unwrap();
    assert_eq!(
        (fixed.params.buckets, fixed.params.buckets_auto),
        (64, false)
    );
    let small = parse_options(&args(&["--ram-mb", "8"])).unwrap();
    assert_eq!(small.params.buckets, 2);
    assert_eq!(o.params.limit, Some(1000));
    assert_eq!(o.engines, [Engine::Drum, Engine::Sqlite]);
    assert!(parse_options(&args(&["--ram-mb", "1024"])).is_err());
    assert!(parse_options(&args(&["--engines", "postgres"])).is_err());
    assert!(parse_options(&["/no/such/file.gz".to_owned()]).is_err());
}
