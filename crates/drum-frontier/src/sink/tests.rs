use std::io::Read;
use std::sync::atomic::{AtomicU32, Ordering};

use arrow_array::cast::AsArray;
use arrow_array::types::{Float32Type, Int32Type, TimestampMillisecondType};
use arrow_array::Array;
use arrow_schema::{DataType, TimeUnit};
use flate2::read::MultiGzDecoder;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::Compression;
use serde_json::json;
use url::Url;

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("sink-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn row(i: u64) -> Map<String, Value> {
    let v = json!({
        "url": format!("https://a.test/{i}"), "host": "a.test", "status": 200,
        "render_tier": "http", "content_type": "text/html; charset=utf-8", "text_len": 11,
        "out_links": i, "simhash_cluster": "00ff", "dns_ms": 1.5, "ttfb_ms": 20.25,
        "ai_signals": ["robots:cf-managed", "header:noai"], "fetched_at": 1_797_900_000 + i,
        "crawl": 1, "depth": 2, "text": "caf\u{e9} \u{1f600} text",
    });
    v.as_object().unwrap().clone()
}

fn record_no(i: u64, warc: Vec<u8>) -> Record {
    Record { line: row(i), warc }
}

fn read(path: &Path) -> Vec<arrow_array::RecordBatch> {
    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(path).unwrap()).unwrap();
    let batches = reader.with_batch_size(1_000).build().unwrap();
    batches.map(|b| b.unwrap()).collect()
}

/// A text column.
pub(crate) fn read_parquet(path: &Path, column: &str) -> Vec<String> {
    let mut out = Vec::new();
    for b in read(path) {
        let c = b.column_by_name(column).unwrap().as_string::<i32>();
        out.extend(c.iter().map(|u| u.unwrap_or("").to_owned()));
    }
    out
}

fn urls(path: &Path) -> Vec<String> {
    read_parquet(path, "url")
}

#[test]
fn parquet_round_trip() {
    let dir = Dir::new();
    let path = dir.0.join("t.parquet");
    let mut t = table::TableFile::create(&path).unwrap();
    for i in 0..2_500 {
        t.push(row(i)).unwrap();
    }
    // A failed fetch has almost nothing.
    let failed = json!({"url": "https://b.test/", "host": "b.test", "render_tier": "http",
        "error": "timeout", "fetched_at": 5, "crawl": 1, "depth": 0});
    t.push(failed.as_object().unwrap().clone()).unwrap();
    assert!(!path.exists(), "no name before it is complete");
    t.close().unwrap();

    let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&path).unwrap()).unwrap();
    let meta = reader.metadata().clone();
    let groups: Vec<i64> = meta.row_groups().iter().map(|g| g.num_rows()).collect();
    assert_eq!(groups, [1_000, 1_000, 501]);
    for c in meta.row_groups().iter().flat_map(|g| g.columns()) {
        assert!(matches!(c.compression(), Compression::ZSTD(_)));
    }

    let schema = reader.schema().clone();
    assert_eq!(schema.fields(), table::schema().fields());
    let time = DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into()));
    let want = [
        ("url", DataType::Utf8),
        ("host", DataType::Utf8),
        ("status", DataType::Int32),
        ("render_tier", DataType::Utf8),
        ("content_type", DataType::Utf8),
        ("text_len", DataType::Int32),
        ("out_links", DataType::Int32),
        ("simhash_cluster", DataType::Utf8),
        ("dns_ms", DataType::Float32),
        ("tls_ms", DataType::Float32),
        ("ttfb_ms", DataType::Float32),
        ("fetched_at", time),
    ];
    for (name, t) in want {
        assert_eq!(
            schema.field_with_name(name).unwrap().data_type(),
            &t,
            "{name}"
        );
    }
    let signals = schema.field_with_name("ai_signals").unwrap();
    assert!(matches!(signals.data_type(), DataType::List(_)));

    let batches = read(&path);
    let col = |n: &str| batches[0].column_by_name(n).unwrap();
    assert_eq!(col("url").as_string::<i32>().value(7), "https://a.test/7");
    assert_eq!(col("out_links").as_primitive::<Int32Type>().value(7), 7);
    assert_eq!(col("ttfb_ms").as_primitive::<Float32Type>().value(7), 20.25);
    assert!(col("tls_ms").is_null(7), "absent is null, not zero");
    let at = col("fetched_at").as_primitive::<TimestampMillisecondType>();
    assert_eq!(at.value(7), 1_797_900_007_000);
    let signals = col("ai_signals").as_list::<i32>().value(7);
    assert_eq!(signals.as_string::<i32>().value(1), "header:noai");
    assert_eq!(col("text").as_string::<i32>().value(7), "café 😀 text");

    let last = batches.last().unwrap();
    let i = last.num_rows() - 1;
    let col = |n: &str| last.column_by_name(n).unwrap();
    assert!(col("status").is_null(i) && col("text").is_null(i));
    assert_eq!(col("error").as_string::<i32>().value(i), "timeout");
    assert_eq!(col("ai_signals").as_list::<i32>().value(i).len(), 0);
}

// ---- WARC --------------------------------------------------------------------------

type Fields = Vec<(String, String)>;

/// Parse records the strict way: one gzip member each; version line,
/// fields, blank line, exactly `Content-Length` bytes, two line breaks.
pub(crate) fn parse_warc(gz: &[u8]) -> Vec<(Fields, Vec<u8>)> {
    let mut out = Vec::new();
    let mut rest = gz;
    while !rest.is_empty() {
        let mut member = flate2::bufread::GzDecoder::new(rest);
        let mut raw = Vec::new();
        member.read_to_end(&mut raw).unwrap();
        rest = member.into_inner();
        let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let mut lines = std::str::from_utf8(&raw[..end]).unwrap().split("\r\n");
        assert_eq!(lines.next(), Some("WARC/1.1"));
        let fields: Fields = lines
            .map(|l| l.split_once(": ").unwrap())
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let len: usize = field(&fields, "Content-Length").parse().unwrap();
        let block = &raw[end + 4..];
        assert_eq!(&block[len..], b"\r\n\r\n");
        for must in ["WARC-Type", "WARC-Record-ID", "WARC-Date"] {
            field(&fields, must);
        }
        out.push((fields, block[..len].to_vec()));
    }
    out
}

pub(crate) fn field<'a>(f: &'a Fields, name: &str) -> &'a str {
    let found = f.iter().find(|(k, _)| k == name);
    &found.unwrap_or_else(|| panic!("no {name}")).1
}

fn headers(h: &[(&str, &str)]) -> Vec<(String, String)> {
    h.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn exchange(status: u16, body: &[u8], body_is: warc::Body) -> Vec<u8> {
    warc::exchange(&warc::Exchange {
        url: &Url::parse("https://a.test:8443/p?q=1").unwrap(),
        ip: "192.0.2.1".parse().unwrap(),
        at_ms: 1_797_900_000_123,
        request_headers: &headers(&[("user-agent", "web-kernel/0.1")]),
        status,
        response_headers: &headers(&[
            ("content-type", "text/html"),
            ("transfer-encoding", "chunked"),
            ("x-bad", "a\r\nInjected: 1"),
        ]),
        body,
        body_is,
    })
}

#[test]
fn warc_framing() {
    // A body with record-like bytes must not confuse the framing.
    let body = b"<p>hi</p>\r\n\r\nWARC/1.1\r\n\r\n";
    let mut file = warc::warcinfo("crawl-000001.warc.gz");
    file.extend(exchange(200, body, warc::Body::Whole));
    let r = parse_warc(&file);
    let kinds: Vec<&str> = r.iter().map(|(f, _)| field(f, "WARC-Type")).collect();
    assert_eq!(kinds, ["warcinfo", "response", "request"]);

    let (f, block) = &r[1];
    assert_eq!(field(f, "WARC-Target-URI"), "https://a.test:8443/p?q=1");
    assert_eq!(field(f, "WARC-Date"), warc::iso_time(1_797_900_000));
    assert_eq!(field(f, "WARC-IP-Address"), "192.0.2.1");
    assert_eq!(
        field(f, "Content-Type"),
        "application/http;msgtype=response"
    );
    let text = String::from_utf8(block.clone()).unwrap();
    let (head, payload) = text.split_once("\r\n\r\n").unwrap();
    assert_eq!(payload.as_bytes(), body);
    assert!(head.starts_with(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\nx-archive-orig-transfer-encoding: chunked"
    ));
    assert!(!head.contains("\r\nInjected"), "values stay on their line");
    assert!(!f.iter().any(|(k, _)| k == "WARC-Truncated"));

    let (q, block) = &r[2];
    assert_eq!(field(q, "WARC-Concurrent-To"), field(f, "WARC-Record-ID"));
    let request = b"GET /p?q=1 HTTP/1.1\r\nhost: a.test:8443\r\nuser-agent: web-kernel/0.1\r\n\r\n";
    assert_eq!(block, request);
    let id = field(q, "WARC-Record-ID");
    assert!(id.starts_with("<urn:uuid:") && id.len() == 47, "{id}");
    assert_eq!(id.as_bytes()[24], b'8', "UUID version: {id}");

    let cut = parse_warc(&exchange(200, body, warc::Body::Cut));
    assert_eq!(field(&cut[0].0, "WARC-Truncated"), "length");
    let same = parse_warc(&exchange(304, b"", warc::Body::Skipped));
    assert_eq!(field(&same[0].0, "WARC-Type"), "revisit");
    assert!(field(&same[0].0, "WARC-Profile").ends_with("server-not-modified"));
}

#[test]
fn dates() {
    for (secs, text) in [
        (0, "1970-01-01T00:00:00Z"),
        (951_782_400, "2000-02-29T00:00:00Z"),
        (1_798_761_599, "2026-12-31T23:59:59Z"),
    ] {
        assert_eq!(warc::iso_time(secs), text);
    }
}

// ---- Writer ------------------------------------------------------------------------

#[test]
fn records_survive_the_outbox() {
    let r = record_no(1, vec![0, 1, 2, 255]);
    assert_eq!(Record::decode(&r.encode()).unwrap(), r);
    assert!(Record::decode(&r.encode()[..20]).is_err());
}

#[tokio::test]
async fn parquet_is_acked_only_when_complete_and_replays_cleanly() {
    let dir = Dir::new();
    let mut sink = Sink::start(&dir.0, OutFormat::Both, Position::default()).unwrap();
    for i in 1..=30 {
        let r = record_no(i, exchange(200, b"x", warc::Body::Whole));
        sink.records.send((i, r)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert!(
        sink.acks.try_recv().is_err(),
        "an open Parquet file is not durable"
    );
    assert_eq!(
        dir.names(),
        ["crawl-000001.warc.gz", "pages-000001.parquet.tmp"]
    );
    let ack = sink.finish().await.unwrap().unwrap();
    assert_eq!(
        (ack.through, ack.at.parquet_files, ack.at.warc_file),
        (30, 1, 1)
    );
    assert_eq!(
        dir.names(),
        ["crawl-000001.warc.gz", "pages-000001.parquet"]
    );

    // A second run writes more but dies before its ack is saved.
    let sink = Sink::start(&dir.0, OutFormat::Both, ack.at).unwrap();
    let r = record_no(31, exchange(200, b"y", warc::Body::Whole));
    sink.records.send((31, r.clone())).await.unwrap();
    sink.finish().await.unwrap();
    assert_eq!(dir.names().len(), 3);

    // So the next one undoes it, and writes the same record again.
    let sink = Sink::start(&dir.0, OutFormat::Both, ack.at).unwrap();
    let warc_file = dir.0.join("crawl-000001.warc.gz");
    assert_eq!(
        dir.names(),
        ["crawl-000001.warc.gz", "pages-000001.parquet"]
    );
    assert_eq!(
        std::fs::metadata(&warc_file).unwrap().len(),
        ack.at.warc_bytes
    );
    sink.records.send((31, r)).await.unwrap();
    let ack = sink.finish().await.unwrap().unwrap();
    assert_eq!((ack.through, ack.at.parquet_files), (31, 2));
    let mut all = urls(&parquet_path(&dir.0, 1));
    all.extend(urls(&parquet_path(&dir.0, 2)));
    let want: Vec<String> = (1..=31).map(|i| format!("https://a.test/{i}")).collect();
    assert_eq!(all, want);
    let warc = parse_warc(&std::fs::read(&warc_file).unwrap());
    assert_eq!(warc.len(), 1 + 2 * 31);
    // Ordinary gunzip reads the whole file too.
    let mut whole = String::new();
    let mut gz = MultiGzDecoder::new(File::open(&warc_file).unwrap());
    gz.read_to_string(&mut whole).unwrap();
    assert_eq!(whole.matches("WARC/1.1\r\n").count(), 63);
}

#[tokio::test]
async fn long_crawls_roll_over_to_a_new_file() {
    let dir = Dir::new();
    let mut sink = Sink::start(&dir.0, OutFormat::Parquet, Position::default()).unwrap();
    for i in 1..=(ROWS_PER_FILE as u64 + 600) {
        sink.records
            .send((i, record_no(i, Vec::new())))
            .await
            .unwrap();
    }
    // The first file closes by itself.
    let ack = tokio::time::timeout(Duration::from_secs(30), sink.acks.recv());
    let ack = ack.await.unwrap().unwrap();
    assert!(ack.through >= ROWS_PER_FILE as u64, "{ack:?}");
    assert_eq!(ack.at.parquet_files, 1);
    sink.finish().await.unwrap();
    let n: usize = (1..=2).map(|i| urls(&parquet_path(&dir.0, i)).len()).sum();
    assert_eq!(n, ROWS_PER_FILE + 600);
}
