//! WARC 1.1 records (ISO 28500:2017): one gzip member per record, so any
//! record can be read from its offset and files can be cut between records.
//!
//! Bodies are stored as they came over the wire, minus chunked framing and
//! still content-encoded, up to [`MAX_BODY`]; a longer one is marked
//! `WARC-Truncated: length`.

use std::io::Write;
use std::net::IpAddr;

use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use url::{Position, Url};
use xxhash_rust::xxh3::xxh3_128;

/// Body bytes kept per response.
pub const MAX_BODY: usize = 512 * 1024;

/// A request and its response.
pub struct Exchange<'a> {
    pub url: &'a Url,
    pub ip: IpAddr,
    pub at_ms: u64,
    pub request_headers: &'a [(String, String)],
    pub status: u16,
    pub response_headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub body_is: Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body {
    Whole,
    /// Cut at [`MAX_BODY`], or where the crawler stopped reading.
    Cut,
    /// Not downloaded, because it is not a page.
    Skipped,
}

/// `YYYY-MM-DDThh:mm:ssZ`.
pub fn iso_time(unix_secs: u64) -> String {
    let (days, s) = ((unix_secs / 86_400) as i64, unix_secs % 86_400);
    // Civil date from a day count (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (h, m, s) = (s / 3_600, s / 60 % 60, s % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// A record id that depends only on what it names, so a record written
/// again after a crash is the same record (UUID version 8).
fn record_id(kind: &str, url: &str, at_ms: u64) -> String {
    let mut n = xxh3_128(format!("{kind} {at_ms} {url}").as_bytes());
    n = (n & !(0xf << 76)) | (8 << 76);
    n = (n & !(0b11 << 62)) | (0b10 << 62);
    let h = format!("{n:032x}");
    let (a, b, c, d, e) = (&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]);
    format!("<urn:uuid:{a}-{b}-{c}-{d}-{e}>")
}

fn digest(data: &[&[u8]]) -> String {
    let mut sha = Sha256::new();
    data.iter().for_each(|d| sha.update(d));
    let hex: String = sha.finalize().iter().map(|b| format!("{b:02x}")).collect();
    format!("sha256:{hex}")
}

/// One record: header, blank line, block, two line breaks; gzipped.
fn record(fields: &[(&str, String)], block: &[&[u8]]) -> Vec<u8> {
    let mut head = String::from("WARC/1.1\r\n");
    for (k, v) in fields {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    let len: usize = block.iter().map(|b| b.len()).sum();
    head.push_str(&format!("Content-Length: {len}\r\n\r\n"));
    let mut gz = GzEncoder::new(Vec::with_capacity(len / 3 + 512), Compression::default());
    let ok = "writing to memory cannot fail";
    gz.write_all(head.as_bytes()).expect(ok);
    block.iter().for_each(|b| gz.write_all(b).expect(ok));
    gz.write_all(b"\r\n\r\n").expect(ok);
    gz.finish().expect(ok)
}

/// The record that opens a file.
pub fn warcinfo(filename: &str) -> Vec<u8> {
    let now = crate::frontier::unix_ms();
    let block = format!(
        "software: web-kernel/{}\r\nformat: WARC File Format 1.1\r\n\
         conformsTo: http://iipc.github.io/warc-specifications/specifications/warc-format/warc-1.1/\r\n\
         robots: obeyed (RFC 9309)\r\n",
        env!("CARGO_PKG_VERSION")
    );
    let fields = [
        ("WARC-Type", "warcinfo".into()),
        ("WARC-Record-ID", record_id("warcinfo", filename, now)),
        ("WARC-Date", iso_time(now / 1_000)),
        ("WARC-Filename", filename.into()),
        ("Content-Type", "application/warc-fields".into()),
    ];
    record(&fields, &[block.as_bytes()])
}

fn header_lines(out: &mut String, headers: &[(String, String)]) {
    for (k, v) in headers {
        // The chunks are gone; keep the fact under another name, as other
        // archivers do.
        let k = match k.as_str() {
            "transfer-encoding" => "x-archive-orig-transfer-encoding",
            k => k,
        };
        // A value must not break out of its line.
        out.push_str(&format!("{k}: {}\r\n", v.replace(['\r', '\n'], " ")));
    }
    out.push_str("\r\n");
}

/// The `response` record (or `revisit`, for a `304`), then the `request`.
pub fn exchange(x: &Exchange) -> Vec<u8> {
    let url = x.url.as_str();
    let date = iso_time(x.at_ms / 1_000);
    let response_id = record_id("response", url, x.at_ms);
    let status = hyper::StatusCode::from_u16(x.status).ok();
    let reason = status.and_then(|s| s.canonical_reason()).unwrap_or("");
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", x.status);
    header_lines(&mut head, x.response_headers);

    let revisit = x.status == 304;
    let kind = if revisit { "revisit" } else { "response" };
    let mut fields = vec![
        ("WARC-Type", kind.to_owned()),
        ("WARC-Record-ID", response_id.clone()),
        ("WARC-Date", date.clone()),
        ("WARC-Target-URI", url.to_owned()),
        ("WARC-IP-Address", x.ip.to_string()),
        ("Content-Type", "application/http;msgtype=response".into()),
        ("WARC-Block-Digest", digest(&[head.as_bytes(), x.body])),
    ];
    if revisit {
        let profile = "http://netpreserve.org/warc/1.1/revisit/server-not-modified";
        fields.push(("WARC-Profile", profile.into()));
    } else {
        if x.body_is != Body::Skipped {
            fields.push(("WARC-Payload-Digest", digest(&[x.body])));
        }
        match x.body_is {
            Body::Whole => {}
            Body::Cut => fields.push(("WARC-Truncated", "length".into())),
            Body::Skipped => fields.push(("WARC-Truncated", "unspecified".into())),
        }
    }
    let mut out = record(&fields, &[head.as_bytes(), x.body]);

    let target = &x.url[Position::BeforePath..Position::AfterQuery];
    let host = &x.url[Position::BeforeHost..Position::AfterPort];
    let mut head = format!("GET {target} HTTP/1.1\r\nhost: {host}\r\n");
    header_lines(&mut head, x.request_headers);
    let fields = [
        ("WARC-Type", "request".to_owned()),
        ("WARC-Record-ID", record_id("request", url, x.at_ms)),
        ("WARC-Date", date),
        ("WARC-Target-URI", url.to_owned()),
        ("WARC-Concurrent-To", response_id),
        ("Content-Type", "application/http;msgtype=request".into()),
        ("WARC-Block-Digest", digest(&[head.as_bytes()])),
    ];
    out.extend(record(&fields, &[head.as_bytes()]));
    out
}
