//! Sitemaps and sitemap indexes, plain or gzipped, read as a stream: bytes
//! go in, `<loc>` values come out, and nothing else is kept.

use std::io::{self, Write};

use flate2::write::MultiGzDecoder;

/// Decompressed bytes read from one file. The protocol allows 50 MB; past
/// this the entries already found are used.
pub const MAX_BYTES: usize = 10 << 20;
/// Entries taken from one file.
pub const MAX_ENTRIES: usize = 10_000;
const MAX_LOC: usize = 2_048;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Sitemap {
    /// `<sitemap><loc>`: further sitemap files.
    pub children: Vec<String>,
    /// `<url><loc>`: pages.
    pub pages: Vec<String>,
}

/// Feed the response body in chunks; stop when [`push`](Self::push) says so.
#[derive(Default)]
pub struct SitemapReader {
    first: Vec<u8>,
    mode: Option<Mode>,
}

enum Mode {
    Plain(Scanner),
    Gzip(Box<MultiGzDecoder<Scanner>>),
}

impl SitemapReader {
    /// `false` once a cap is reached or the data is not a valid sitemap.
    pub fn push(&mut self, chunk: &[u8]) -> bool {
        if self.mode.is_none() {
            self.first.extend_from_slice(chunk);
            if self.first.len() < 2 {
                return true;
            }
            // By content, not by name: `.xml.gz` is sometimes served
            // already decompressed, and `.xml` sometimes is not.
            self.mode = Some(if self.first.starts_with(&[0x1F, 0x8B]) {
                Mode::Gzip(Box::new(MultiGzDecoder::new(Scanner::default())))
            } else {
                Mode::Plain(Scanner::default())
            });
            let first = std::mem::take(&mut self.first);
            return self.write(&first);
        }
        self.write(chunk)
    }

    fn write(&mut self, chunk: &[u8]) -> bool {
        match self.mode.as_mut().expect("set by push") {
            Mode::Plain(s) => s.write_all(chunk),
            Mode::Gzip(d) => d.write_all(chunk),
        }
        .is_ok()
    }

    pub fn finish(self) -> Sitemap {
        match self.mode {
            None => Sitemap::default(),
            Some(Mode::Plain(s)) => s.out,
            Some(Mode::Gzip(mut d)) => {
                // A cut-off file still yields what came before the cut.
                let _ = d.try_finish();
                std::mem::take(&mut d.get_mut().out)
            }
        }
    }
}

#[derive(Default)]
struct Scanner {
    out: Sitemap,
    total: usize,
    /// Markup or text not yet decided; bounded by `MAX_LOC`.
    buf: Vec<u8>,
    in_loc: bool,
    in_index_entry: bool,
    /// The text of the open `<loc>`.
    loc: Vec<u8>,
}

impl Write for Scanner {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.total += data.len();
        if self.total > MAX_BYTES || self.out.pages.len() + self.out.children.len() >= MAX_ENTRIES {
            return Err(io::Error::other("sitemap cap reached"));
        }
        self.buf.extend_from_slice(data);
        let buf = std::mem::take(&mut self.buf);
        let used = self.scan(&buf);
        self.buf.extend_from_slice(&buf[used..]);
        if self.buf.len() > 2 * MAX_LOC {
            // One token longer than any URL: not something we want.
            self.buf.clear();
            self.in_loc = false;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Scanner {
    /// Consume whole tokens; returns how many bytes were used.
    fn scan(&mut self, b: &[u8]) -> usize {
        const CDATA: &[u8] = b"<![CDATA[";
        let find = |from: usize, pat: &[u8]| {
            b[from..]
                .windows(pat.len())
                .position(|w| w == pat)
                .map(|i| from + i)
        };
        let mut at = 0;
        while at < b.len() {
            if b[at] != b'<' {
                let end = b[at..]
                    .iter()
                    .position(|c| *c == b'<')
                    .map_or(b.len(), |i| at + i);
                if self.in_loc {
                    self.text(&b[at..end]);
                }
                at = end;
                continue;
            }
            let rest = &b[at..];
            if rest.len() < CDATA.len() && (CDATA.starts_with(rest) || b"<!--".starts_with(rest)) {
                break;
            }
            if rest.starts_with(CDATA) {
                let Some(end) = find(at + CDATA.len(), b"]]>") else {
                    break;
                };
                if self.in_loc {
                    self.text(&b[at + CDATA.len()..end]);
                }
                at = end + 3;
            } else if rest.starts_with(b"<!--") {
                let Some(end) = find(at + 4, b"-->") else {
                    break;
                };
                at = end + 3;
            } else {
                let Some(end) = find(at, b">") else { break };
                self.tag(&b[at + 1..end]);
                at = end + 1;
            }
        }
        at
    }

    fn text(&mut self, t: &[u8]) {
        if self.loc.len() + t.len() <= MAX_LOC {
            self.loc.extend_from_slice(t);
        }
    }

    fn tag(&mut self, tag: &[u8]) {
        let closing = tag.first() == Some(&b'/');
        let name = tag[usize::from(closing)..]
            .split(|c| c.is_ascii_whitespace() || *c == b'/')
            .next()
            .unwrap_or_default();
        match (name, closing) {
            (b"sitemap", false) => self.in_index_entry = true,
            (b"url", false) => self.in_index_entry = false,
            (b"loc", false) => {
                self.in_loc = true;
                self.loc.clear();
            }
            (b"loc", true) if self.in_loc => {
                self.in_loc = false;
                let loc = String::from_utf8_lossy(&self.loc)
                    .trim()
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&#38;", "&")
                    .replace("&amp;", "&");
                if !loc.is_empty() {
                    let list = if self.in_index_entry {
                        &mut self.out.children
                    } else {
                        &mut self.out.pages
                    };
                    list.push(loc);
                }
            }
            _ => {}
        }
    }
}

/// `Sitemap:` lines of a robots.txt. They stand outside any group.
pub fn robots_sitemaps(body: &str) -> Vec<String> {
    body.lines()
        .filter_map(|l| l.split('#').next()?.split_once(':'))
        .filter(|(k, v)| k.trim().eq_ignore_ascii_case("sitemap") && !v.trim().is_empty())
        .map(|(_, v)| v.trim().to_owned())
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn read(data: &[u8], chunk: usize) -> Sitemap {
        let mut r = SitemapReader::default();
        for c in data.chunks(chunk) {
            if !r.push(c) {
                break;
            }
        }
        r.finish()
    }

    const URLSET: &str = r#"<?xml version="1.0"?><!-- <loc>https://x.test/no</loc> -->
        <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="i">
        <url><loc> https://x.test/a?p=1&amp;q=2 </loc><lastmod>2026-01-01</lastmod>
          <image:image><image:loc>https://x.test/a.jpg</image:loc></image:image></url>
        <url><loc><![CDATA[https://x.test/b?p=1&q=2]]></loc></url></urlset>"#;

    #[test]
    fn urlsets_and_indexes_in_any_chunking() {
        for chunk in [1, 3, 10, 4096] {
            for data in [URLSET.as_bytes().to_vec(), gzip(URLSET.as_bytes())] {
                let s = read(&data, chunk);
                assert_eq!(
                    s.pages,
                    ["https://x.test/a?p=1&q=2", "https://x.test/b?p=1&q=2"],
                    "chunks of {chunk}"
                );
                assert!(s.children.is_empty());
            }
        }
        let index =
            "<sitemapindex><sitemap><loc>https://x.test/s1.xml.gz</loc></sitemap></sitemapindex>";
        let s = read(index.as_bytes(), 7);
        assert_eq!(
            (s.children.as_slice(), s.pages.len()),
            (&["https://x.test/s1.xml.gz".to_owned()][..], 0)
        );
    }

    #[test]
    fn caps_hold_and_bad_input_is_harmless() {
        let many = "<url><loc>https://x.test/p</loc></url>".repeat(MAX_ENTRIES + 5_000);
        let n = read(many.as_bytes(), 4096).pages.len();
        assert!((MAX_ENTRIES..MAX_ENTRIES + 200).contains(&n), "{n}");
        // A gzip bomb stops at the byte cap.
        let bomb = gzip(&vec![b' '; 3 * MAX_BYTES]);
        assert!(bomb.len() < 100_000);
        let mut r = SitemapReader::default();
        assert!(!bomb.chunks(1024).all(|c| r.push(c)), "stopped early");
        // Cut off, not XML, empty.
        let gz = gzip(URLSET.as_bytes());
        assert!(read(&gz[..gz.len() - 20], 64).pages.len() <= 2);
        assert_eq!(read(b"<html>not a sitemap", 5), Sitemap::default());
        assert_eq!(read(b"", 1), Sitemap::default());
        assert_eq!(
            read(format!("<loc>{}", "x".repeat(50_000)).as_bytes(), 1000),
            Sitemap::default()
        );
    }

    #[test]
    fn robots_lines() {
        let body = "Sitemap: https://x.test/s.xml\nUser-agent: *\nDisallow: /x\nsitemap:https://x.test/t.xml.gz # t\nSitemap:\n";
        assert_eq!(
            robots_sitemaps(body),
            ["https://x.test/s.xml", "https://x.test/t.xml.gz"]
        );
    }
}
