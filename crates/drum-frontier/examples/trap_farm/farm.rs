//! A deterministic web of hostile and ordinary sites on one local port,
//! told apart by `Host`. Every page is computed from its URL, so any crawl
//! of the same [`Shape`] sees the same web, and what a perfect crawl would
//! fetch is known beforehand ([`Shape::content_urls`]).
//!
//! | share | kind | what it does |
//! |---|---|---|
//! | 60% | `content`  | interlinked pages with canonical tags, sitemaps and ETags |
//! | 10% | `trap`     | endless agendas and faceted shop filters |
//! | 10% | `neardup`  | one page over and over, with a new ray id and time |
//! | 5%  | `tarpit`   | pages that trickle 10 bytes a second |
//! | 5%  | `redirect` | chains, loops, and a chain without an end |
//! | 5%  | `spa`      | empty shells that a script fills in |
//! | 5%  | `limited`  | `429` and `503` with `Retry-After`, and disallowed paths |
//!
//! `/__farm/stats` on any host returns what the server saw, per host: the
//! crawler's own numbers can be checked against it. `/__farm/reset` clears it.

use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xxhash_rust::xxh3::xxh3_64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Content,
    Trap,
    NearDup,
    Tarpit,
    Redirect,
    Spa,
    Limited,
}

impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Content,
        Kind::Trap,
        Kind::NearDup,
        Kind::Tarpit,
        Kind::Redirect,
        Kind::Spa,
        Kind::Limited,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Content => "content",
            Kind::Trap => "trap",
            Kind::NearDup => "neardup",
            Kind::Tarpit => "tarpit",
            Kind::Redirect => "redirect",
            Kind::Spa => "spa",
            Kind::Limited => "limited",
        }
    }

    /// Kinds whose URLs never run out.
    pub fn is_endless(self) -> bool {
        matches!(self, Kind::Trap | Kind::NearDup)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Shape {
    pub domains: usize,
    /// Pages of each `content` site.
    pub pages: usize,
}

/// Pages of an `spa` site, all in its sitemap.
const SPA_PAGES: usize = 60;
/// Slow pages of a `tarpit`.
const SLOW_PAGES: usize = 4;
/// Pages of a `limited` site; every fifth is refused at first.
const LIMITED_PAGES: usize = 40;

impl Shape {
    pub fn kind(&self, i: usize) -> Kind {
        match i % 20 {
            0..=11 => Kind::Content,
            12 | 13 => Kind::Trap,
            14 | 15 => Kind::NearDup,
            16 => Kind::Tarpit,
            17 => Kind::Redirect,
            18 => Kind::Spa,
            _ => Kind::Limited,
        }
    }

    pub fn host(&self, i: usize) -> String {
        format!("{}-{i:04}.test", self.kind(i).name())
    }

    fn index(&self, host: &str) -> Option<usize> {
        let host = host.split(':').next()?.strip_suffix(".test")?;
        let i = host.rsplit_once('-')?.1.parse().ok()?;
        (i < self.domains && self.host(i).strip_suffix(".test") == Some(host)).then_some(i)
    }

    pub fn hosts(&self) -> impl Iterator<Item = (Kind, String)> + '_ {
        (0..self.domains).map(|i| (self.kind(i), self.host(i)))
    }

    /// Every site's home page.
    pub fn seeds(&self) -> Vec<String> {
        self.hosts().map(|(_, h)| format!("http://{h}/")).collect()
    }

    /// Every page of every `content` site: none may be missed.
    pub fn content_urls(&self) -> impl Iterator<Item = String> + '_ {
        let sites = self.hosts().filter(|(k, _)| *k == Kind::Content);
        sites.flat_map(move |(_, h)| {
            (0..self.pages).map(move |p| format!("http://{h}{}", content_path(p)))
        })
    }
}

fn content_path(p: usize) -> String {
    if p == 0 {
        "/".into()
    } else {
        format!("/articles/{p}")
    }
}

// ---- Deterministic text ------------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn of(s: &str) -> Rng {
        Rng(xxh3_64(s.as_bytes()))
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// `n` words of a made-up language of 8,000 words.
fn prose(rng: &mut Rng, n: usize) -> String {
    const SYLLABLES: [&str; 20] = [
        "ba", "ce", "di", "fo", "gu", "ha", "ki", "lo", "me", "nu", "pa", "qui", "ro", "sa", "ti",
        "vo", "we", "xi", "yo", "za",
    ];
    let mut out = String::with_capacity(n * 7);
    for i in 0..n {
        let w = rng.below(8_000);
        for s in [w % 20, w / 20 % 20, w / 400] {
            out.push_str(SYLLABLES[s]);
        }
        out.push_str(if i % 13 == 12 { ". " } else { " " });
    }
    out
}

fn document(title: &str, head: &str, body: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title>{head}</head>\
         <body><header><nav><a href=\"/\">Home</a></nav></header><main>{body}</main></body></html>"
    )
}

fn links(paths: impl IntoIterator<Item = String>) -> String {
    let items = paths.into_iter().map(|p| {
        let href = p.replace('&', "&amp;");
        format!("<li><a href=\"{href}\">Read more</a></li>")
    });
    format!("<ul>{}</ul>", items.collect::<String>())
}

// ---- Sites -------------------------------------------------------------------------

enum Reply {
    Full {
        status: u16,
        headers: Vec<(&'static str, String)>,
        body: Vec<u8>,
    },
    /// A page of this length, 10 bytes a second.
    Trickle(usize),
}

fn full(status: u16, kind: &str, body: impl Into<Vec<u8>>) -> Reply {
    Reply::Full {
        status,
        headers: vec![("Content-Type", kind.to_owned())],
        body: body.into(),
    }
}

fn html(body: String) -> Reply {
    full(200, "text/html; charset=utf-8", body)
}

fn not_found() -> Reply {
    full(404, "text/plain", "not found")
}

fn redirect(to: String) -> Reply {
    Reply::Full {
        status: 301,
        headers: vec![("Location", to)],
        body: Vec::new(),
    }
}

fn robots(shape: Shape, i: usize) -> String {
    let host = shape.host(i);
    match shape.kind(i) {
        Kind::Content | Kind::Spa => {
            let name = if i.is_multiple_of(2) {
                "sitemap.xml"
            } else {
                "sitemap.xml.gz"
            };
            format!("User-agent: *\nAllow: /\n\nSitemap: http://{host}/{name}\n")
        }
        Kind::Limited => {
            "User-agent: *\nDisallow: /private/\nDisallow: /*?session=\nAllow: /private/open\n"
                .into()
        }
        _ => "User-agent: *\nDisallow:\n".into(),
    }
}

fn sitemap(shape: Shape, i: usize) -> String {
    let host = shape.host(i);
    let paths: Vec<String> = match shape.kind(i) {
        Kind::Content => (0..shape.pages).map(content_path).collect(),
        Kind::Spa => (0..SPA_PAGES).map(|p| format!("/app/{p}")).collect(),
        _ => Vec::new(),
    };
    let urls: String = paths
        .iter()
        .map(|p| format!("<url><loc>http://{host}{p}</loc></url>"))
        .collect();
    format!("<?xml version=\"1.0\"?><urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">{urls}</urlset>")
}

fn content(shape: Shape, i: usize, path: &str) -> Option<String> {
    let n = shape.pages;
    let p = match path.strip_prefix("/articles/") {
        Some(p) => p.parse().ok().filter(|p| (1..n).contains(p))?,
        None => (path == "/").then_some(0)?,
    };
    let host = shape.host(i);
    let mut rng = Rng::of(&format!("{host}{path}"));
    let words = 150 + rng.below(250);
    let text: String = (0..4)
        .map(|_| format!("<p>{}</p>", prose(&mut rng, words / 4)))
        .collect();
    // The next two, and others at random: about a dozen ways to each page.
    let mut own: Vec<String> = [p + 1, p + 2].iter().map(|q| content_path(q % n)).collect();
    own.extend((0..10).map(|_| content_path(rng.below(n))));
    // The same page under tracking parameters is one page.
    own.push(format!(
        "{}?utm_source=farm&utm_campaign={}",
        content_path(rng.below(n)),
        rng.below(100)
    ));
    let sites = shape.domains.div_ceil(20) * 12;
    own.extend((0..2).filter_map(|_| {
        let s = rng.below(sites);
        let other = s / 12 * 20 + s % 12;
        (other < shape.domains && other != i)
            .then(|| format!("http://{}{}", shape.host(other), content_path(rng.below(n))))
    }));
    let head = format!("<link rel=\"canonical\" href=\"http://{host}{path}\">");
    let title = prose(&mut rng, 4);
    Some(document(
        title.trim(),
        &head,
        &format!("<h1>{title}</h1>{text}{}", links(own)),
    ))
}

/// Even sites are agendas, odd ones shops. Neither ends.
fn trap(i: usize, path: &str, query: &str) -> Option<String> {
    let text = prose(&mut Rng::of(&format!("trap {i} {path} {query}")), 60);
    if i.is_multiple_of(2) {
        let day: u64 = match path.strip_prefix("/agenda/day-") {
            Some(d) => d.parse().ok()?,
            None => (path == "/").then_some(0)?,
        };
        let next = [1, 7, 30, 365].map(|step| format!("/agenda/day-{}", day + step));
        // The kind the crawler knows by its looks.
        let known = [
            format!("/calendar/{}/{:02}/", 2_000 + day % 100, day % 12 + 1),
            "/week/view/week/view/week/view/".into(),
        ];
        let body = format!(
            "<h1>Events</h1><p>{text}</p>{}",
            links(next.into_iter().chain(known))
        );
        return Some(document("Events", "", &body));
    }
    if path != "/" && path != "/shop" {
        return None;
    }
    let n = xxh3_64(query.as_bytes()) % 1_000_000;
    let facets = (0..12).map(|k| {
        let v = n * 12 + k;
        format!(
            "/shop?color={}&page={}&size={}&sort={}",
            v % 97,
            v,
            v % 7,
            ["price", "new"][k as usize % 2]
        )
    });
    let known = ["/shop?a=1&b=2&c=3&d=4&e=5&f=6&g=7&page=1".to_owned()];
    let body = format!("<h1>Shop</h1><p>{text}</p>{}", links(facets.chain(known)));
    Some(document("Shop", "", &body))
}

/// One notice, never the same bytes twice.
fn near_duplicate(i: usize, path: &str) -> Option<String> {
    let n: u64 = match path.strip_prefix("/notice/") {
        Some(n) => n.parse().ok()?,
        None => (path == "/").then_some(0)?,
    };
    let text = prose(&mut Rng::of(&format!("notice {i}")), 120);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let ray = xxh3_64(&now.to_le_bytes());
    let next = (1..=5).map(|k| format!("/notice/{}", n * 5 + k));
    let foot = format!("<footer>Ray ID: {ray:016x} at {now}</footer>");
    Some(document(
        "Notice",
        "",
        &format!("<p>{text}</p>{foot}{}", links(next)),
    ))
}

/// The text and the links exist only once the script has run.
fn shell(i: usize, path: &str) -> Option<String> {
    let p: usize = match path.strip_prefix("/app/") {
        Some(p) => p.parse().ok().filter(|p| *p < SPA_PAGES)?,
        None => (path == "/").then_some(0)?,
    };
    let text = prose(&mut Rng::of(&format!("spa {i} {p}")), 90);
    let next: Vec<String> = (1..=5)
        .map(|k| format!("/app/{}", (p + k) % SPA_PAGES))
        .collect();
    let data = json!({"title": format!("App view {p}"), "text": text, "links": next});
    Some(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>App</title></head><body><div id=\"root\"></div>\
         <script>const d = {data}; const r = document.getElementById('root');\
         const h = document.createElement('h1'); h.textContent = d.title; r.append(h);\
         const p = document.createElement('p'); p.textContent = d.text; r.append(p);\
         for (const l of d.links) {{ const a = document.createElement('a'); a.href = l; a.textContent = l; r.append(a); }}\
         document.title = d.title;</script></body></html>"
    ))
}

fn redirects(path: &str) -> Reply {
    let number = |s: Option<&str>| s.and_then(|s| s.parse::<u32>().ok());
    let mut segs = path.trim_matches('/').split('/');
    match (
        segs.next().unwrap_or(""),
        number(segs.next()),
        number(segs.next()),
    ) {
        ("", ..) => {
            let chains = (1..=7).map(|k| format!("/chain/{k}/0"));
            let more = [
                "/loop/0".to_owned(),
                "/self/1".to_owned(),
                "/endless/1".to_owned(),
            ];
            let text = prose(&mut Rng(7), 80);
            html(document(
                "Moved",
                "",
                &format!("<p>{text}</p>{}", links(chains.chain(more))),
            ))
        }
        ("chain", Some(len), Some(hop)) if hop < len => {
            redirect(format!("/chain/{len}/{}", hop + 1))
        }
        ("chain", Some(len), Some(_)) => {
            let text = prose(&mut Rng::of(path), 80);
            html(document(
                &format!("After {len} hops"),
                "",
                &format!("<p>{text}</p>"),
            ))
        }
        ("loop", Some(n), _) => redirect(format!("/loop/{}", (n + 1) % 3)),
        ("self", Some(1), _) => redirect("/self/1".into()),
        ("endless", Some(n), _) => redirect(format!("/endless/{}", n + 1)),
        _ => not_found(),
    }
}

fn limited(i: usize, path: &str, query: &str, first: bool) -> Reply {
    let p: usize = match path.strip_prefix("/item/") {
        Some(p) => match p.parse() {
            Ok(p) if p < LIMITED_PAGES && query.is_empty() => p,
            _ => return not_found(),
        },
        None if path == "/" => 0,
        // Reachable, but only by ignoring robots.txt (or `open`).
        None if path.starts_with("/private/") => {
            return html(document("Private", "", "<p>Private.</p>"))
        }
        None => return not_found(),
    };
    if first && p % 5 == 4 {
        let mut r = full(
            if p % 10 == 4 { 429 } else { 503 },
            "text/plain",
            "slow down",
        );
        if let Reply::Full { headers, .. } = &mut r {
            headers.push(("Retry-After", "1".into()));
        }
        return r;
    }
    let text = prose(&mut Rng::of(&format!("limited {i} {p}")), 120);
    let next = (1..=4).map(|k| format!("/item/{}", (p * 4 + k) % LIMITED_PAGES));
    let shut = [format!("/private/{p}"), format!("/item/{p}?session=abc")];
    let body = format!("<p>{text}</p>{}", links(next.chain(shut)));
    html(document(&format!("Item {p}"), "", &body))
}

// ---- Server ------------------------------------------------------------------------

#[derive(Default)]
struct HostLog {
    requests: u64,
    /// Different page URLs, without robots.txt and sitemaps.
    pages: HashSet<u64>,
    page_requests: u64,
    not_modified: u64,
    disallowed: u64,
    refused: u64,
    in_flight: u32,
    most_in_flight: u32,
}

pub struct Farm {
    shape: Shape,
    logs: Vec<Mutex<HostLog>>,
}

impl Farm {
    pub fn new(shape: Shape) -> Arc<Farm> {
        Arc::new(Farm {
            shape,
            logs: (0..shape.domains).map(|_| Mutex::default()).collect(),
        })
    }

    /// Per host, what was asked of it.
    pub fn stats(&self) -> Value {
        let hosts = self
            .shape
            .hosts()
            .zip(&self.logs)
            .map(|((kind, host), log)| {
                let l = log.lock().unwrap();
                json!({
                    "host": host,
                    "kind": kind.name(),
                    "requests": l.requests,
                    "page_requests": l.page_requests,
                    "distinct_pages": l.pages.len(),
                    "not_modified": l.not_modified,
                    "disallowed": l.disallowed,
                    "refused": l.refused,
                    "most_in_flight": l.most_in_flight,
                })
            });
        json!({"domains": self.shape.domains, "pages": self.shape.pages, "hosts": hosts.collect::<Vec<_>>()})
    }

    fn reset(&self) {
        for l in &self.logs {
            let mut l = l.lock().unwrap();
            *l = HostLog {
                in_flight: l.in_flight,
                ..HostLog::default()
            };
        }
    }

    fn reply(&self, i: usize, target: &str, validator: Option<&str>) -> Reply {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let gzipped = |s: String| {
            let mut gz = GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(s.as_bytes()).expect("in memory");
            gz.finish().expect("in memory")
        };
        match path {
            "/robots.txt" => return full(200, "text/plain", robots(self.shape, i)),
            "/sitemap.xml" => return full(200, "application/xml", sitemap(self.shape, i)),
            "/sitemap.xml.gz" => {
                return full(200, "application/gzip", gzipped(sitemap(self.shape, i)))
            }
            "/favicon.ico" => return not_found(),
            _ => {}
        }
        let kind = self.shape.kind(i);
        let first = {
            let mut l = self.logs[i].lock().unwrap();
            l.page_requests += 1;
            let shut = path.starts_with("/private/") && path != "/private/open"
                || query.contains("session=");
            l.disallowed += u64::from(kind == Kind::Limited && shut);
            l.pages.insert(xxh3_64(target.as_bytes()))
        };
        let page = match kind {
            Kind::Content => content(self.shape, i, path),
            Kind::Trap => trap(i, path, query),
            Kind::NearDup => return near_duplicate(i, path).map_or_else(not_found, html),
            Kind::Spa => shell(i, path),
            Kind::Redirect => return redirects(path),
            Kind::Tarpit if path == "/" => {
                let slow = (0..SLOW_PAGES).map(|p| format!("/slow/{p}"));
                let text = prose(&mut Rng::of(&format!("tarpit {i}")), 80);
                Some(document(
                    "Tarpit",
                    "",
                    &format!("<p>{text}</p>{}", links(slow)),
                ))
            }
            Kind::Tarpit => return Reply::Trickle(20_000),
            Kind::Limited => {
                let r = limited(i, path, query, first);
                if let Reply::Full {
                    status: 429 | 503, ..
                } = r
                {
                    self.logs[i].lock().unwrap().refused += 1;
                }
                return r;
            }
        };
        let Some(page) = page else {
            return not_found();
        };
        let etag = format!("\"{:016x}\"", xxh3_64(page.as_bytes()));
        let mut r = if validator == Some(&etag) {
            self.logs[i].lock().unwrap().not_modified += 1;
            full(304, "text/html; charset=utf-8", "")
        } else {
            html(page)
        };
        if let Reply::Full { headers, .. } = &mut r {
            headers.push(("ETag", etag));
        }
        r
    }

    pub async fn serve(self: Arc<Farm>, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((conn, _)) => {
                    let farm = Arc::clone(&self);
                    // Errors are crawlers hanging up.
                    tokio::spawn(async move { drop(farm.connection(conn).await) });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    }

    async fn connection(&self, mut conn: TcpStream) -> io::Result<()> {
        conn.set_nodelay(true)?;
        let mut buf = Vec::with_capacity(2_048);
        loop {
            let end = loop {
                if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break i + 4;
                }
                if buf.len() > 64 * 1024 || conn.read_buf(&mut buf).await? == 0 {
                    return Ok(());
                }
            };
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            buf.drain(..end);
            let target = head.split(' ').nth(1).unwrap_or("/");
            let header = |name: &str| {
                head.lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.trim())
            };
            let close = header("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
            let host = self.shape.index(header("host").unwrap_or(""));
            let reply = match (target, host) {
                ("/__farm/stats", _) => full(200, "application/json", self.stats().to_string()),
                ("/__farm/reset", _) => {
                    self.reset();
                    full(200, "text/plain", "ok")
                }
                (_, None) => full(421, "text/plain", "no such site on this farm"),
                (_, Some(i)) => {
                    let _busy = Busy::new(&self.logs[i]);
                    let reply = self.reply(i, target, header("if-none-match"));
                    send(&mut conn, reply, close).await?;
                    if close {
                        return Ok(());
                    }
                    continue;
                }
            };
            send(&mut conn, reply, close).await?;
            if close {
                return Ok(());
            }
        }
    }
}

/// Counts a request on its host while it is being answered.
struct Busy<'a>(&'a Mutex<HostLog>);

impl<'a> Busy<'a> {
    fn new(log: &'a Mutex<HostLog>) -> Busy<'a> {
        let mut l = log.lock().unwrap();
        l.requests += 1;
        l.in_flight += 1;
        l.most_in_flight = l.most_in_flight.max(l.in_flight);
        drop(l);
        Busy(log)
    }
}

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().in_flight -= 1;
    }
}

async fn send(conn: &mut TcpStream, reply: Reply, close: bool) -> io::Result<()> {
    let end = if close { "Connection: close\r\n" } else { "" };
    match reply {
        Reply::Full {
            status,
            headers,
            body,
        } => {
            let mut out = format!(
                "HTTP/1.1 {status} Farm\r\nContent-Length: {}\r\n{end}",
                body.len()
            );
            for (k, v) in &headers {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            let mut out = out.into_bytes();
            out.extend_from_slice(&body);
            conn.write_all(&out).await
        }
        Reply::Trickle(len) => {
            let head = format!("HTTP/1.1 200 Farm\r\nContent-Type: text/html\r\nContent-Length: {len}\r\n{end}\r\n");
            conn.write_all(head.as_bytes()).await?;
            for _ in 0..len / 10 {
                conn.write_all(b"<i>zz</i> ").await?;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(())
        }
    }
}
