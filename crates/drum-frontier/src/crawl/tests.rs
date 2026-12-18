//! End-to-end tests against local HTTP servers written on raw TCP sockets.

use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct Hit {
    path: String,
    headers: Vec<(String, String)>,
    start: Instant,
    end: Instant,
}

struct Resp {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn html(body: impl Into<String>) -> Resp {
    Resp {
        status: 200,
        headers: vec![("content-type", "text/html; charset=utf-8".into())],
        body: body.into(),
    }
}

fn status(code: u16) -> Resp {
    Resp {
        status: code,
        headers: vec![],
        body: String::new(),
    }
}

type Handler = Arc<dyn Fn(&str, &[(String, String)]) -> Resp + Send + Sync>;

#[derive(Default)]
struct Gauge {
    now: AtomicUsize,
    max: AtomicUsize,
}

impl Gauge {
    fn enter(&self) {
        let n = self.now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(n, Ordering::SeqCst);
    }
    fn leave(&self) {
        self.now.fetch_sub(1, Ordering::SeqCst);
    }
}

struct Server {
    base: String,
    hits: Arc<Mutex<Vec<Hit>>>,
    gauge: Arc<Gauge>,
}

impl Server {
    fn hits(&self) -> Vec<Hit> {
        let mut h = self.hits.lock().unwrap().clone();
        h.sort_by_key(|h| h.start);
        h
    }
    fn page_hits(&self) -> Vec<Hit> {
        self.hits()
            .into_iter()
            .filter(|h| h.path != "/robots.txt")
            .collect()
    }
    fn count(&self, path: &str) -> usize {
        self.hits().iter().filter(|h| h.path == path).count()
    }
}

/// Serve `handler` on 127.0.0.1, addressed as `http://{host}:{port}`.
async fn serve(host: &str, latency: Duration, global: Arc<Gauge>, handler: Handler) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let gauge = Arc::new(Gauge::default());
    let (h2, g2) = (Arc::clone(&hits), Arc::clone(&gauge));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let (hits, gauge, global, handler) = (
                Arc::clone(&h2),
                Arc::clone(&g2),
                Arc::clone(&global),
                Arc::clone(&handler),
            );
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let start = Instant::now();
                gauge.enter();
                global.enter();
                let text = String::from_utf8_lossy(&buf).into_owned();
                let mut lines = text.split("\r\n");
                let path = lines
                    .next()
                    .unwrap_or("")
                    .split(' ')
                    .nth(1)
                    .unwrap_or("/")
                    .to_owned();
                let headers: Vec<(String, String)> = lines
                    .take_while(|l| !l.is_empty())
                    .filter_map(|l| l.split_once(':'))
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    .collect();
                tokio::time::sleep(latency).await;
                let r = handler(&path, &headers);
                let mut out = format!(
                    "HTTP/1.1 {} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                    r.status,
                    r.body.len()
                );
                for (k, v) in &r.headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                out.push_str(&r.body);
                let _ = sock.write_all(out.as_bytes()).await;
                let _ = sock.shutdown().await;
                gauge.leave();
                global.leave();
                hits.lock().unwrap().push(Hit {
                    path,
                    headers,
                    start,
                    end: Instant::now(),
                });
            });
        }
    });
    Server {
        base: format!("http://{host}:{port}"),
        hits,
        gauge,
    }
}

fn article(topic: &str) -> String {
    format!(
        "<html><head><title>{topic}</title></head><body><article><h1>{topic}</h1>{}</article></body></html>",
        format!(
            "<p>This is a long report about {topic}. It covers the history, the people involved, \
             the budget, and what happens next, in enough detail to count as real content for \
             the classifier and the SimHash.</p>"
        )
        .repeat(3)
    )
}

fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// The main test site: robots rules, a trap, a shell, a wall, a redirect.
fn site_a() -> Handler {
    Arc::new(|path, h| {
        match path {
        "/robots.txt" => Resp {
            status: 200,
            headers: vec![("content-type", "text/plain".into())],
            body: "User-agent: *\nDisallow: /private\nCrawl-delay: 0.2\n".into(),
        },
        "/" => html(
            "<html><head><title>Home</title></head><body><h1>Home</h1>\
             <a href=\"/a\">a</a> <a href=\"/b\">b</a> <a href=\"/private/secret\">secret</a>\
             <a href=\"/cal?page=1\">calendar</a> <a href=\"/next\">app</a> <a href=\"/wall\">wall</a>\
             <a href=\"/old\">old</a> <a href=\"/file.pdf\">pdf</a> <a href=\"https://example.com/ext\">ext</a>\
             <a href=\"/a#top\">a again</a> <a href=\"/a?utm_source=x\">a tracked</a>\
             <a rel=\"nofollow\" href=\"/trap\">trap</a>\
             <p>Welcome to the test site, which has a few pages of different kinds for the crawler.</p></body></html>",
        ),
        "/a" if header(h, "if-none-match") == Some("\"v1\"") => status(304),
        "/a" => {
            let mut r = html(article("Alpha"));
            r.headers.push(("etag", "\"v1\"".into()));
            r
        }
        "/b" if header(h, "if-modified-since").is_some() => status(304),
        "/b" => {
            let mut r = html(article("Beta"));
            r.headers.push(("last-modified", "Tue, 15 Dec 2026 10:00:00 GMT".into()));
            r
        }
        "/c" => html(article("Gamma")),
        "/old" => Resp {
            status: 301,
            headers: vec![("location", "/c?utm_source=redirect".into())],
            body: String::new(),
        },
        "/next" => html(
            "<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=\"__next\"></div>\
             <script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{}}</script></body></html>",
        ),
        "/wall" => {
            let mut r = html(
                "<html><head><title>Just a moment...</title></head><body>\
                 <script>window._cf_chl_opt={cZone:'x'};</script></body></html>",
            );
            r.headers.push(("cf-mitigated", "challenge".into()));
            r
        }
        "/file.pdf" => Resp {
            status: 200,
            headers: vec![("content-type", "application/pdf".into())],
            body: "%PDF-1.4".into(),
        },
        p if p.starts_with("/cal?page=") => {
            let n: u32 = p["/cal?page=".len()..].parse().unwrap_or(1);
            html(format!(
                "<html><body><h1>Events, page {n}</h1><p>Nothing scheduled this month, check the next page \
                 for more events in the calendar archive.</p><a href=\"/cal?page={}\">next</a></body></html>",
                n + 1
            ))
        }
        _ => status(404),
    }
    })
}

/// A second host with no robots.txt and a few plain pages.
fn site_b() -> Handler {
    Arc::new(|path, _| {
        match path {
        "/" => html(format!(
            "<html><body>{}<p>Index of the second site with links to five articles.</p></body></html>",
            (1..=5).map(|i| format!("<a href=\"/p{i}\">p{i}</a>")).collect::<String>()
        )),
        p if p.starts_with("/p") => html(article(&format!("Story {p}"))),
        _ => status(404),
    }
    })
}

const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----";

fn out_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("crawl-test-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

fn test_config(out: &PathBuf) -> CrawlConfig {
    CrawlConfig {
        politeness_floor: Duration::from_millis(50),
        soft_block_backoff: Duration::from_millis(300),
        timeout: Duration::from_secs(5),
        concurrency: 8,
        budget: BudgetConfig::flat(15),
        signer: Some(
            HttpSigner::from_pem(TEST_KEY)
                .unwrap()
                .with_signature_agent(
                    "https://bot.example/.well-known/http-message-signatures-directory",
                )
                .unwrap(),
        ),
        ..CrawlConfig::new(out)
    }
}

fn lines(path: PathBuf) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crawls_politely_classifies_and_refetches_conditionally() {
    let global = Arc::new(Gauge::default());
    // 150 ms per response: long enough that host B's requests reliably
    // overlap host A's even when the machine is busy running other tests.
    let a = serve(
        "127.0.0.1",
        Duration::from_millis(150),
        Arc::clone(&global),
        site_a(),
    )
    .await;
    let b = serve(
        "localhost",
        Duration::from_millis(100),
        Arc::clone(&global),
        site_b(),
    )
    .await;
    let out = out_dir("main");
    let cfg = test_config(&out);
    let seeds = vec![format!("{}/", a.base), format!("{}/", b.base)];

    let stats = crawl(cfg.clone(), &seeds).await.unwrap();

    // robots.txt: fetched once, Disallow honoured, nofollow honoured.
    assert_eq!(a.count("/robots.txt"), 1);
    assert_eq!(a.count("/private/secret"), 0);
    assert_eq!(a.count("/trap"), 0);
    assert_eq!(stats.robots_disallowed, 1);

    // One request at a time per host, spaced by Crawl-delay (0.2 s > floor).
    assert_eq!(a.gauge.max.load(Ordering::SeqCst), 1);
    assert_eq!(b.gauge.max.load(Ordering::SeqCst), 1);
    for w in a.page_hits().windows(2) {
        let gap = w[1].start.duration_since(w[0].end);
        assert!(
            gap >= Duration::from_millis(180),
            "gap {gap:?} before {}",
            w[1].path
        );
    }
    // ...while the two hosts were crawled in parallel.
    assert!(
        global.max.load(Ordering::SeqCst) >= 2,
        "hosts never overlapped"
    );

    // Budget: the endless calendar stops at the per-domain cap.
    assert!(a.page_hits().len() <= 15);
    assert!(a.count("/cal?page=3") == 1 && a.count("/cal?page=40") == 0);
    assert!(stats.dropped_by_budget >= 1);

    // Dedup: /a#top and /a?utm_source=x are /a. The redirect target is
    // fetched once, through the frontier.
    assert_eq!(a.count("/a"), 1);
    assert_eq!(a.count("/old"), 1);
    assert_eq!(a.count("/c"), 1);
    assert_eq!(stats.redirects, 1);
    assert_eq!(stats.not_html, 1);

    // Every request was signed, and the signature verifies.
    let key = cfg.signer.as_ref().unwrap().verifying_key();
    for hit in a.hits() {
        let url = Url::parse(&format!("{}{}", a.base, hit.path)).unwrap();
        signing::verify_request(&key, "GET", &url, &hit.headers)
            .unwrap_or_else(|e| panic!("{}: {e}", hit.path));
        // ...and meets Web Bot Auth (draft-ietf-webbotauth-httpsig-protocol-01 §5.2).
        assert!(header(&hit.headers, "signature-agent")
            .is_some_and(|v| v.starts_with("sig1=\"https://")));
        signing::check_web_bot_auth(header(&hit.headers, "signature-input").unwrap(), unix_now())
            .unwrap_or_else(|e| panic!("{}: {e}", hit.path));
    }

    // Classification and outputs.
    assert_eq!(stats.needs_js, 1);
    assert_eq!(stats.soft_blocked, 1);
    let pages = lines(out.join("pages.jsonl"));
    let a_line = pages
        .iter()
        .find(|l| l.contains(&format!("\"url\":\"{}/a\"", a.base)))
        .unwrap();
    assert!(a_line.contains("\"class\":\"OK_HTML\"") && a_line.contains("long report about Alpha"));
    assert!(
        !pages.iter().any(|l| l.contains("example.com")),
        "other domains are not followed"
    );
    assert_eq!(pages.iter().filter(|l| l.contains(&b.base)).count(), 6);
    let esc = lines(out.join("escalate.jsonl"));
    assert_eq!(esc.len(), 2);
    assert!(esc
        .iter()
        .any(|l| l.contains("/next\"") && l.contains("NEEDS_JS") && l.contains("__NEXT_DATA__")));
    assert!(esc.iter().any(|l| l.contains("/wall\"")
        && l.contains("SOFT_BLOCKED")
        && l.contains("cf-mitigated")));

    // Second run, same output dir: validators come back as conditional
    // requests, robots.txt comes from the disk cache.
    let stats2 = crawl(cfg, &seeds).await.unwrap();
    assert_eq!(
        a.count("/robots.txt"),
        1,
        "robots.txt should be cached on disk"
    );
    assert_eq!(stats2.unchanged_304, 2, "/a by ETag, /b by Last-Modified");
    let second_a = a.hits().into_iter().rfind(|h| h.path == "/a").unwrap();
    assert_eq!(header(&second_a.headers, "if-none-match"), Some("\"v1\""));
    let pages2 = lines(out.join("pages.jsonl"));
    assert!(pages2
        .iter()
        .any(|l| l.contains(&format!("\"url\":\"{}/a\"", a.base)) && l.contains("UNCHANGED_304")));
    // /c has no validators: fetched in full again, SimHash says unchanged.
    assert!(stats2.same_content >= 1);
    let _ = fs::remove_dir_all(&out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_crawl_delay_means_skip_not_speed_up() {
    let global = Arc::new(Gauge::default());
    let slow: Handler = Arc::new(|path, _| match path {
        "/robots.txt" => html("User-agent: *\nCrawl-delay: 3600\n"),
        _ => html(article("never")),
    });
    let s = serve("127.0.0.1", Duration::ZERO, global, slow).await;
    let out = out_dir("delay");
    let stats = crawl(test_config(&out), &[format!("{}/", s.base)])
        .await
        .unwrap();
    assert!(s.page_hits().is_empty());
    assert_eq!(stats.skipped_crawl_delay, 1);
    let _ = fs::remove_dir_all(&out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_robots_means_no_crawling() {
    let global = Arc::new(Gauge::default());
    let down: Handler = Arc::new(|path, _| match path {
        "/robots.txt" => status(503),
        _ => html(article("never")),
    });
    let s = serve("127.0.0.1", Duration::ZERO, global, down).await;
    let out = out_dir("down");
    let stats = crawl(test_config(&out), &[format!("{}/", s.base)])
        .await
        .unwrap();
    assert!(s.page_hits().is_empty());
    assert_eq!(stats.robots_disallowed, 1);
    let _ = fs::remove_dir_all(&out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_bot_walls_drop_the_domain() {
    let global = Arc::new(Gauge::default());
    let walled: Handler = Arc::new(|path, _| {
        match path {
        "/robots.txt" => status(404),
        "/" => html(format!(
            "<html><body>{}<p>An index page with plenty of ordinary text so it is not itself a wall.</p></body></html>",
            (0..10).map(|i| format!("<a href=\"/w{i}\">w</a>")).collect::<String>()
        )),
        _ => html("<html><head><title>Access denied</title></head><body>\
                   <div class=\"g-recaptcha\"></div></body></html>"),
    }
    });
    let s = serve("127.0.0.1", Duration::ZERO, global, walled).await;
    let out = out_dir("walls");
    let cfg = CrawlConfig {
        soft_block_backoff: Duration::from_millis(50),
        ..test_config(&out)
    };
    let stats = crawl(cfg, &[format!("{}/", s.base)]).await.unwrap();
    assert_eq!(stats.soft_blocked, 2, "stops after soft_block_limit walls");
    assert_eq!(stats.domains_blocked, 1);
    assert_eq!(s.page_hits().len(), 3, "index + two walls, then nothing");
    let _ = fs::remove_dir_all(&out);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_pages_stops_the_crawl() {
    let global = Arc::new(Gauge::default());
    let s = serve("127.0.0.1", Duration::ZERO, global, site_b()).await;
    let out = out_dir("max");
    let cfg = CrawlConfig {
        max_pages: Some(3),
        ..test_config(&out)
    };
    let stats = crawl(cfg, &[format!("{}/", s.base)]).await.unwrap();
    assert_eq!(stats.page_requests, 3);
    assert_eq!(s.page_hits().len(), 3);
    let _ = fs::remove_dir_all(&out);
}

#[test]
fn json_strings_are_escaped() {
    let mut s = String::new();
    json_str(&mut s, "a\"b\\c\nd\u{1}é");
    assert_eq!(s, r#""a\"b\\c\nd\u0001é""#);
}

#[test]
fn product_token_comes_from_the_user_agent() {
    let mut c = CrawlConfig::new("x");
    c.user_agent = "MyBot/2.1 (+https://example.org/bot)".into();
    assert_eq!(c.product_token(), "mybot");
}

/// Regression: on a re-crawl the hub answers 304 (no body, so no links);
/// pages behind it must still be revisited from the delta store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recrawl_reaches_pages_behind_an_unchanged_hub() {
    let global = Arc::new(Gauge::default());
    let etagged: Handler = Arc::new(|path, h| {
        let tag = format!("\"{}\"", path.len());
        if header(h, "if-none-match") == Some(tag.as_str()) {
            return status(304);
        }
        let mut r = match path {
            "/robots.txt" => return status(404),
            "/" => html(
                "<html><body><a href=\"/x\">x</a><a href=\"/y/z\">yz</a>\
                 <p>A hub page with enough words in it to count as ordinary content.</p></body></html>",
            ),
            "/x" | "/y/z" => html(article(path)),
            _ => return status(404),
        };
        r.headers.push(("etag", tag));
        r
    });
    let s = serve("127.0.0.1", Duration::ZERO, global, etagged).await;
    let out = out_dir("revisit");
    let seeds = [format!("{}/", s.base)];

    let first = crawl(test_config(&out), &seeds).await.unwrap();
    assert_eq!(first.ok_html, 3);
    let second = crawl(test_config(&out), &seeds).await.unwrap();
    assert_eq!(second.unchanged_304, 3, "hub and both children revalidated");
    assert_eq!(s.count("/y/z"), 2);

    // With revisiting off, the 304 hub hides its children.
    let third = crawl(
        CrawlConfig {
            revisit_known: false,
            ..test_config(&out)
        },
        &seeds,
    )
    .await
    .unwrap();
    assert_eq!(third.page_requests, 1);
    let _ = fs::remove_dir_all(&out);
}

/// noindex (meta, bot-specific meta, X-Robots-Tag) and the search-engine
/// robots.txt fallback, end to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn honours_noindex_and_search_engine_robots_groups() {
    let global = Arc::new(Gauge::default());
    let body = |head: &str, extra: &str| {
        html(format!(
            "<html><head><title>T</title>{head}</head><body><article><p>{}</p>{extra}</article></body></html>",
            "Plain paragraph text about the harbour bridge repairs and the new cycle lane. ".repeat(6)
        ))
    };
    let site: Handler = Arc::new(move |path, _| {
        match path {
        "/robots.txt" => html("User-agent: *\nAllow: /\n\nUser-agent: Googlebot\nDisallow: /search-only\n"),
        "/" => body(
            "",
            "<a href=\"/hidden\">a</a><a href=\"/hdr\">b</a><a href=\"/botonly\">c</a><a href=\"/otherbot\">d</a>\
             <a href=\"/shell\">e</a><a href=\"/search-only\">f</a>",
        ),
        "/hidden" => body("<meta name=\"robots\" content=\"noindex\">", "<a href=\"/behind\">behind</a>"),
        "/hdr" => {
            let mut r = body("", "");
            r.headers.push(("x-robots-tag", "noindex".into()));
            r
        }
        "/botonly" => body("<meta name=\"drum-frontier\" content=\"noindex\">", ""),
        "/otherbot" => body("<meta name=\"googlebot\" content=\"noindex\">", ""),
        "/shell" => html(
            "<html><head><meta name=\"robots\" content=\"noindex\"></head><body><div id=\"root\"></div>\
             <script id=\"__NEXT_DATA__\">{}</script></body></html>",
        ),
        "/behind" | "/search-only" => body("", ""),
        _ => status(404),
    }
    });
    let s = serve("127.0.0.1", Duration::ZERO, global, site).await;
    let out = out_dir("noindex");
    let stats = crawl(test_config(&out), &[format!("{}/", s.base)])
        .await
        .unwrap();

    // robots.txt: Googlebot's Disallow applies to us (we have no group).
    assert_eq!(s.count("/search-only"), 0);
    assert_eq!(stats.robots_disallowed, 1);

    // noindex pages are fetched, recorded as tombstones, links still followed.
    assert_eq!(stats.noindex, 4, "hidden, hdr, botonly, shell");
    assert_eq!(
        s.count("/behind"),
        1,
        "links on a noindex page are still followed"
    );
    let pages = lines(out.join("pages.jsonl"));
    let row = |p: &str| {
        pages
            .iter()
            .find(|l| l.contains(&format!("\"url\":\"{}{p}\"", s.base)))
            .unwrap_or_else(|| panic!("no row for {p}"))
            .clone()
    };
    for p in ["/hidden", "/hdr", "/botonly"] {
        let r = row(p);
        assert!(
            r.contains("\"noindex\":true") && r.ends_with("\"text\":\"\"}"),
            "{p}: {r}"
        );
    }
    assert!(
        row("/otherbot").contains("\"noindex\":false"),
        "googlebot-only noindex is not for us"
    );
    assert!(row("/otherbot").contains("Plain paragraph text"));
    assert!(row("/behind").contains("\"noindex\":false"));

    // The noindex JS shell is not sent for rendering.
    assert!(row("/shell").contains("\"class\":\"NEEDS_JS\""));
    assert!(lines(out.join("escalate.jsonl")).is_empty());
    let _ = fs::remove_dir_all(&out);
}
