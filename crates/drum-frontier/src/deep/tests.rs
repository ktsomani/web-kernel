use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::frontier::sitemap::tests::gzip;
use crate::js_tier::tests::have_chrome;
use crate::sink::tests::{field, parse_warc, read_parquet};
use crate::sink::PAGES_FILE;

// ---- Fixture server ----------------------------------------------------------------

#[derive(Clone, Debug)]
struct Req {
    path: String,
    start: Instant,
    end: Instant,
    if_none_match: Option<String>,
    signed: bool,
}

#[derive(Clone, Default)]
struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    wait: Duration,
}

fn html(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        headers: vec![("content-type", "text/html".into())],
        body: body.into(),
        ..Reply::default()
    }
}

fn plain(status: u16, body: &str) -> Reply {
    Reply {
        status,
        headers: vec![("content-type", "text/plain".into())],
        body: body.as_bytes().to_vec(),
        ..Reply::default()
    }
}

/// A page with its own words, so no two are near-duplicates.
fn page(name: &str, links: &[&str]) -> String {
    let words: String = (0..60).map(|i| format!("{} ", word(name, i))).collect();
    let links: String = links
        .iter()
        .map(|l| format!("<a href=\"{l}\">x</a> "))
        .collect();
    format!("<html><head><title>{name}</title></head><body><p>{words}</p>{links}</body></html>")
}

fn word(name: &str, i: u32) -> String {
    let h = xxhash_rust::xxh3::xxh3_64(format!("{name}{i}").as_bytes());
    (0..7)
        .map(|k| char::from(b'a' + (h >> (8 * k)) as u8 % 26))
        .collect()
}

type Handler = dyn Fn(&str, Option<&str>) -> Reply + Send + Sync;

struct Server {
    base: String,
    addr: std::net::SocketAddr,
    log: Arc<Mutex<Vec<Req>>>,
    handler: Arc<Handler>,
    accept: Mutex<tokio::task::AbortHandle>,
}

impl Server {
    async fn start(
        ip: &str,
        handler: impl Fn(&str, Option<&str>) -> Reply + Send + Sync + 'static,
    ) -> Server {
        let listener = TcpListener::bind((ip, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (log, handler): (_, Arc<Handler>) =
            (Arc::new(Mutex::new(Vec::new())), Arc::new(handler));
        let accept = Mutex::new(Server::serve(
            listener,
            Arc::clone(&handler),
            Arc::clone(&log),
        ));
        Server {
            base: format!("http://{addr}"),
            addr,
            log,
            handler,
            accept,
        }
    }

    /// Close the port: connections are refused, as when offline.
    fn stop(&self) {
        self.accept.lock().unwrap().abort();
    }

    async fn restart(&self) {
        let listener = loop {
            match TcpListener::bind(self.addr).await {
                Ok(l) => break l,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        *self.accept.lock().unwrap() =
            Server::serve(listener, Arc::clone(&self.handler), Arc::clone(&self.log));
    }

    fn serve(
        listener: TcpListener,
        handler: Arc<Handler>,
        seen: Arc<Mutex<Vec<Req>>>,
    ) -> tokio::task::AbortHandle {
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let (handler, seen) = (Arc::clone(&handler), Arc::clone(&seen));
                tokio::spawn(async move {
                    let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        match conn.read(&mut chunk).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => return,
                        }
                    }
                    let start = Instant::now();
                    let head = String::from_utf8_lossy(&buf).into_owned();
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    let header = |name: &str| {
                        head.lines()
                            .filter_map(|l| l.split_once(": "))
                            .find(|(k, _)| k.eq_ignore_ascii_case(name))
                            .map(|(_, v)| v.to_owned())
                    };
                    let etag = header("if-none-match");
                    let r = handler(&path, etag.as_deref());
                    tokio::time::sleep(r.wait).await;
                    seen.lock().unwrap().push(Req {
                        path,
                        start,
                        end: Instant::now(),
                        if_none_match: etag,
                        signed: header("signature-input").is_some(),
                    });
                    let mut out = format!(
                        "HTTP/1.1 {} X\r\nConnection: close\r\nContent-Length: {}\r\n",
                        r.status,
                        r.body.len()
                    );
                    for (k, v) in &r.headers {
                        out.push_str(&format!("{k}: {v}\r\n"));
                    }
                    out.push_str("\r\n");
                    let _ = conn.write_all(out.as_bytes()).await;
                    let _ = conn.write_all(&r.body).await;
                    let _ = conn.shutdown().await;
                });
            }
        })
        .abort_handle()
    }

    fn log(&self) -> Vec<Req> {
        self.log.lock().unwrap().clone()
    }

    /// Paths requested, in order.
    fn paths(&self) -> Vec<String> {
        self.log().into_iter().map(|r| r.path).collect()
    }

    fn count(&self, path: &str) -> usize {
        self.paths().iter().filter(|p| *p == path).count()
    }
}

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        Dir(std::env::temp_dir().join(format!("deep-{}-{n}", std::process::id())))
    }

    fn config(&self, seeds: &[String]) -> DeepConfig {
        let mut c = DeepConfig::new(&self.0);
        c.seeds = seeds.to_vec();
        c.frontier.expected_urls = 1_000;
        c.dns_mode = DnsMode::System;
        c.allow_private_addresses = true;
        c.host_delay = Duration::from_millis(40);
        c.ip.delay = Duration::ZERO;
        c.progress = false;
        c.out_format = OutFormat::Jsonl;
        c
    }

    fn lines(&self) -> Vec<Value> {
        std::fs::read_to_string(self.0.join(PAGES_FILE))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// How often each path was written.
    fn written(&self) -> BTreeMap<String, usize> {
        let mut out = BTreeMap::new();
        for l in self.lines() {
            let u = Url::parse(l["url"].as_str().unwrap()).unwrap();
            *out.entry(u[url::Position::BeforePath..].to_owned())
                .or_default() += 1;
        }
        out
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn run(cfg: DeepConfig) -> DeepStats {
    tokio::time::timeout(Duration::from_secs(60), crawl(cfg, std::future::pending()))
        .await
        .expect("the crawl ends")
        .unwrap()
}

/// One request at a time, each at least `gap` after the last one ended.
fn assert_polite(s: &Server, gap: Duration) {
    let mut log = s.log();
    log.sort_by_key(|r| r.start);
    for w in log.windows(2) {
        let pause = w[1].start.checked_duration_since(w[0].end);
        // The server sees the end of a request before the crawler does.
        assert!(
            pause.is_some_and(|p| p >= gap),
            "{} then {}: {pause:?}",
            w[0].path,
            w[1].path
        );
    }
}

// ---- Tests -------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn follows_links_over_many_hops_politely() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/robots.txt" => plain(200, "User-agent: *\nDisallow: /private/\n"),
        "/" => html(page(
            "home",
            &[
                "/a",
                "/private/x",
                "/old",
                "/photo.jpg",
                "/a?utm_source=z#top",
                "/cal/2026/01/02/",
                "/q/r/q/r/",
            ],
        )),
        "/a" => html(page("a", &["/b", "/", "/missing"])),
        "/b" => html(page("b", &["/c"])),
        "/c" => html(page("c", &["/d"])),
        "/d" => html(page("d", &["/e"])),
        "/old" => Reply {
            status: 301,
            headers: vec![("location", "/new?ref=old".into())],
            ..Reply::default()
        },
        "/new" => html(page("new", &[])),
        _ => plain(404, "no"),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.max_depth = 4;
    cfg.signer = Some(HttpSigner::new(ed25519_dalek::SigningKey::from_bytes(
        &[7; 32],
    )));
    let s = run(cfg).await;

    let mut paths = site.paths();
    assert_eq!(paths[0], "/robots.txt");
    paths.sort();
    assert_eq!(
        paths,
        [
            "/",
            "/a",
            "/b",
            "/c",
            "/d",
            "/missing",
            "/new",
            "/old",
            "/robots.txt"
        ],
        "/e is five hops away"
    );
    assert_polite(&site, Duration::from_millis(40));
    assert!(site.log().iter().all(|r| r.signed));
    assert_eq!((s.ok_html, s.redirects, s.http_errors), (6, 1, 1));
    assert_eq!(s.frontier.robots_disallowed, 1);

    let lines = dir.lines();
    let get = |p: &str| {
        lines
            .iter()
            .find(|l| l["url"] == format!("{}{p}", site.base))
            .unwrap()
    };
    assert_eq!(
        (&get("/d")["depth"], &get("/old")["location"]),
        (&json!(4), &json!(format!("{}/new", site.base)))
    );
    assert!(get("/a")["text"].as_str().unwrap().contains(&word("a", 3)));
    assert_eq!(get("/missing")["status"], 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_endless_site_stops_at_its_budget() {
    let site = Server::start("127.0.0.1", |path, _| match path.strip_prefix("/n/") {
        Some(n) => {
            let n: u32 = n.parse().unwrap();
            let links: Vec<String> = (1..6).map(|i| format!("/n/{}", n * 5 + i)).collect();
            html(page(
                path,
                &links.iter().map(String::as_str).collect::<Vec<_>>(),
            ))
        }
        None => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/n/0", site.base)]);
    cfg.frontier.domain_budget = 12;
    cfg.host_delay = Duration::from_millis(5);
    let s = run(cfg).await;
    assert_eq!(s.page_requests, 12);
    assert_eq!(
        site.paths().iter().filter(|p| p.starts_with("/n/")).count(),
        12
    );
    assert!(s.frontier.over_budget > 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn other_domains_get_their_own_robots_budget_and_turn() {
    // Addresses stand in for registrable domains.
    let b = Server::start("127.0.0.2", |path, _| match path {
        "/robots.txt" => plain(200, "User-agent: *\nDisallow: /no\n"),
        "/yes" => html(page("yes", &["/yes2"])),
        "/yes2" => html(page("yes2", &[])),
        _ => plain(404, ""),
    })
    .await;
    let links = [format!("{}/yes", b.base), format!("{}/no", b.base)];
    let a = Server::start("127.0.0.1", move |path, _| match path {
        "/" => html(page("a", &[&links[0], &links[1], "/own"])),
        "/own" => html(page("own", &[])),
        _ => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let seeds = [format!("{}/", a.base)];
    let s = run(dir.config(&seeds)).await;
    assert_eq!(b.paths(), ["/robots.txt", "/yes", "/yes2"]);
    assert_eq!(s.ok_html, 4);
    let cross = dir
        .lines()
        .iter()
        .any(|l| l["url"].as_str().unwrap().ends_with("/yes") && l["tier"] == 1);
    assert!(cross, "a link from another domain goes to tier 1");

    let dir = Dir::new();
    let mut cfg = dir.config(&seeds);
    cfg.seed_domains_only = true;
    assert_eq!(run(cfg).await.ok_html, 2);
    assert_eq!(b.paths().len(), 3, "not asked again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sitemaps_seed_pages_no_link_leads_to() {
    let base = Arc::new(Mutex::new(String::new()));
    let own = Arc::clone(&base);
    let site = Server::start("127.0.0.1", move |path, _| {
        let b = own.lock().unwrap().clone();
        match path {
            "/robots.txt" => plain(200, &format!("User-agent: *\nAllow: /\nSitemap: {b}/index.xml\nSitemap: https://elsewhere.test/s.xml\n")),
            "/index.xml" => plain(200, &format!("<sitemapindex><sitemap><loc>{b}/pages.xml.gz</loc></sitemap></sitemapindex>")),
            "/pages.xml.gz" => Reply {
                status: 200,
                headers: vec![("content-type", "application/gzip".into())],
                body: gzip(
                    format!(
                        "<urlset><url><loc>{b}/hidden/1</loc></url><url><loc><![CDATA[{b}/hidden/2?x=1&y=2]]></loc></url>\
                         <url><loc>https://elsewhere.test/p</loc></url><url><loc>{b}/cal/2026/01/02/</loc></url></urlset>"
                    )
                    .as_bytes(),
                ),
                ..Reply::default()
            },
            "/" | "/hidden/1" | "/hidden/2?x=1&y=2" => html(page(path, &[])),
            _ => plain(404, ""),
        }
    })
    .await;
    *base.lock().unwrap() = site.base.clone();
    let dir = Dir::new();
    let s = run(dir.config(&[format!("{}/", site.base)])).await;
    assert_eq!((s.sitemap_requests, s.ok_html), (2, 3));
    let w = dir.written();
    assert_eq!(
        w.keys().collect::<Vec<_>>(),
        ["/", "/hidden/1", "/hidden/2?x=1&y=2"]
    );
    let hidden = dir
        .lines()
        .into_iter()
        .find(|l| l["url"].as_str().unwrap().ends_with("/hidden/1"))
        .unwrap();
    assert_eq!((&hidden["tier"], &hidden["depth"]), (&json!(0), &json!(1)));
    assert_polite(&site, Duration::from_millis(40));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recrawl_skips_unchanged_pages() {
    let version = Arc::new(AtomicUsize::new(1));
    let v = Arc::clone(&version);
    let site = Server::start("127.0.0.1", move |path, etag| {
        let v = v.load(Ordering::SeqCst);
        let (tag, body) = match path {
            "/" => (
                "\"home\"".to_owned(),
                page("home", &["/stable", "/changing", "/untagged"]),
            ),
            "/stable" => ("\"s\"".into(), page("stable", &[])),
            "/changing" => (
                format!("\"c{v}\""),
                page(
                    &format!("changing{v}"),
                    if v > 1 { &["/brand-new"] } else { &[] },
                ),
            ),
            "/untagged" => return html(page("untagged", &[])),
            "/brand-new" => ("\"n\"".into(), page("new", &[])),
            _ => return plain(404, ""),
        };
        let mut r = if etag == Some(&tag) {
            Reply {
                status: 304,
                ..Reply::default()
            }
        } else {
            html(body)
        };
        r.headers.push(("etag", tag));
        r
    })
    .await;
    let dir = Dir::new();
    let seeds = [format!("{}/", site.base)];
    let first = run(dir.config(&seeds)).await;
    assert_eq!(
        (first.generation, first.ok_html, first.unchanged_304),
        (1, 4, 0)
    );
    assert!(site.log().iter().all(|r| r.if_none_match.is_none()));

    // Running again without --recrawl has nothing to do.
    assert_eq!(run(dir.config(&seeds)).await.page_requests, 0);

    version.store(2, Ordering::SeqCst);
    let mut cfg = dir.config(&seeds);
    cfg.recrawl = true;
    let second = run(cfg).await;
    assert_eq!((second.generation, second.page_requests), (2, 5));
    assert_eq!(
        (second.unchanged_304, second.ok_html),
        (2, 3),
        "/ and /stable were not sent again"
    );
    let lines: Vec<Value> = dir
        .lines()
        .into_iter()
        .filter(|l| l["crawl"] == 2)
        .collect();
    let get = |p: &str| {
        lines
            .iter()
            .find(|l| l["url"] == format!("{}{p}", site.base))
            .unwrap()
    };
    assert_eq!(
        (&get("/stable")["status"], &get("/stable")["class"]),
        (&json!(304), &json!("UNCHANGED_304"))
    );
    assert!(get("/stable").get("text").is_none());
    assert_eq!(get("/untagged")["same_content"], true);
    assert!(get("/changing").get("same_content").is_none());
    assert_eq!(
        get("/brand-new")["status"],
        200,
        "links of changed pages are followed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_crawl_resumes_without_loss_or_repeats() {
    let slow = Arc::new(AtomicUsize::new(1));
    let s = Arc::clone(&slow);
    let site = Server::start("127.0.0.1", move |path, _| {
        let mut r = match path {
            "/" => html(page("home", &["/1", "/2", "/3", "/4", "/5", "/6"])),
            "/robots.txt" => plain(404, ""),
            _ => html(page(path, &[])),
        };
        if path == "/3" && s.load(Ordering::SeqCst) == 1 {
            r.wait = Duration::from_secs(30);
        }
        r
    })
    .await;
    let dir = Dir::new();
    let seeds = [format!("{}/", site.base)];
    let mut cfg = dir.config(&seeds);
    cfg.drain = Duration::from_millis(100);
    // Stop while /3 hangs: its request is cut off after the drain time.
    let stop = async {
        tokio::time::sleep(Duration::from_millis(1_200)).await;
    };
    let started = Instant::now();
    let stats = crawl(cfg, stop).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert_eq!((stats.interrupted, stats.frontier.leases_recovered), (1, 1));
    let before = dir.written();
    assert!(
        before.contains_key("/2") && !before.contains_key("/3"),
        "{before:?}"
    );

    // A crash can also leave a line whose step was never committed.
    let file = dir.0.join(PAGES_FILE);
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&file)
        .unwrap();
    f.write_all(b"{\"url\":\"http://half.a.line").unwrap();
    drop(f);

    slow.store(0, Ordering::SeqCst);
    // No seeds needed to continue.
    run(dir.config(&[])).await;
    let written = dir.written();
    assert_eq!(written.len(), 7);
    assert!(written.values().all(|n| *n == 1), "{written:?}");
    for p in ["/", "/1", "/2", "/4", "/5", "/6"] {
        assert_eq!(site.count(p), 1, "{p}");
    }
}

/// Not a test: the process that `killed_processes_lose_nothing` kills.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn crawl_child() {
    let (Ok(dir), Ok(seed)) = (
        std::env::var("DEEP_CHILD_DIR"),
        std::env::var("DEEP_CHILD_SEED"),
    ) else {
        return;
    };
    let dir = std::mem::ManuallyDrop::new(Dir(dir.into())); // the parent's
    let mut cfg = dir.config(&[seed]);
    cfg.host_delay = Duration::from_millis(8);
    if let Ok(f) = std::env::var("DEEP_CHILD_FORMAT") {
        cfg.out_format = f.parse().unwrap();
    }
    run(cfg).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killed_processes_lose_nothing() {
    const PAGES: usize = 120;
    const KILLS: usize = 5;
    let site = Server::start("127.0.0.1", |path, _| match path.strip_prefix("/p") {
        Some(n) => {
            let n: usize = n.parse().unwrap();
            let links: Vec<String> = (2 * n + 1..2 * n + 3)
                .filter(|i| *i < PAGES)
                .map(|i| format!("/p{i}"))
                .collect();
            html(page(
                path,
                &links.iter().map(String::as_str).collect::<Vec<_>>(),
            ))
        }
        None => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let child = || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["deep::tests::crawl_child", "--exact", "--ignored"])
            .env("DEEP_CHILD_DIR", &dir.0)
            .env("DEEP_CHILD_SEED", format!("{}/p0", site.base))
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let pages = || site.paths().iter().filter(|p| p.starts_with("/p")).count();
    for k in 1..=KILLS {
        let mut c = child();
        let deadline = Instant::now() + Duration::from_secs(30);
        while pages() < 15 * k {
            assert!(
                Instant::now() < deadline,
                "no progress after kill {}",
                k - 1
            );
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        c.kill().unwrap(); // TerminateProcess or SIGKILL: no handler runs
        c.wait().unwrap();
    }
    let mut last = child();
    let status = tokio::task::spawn_blocking(move || last.wait())
        .await
        .unwrap()
        .unwrap();
    assert!(status.success());
    let written = dir.written();
    // The default budget is 100 pages per domain.
    assert_eq!(written.len(), 100, "every page once");
    assert!(written.values().all(|n| *n == 1), "{written:?}");
    assert!(
        pages() <= 100 + KILLS,
        "at most the request in flight is repeated: {}",
        pages()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_outage_pauses_the_crawl_without_blaming_sites() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/" => html(page(
            "home",
            &["/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8"],
        )),
        _ => html(page(path, &[])),
    })
    .await;
    let site = Arc::new(site);
    let s2 = Arc::clone(&site);
    // Down after the home page and a few more, for longer than it takes
    // (on Windows a refused loopback connection takes about 2 s)
    // to give up on a host three times over.
    tokio::spawn(async move {
        while s2.paths().len() < 4 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        s2.stop();
        tokio::time::sleep(Duration::from_secs(8)).await;
        s2.restart().await;
    });
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.host_delay = Duration::from_millis(20);
    cfg.ip.backoff_base = Duration::from_millis(1);
    let s = run(cfg).await;
    let written = dir.written();
    assert_eq!(written.len(), 9, "{written:?}");
    assert!(
        dir.lines()
            .iter()
            .all(|l| l["status"] == 200 || l["status"] == 404),
        "no errors written"
    );
    assert!(s.network_pauses >= 1);
    assert_eq!((s.hosts_dropped, s.retries, s.fetch_errors), (0, 0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stopping_lets_running_requests_finish() {
    let asked = Arc::new(tokio::sync::Notify::new());
    let ask = Arc::clone(&asked);
    let site = Server::start("127.0.0.1", move |path, _| {
        let mut r = html(page(path, &["/next"]));
        if path == "/" {
            ask.notify_one();
            r.wait = Duration::from_millis(600);
        }
        r
    })
    .await;
    let dir = Dir::new();
    // Stop once the page is on its way.
    let stop = asked.notified();
    let s = crawl(dir.config(&[format!("{}/", site.base)]), stop)
        .await
        .unwrap();
    assert_eq!(
        (s.ok_html, s.interrupted),
        (1, 0),
        "the running page was kept"
    );
    assert_eq!(site.count("/next"), 0, "and nothing new was started");
    assert_eq!(
        run(dir.config(&[])).await.ok_html,
        1,
        "/next was not forgotten"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_pages_is_a_pause() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/" => html(page("home", &["/1", "/2", "/3", "/4"])),
        _ => html(page(path, &[])),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.max_pages = Some(2);
    assert_eq!(run(cfg.clone()).await.page_requests, 2);
    assert_eq!(run(cfg.clone()).await.page_requests, 2);
    assert_eq!(run(cfg).await.page_requests, 1);
    assert_eq!(dir.written().len(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn throttling_is_obeyed_and_errors_are_bounded() {
    let hits = Arc::new(AtomicUsize::new(0));
    let h = Arc::clone(&hits);
    let site = Server::start("127.0.0.1", move |path, _| match path {
        "/busy" if h.fetch_add(1, Ordering::SeqCst) == 0 => Reply {
            status: 429,
            headers: vec![("retry-after", "1".into())],
            ..Reply::default()
        },
        "/busy" => html(page("busy", &["/broken"])),
        "/broken" => plain(500, ""),
        _ => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/busy", site.base)]);
    cfg.host_delay = Duration::from_millis(5);
    cfg.ip.backoff_base = Duration::from_millis(1);
    let s = run(cfg).await;
    let busy: Vec<Req> = site
        .log()
        .into_iter()
        .filter(|r| r.path == "/busy")
        .collect();
    assert_eq!(busy.len(), 2);
    assert!(
        busy[1].start - busy[0].end >= Duration::from_secs(1),
        "Retry-After"
    );
    assert_eq!(site.count("/broken"), 3, "three tries");
    assert_eq!((s.retries, s.ok_html, s.http_errors), (3, 1, 1));
    assert_eq!(
        dir.written(),
        BTreeMap::from([("/broken".into(), 1), ("/busy".into(), 1)]),
        "one line each"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn canonical_duplicates_and_bot_walls() {
    let site = Server::start("127.0.0.1", |path, _| {
        let tea = |color: &str| {
            let p = page("tea", &["/cup"]);
            html(p.replace(
                "<title>",
                &format!("<link rel=canonical href=/tea><title>{color} "),
            ))
        };
        match path {
            "/" => html(page(
                "home",
                &[
                    "/tea?color=green",
                    "/tea?color=black",
                    "/tea",
                    "/w/1",
                    "/w/2",
                    "/w/3",
                    "/w/4",
                    "/w/5",
                ],
            )),
            "/tea?color=green" => tea("green"),
            "/tea?color=black" => tea("black"),
            "/tea" => tea("plain"),
            "/cup" => html(page("cup", &[])),
            p if p.starts_with("/w/") => {
                html("<html><head><title>Just a moment...</title></head><body></body></html>")
            }
            _ => plain(404, ""),
        }
    })
    .await;
    let dir = Dir::new();
    let s = run(dir.config(&[format!("{}/", site.base)])).await;
    assert_eq!(site.count("/tea"), 0, "already read under another URL");
    assert_eq!(s.canonical_duplicates, 1);
    let dup = dir
        .lines()
        .into_iter()
        .find(|l| l["duplicate"] == true)
        .unwrap();
    assert!(dup.get("text").is_none() && dup["canonical"].as_str().unwrap().ends_with("/tea"));
    assert_eq!(
        (s.soft_blocked, s.hosts_dropped),
        (3, 1),
        "left alone after three walls"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_robots_means_no_pages() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/robots.txt" => plain(503, ""),
        _ => html(page(path, &[])),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.host_delay = Duration::from_millis(5);
    cfg.ip.backoff_base = Duration::from_millis(1);
    let s = run(cfg).await;
    assert_eq!(site.paths(), ["/robots.txt"; 3]);
    assert_eq!((s.page_requests, s.hosts_dropped), (0, 1));
}

/// Everything written to Parquet: path by path, how often.
fn table(dir: &Dir) -> BTreeMap<String, usize> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(&dir.0).unwrap() {
        let path = e.unwrap().path();
        if path.extension().is_some_and(|x| x == "parquet") {
            for url in read_parquet(&path, "url") {
                *out.entry(url).or_default() += 1;
            }
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn killed_processes_write_parquet_and_warc_once() {
    const PAGES: usize = 90;
    const KILLS: usize = 4;
    let site = Server::start("127.0.0.1", |path, _| match path.strip_prefix("/p") {
        Some(n) => {
            let n: usize = n.parse().unwrap();
            let links: Vec<String> = (2 * n + 1..2 * n + 3)
                .filter(|i| *i < PAGES)
                .map(|i| format!("/p{i}"))
                .collect();
            html(page(
                path,
                &links.iter().map(String::as_str).collect::<Vec<_>>(),
            ))
        }
        None => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let child = || {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["deep::tests::crawl_child", "--exact", "--ignored"])
            .env("DEEP_CHILD_DIR", &dir.0)
            .env("DEEP_CHILD_SEED", format!("{}/p0", site.base))
            .env("DEEP_CHILD_FORMAT", "both")
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    };
    let pages = || site.paths().iter().filter(|p| p.starts_with("/p")).count();
    for k in 1..=KILLS {
        let mut c = child();
        let deadline = Instant::now() + Duration::from_secs(30);
        while pages() < 16 * k {
            assert!(
                Instant::now() < deadline,
                "no progress after kill {}",
                k - 1
            );
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        c.kill().unwrap();
        c.wait().unwrap();
        // An unfinished file is never under a name a reader would open.
        table(&dir);
    }
    let mut last = child();
    let status = tokio::task::spawn_blocking(move || last.wait());
    assert!(status.await.unwrap().unwrap().success());

    let rows = table(&dir);
    assert_eq!(rows.len(), PAGES);
    assert!(rows.values().all(|n| *n == 1), "{rows:?}");
    let warc = parse_warc(&std::fs::read(dir.0.join("crawl-000001.warc.gz")).unwrap());
    let mut responses: Vec<&str> = warc
        .iter()
        .filter(|(f, _)| field(f, "WARC-Type") == "response")
        .map(|(f, _)| field(f, "WARC-Target-URI"))
        .collect();
    responses.sort_unstable();
    assert_eq!(
        responses,
        rows.keys().collect::<Vec<_>>(),
        "the same pages, once each"
    );
    assert_eq!(warc.len(), 1 + 2 * PAGES);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn warc_keeps_bodies_as_sent() {
    let long =
        page("long", &[]).replace("</body>", &format!("<!--{}--></body>", "x".repeat(700_000)));
    let site = Server::start("127.0.0.1", move |path, _| match path {
        "/" => {
            let mut r = html(gzip_text(&page("zipped", &["/long", "/pic", "/gone"])));
            r.headers.push(("content-encoding", "gzip".into()));
            r
        }
        "/long" => html(long.clone()),
        "/pic" => plain(200, "not html"),
        _ => plain(404, "no"),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.out_format = OutFormat::Warc;
    let s = run(cfg).await;
    assert_eq!(s.ok_html, 2, "gzip is decoded for the extractor");
    let warc = parse_warc(&std::fs::read(dir.0.join("crawl-000001.warc.gz")).unwrap());
    let get = |path: &str| {
        let is =
            |f| field(f, "WARC-Type") == "response" && field(f, "WARC-Target-URI").ends_with(path);
        let (f, block) = warc.iter().find(|(f, _)| is(f)).unwrap();
        let end = block.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        (f, &block[end..])
    };
    let truncated = |f: &Vec<(String, String)>| {
        f.iter()
            .find(|(k, _)| k == "WARC-Truncated")
            .map(|(_, v)| v.clone())
    };
    let zipped = get(&format!("{}/", site.base));
    assert_eq!(
        zipped.1,
        gzip_text(&page("zipped", &["/long", "/pic", "/gone"]))
    );
    assert_eq!(truncated(zipped.0), None);
    let long = get("/long");
    assert_eq!(
        (long.1.len(), truncated(long.0).as_deref()),
        (warc::MAX_BODY, Some("length"))
    );
    let pic = get("/pic");
    assert_eq!(
        (pic.1.len(), truncated(pic.0).as_deref()),
        (0, Some("unspecified"))
    );
}

fn gzip_text(s: &str) -> Vec<u8> {
    gzip(s.as_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chromium_recovers_what_plain_http_cannot_see() {
    if !have_chrome() {
        return;
    }
    // Nothing but a script; its text and its link exist only after it ran.
    fn shell(name: &str) -> Reply {
        let text = page(name, &[])
            .split("<p>")
            .nth(1)
            .unwrap()
            .split("</p>")
            .next()
            .unwrap()
            .to_owned();
        html(format!(
            "<!DOCTYPE html><html><head><title>{name}</title></head><body><div id=\"root\"></div>\
             <script>const r = document.getElementById('root'); const p = document.createElement('p');\
             p.textContent = atob('{}'); r.append(p);\
             r.insertAdjacentHTML('beforeend', '<a href=\"/{name}/next\">next</a>');</script></body></html>",
            base64_of(&text)
        ))
    }
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/robots.txt" => plain(404, ""),
        "/" => html(page("home", &["/a", "/b", "/c", "/wall"])),
        "/a" | "/b" | "/c" => shell(&path[1..]),
        "/wall" => html("<html><head><title>Just a moment...</title></head><body><div id=root></div></body></html>"),
        _ => html(page(path, &[])),
    })
    .await;
    let seeds = [format!("{}/", site.base)];

    // Tier 1 alone: shells, no text, and their links are never found.
    let dir = Dir::new();
    let s = run(dir.config(&seeds)).await;
    assert_eq!((s.needs_js, s.js_rendered, s.ok_html), (3, 0, 1));
    for l in dir.lines().iter().filter(|l| l["class"] == "NEEDS_JS") {
        assert_eq!(
            (&l["render_tier"], &l["js_rescued"]),
            (&json!("http"), &json!(false))
        );
        assert!(l["text_len"].as_u64().unwrap() < 50, "{l}");
    }
    let before = site.paths().len();

    // With tier 2, two of the three fit the domain's budget.
    let dir = Dir::new();
    let mut cfg = dir.config(&seeds);
    cfg.js_fallback = true;
    cfg.max_js_per_domain = 2;
    let s = run(cfg).await;
    assert_eq!(
        (s.js_rendered, s.js_rescued, s.js_failed, s.js_over_budget),
        (2, 2, 0, 1)
    );
    assert_eq!((s.needs_js, s.soft_blocked), (1, 1));
    assert!(!dir.0.join("chrome-profiles").exists());
    assert_eq!(s.last.js_rescue_rate(), 100.0);
    assert!(
        s.last.render.count == 2 && s.last.ttfb.count > 5,
        "{}",
        s.last
    );
    let lines = dir.lines();
    let rescued: Vec<&Value> = lines.iter().filter(|l| l["render_tier"] == "cdp").collect();
    assert_eq!(rescued.len(), 2);
    for l in rescued {
        let name = l["title"].as_str().unwrap();
        assert_eq!(
            (&l["js_rescued"], &l["class"]),
            (&json!(true), &json!("OK_HTML"))
        );
        assert!(l["text"].as_str().unwrap().contains(&word(name, 3)), "{l}");
        assert_eq!(l["out_links"], 1);
        assert_eq!(
            site.count(&format!("/{name}/next")),
            1,
            "links made by scripts are followed"
        );
    }
    let log = site.paths().split_off(before);
    assert_eq!(
        log.iter().filter(|p| *p == "/wall").count(),
        1,
        "a challenge is never rendered"
    );
    let visits = log
        .iter()
        .filter(|p| ["/a", "/b", "/c"].contains(&p.as_str()))
        .count();
    assert_eq!(visits, 5, "each once, and two more times in the browser");
    assert_polite(&site, Duration::ZERO);
}

fn base64_of(s: &str) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(s)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_browser_the_crawl_goes_on() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/" => html(page("home", &["/app"])),
        "/app" => html("<html><body><div id=\"root\"></div><script>1</script></body></html>"),
        _ => plain(404, ""),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.js_fallback = true;
    cfg.chrome = Some("no/such/browser".into());
    let s = run(cfg).await;
    assert_eq!(
        (s.ok_html, s.needs_js, s.js_rendered + s.js_failed),
        (1, 1, 0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn telemetry_adds_up() {
    let site = Server::start("127.0.0.1", |path, _| match path {
        "/" => html(page("home", &["/1", "/2", "/q/r/q/r/", "/x.zip"])),
        _ => {
            let mut r = html(page(path, &[]));
            r.wait = Duration::from_millis(60);
            r
        }
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.frontier.domain_budget = 2;
    let s = run(cfg).await.last;
    assert_eq!(
        (s.page_requests, s.ok_html, s.tier1_pages, s.tier2_pages),
        (2, 2, 2, 0)
    );
    assert_eq!((s.budget_rejected, s.trap_rejected), (1, 2));
    assert_eq!(
        (s.front_queue, s.back_queue, s.running, s.unwritten),
        (0, 0, 0, 0)
    );
    assert_eq!(
        (s.total.count, s.tls.count),
        (3, 0),
        "robots.txt and two pages, no TLS"
    );
    assert!(s.ttfb.p99 >= 59.0 && s.ttfb.p99 < 1_000.0, "{s}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn robots_txt_is_kept_between_runs() {
    let shut = Arc::new(AtomicUsize::new(0));
    let v = Arc::clone(&shut);
    let site = Server::start("127.0.0.1", move |path, _| match path {
        "/robots.txt" if v.load(Ordering::SeqCst) == 1 => {
            plain(200, "User-agent: *\nDisallow: /\n")
        }
        "/robots.txt" => plain(
            200,
            "User-agent: *\nDisallow: /no\nContent-Signal: ai-train=no\n\n\
             User-agent: otherbot\nDisallow: /\n",
        ),
        "/" => html(page("home", &["/1", "/no", "/2", "/3", "/4", "/5", "/6"])),
        _ => html(page(path, &[])),
    })
    .await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[format!("{}/", site.base)]);
    cfg.max_pages = Some(2);
    let s = run(cfg.clone()).await;
    assert_eq!((s.robots_requests, s.robots_reused), (1, 0));

    // The next run asks no more, and still obeys: rules, labels, spacing.
    let s = run(cfg.clone()).await;
    assert_eq!((s.robots_requests, s.robots_reused, s.ok_html), (0, 1, 2));
    assert_eq!((site.count("/robots.txt"), site.count("/no")), (1, 0));
    let labelled = |l: &Value| l["ai_signals"] == json!(["robots:content-signal:ai-train=no"]);
    assert!(dir.lines().iter().all(labelled), "{:?}", dir.lines());

    // Rules that shut out a new user agent apply without asking again.
    let mut other = cfg.clone();
    other.user_agent = "otherbot/1.0".into();
    let copy = Dir::new();
    copy_dir(&dir.0, &copy.0);
    other.state_dir = copy.0.clone();
    let s = run(other).await;
    assert_eq!((s.page_requests, s.robots_requests), (0, 0));

    // Once too old, it is fetched again, and the change is obeyed.
    shut.store(1, Ordering::SeqCst);
    cfg.robots_ttl = Duration::from_millis(1_500);
    tokio::time::sleep(Duration::from_millis(1_600)).await;
    let s = run(cfg).await;
    assert_eq!((s.page_requests, s.robots_reused), (0, 0));
    assert_eq!(s.robots_requests, 1);
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_refuses_is_left_alone_and_its_neighbours_asked_less() {
    fn refusing(after: usize) -> impl Fn(&str, Option<&str>) -> Reply + Send + Sync + 'static {
        let hits = AtomicUsize::new(0);
        move |path, _| {
            if path == "/robots.txt" {
                return plain(404, "");
            }
            if hits.fetch_add(1, Ordering::SeqCst) >= after {
                return plain(403, "no");
            }
            let links: Vec<String> = (0..30).map(|i| format!("/{i}")).collect();
            let links: Vec<&str> = links.iter().map(String::as_str).collect();
            html(page(path, &links))
        }
    }
    // One network, three sites; the third is happy with us.
    let a = Server::start("127.0.0.1", refusing(3)).await;
    let b = Server::start("127.0.0.2", refusing(3)).await;
    let c = Server::start("127.0.0.3", refusing(usize::MAX)).await;
    let dir = Dir::new();
    let mut cfg = dir.config(&[&a, &b, &c].map(|s| format!("{}/", s.base)));
    cfg.max_pages = Some(30);
    let s = run(cfg).await;
    let pages = |s: &Server| s.paths().iter().filter(|p| *p != "/robots.txt").count();
    assert_eq!((pages(&a), pages(&b)), (8, 8), "three pages, five refusals");
    assert_eq!(s.hosts_dropped, 2);
    let log = c.log();
    let gap = |w: &[Req]| w[1].start.saturating_duration_since(w[0].end);
    let last = gap(&log[log.len() - 2..]);
    assert!(
        last >= Duration::from_millis(400),
        "ten times the pause: {last:?}"
    );
}
