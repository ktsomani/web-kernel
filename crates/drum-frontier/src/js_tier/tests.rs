//! These drive a real Chromium. Without one on the machine they say so and
//! pass; set `REQUIRE_CHROME=1` to make that a failure.

use std::sync::atomic::AtomicU32;

use super::*;
use crate::frontier::unix_ms;

pub(crate) fn have_chrome() -> bool {
    let found = find_chrome().is_some();
    if !found {
        assert!(
            std::env::var_os("REQUIRE_CHROME").is_none(),
            "REQUIRE_CHROME is set, but no Chromium was found"
        );
        eprintln!("SKIPPED: no Chrome or Chromium on this machine");
    }
    found
}

fn profiles() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("js-tier-{}-{n}", std::process::id()))
}

fn config() -> JsConfig {
    JsConfig {
        workers: 1,
        chrome: None,
        profiles: profiles(),
        page_deadline: PAGE_DEADLINE,
        max_html_bytes: 1 << 20,
        user_agent: "web-kernel-test/1.0".into(),
        signer: None,
        dial: Dial::default(),
    }
}

fn dns(allow_private: bool) -> Arc<DnsCache> {
    Arc::new(DnsCache::new(100, Duration::from_secs(5)).allow_private(allow_private))
}

type Log = Arc<Mutex<Vec<String>>>;

/// Serves `page` for each path and logs request heads. A type of `503`
/// makes it an error.
async fn site(page: impl Fn(&str) -> (&'static str, String) + Send + Sync + 'static) -> (Url, Log) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let log = Log::default();
    let (page, seen) = (Arc::new(page), Arc::clone(&log));
    tokio::spawn(async move {
        loop {
            let (mut c, _) = listener.accept().await.unwrap();
            let (page, seen) = (Arc::clone(&page), Arc::clone(&seen));
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    if c.read_buf(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                seen.lock().unwrap().push(head);
                let (kind, body) = page(&path);
                let (status, kind) = if kind == "503" {
                    (503, "text/html")
                } else {
                    (200, kind)
                };
                let out = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = c.write_all(out.as_bytes()).await;
            });
        }
    });
    (base, log)
}

fn paths(log: &Log) -> Vec<String> {
    let log = log.lock().unwrap();
    let mut v: Vec<String> = log
        .iter()
        .map(|h| h.split(' ').nth(1).unwrap().to_owned())
        .collect();
    v.sort();
    v
}

/// JavaScript that puts `n` sentences into the page.
fn fill(n: usize) -> String {
    format!(
        "document.body.innerHTML += Array.from({{length: {n}}}, (_, i) => \
         '<p>Sentence number ' + i + ' was written by a script.</p>').join('');"
    )
}

#[test]
fn trackers_match_whole_labels() {
    let is = |u: &str| is_tracker(&Url::parse(u).unwrap());
    assert!(is("https://www.google-analytics.com/a.js") && is("https://doubleclick.net/"));
    assert!(!is("https://notdoubleclick.net/") && !is("https://doubleclick.net.a.test/"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn renders_fetched_data_and_loads_nothing_heavy() {
    if !have_chrome() {
        return;
    }
    let script = format!(
        "fetch('/api').then(r => r.json()).then(d => {{ {} document.title = d.title; }});",
        fill(20)
    );
    let html = format!(
        "<html><head><title>x</title><link rel=stylesheet href=/s.css>\
         <style>@font-face{{font-family:f;src:url(/f.woff2)}} body{{font-family:f}}</style></head>\
         <body><noscript>Enable JavaScript</noscript><img src=/i.png><video src=/v.mp4></video>\
         <script>{script}</script><script>fetch('/private/x').catch(() => 0);\
         new Image().src = '/pixel';</script></body></html>"
    );
    let (base, log) = site(move |p| match p {
        "/api" => ("application/json", r#"{"title":"From the API"}"#.into()),
        "/" => ("text/html", html.clone()),
        _ => ("text/plain", "no".into()),
    })
    .await;
    let js = JsTier::start(config(), dns(true), Sockets::default())
        .await
        .unwrap();
    let rules = RobotsRules::parse("User-agent: *\nDisallow: /private/", "web-kernel-test");
    let r = js.render(&base, Some(Arc::new(rules))).await.unwrap();
    assert!(
        r.html.contains("Sentence number 19 was written"),
        "{}",
        r.html
    );
    assert!(r.html.contains("<title>From the API</title>"));
    assert!(!r.html.contains("Enable JavaScript"));
    assert!(r.took < PAGE_DEADLINE);
    assert_eq!(
        paths(&log),
        ["/", "/api"],
        "no image, font, style, video or disallowed URL"
    );
    let head = log.lock().unwrap()[0].to_ascii_lowercase();
    assert!(
        head.contains("user-agent: web-kernel-test/1.0\r\n"),
        "{head}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pages_cannot_reach_private_addresses_or_leave() {
    if !have_chrome() {
        return;
    }
    let (secret, secret_log) = site(|_| ("text/plain", "internal".into())).await;
    let port = secret.port().unwrap();
    // The guard refuses loopback here, so the page itself cannot load either.
    let js = JsTier::start(config(), dns(false), Sockets::default())
        .await
        .unwrap();
    assert!(js.render(&secret, None).await.is_err());
    let name = Url::parse(&format!("http://localhost:{port}/")).unwrap();
    assert!(js.render(&name, None).await.is_err());
    assert!(secret_log.lock().unwrap().is_empty(), "{:?}", secret_log);

    // A page that tries to navigate away stays where it is.
    let html = format!(
        "<body><script>{} location.href = '/elsewhere';</script>",
        fill(20)
    );
    let (base, log) = site(move |_| ("text/html", html.clone())).await;
    let js = JsTier::start(config(), dns(true), Sockets::default())
        .await
        .unwrap();
    let r = js.render(&base, None).await.unwrap();
    assert!(r.html.contains("Sentence number 19"));
    assert_eq!(paths(&log), ["/"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deadlines_and_crashes() {
    if !have_chrome() {
        return;
    }
    let good = format!("<body><script>{}</script>", fill(20));
    let (base, _) = site(move |p| match p {
        "/busy" => ("503", good.clone()),
        "/hang" => ("text/html", "<body><script>for (;;) {}</script>".into()),
        _ => ("text/html", good.clone()),
    })
    .await;
    let mut cfg = config();
    cfg.page_deadline = Duration::from_secs(8);
    let sockets = Sockets::default();
    let js = JsTier::start(cfg, dns(true), sockets.clone())
        .await
        .unwrap();
    assert_eq!(js.launches(), 0, "started when first needed");
    js.render(&base, None).await.unwrap();

    // An endless loop costs its deadline and nothing else.
    let t = unix_ms();
    let hang = js.render(&base.join("/hang").unwrap(), None).await;
    assert_eq!(hang.map(|r| r.html), Err("js_timeout"));
    assert!(unix_ms() - t < 12_000);
    js.render(&base, None).await.unwrap();
    assert_eq!(js.launches(), 1);

    let busy = js.render(&base.join("/busy").unwrap(), None).await;
    assert_eq!(
        busy.map(|r| r.html),
        Err("js_status"),
        "an error page is not the page"
    );

    js.kill_browsers().await;
    let r = js.render(&base, None).await.unwrap();
    assert!(r.html.contains("Sentence number 19"));
    assert_eq!(js.launches(), 2, "a dead browser is started again");

    // Four tabs at once, no more, and all of them come back.
    let js = Arc::new(js);
    let mut all = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let (js, base) = (Arc::clone(&js), base.clone());
        all.spawn(async move { js.render(&base, None).await.is_ok() });
    }
    assert!(all.join_all().await.into_iter().all(|ok| ok));
    drop(js);
    for _ in 0..100 {
        if sockets.open() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} proxied sockets left open", sockets.open());
}

#[tokio::test]
async fn a_missing_or_broken_browser_turns_the_tier_off() {
    let mut cfg = config();
    cfg.chrome = Some("no/such/chrome".into());
    assert!(JsTier::start(cfg, dns(true), Sockets::default())
        .await
        .is_err());

    // Something that is there but is not a browser: this test program,
    // which exits on arguments it does not know.
    let mut cfg = config();
    cfg.chrome = Some(std::env::current_exe().unwrap());
    let js = JsTier::start(cfg, dns(true), Sockets::default())
        .await
        .unwrap();
    let url = Url::parse("http://127.0.0.1:9/").unwrap();
    for _ in 0..MAX_LAUNCH_FAILURES {
        assert!(js.is_on());
        assert_eq!(
            js.render(&url, None).await.map(|r| r.html),
            Err("js_launch")
        );
    }
    assert!(!js.is_on());
}
