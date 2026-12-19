use super::*;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// RFC 9421 §B.1.4 test key (public test vector, not a secret).
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----";

/// A tiny local site; counts requests per path.
async fn site() -> (String, Arc<Mutex<HashMap<String, usize>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let hits = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    let h2 = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = Arc::clone(&h2);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let path = text.split(' ').nth(1).unwrap_or("/").to_owned();
                *hits.lock().unwrap().entry(path.clone()).or_default() += 1;
                let (status, ctype, body) = match path.as_str() {
                    "/robots.txt" => (200, "text/plain", "User-agent: *\nDisallow: /private\n".to_owned()),
                    "/" => (
                        200,
                        "text/html",
                        format!(
                            "<html><head><title>Home</title></head><body><article><p>{}</p>\
                             <a href=\"/a\">a</a><a href=\"/a#x\">dup</a><a href=\"/list?page=2\">trap</a>\
                             <a href=\"/2026/12/18/\">date</a><a href=\"https://example.org/\">ext</a></article></body></html>",
                            "Plain words about polite crawling and careful measurement. ".repeat(8)
                        ),
                    ),
                    "/moved" => (301, "text/html", String::new()),
                    _ => (200, "text/html", "<p>private</p>".to_owned()),
                };
                let extra = if status == 301 { "location: /\r\n" } else { "" };
                let out = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: {ctype}\r\ncontent-length: {}\r\n{extra}connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(out.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (base, hits)
}

/// Start the API with `cfg`; returns its base URL.
async fn api(cfg: InspectConfig) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(
            listener,
            router(cfg).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    base
}

fn dev_cfg() -> InspectConfig {
    InspectConfig {
        dev_allow_private: true,
        per_ip_per_minute: 100,
        host_cooldown: Duration::ZERO,
        ..InspectConfig::default()
    }
}

/// Run one inspection; returns the (event, data) pairs in order.
async fn inspect_events(api: &str, target: &str) -> Vec<(String, Value)> {
    let res = reqwest::Client::new()
        .get(inspect_url(api, target))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200, "{:?}", res.text().await);
    assert!(res
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/event-stream"));
    let body = res.text().await.unwrap();
    body.split("\n\n")
        .filter_map(|block| {
            let mut event = None;
            let mut data = None;
            for line in block.lines() {
                if let Some(e) = line.strip_prefix("event: ") {
                    event = Some(e.to_owned());
                } else if let Some(d) = line.strip_prefix("data: ") {
                    data = Some(serde_json::from_str::<Value>(d).unwrap());
                }
            }
            Some((event?, data?))
        })
        .collect()
}

fn names(ev: &[(String, Value)]) -> Vec<&str> {
    ev.iter().map(|(e, _)| e.as_str()).collect()
}

fn get<'a>(ev: &'a [(String, Value)], name: &str) -> &'a Value {
    &ev.iter()
        .find(|(e, _)| e == name)
        .unwrap_or_else(|| panic!("no {name} event in {:?}", names(ev)))
        .1
}

#[test]
fn forbidden_ip_ranges() {
    for (ip, bad) in [
        ("127.0.0.1", true),
        ("10.1.2.3", true),
        ("172.20.0.1", true),
        ("192.168.1.1", true),
        ("169.254.169.254", true),
        ("100.64.0.1", true),
        ("0.0.0.0", true),
        ("198.18.0.1", true),
        ("224.0.0.1", true),
        ("::1", true),
        ("fd00::1", true),
        ("fe80::1", true),
        ("::ffff:127.0.0.1", true),
        ("64:ff9b::a00:1", true), // NAT64 of 10.0.0.1
        ("8.8.8.8", false),
        ("1.1.1.1", false),
        ("2606:4700:4700::1111", false),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(forbidden_ip(ip).is_some(), bad, "{ip}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_targets_are_blocked_before_any_request() {
    let api = api(InspectConfig {
        per_ip_per_minute: 100,
        ..InspectConfig::default()
    })
    .await;
    for target in [
        "http://127.0.0.1/",
        "http://localhost/",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let ev = inspect_events(&api, target).await;
        assert_eq!(names(&ev), ["validation", "done"], "{target}");
        let v = get(&ev, "validation");
        assert_eq!(v["ok"], false);
        assert_eq!(v["reason"], "ssrf_blocked", "{target}: {v}");
        let done = get(&ev, "done");
        assert_eq!(done["outcome"], "ssrf_blocked");
        assert_eq!(done["page_requests_sent"], 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_ports_80_and_443() {
    let api = api(InspectConfig {
        per_ip_per_minute: 100,
        ..InspectConfig::default()
    })
    .await;
    let ev = inspect_events(&api, "http://example.com:8080/").await;
    assert_eq!(get(&ev, "validation")["reason"], "port");
    assert_eq!(get(&ev, "done")["outcome"], "invalid");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disallowed_url_is_a_polite_stop_with_zero_page_requests() {
    let (site, hits) = site().await;
    let api = api(dev_cfg()).await;
    let ev = inspect_events(&api, &format!("{site}/private/x")).await;
    assert_eq!(names(&ev), ["validation", "robots", "done"]);
    let r = get(&ev, "robots");
    assert_eq!(r["allowed"], false);
    assert_eq!(r["rule"], "Disallow: /private");
    assert_eq!(r["group"], "*");
    let done = get(&ev, "done");
    assert_eq!(done["outcome"], "polite_stop");
    assert_eq!(done["page_requests_sent"], 0);
    let hits = hits.lock().unwrap().clone();
    assert_eq!(hits.get("/robots.txt"), Some(&1));
    assert_eq!(hits.len(), 1, "only robots.txt may be requested: {hits:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_inspection_streams_every_stage() {
    let (site, hits) = site().await;
    let signer = HttpSigner::from_pem(TEST_KEY)
        .unwrap()
        .with_signature_agent(
            "https://ktsomani.github.io/.well-known/http-message-signatures-directory",
        )
        .unwrap();
    let api = api(InspectConfig {
        signer: Some(signer),
        ..dev_cfg()
    })
    .await;
    let ev = inspect_events(&api, &format!("{site}/")).await;
    assert_eq!(
        names(&ev),
        [
            "validation",
            "robots",
            "signature",
            "fetch",
            "frontier",
            "extract",
            "done"
        ]
    );

    let v = get(&ev, "validation");
    assert_eq!(v["ok"], true);
    assert!(v["drum_bucket"].as_u64().unwrap() < 64);
    assert_eq!(v["key"].as_str().unwrap().len(), 16);

    let s = get(&ev, "signature");
    assert_eq!(s["signed"], true);
    assert_eq!(s["verified"], true);
    assert_eq!(s["web_bot_auth_conformant"], true);
    assert!(s["signature_input"]
        .as_str()
        .unwrap()
        .contains("tag=\"web-bot-auth\""));

    let f = get(&ev, "fetch");
    assert_eq!(f["status"], 200);
    assert!(f["raw_bytes"].as_u64().unwrap() > 400);

    let fr = get(&ev, "frontier");
    assert_eq!(fr["links_found"], 5);
    assert_eq!(fr["unique_links"], 4, "/a#x is /a");
    assert_eq!(fr["trap_dropped"], 2);
    assert_eq!(fr["internal"], 1);
    assert_eq!(fr["external"], 1);

    let x = get(&ev, "extract");
    assert_eq!(x["class"], "OK_HTML");
    assert_eq!(x["title"], "Home");
    assert!(x["text_preview"]
        .as_str()
        .unwrap()
        .contains("polite crawling"));
    assert!(x["extracted_bytes"].as_u64().unwrap() < f["raw_bytes"].as_u64().unwrap());

    assert_eq!(get(&ev, "done")["outcome"], "ok");
    // Timing fields on every stage, non-decreasing elapsed time.
    let elapsed: Vec<u64> = ev
        .iter()
        .map(|(_, d)| d["elapsed_ms"].as_u64().unwrap())
        .collect();
    assert!(elapsed.windows(2).all(|w| w[0] <= w[1]), "{elapsed:?}");
    assert_eq!(
        hits.lock().unwrap().get("/"),
        Some(&1),
        "exactly one page request"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_are_reported_not_followed() {
    let (site, hits) = site().await;
    let api = api(dev_cfg()).await;
    let ev = inspect_events(&api, &format!("{site}/moved")).await;
    let done = get(&ev, "done");
    assert_eq!(done["outcome"], "redirect");
    assert_eq!(done["location"], "/");
    assert_eq!(
        hits.lock().unwrap().get("/"),
        None,
        "the target was not fetched"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_ip_rate_limit_returns_429_with_cors_and_retry_after() {
    let (site, _) = site().await;
    let api = api(InspectConfig {
        per_ip_per_minute: 2,
        ..dev_cfg()
    })
    .await;
    let client = reqwest::Client::new();
    let call = || {
        client
            .get(inspect_url(&api, &format!("{site}/")))
            .header("origin", "https://ktsomani.github.io")
            .send()
    };
    for _ in 0..2 {
        let r = call().await.unwrap();
        assert_eq!(r.status(), 200);
        let _ = r.text().await;
    }
    let r = call().await.unwrap();
    assert_eq!(r.status(), 429);
    assert_eq!(
        r.headers()["access-control-allow-origin"],
        "https://ktsomani.github.io"
    );
    assert!(
        r.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 1
    );
    let body: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(body["error"], "rate_limited");
    assert!(body["message"].as_str().unwrap().contains("per minute"));

    // Unknown origins get no CORS header.
    let r = client
        .get(format!("{api}/api/health"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_host_cooldown_across_visitors() {
    let (site, hits) = site().await;
    let api = api(InspectConfig {
        host_cooldown: Duration::from_secs(30),
        ..dev_cfg()
    })
    .await;
    let first = inspect_events(&api, &format!("{site}/")).await;
    assert_eq!(get(&first, "done")["outcome"], "ok");
    let second = inspect_events(&api, &format!("{site}/")).await;
    assert_eq!(get(&second, "validation")["reason"], "host_cooldown");
    assert_eq!(get(&second, "done")["outcome"], "cooldown");
    assert_eq!(hits.lock().unwrap().get("/"), Some(&1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_url_is_a_400() {
    let api = api(dev_cfg()).await;
    let r = reqwest::get(format!("{api}/api/inspect")).await.unwrap();
    assert_eq!(r.status(), 400);
}

#[test]
fn product_token_from_user_agent() {
    assert_eq!(
        token_of("drum-frontier-inspect/0.1 (+https://x)"),
        "drum-frontier-inspect"
    );
}

fn inspect_url(api: &str, target: &str) -> String {
    let mut u = Url::parse(&format!("{api}/api/inspect")).unwrap();
    u.query_pairs_mut().append_pair("url", target);
    u.to_string()
}
