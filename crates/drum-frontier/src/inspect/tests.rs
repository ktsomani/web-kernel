use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// RFC 9421 §B.1.4 test key (a published test vector, not a secret).
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF
-----END PRIVATE KEY-----";

type Reply = (u16, Vec<(&'static str, String)>, Vec<u8>);
type Hits = Arc<Mutex<HashMap<String, usize>>>;

/// A local HTTP/1.1 server answering from `route`, counting hits per path.
async fn server(route: fn(&str) -> Reply) -> (SocketAddr, Hits) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits: Hits = Arc::default();
    let h2 = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = Arc::clone(&h2);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let text = String::from_utf8_lossy(&buf);
                let path = text.split(' ').nth(1).unwrap_or("/").to_owned();
                *hits.lock().unwrap().entry(path.clone()).or_default() += 1;
                let (status, headers, body) = route(&path);
                let mut head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n",
                    body.len()
                );
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&body).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, hits)
}

fn html(body: String) -> Reply {
    (
        200,
        vec![("content-type", "text/html; charset=utf-8".into())],
        body.into_bytes(),
    )
}

fn redirect(status: u16, to: &str) -> Reply {
    (status, vec![("location", to.to_owned())], Vec::new())
}

/// The main fixture site.
fn site(path: &str) -> Reply {
    match path {
        "/robots.txt" => (
            200,
            vec![("content-type", "text/plain".into())],
            b"User-agent: *\nDisallow: /private\nCrawl-delay: 2\n".to_vec(),
        ),
        "/" => {
            let mut r = html(format!(
                "<html><head><title>Home</title><meta name=\"robots\" content=\"index, follow\"></head>\
                 <body><article><p>{}</p>\
                 <a href=\"/a\">a</a><a href=\"/a#x\">dup</a><a href=\"/list?page=2\">trap</a>\
                 <a href=\"/2026/12/18/\">date</a><a href=\"https://example.org/\">ext</a></article></body></html>",
                "Plain words about polite crawling and careful measurement. ".repeat(8)
            ));
            r.1.push(("x-robots-tag", "noarchive".into()));
            r
        }
        "/moved" => redirect(301, "/"),
        "/to-private" => redirect(302, "/private/x"),
        "/to-loopback" => redirect(302, "http://127.0.0.1/secret"),
        "/to-metadata" => redirect(302, "http://169.254.169.254/latest/meta-data/"),
        "/loop/1" => redirect(302, "/loop/2"),
        "/loop/2" => redirect(302, "/loop/3"),
        "/loop/3" => redirect(302, "/loop/4"),
        "/loop/4" => redirect(302, "/loop/5"),
        "/big" => (200, vec![("content-type", "text/html".into())], vec![b'a'; 64 * 1024]),
        "/app" => html(
            "<!DOCTYPE html><html><head><title>Shop</title></head><body><div id=\"__next\"></div>\
             <script id=\"__NEXT_DATA__\" type=\"application/json\">{\"props\":{\"pageProps\":{}}}</script>\
             <script src=\"/_next/static/chunks/main.js\" async></script></body></html>"
                .into(),
        ),
        "/file.pdf" => (200, vec![("content-type", "application/pdf".into())], b"%PDF-1.7".to_vec()),
        _ => html("<p>private</p>".into()),
    }
}

/// Its robots.txt lives one redirect away, like http:// sites that
/// upgrade to https://.
fn moved_robots_site(path: &str) -> Reply {
    match path {
        "/robots.txt" => redirect(301, "/real-robots.txt"),
        "/real-robots.txt" => (200, vec![], b"User-agent: *\nDisallow: /secret\n".to_vec()),
        "/robots-to-metadata.txt" => redirect(302, "http://169.254.169.254/robots.txt"),
        _ => html("<p>Fine to fetch.</p>".into()),
    }
}

/// robots.txt redirects to an internal address.
fn evil_robots_site(path: &str) -> Reply {
    match path {
        "/robots.txt" => redirect(302, "http://169.254.169.254/robots.txt"),
        _ => html("<p>never fetched</p>".into()),
    }
}

/// A site whose robots.txt shuts everyone out.
fn closed_site(path: &str) -> Reply {
    match path {
        "/robots.txt" => (200, vec![], b"User-agent: *\nDisallow: /\n".to_vec()),
        _ => html("<p>should never be fetched</p>".into()),
    }
}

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

/// Production rules, except that `site` itself may be fetched.
fn cfg_for(site: SocketAddr) -> InspectConfig {
    InspectConfig {
        allow_exact: vec![site],
        rate_limit: 100,
        host_cooldown: Duration::ZERO,
        ..InspectConfig::default()
    }
}

fn inspect_url(api: &str, target: &str) -> String {
    let mut u = Url::parse(&format!("{api}/api/inspect")).unwrap();
    u.query_pairs_mut().append_pair("url", target);
    u.to_string()
}

/// One inspection; the (event, data) pairs in order.
async fn events(api: &str, target: &str) -> Vec<(String, Value)> {
    let res = reqwest::get(inspect_url(api, target)).await.unwrap();
    assert_eq!(res.status(), 200, "{:?}", res.text().await);
    let ct = res.headers()["content-type"].to_str().unwrap().to_owned();
    assert!(ct.starts_with("text/event-stream"), "{ct}");
    parse_sse(&res.text().await.unwrap())
}

fn parse_sse(body: &str) -> Vec<(String, Value)> {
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

fn hits(h: &Hits, path: &str) -> usize {
    h.lock().unwrap().get(path).copied().unwrap_or(0)
}

#[test]
fn forbidden_ip_ranges() {
    for (ip, bad) in [
        ("127.0.0.1", true),
        ("127.255.0.9", true),
        ("10.1.2.3", true),
        ("172.16.0.1", true),
        ("172.31.255.1", true),
        ("192.168.1.1", true),
        ("169.254.169.254", true),
        ("100.64.0.1", true),
        ("100.127.255.1", true),
        ("0.0.0.0", true),
        ("0.1.2.3", true),
        ("224.0.0.1", true),
        ("255.255.255.255", true),
        ("::", true),
        ("::1", true),
        ("fc00::1", true),
        ("fd12:3456::1", true),
        ("fe80::1", true),
        ("ff02::1", true),
        ("::ffff:127.0.0.1", true),
        ("::ffff:10.0.0.1", true),
        ("::ffff:169.254.169.254", true),
        ("64:ff9b::a00:1", true), // NAT64 form of 10.0.0.1
        ("172.32.0.1", false),
        ("100.128.0.1", false),
        ("8.8.8.8", false),
        ("::ffff:8.8.8.8", false),
        ("2606:4700:4700::1111", false),
    ] {
        let ip: IpAddr = ip.parse().unwrap();
        assert_eq!(forbidden_ip(ip).is_some(), bad, "{ip}");
    }
}

#[test]
fn clip_respects_char_boundaries() {
    assert_eq!(clip("héllo", 2), "h");
    assert_eq!(clip("héllo", 3), "hé");
    assert_eq!(clip("abc", 10), "abc");
}

#[test]
fn cache_expires_and_evicts_least_recently_used() {
    let mut c = Cache {
        ttl: Duration::from_secs(60),
        capacity: 2,
        tick: 0,
        map: HashMap::new(),
    };
    let ev: Events = Arc::new(vec![("done".into(), json!({}))]);
    c.put("a".into(), Arc::clone(&ev));
    c.put("b".into(), Arc::clone(&ev));
    assert!(c.get("a").is_some()); // a is now the most recent
    c.put("c".into(), Arc::clone(&ev)); // evicts b
    assert!(c.get("b").is_none());
    assert!(c.get("a").is_some() && c.get("c").is_some());
    let mut stale = Cache {
        ttl: Duration::ZERO,
        capacity: 2,
        tick: 0,
        map: HashMap::new(),
    };
    stale.put("a".into(), ev);
    assert!(stale.get("a").is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ssrf_targets_are_refused_before_any_connection() {
    let api = api(InspectConfig {
        rate_limit: 100,
        ..InspectConfig::default()
    })
    .await;
    for (target, kind) in [
        ("http://127.0.0.1/", "loopback"),
        ("http://localhost/", "loopback"),
        ("http://169.254.169.254/latest/meta-data/", "link-local"),
        ("http://[::ffff:127.0.0.1]/", "loopback"),
        ("http://[::1]/", "loopback"),
        ("http://10.0.0.1/", "private"),
        ("http://100.64.0.1/", "CGNAT"),
        ("http://0.0.0.0/", "unspecified"),
    ] {
        let ev = events(&api, target).await;
        assert_eq!(names(&ev), ["validation", "error"], "{target}");
        let v = get(&ev, "validation");
        assert_eq!(v["ssrf_check"], "blocked", "{target}: {v}");
        assert!(
            v["address_kind"].as_str().unwrap().contains(kind),
            "{target}: {v}"
        );
        let err = get(&ev, "error");
        assert_eq!(err["code"], "ssrf_blocked", "{target}");
        assert!(err["message"].as_str().unwrap().contains("internal"));
        assert_eq!(err["page_requests_sent"], 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_default_ports_and_http_schemes() {
    let api = api(InspectConfig {
        rate_limit: 100,
        ..InspectConfig::default()
    })
    .await;
    for target in [
        "http://example.com:8080/",
        "https://example.com:22/",
        "http://93.184.215.14:6379/",
    ] {
        let ev = events(&api, target).await;
        assert_eq!(get(&ev, "error")["code"], "port_not_allowed", "{target}");
    }
    let ev = events(&api, "ftp://example.com/").await;
    assert_eq!(get(&ev, "error")["code"], "unsupported_scheme");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_to_internal_address_is_refused_mid_chain() {
    let (addr, hits_) = server(site).await;
    let api = api(cfg_for(addr)).await;
    for (path, kind) in [("/to-loopback", "loopback"), ("/to-metadata", "link-local")] {
        let ev = events(&api, &format!("http://{addr}{path}")).await;
        assert_eq!(
            names(&ev),
            ["validation", "robots", "signature", "fetch", "error"],
            "{path}"
        );
        let f = get(&ev, "fetch");
        assert_eq!(f["redirects"].as_array().unwrap().len(), 1);
        assert_eq!(f["redirects"][0]["blocked"], "ssrf_blocked");
        assert!(f["address_kind"].as_str().unwrap().contains(kind));
        let err = get(&ev, "error");
        assert_eq!(err["code"], "ssrf_blocked");
        assert_eq!(err["page_requests_sent"], 1, "only the redirecting page");
    }
    assert_eq!(hits(&hits_, "/secret"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disallow_all_is_a_polite_halt_with_zero_target_hits() {
    let (addr, hits_) = server(closed_site).await;
    let api = api(cfg_for(addr)).await;
    let ev = events(&api, &format!("http://{addr}/some/page")).await;
    assert_eq!(names(&ev), ["validation", "robots", "done"]);
    let r = get(&ev, "robots");
    assert_eq!(r["allowed"], false);
    assert_eq!(r["status"], 200);
    assert_eq!(r["matched_rule"], "Disallow: /");
    assert_eq!(r["rule_type"], "Disallow");
    assert_eq!(r["group"], "*");
    let done = get(&ev, "done");
    assert_eq!(done["outcome"], "polite_stop");
    assert_eq!(done["page_requests_sent"], 0);
    assert_eq!(
        hits(&hits_, "/some/page"),
        0,
        "the target URL must never be requested"
    );
    assert_eq!(hits(&hits_, "/robots.txt"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn robots_redirects_are_followed_and_revalidated() {
    let (addr, hits_) = server(moved_robots_site).await;
    let site_api = api(cfg_for(addr)).await;
    let ev = events(&site_api, &format!("http://{addr}/page")).await;
    let r = get(&ev, "robots");
    assert_eq!(r["status"], 200);
    assert_eq!(r["note"], "parsed");
    assert_eq!(
        r["redirects"],
        json!([format!("http://{addr}/real-robots.txt")])
    );
    assert_eq!(get(&ev, "done")["outcome"], "ok");
    let ev = events(&site_api, &format!("http://{addr}/secret")).await;
    assert_eq!(
        get(&ev, "done")["outcome"],
        "polite_stop",
        "rules from the redirected file apply"
    );
    assert_eq!(hits(&hits_, "/secret"), 0);

    // A robots.txt redirect into the internal network is refused, and the
    // inspector then assumes the worst: disallow.
    let (evil, evil_hits) = server(evil_robots_site).await;
    let evil_api = api(cfg_for(evil)).await;
    let ev = events(&evil_api, &format!("http://{evil}/page")).await;
    let r = get(&ev, "robots");
    assert_eq!(r["allowed"], false);
    assert!(r["note"].as_str().unwrap().contains("SSRF"));
    assert_eq!(get(&ev, "done")["outcome"], "polite_stop");
    assert_eq!(hits(&evil_hits, "/page"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_into_a_disallowed_path_stops_politely() {
    let (addr, hits_) = server(site).await;
    let api = api(cfg_for(addr)).await;
    let ev = events(&api, &format!("http://{addr}/to-private")).await;
    let done = get(&ev, "done");
    assert_eq!(done["outcome"], "polite_stop");
    assert_eq!(done["matched_rule"], "Disallow: /private");
    assert_eq!(hits(&hits_, "/private/x"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_inspection_streams_every_stage_in_order() {
    let (addr, hits_) = server(site).await;
    let signer = HttpSigner::from_pem(TEST_KEY)
        .unwrap()
        .with_signature_agent(
            "https://ktsomani.github.io/.well-known/http-message-signatures-directory",
        )
        .unwrap();
    let api = api(InspectConfig {
        signer: Some(signer),
        ..cfg_for(addr)
    })
    .await;
    let ev = events(&api, &format!("http://{addr}/")).await;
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
    let elapsed: Vec<u64> = ev
        .iter()
        .map(|(_, d)| d["elapsed_ms"].as_u64().unwrap())
        .collect();
    assert!(elapsed.windows(2).all(|w| w[0] <= w[1]), "{elapsed:?}");
    for (name, d) in &ev[..6] {
        assert!(d["stage_ms"].is_u64(), "{name} has stage_ms");
    }

    let v = get(&ev, "validation");
    assert_eq!(v["ssrf_check"], "passed");
    assert_eq!(v["resolved_ip"], "127.0.0.1");
    assert!(v["dns_ms"].is_u64());

    let r = get(&ev, "robots");
    assert_eq!(r["allowed"], true);
    assert_eq!(r["crawl_delay"], 2.0);
    assert!(r["timing"]["ttfb_ms"].is_u64());

    let s = get(&ev, "signature");
    assert_eq!(s["signed"], true);
    assert_eq!(s["alg"], "ed25519");
    assert_eq!(s["verified_locally"], true);
    assert_eq!(s["web_bot_auth_conformant"], true);
    assert_eq!(
        s["keyid"].as_str().unwrap().len(),
        43,
        "base64url SHA-256 JWK thumbprint"
    );

    let f = get(&ev, "fetch");
    assert_eq!(f["status"], 200);
    assert_eq!(f["redirects"], json!([]));
    for k in ["dns_ms", "tcp_ms", "ttfb_ms", "total_ms"] {
        assert!(f["timing"][k].is_u64(), "{k}");
    }
    assert_eq!(
        f["timing"]["tls_ms"],
        Value::Null,
        "plain HTTP has no handshake"
    );
    assert_eq!(f["directives"]["x_robots_tag"], json!(["noarchive"]));
    assert_eq!(f["directives"]["meta_robots"], json!(["index, follow"]));
    assert_eq!(f["directives"]["noindex"], false);
    assert_eq!(f["class"], "OK_HTML");
    assert_eq!(f["escalation"], "http_only");

    let fr = get(&ev, "frontier");
    assert_eq!(fr["canonical_url"], format!("http://{addr}/"));
    assert!(fr["drum_bucket"].as_u64().unwrap() < 64);
    assert_eq!(fr["links_found"], 5);
    assert_eq!(fr["unique_links"], 4, "/a#x is /a");
    assert_eq!(fr["outgoing_links"], 2);
    assert_eq!(fr["trap_dropped"], 2);
    let reasons: Vec<&str> = fr["trap_samples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["reason"].as_str().unwrap())
        .collect();
    assert!(reasons.iter().any(|r| r.contains("page=")), "{reasons:?}");
    assert!(
        reasons.iter().any(|r| r.contains("date archive")),
        "{reasons:?}"
    );

    let x = get(&ev, "extract");
    assert_eq!(x["source"], "http");
    assert_eq!(x["title"], "Home");
    assert!(x["preview"].as_str().unwrap().contains("polite crawling"));
    let ratio = x["signal_ratio"].as_f64().unwrap();
    assert!(ratio > 0.0 && ratio < 1.0, "{ratio}");
    assert_eq!(x["raw_bytes"], f["raw_bytes"]);

    let done = get(&ev, "done");
    assert_eq!(done["outcome"], "ok");
    assert_eq!(done["page_requests_sent"], 1);
    assert_eq!(hits(&hits_, "/"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_are_followed_by_hand_and_capped_at_three() {
    let (addr, hits_) = server(site).await;
    let api = api(cfg_for(addr)).await;
    let ev = events(&api, &format!("http://{addr}/moved")).await;
    let f = get(&ev, "fetch");
    assert_eq!(f["status"], 200);
    assert_eq!(f["url"], format!("http://{addr}/"));
    assert_eq!(f["redirects"][0]["status"], 301);
    assert_eq!(get(&ev, "done")["page_requests_sent"], 2);

    let ev = events(&api, &format!("http://{addr}/loop/1")).await;
    let err = get(&ev, "error");
    assert_eq!(err["code"], "too_many_redirects");
    assert_eq!(err["page_requests_sent"], 4, "the first request and 3 hops");
    assert_eq!(hits(&hits_, "/loop/5"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_cap_aborts_the_read() {
    let (addr, _) = server(site).await;
    let api = api(InspectConfig {
        max_body_bytes: 16 * 1024,
        ..cfg_for(addr)
    })
    .await;
    let ev = events(&api, &format!("http://{addr}/big")).await;
    assert_eq!(names(&ev).last(), Some(&"error"));
    assert_eq!(get(&ev, "error")["code"], "body_too_large");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn js_shell_reports_escalation_skipped_when_cdp_is_off() {
    let (addr, _) = server(site).await;
    let api = api(cfg_for(addr)).await;
    let ev = events(&api, &format!("http://{addr}/app")).await;
    let f = get(&ev, "fetch");
    assert_eq!(f["class"], "NEEDS_JS");
    assert_eq!(f["escalation"], "cdp_skipped_disabled");
    assert_eq!(get(&ev, "done")["outcome"], "ok");

    let ev = events(&api, &format!("http://{addr}/file.pdf")).await;
    assert_eq!(get(&ev, "done")["outcome"], "not_html");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_replays_without_refetching_or_spending_rate_limit() {
    let (addr, hits_) = server(site).await;
    let api = api(InspectConfig {
        rate_limit: 1,
        ..cfg_for(addr)
    })
    .await;
    let first = events(&api, &format!("http://{addr}/")).await;
    assert!(first.iter().all(|(_, d)| d.get("cached").is_none()));
    // Same page, spelled differently: url_norm gives the same cache key.
    let again = events(&api, &format!("HTTP://{addr}/#top")).await;
    assert_eq!(names(&again), names(&first));
    assert!(again.iter().all(|(_, d)| d["cached"] == true));
    assert_eq!(
        get(&again, "frontier")["drum_bucket"],
        get(&first, "frontier")["drum_bucket"]
    );
    assert_eq!(hits(&hits_, "/"), 1, "the replay did not touch the site");
    assert_eq!(hits(&hits_, "/robots.txt"), 1);

    // The one uncached slot is spent: a new URL is rate-limited.
    let r = reqwest::Client::new()
        .get(inspect_url(&api, &format!("http://{addr}/a")))
        .header("origin", "https://ktsomani.github.io")
        .send()
        .await
        .unwrap();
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
            > 0
    );
    let body: Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(body["code"], "rate_limited");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errors_are_not_cached() {
    let (addr, hits_) = server(site).await;
    let api = api(InspectConfig {
        max_body_bytes: 1024,
        ..cfg_for(addr)
    })
    .await;
    for _ in 0..2 {
        let ev = events(&api, &format!("http://{addr}/big")).await;
        assert!(ev.iter().all(|(_, d)| d.get("cached").is_none()));
    }
    assert_eq!(hits(&hits_, "/big"), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fly_client_ip_is_used_only_when_trusted() {
    let (addr, _) = server(site).await;
    let status = |api: String, path: &'static str, ip: &'static str| async move {
        reqwest::Client::new()
            .get(inspect_url(&api, &format!("http://{addr}{path}")))
            .header("fly-client-ip", ip)
            .send()
            .await
            .unwrap()
            .status()
    };
    let trusted = api(InspectConfig {
        rate_limit: 1,
        trust_fly_client_ip: true,
        ..cfg_for(addr)
    })
    .await;
    assert_eq!(status(trusted.clone(), "/", "203.0.113.1").await, 200);
    assert_eq!(
        status(trusted.clone(), "/a", "203.0.113.2").await,
        200,
        "a different client"
    );
    assert_eq!(status(trusted, "/b", "203.0.113.1").await, 429);

    let untrusted = api(InspectConfig {
        rate_limit: 1,
        ..cfg_for(addr)
    })
    .await;
    assert_eq!(status(untrusted.clone(), "/", "203.0.113.1").await, 200);
    assert_eq!(
        status(untrusted, "/a", "203.0.113.9").await,
        429,
        "a forged header changes nothing"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_host_cooldown_across_visitors() {
    let (addr, hits_) = server(site).await;
    let api = api(InspectConfig {
        host_cooldown: Duration::from_secs(30),
        ..cfg_for(addr)
    })
    .await;
    let first = events(&api, &format!("http://{addr}/")).await;
    assert_eq!(get(&first, "done")["outcome"], "ok");
    let second = events(&api, &format!("http://{addr}/a")).await;
    assert_eq!(get(&second, "error")["code"], "host_cooldown");
    assert_eq!(hits(&hits_, "/a"), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_and_bad_requests() {
    let api = api(InspectConfig::default()).await;
    let body = reqwest::get(format!("{api}/api/health"))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    let h: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(h["status"], "ok");
    assert_eq!(h["cdp_enabled"], false);
    assert_eq!(h["version"], env!("CARGO_PKG_VERSION"));

    let r = reqwest::get(format!("{api}/api/inspect")).await.unwrap();
    assert_eq!(r.status(), 400);
    let ev = events(&api, "http://exa mple.com/").await;
    assert_eq!(names(&ev), ["error"]);
    assert_eq!(get(&ev, "error")["code"], "invalid_url");

    let r = reqwest::Client::new()
        .get(format!("{api}/api/health"))
        .header("origin", "https://evil.example")
        .send()
        .await
        .unwrap();
    assert!(r.headers().get("access-control-allow-origin").is_none());
}

#[test]
fn product_token_from_user_agent() {
    assert_eq!(
        token_of("drum-frontier-inspect/0.1 (+https://x)"),
        "drum-frontier-inspect"
    );
}
