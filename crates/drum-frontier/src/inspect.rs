//! Live Inspector API: inspect one URL the way the crawler would, streaming
//! each stage as a Server-Sent Event.
//!
//! `GET /api/inspect?url=...` → `text/event-stream` with events, in order:
//!
//! | event        | what happens                                                   |
//! |--------------|----------------------------------------------------------------|
//! | `validation` | url_norm, port check, DNS, SSRF guard, per-host cooldown        |
//! | `robots`     | fetch robots.txt, decide with the crawler's RFC 9309 rules     |
//! | `signature`  | RFC 9421 / Web Bot Auth headers for the page request, verified |
//! | `fetch`      | one GET (no redirects followed), status, TTFB, bytes           |
//! | `frontier`   | links found, deduplicated by url_norm key, traps dropped       |
//! | `extract`    | the crawler's classifier: class, title, clean text             |
//! | `done`       | outcome: `ok`, `polite_stop`, `ssrf_blocked`, `invalid`, ...   |
//!
//! Every event's JSON carries `elapsed_ms` (since the request) and
//! `stage_ms` (this stage alone). A failed stage is followed by `done`.
//!
//! Abuse protection, because this endpoint makes the server fetch URLs on
//! a visitor's behalf:
//! - **SSRF guard**: only `http`/`https` on ports 80/443; the host is
//!   resolved once, every address is checked against loopback, private,
//!   link-local, shared, reserved and similar ranges, and the connection is
//!   pinned to the checked address so DNS rebinding cannot swap it.
//!   Redirects are reported, never followed.
//! - **Rate limits**: per client IP (HTTP 429 with `Retry-After`), a global
//!   cap on concurrent inspections (HTTP 503), and a per-target-host
//!   cooldown so visitors together cannot hammer one site.
//! - Bounded: one robots.txt request and at most one page request per
//!   inspection, a body cap and an overall timeout.

use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Query, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt as _;
use url::{Host, Url};

use crate::crawl::classify::classify_as;
use crate::crawl::robots::{RobotsRules, MAX_ROBOTS_BYTES};
use crate::crawl::scheduler::looks_like_trap;
use crate::crawl::signing::{check_web_bot_auth, verify_request, HttpSigner};
use crate::url_norm::{normalize, resolve};

/// DRUM's default bucket count; the inspector reports the bucket a URL's
/// key would land in.
const DRUM_BUCKETS_LOG2: u32 = 6;
const TEXT_PREVIEW_CHARS: usize = 8_000;

#[derive(Debug, Clone)]
pub struct InspectConfig {
    pub user_agent: String,
    pub signer: Option<HttpSigner>,
    /// Origins allowed to call the API from a browser (CORS).
    pub allowed_origins: Vec<String>,
    /// Inspections per client IP per minute.
    pub per_ip_per_minute: usize,
    /// Minimum gap between inspections of the same target host.
    pub host_cooldown: Duration,
    /// Inspections running at once, across all clients.
    pub max_concurrent: usize,
    /// Whole-inspection timeout.
    pub timeout: Duration,
    pub max_body_bytes: usize,
    /// Take the client IP from `Fly-Client-IP` (only behind Fly's proxy).
    pub trust_fly_client_ip: bool,
    /// Local testing only: allow private addresses and any port.
    pub dev_allow_private: bool,
}

impl Default for InspectConfig {
    fn default() -> Self {
        InspectConfig {
            user_agent: format!(
                "drum-frontier-inspect/{} (+https://github.com/ktsomani/web-kernel)",
                env!("CARGO_PKG_VERSION")
            ),
            signer: None,
            allowed_origins: vec![
                "http://localhost:3000".into(),
                "https://ktsomani.github.io".into(),
            ],
            per_ip_per_minute: 6,
            host_cooldown: Duration::from_secs(10),
            max_concurrent: 4,
            timeout: Duration::from_secs(20),
            max_body_bytes: 2 * 1024 * 1024,
            trust_fly_client_ip: false,
            dev_allow_private: false,
        }
    }
}

struct AppState {
    cfg: InspectConfig,
    per_ip: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    per_host: Mutex<HashMap<String, Instant>>,
    slots: Arc<Semaphore>,
}

/// The API's routes, ready to serve.
pub fn router(cfg: InspectConfig) -> Router {
    let state = Arc::new(AppState {
        slots: Arc::new(Semaphore::new(cfg.max_concurrent.max(1))),
        cfg,
        per_ip: Mutex::new(HashMap::new()),
        per_host: Mutex::new(HashMap::new()),
    });
    Router::new()
        .route("/api/inspect", get(inspect))
        .route("/api/health", get(|| async { Json(json!({ "ok": true })) }))
        .layer(middleware::from_fn_with_state(Arc::clone(&state), cors))
        .with_state(state)
}

/// Serve the API on `addr` until the process stops.
pub async fn serve(addr: SocketAddr, cfg: InspectConfig) -> io::Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    eprintln!("inspect API listening on http://{}", listener.local_addr()?);
    axum::serve(
        listener,
        router(cfg).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
}

async fn cors(State(st): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|o| o.to_str().ok())
        .map(str::to_owned);
    let mut res = next.run(req).await;
    if let Some(o) = origin.filter(|o| st.cfg.allowed_origins.iter().any(|a| a == o)) {
        if let Ok(v) = HeaderValue::from_str(&o) {
            res.headers_mut()
                .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
            res.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Origin"));
            res.headers_mut().insert(
                header::ACCESS_CONTROL_EXPOSE_HEADERS,
                HeaderValue::from_static("Retry-After"),
            );
        }
    }
    res
}

fn error_json(
    status: StatusCode,
    code: &str,
    message: String,
    retry_after: Option<u64>,
) -> Response {
    let mut res = (
        status,
        Json(json!({ "error": code, "message": message, "retry_after": retry_after })),
    )
        .into_response();
    if let Some(s) = retry_after {
        res.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(s));
    }
    res
}

fn client_ip(st: &AppState, headers: &HeaderMap, peer: SocketAddr) -> IpAddr {
    if st.cfg.trust_fly_client_ip {
        if let Some(ip) = headers
            .get("fly-client-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse().ok())
        {
            return ip;
        }
    }
    peer.ip()
}

/// Sliding one-minute window per IP. `Err(seconds)` when over the limit.
fn take_rate_slot(st: &AppState, ip: IpAddr) -> Result<(), u64> {
    let now = Instant::now();
    let mut map = st.per_ip.lock().unwrap();
    let q = map.entry(ip).or_default();
    while q
        .front()
        .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
    {
        q.pop_front();
    }
    if q.len() >= st.cfg.per_ip_per_minute {
        let wait = 60 - now.duration_since(*q.front().expect("non-empty")).as_secs();
        return Err(wait.max(1));
    }
    q.push_back(now);
    if map.len() > 10_000 {
        map.retain(|_, q| {
            q.back()
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
        });
    }
    Ok(())
}

async fn inspect(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let ip = client_ip(&st, &headers, peer);
    if let Err(wait) = take_rate_slot(&st, ip) {
        return error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!(
                "Too many inspections from your address ({} per minute). Try again in {wait} s.",
                st.cfg.per_ip_per_minute
            ),
            Some(wait),
        );
    }
    let Ok(permit) = Arc::clone(&st.slots).try_acquire_owned() else {
        return error_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "busy",
            "The inspector is busy with other visitors. Try again in a few seconds.".into(),
            Some(5),
        );
    };
    let Some(raw) = q
        .get("url")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return error_json(
            StatusCode::BAD_REQUEST,
            "missing_url",
            "Pass ?url=https://...".into(),
            None,
        );
    };
    let raw = if raw.contains("://") {
        raw
    } else {
        format!("https://{raw}")
    };

    let (tx, rx) = mpsc::channel::<Event>(32);
    let st2 = Arc::clone(&st);
    tokio::spawn(async move {
        let _permit = permit;
        let mut em = Emitter {
            tx,
            t0: Instant::now(),
        };
        let deadline = st2.cfg.timeout;
        if tokio::time::timeout(deadline, run(&st2, &raw, &mut em))
            .await
            .is_err()
        {
            em.fail("timeout", json!({ "message": format!("Inspection timed out after {} s.", deadline.as_secs()) }))
                .await;
            em.done("timeout", json!({})).await;
        }
    });
    let stream = ReceiverStream::new(rx).map(Ok::<Event, Infallible>);
    let mut res = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    res
}

struct Emitter {
    tx: mpsc::Sender<Event>,
    t0: Instant,
}

impl Emitter {
    async fn send(&mut self, event: &str, mut data: Value, stage_start: Option<Instant>) {
        if let Value::Object(m) = &mut data {
            m.insert(
                "elapsed_ms".into(),
                json!(self.t0.elapsed().as_millis() as u64),
            );
            if let Some(s) = stage_start {
                m.insert("stage_ms".into(), json!(s.elapsed().as_millis() as u64));
            }
        }
        // A closed channel means the visitor left; nothing else to do.
        let _ = self
            .tx
            .send(Event::default().event(event).data(data.to_string()))
            .await;
    }
    async fn stage(&mut self, event: &str, start: Instant, mut data: Value) {
        if let Value::Object(m) = &mut data {
            m.entry("ok").or_insert(json!(true));
        }
        self.send(event, data, Some(start)).await;
    }
    async fn fail(&mut self, stage: &str, mut data: Value) {
        if let Value::Object(m) = &mut data {
            m.insert("stage".into(), json!(stage));
        }
        self.send("error", data, None).await;
    }
    async fn done(&mut self, outcome: &str, mut data: Value) {
        if let Value::Object(m) = &mut data {
            m.insert("outcome".into(), json!(outcome));
        }
        self.send("done", data, None).await;
    }
}

/// Why an address may not be fetched, if it may not.
pub fn forbidden_ip(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return forbidden_v4(v4);
            }
            let s = v6.segments();
            if v6.is_loopback() {
                Some("loopback")
            } else if v6.is_unspecified() {
                Some("unspecified")
            } else if v6.is_multicast() {
                Some("multicast")
            } else if s[0] & 0xfe00 == 0xfc00 {
                Some("unique local (private)")
            } else if s[0] & 0xffc0 == 0xfe80 {
                Some("link-local")
            } else if s[0] == 0x2001 && s[1] == 0x0db8 {
                Some("documentation")
            } else if s[0] == 0x0064 && s[1] == 0xff9b {
                // NAT64: check the embedded IPv4 address.
                let v4 =
                    Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                forbidden_v4(v4)
            } else {
                None
            }
        }
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    if ip.is_loopback() {
        Some("loopback")
    } else if ip.is_private() {
        Some("private")
    } else if ip.is_link_local() {
        Some("link-local (cloud metadata lives here)")
    } else if ip.is_unspecified() || o[0] == 0 {
        Some("unspecified / this network")
    } else if ip.is_broadcast() || ip.is_multicast() || o[0] >= 240 {
        Some("broadcast / multicast / reserved")
    } else if o[0] == 100 && (o[1] & 0xc0) == 64 {
        Some("shared address space (CGNAT)")
    } else if o[0] == 198 && (o[1] & 0xfe) == 18 {
        Some("benchmarking")
    } else if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        Some("IETF protocol assignments")
    } else if ip.is_documentation() {
        Some("documentation")
    } else {
        None
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn token_of(ua: &str) -> String {
    ua.split(['/', ' '])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

async fn read_capped(
    mut resp: reqwest::Response,
    cap: usize,
) -> Result<(Vec<u8>, bool), reqwest::Error> {
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        let room = cap - body.len();
        body.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if body.len() >= cap {
            return Ok((body, true));
        }
    }
    Ok((body, false))
}

async fn run(st: &AppState, raw: &str, em: &mut Emitter) {
    let cfg = &st.cfg;

    // ---- validation ----
    let s = Instant::now();
    let n = match normalize(raw) {
        Ok(n) => n,
        Err(e) => {
            em.stage(
                "validation",
                s,
                json!({ "ok": false, "reason": "invalid_url", "message": e.to_string() }),
            )
            .await;
            return em.done("invalid", json!({ "page_requests_sent": 0 })).await;
        }
    };
    let url = Url::parse(n.as_str()).expect("normalized URLs parse");
    let port = url.port_or_known_default().unwrap_or(0);
    let base = json!({
        "input": raw,
        "normalized": n.as_str(),
        "host": n.host(),
        "registrable_domain": n.registrable_domain(),
        "key": format!("{:016x}", n.key()),
        "drum_bucket": n.key() >> (64 - DRUM_BUCKETS_LOG2),
        "drum_buckets": 1u32 << DRUM_BUCKETS_LOG2,
    });
    let fail_validation = |reason: &str, message: String, extra: Value| {
        let mut v = base.clone();
        let m = v.as_object_mut().expect("object");
        m.insert("ok".into(), json!(false));
        m.insert("reason".into(), json!(reason));
        m.insert("message".into(), json!(message));
        if let Value::Object(e) = extra {
            m.extend(e);
        }
        v
    };
    if !cfg.dev_allow_private && port != 80 && port != 443 {
        em.stage(
            "validation",
            s,
            fail_validation(
                "port",
                format!("Only ports 80 and 443 are allowed, not {port}."),
                json!({}),
            ),
        )
        .await;
        return em.done("invalid", json!({ "page_requests_sent": 0 })).await;
    }
    let addrs: Vec<IpAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![IpAddr::V4(ip)],
        Some(Host::Ipv6(ip)) => vec![IpAddr::V6(ip)],
        Some(Host::Domain(d)) => {
            match tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host((d, port)))
                .await
            {
                Ok(Ok(it)) => it.map(|a| a.ip()).collect(),
                _ => Vec::new(),
            }
        }
        None => Vec::new(),
    };
    if addrs.is_empty() {
        em.stage(
            "validation",
            s,
            fail_validation("dns", format!("Could not resolve {}.", n.host()), json!({})),
        )
        .await;
        return em.done("invalid", json!({ "page_requests_sent": 0 })).await;
    }
    if !cfg.dev_allow_private {
        if let Some((ip, why)) = addrs
            .iter()
            .find_map(|ip| forbidden_ip(*ip).map(|w| (*ip, w)))
        {
            em.stage(
                "validation",
                s,
                fail_validation(
                    "ssrf_blocked",
                    format!(
                        "{ip} is a {why} address: the inspector never fetches internal targets."
                    ),
                    json!({ "address": ip.to_string(), "address_kind": why }),
                ),
            )
            .await;
            return em
                .done(
                    "ssrf_blocked",
                    json!({ "page_requests_sent": 0, "address": ip.to_string() }),
                )
                .await;
        }
    }
    let ip = *addrs.iter().find(|a| a.is_ipv4()).unwrap_or(&addrs[0]);
    // Decide under the lock, await only after it is released.
    let cooldown_wait = {
        let mut hosts = st.per_host.lock().unwrap();
        let now = Instant::now();
        match hosts.get(n.host()).map(|last| now.duration_since(*last)) {
            Some(since) if since < cfg.host_cooldown => {
                Some((cfg.host_cooldown - since).as_secs().max(1))
            }
            _ => {
                hosts.insert(n.host().to_owned(), now);
                if hosts.len() > 10_000 {
                    hosts.retain(|_, t| now.duration_since(*t) < cfg.host_cooldown);
                }
                None
            }
        }
    };
    if let Some(wait) = cooldown_wait {
        em.stage(
            "validation",
            s,
            fail_validation(
                "host_cooldown",
                format!("{} was inspected moments ago; the crawler waits between requests to one host. Try again in {wait} s.", n.host()),
                json!({ "retry_after": wait }),
            ),
        )
        .await;
        return em
            .done(
                "cooldown",
                json!({ "page_requests_sent": 0, "retry_after": wait }),
            )
            .await;
    }
    let mut v = base.clone();
    v.as_object_mut()
        .expect("object")
        .insert("resolved_ip".into(), json!(ip.to_string()));
    em.stage("validation", s, v).await;

    // One client for this inspection, pinned to the checked address.
    let host = url
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_owned();
    let client = match reqwest::Client::builder()
        .resolve(&host, SocketAddr::new(ip, port))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            em.fail("validation", json!({ "message": e.to_string() }))
                .await;
            return em.done("error", json!({ "page_requests_sent": 0 })).await;
        }
    };

    // ---- robots ----
    let s = Instant::now();
    let robots_url = url.join("/robots.txt").expect("http(s) URLs join");
    let token = token_of(&cfg.user_agent);
    let (rules, robots_status, fetch_note) = match client
        .get(robots_url.as_str())
        .header(header::USER_AGENT, &cfg.user_agent)
        .send()
        .await
    {
        Ok(resp) => {
            let status = resp.status().as_u16();
            match status {
                200..=299 => match read_capped(resp, MAX_ROBOTS_BYTES).await {
                    Ok((body, _)) => (
                        RobotsRules::parse(&String::from_utf8_lossy(&body), &token),
                        Some(status),
                        "parsed",
                    ),
                    Err(_) => (
                        RobotsRules::disallow_all(),
                        Some(status),
                        "body unreadable: assume disallow",
                    ),
                },
                429 => (
                    RobotsRules::disallow_all(),
                    Some(status),
                    "429: assume disallow",
                ),
                400..=499 => (
                    RobotsRules::allow_all(),
                    Some(status),
                    "no robots.txt: allowed (RFC 9309)",
                ),
                _ => (
                    RobotsRules::disallow_all(),
                    Some(status),
                    "server error: assume disallow",
                ),
            }
        }
        Err(_) => (
            RobotsRules::disallow_all(),
            None,
            "unreachable: assume disallow",
        ),
    };
    let d = rules.decide(&url);
    em.stage(
        "robots",
        s,
        json!({
            "robots_url": robots_url.as_str(),
            "robots_status": robots_status,
            "note": fetch_note,
            "allowed": d.allowed,
            "rule": d.rule,
            "group": d.group,
            "crawl_delay": rules.crawl_delay,
            "user_agent_token": token,
        }),
    )
    .await;
    if !d.allowed {
        return em
            .done(
                "polite_stop",
                json!({ "page_requests_sent": 0, "rule": d.rule, "group": d.group }),
            )
            .await;
    }

    // ---- signature ----
    let s = Instant::now();
    let mut req_headers = vec![("user-agent".to_owned(), cfg.user_agent.clone())];
    match &cfg.signer {
        Some(signer) => match signer.sign("GET", &url, &req_headers, unix_now()) {
            Ok(added) => {
                let get = |k: &str| added.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
                let mut all = req_headers.clone();
                all.extend(added.iter().cloned());
                let input = get("signature-input").unwrap_or_default();
                let verified = verify_request(&signer.verifying_key(), "GET", &url, &all).is_ok();
                let web_bot_auth =
                    get("signature-agent").map(|_| check_web_bot_auth(&input, unix_now()).is_ok());
                em.stage(
                    "signature",
                    s,
                    json!({
                        "signed": true,
                        "keyid": signer.keyid(),
                        "signature_input": input,
                        "signature": get("signature"),
                        "signature_agent": get("signature-agent"),
                        "verified": verified,
                        "web_bot_auth_conformant": web_bot_auth,
                    }),
                )
                .await;
                req_headers = all;
            }
            Err(e) => {
                em.stage(
                    "signature",
                    s,
                    json!({ "signed": false, "message": e.to_string() }),
                )
                .await
            }
        },
        None => {
            em.stage(
                "signature",
                s,
                json!({ "signed": false, "message": "No signing key configured on this server." }),
            )
            .await
        }
    }

    // ---- fetch ----
    let s = Instant::now();
    let mut req = client.get(url.as_str());
    for (k, v) in &req_headers {
        req = req.header(k, v);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            em.fail(
                "fetch",
                json!({ "message": format!("Request failed: {e}") }),
            )
            .await;
            return em.done("error", json!({ "page_requests_sent": 1 })).await;
        }
    };
    let ttfb_ms = s.elapsed().as_millis() as u64;
    let status = resp.status().as_u16();
    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let hget = |k: &str| {
        resp_headers
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
    };
    let content_type = hget("content-type").unwrap_or_default();
    let location = hget("location");
    let (body, truncated) = match read_capped(resp, cfg.max_body_bytes).await {
        Ok(b) => b,
        Err(e) => {
            em.fail(
                "fetch",
                json!({ "message": format!("Reading the body failed: {e}") }),
            )
            .await;
            return em.done("error", json!({ "page_requests_sent": 1 })).await;
        }
    };
    em.stage(
        "fetch",
        s,
        json!({
            "status": status,
            "ttfb_ms": ttfb_ms,
            "content_type": content_type,
            "raw_bytes": body.len(),
            "truncated": truncated,
            "location": location,
        }),
    )
    .await;
    if (300..400).contains(&status) {
        return em
            .done("redirect", json!({ "page_requests_sent": 1, "status": status, "location": location, "message": "Redirects are reported, not followed: inspect the new location to continue." }))
            .await;
    }
    let lower_ct = content_type.to_ascii_lowercase();
    if !(lower_ct.is_empty() || lower_ct.contains("html")) {
        return em
            .done(
                "not_html",
                json!({ "page_requests_sent": 1, "status": status, "content_type": content_type }),
            )
            .await;
    }

    // ---- frontier ----
    let s = Instant::now();
    let html = String::from_utf8_lossy(&body);
    let page = classify_as(status, &resp_headers, &html, &token);
    let link_base = page
        .base
        .as_deref()
        .and_then(|b| resolve(url.as_str(), b).ok())
        .map_or_else(|| url.to_string(), |b| b.as_str().to_owned());
    let mut seen = HashSet::new();
    let (mut internal, mut external, mut traps) = (0usize, 0usize, 0usize);
    let mut sample = Vec::new();
    for href in &page.links {
        let Ok(l) = resolve(&link_base, href) else {
            continue;
        };
        if !seen.insert(l.key()) {
            continue;
        }
        if looks_like_trap(l.as_str()) {
            traps += 1;
            continue;
        }
        if l.registrable_domain() == n.registrable_domain() {
            internal += 1;
        } else {
            external += 1;
        }
        if sample.len() < 12 {
            sample.push(l.as_str().to_owned());
        }
    }
    em.stage(
        "frontier",
        s,
        json!({
            "links_found": page.links.len(),
            "unique_links": seen.len(),
            "internal": internal,
            "external": external,
            "trap_dropped": traps,
            "sample": sample,
        }),
    )
    .await;

    // ---- extract ----
    let s = Instant::now();
    let preview: String = page.text.chars().take(TEXT_PREVIEW_CHARS).collect();
    em.stage(
        "extract",
        s,
        json!({
            "class": page.class.as_str(),
            "title": page.title,
            "text_chars": page.text_chars,
            "extracted_bytes": page.text.len(),
            "noindex": page.noindex,
            "reasons": page.reasons,
            "text_preview": if page.noindex { String::new() } else { preview },
            "text_truncated": page.text.chars().count() > TEXT_PREVIEW_CHARS,
        }),
    )
    .await;
    em.done(
        "ok",
        json!({
            "page_requests_sent": 1,
            "status": status,
            "class": page.class.as_str(),
            "ttfb_ms": ttfb_ms,
            "raw_bytes": body.len(),
            "extracted_bytes": page.text.len(),
        }),
    )
    .await;
}

#[cfg(test)]
mod tests;
