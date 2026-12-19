//! Live Inspector API: inspect one URL with the crawler's own modules and
//! stream each stage as a Server-Sent Event.
//!
//! `GET /api/inspect?url=...` → `text/event-stream`, events in order:
//!
//! | event        | what runs                                                        |
//! |--------------|------------------------------------------------------------------|
//! | `validation` | `url_norm`, scheme/port rule, timed DNS, SSRF guard on every address |
//! | `robots`     | robots.txt fetch, RFC 9309 decision with the matching rule        |
//! | `signature`  | RFC 9421 / Web Bot Auth headers for the page request, verified    |
//! | `fetch`      | pinned GET, ≤3 redirects re-validated hop by hop, DNS/TCP/TLS/TTFB, robots directives, JS escalation |
//! | `frontier`   | `url_norm` canonical form, links deduplicated, traps dropped with reasons, DRUM bucket |
//! | `extract`    | clean text preview (≤4 KiB), extracted bytes, signal-to-HTML ratio |
//! | `done`       | `ok`, `polite_stop`, `not_html`                                   |
//! | `error`      | `{ code, message }`: `ssrf_blocked`, `port_not_allowed`, `timeout`, ... |
//!
//! `done` or `error` is always the last event. Every event carries
//! `elapsed_ms`; stage events also carry `stage_ms`. A finished inspection
//! (ending in `done`) is cached by its normalized URL for five minutes and
//! replayed with `"cached": true` without touching the target again.
//!
//! The server fetches URLs that strangers choose, so:
//! - **SSRF guard**: `http`/`https` on ports 80/443 only; DNS is resolved
//!   once and every address checked (loopback, RFC 1918, link-local, CGNAT,
//!   ULA, multicast, reserved, IPv4-mapped and NAT64 forms); the connection
//!   goes to the checked address and nowhere else. Redirects are followed
//!   by hand, at most 3, and each hop is validated again from scratch.
//! - **Limits**: 2 MiB body cap (the read aborts), 8 s per inspection,
//!   3 inspections at once, 1 Chromium render at once, a per-IP budget
//!   (HTTP 429 + `Retry-After`) for uncached inspections, and a cooldown
//!   per target host.

mod cdp;
mod fetch;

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
use serde_json::{json, Map, Value};
use tokio::sync::{mpsc, Semaphore};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::StreamExt as _;
use url::{Host, Url};

pub use cdp::CdpConfig;
use fetch::{FetchError, Fetched, OverCap};

use crate::crawl::classify::{classify_as, extract, header_directives, meta_directives, PageClass};
use crate::crawl::robots::{RobotsRules, MAX_ROBOTS_BYTES};
use crate::crawl::scheduler::trap_reason;
use crate::crawl::signing::{check_web_bot_auth, verify_request, HttpSigner};
use crate::url_norm::{normalize, resolve, NormError};

fn norm_code(e: &NormError) -> &'static str {
    match e {
        NormError::UnsupportedScheme(_) => "unsupported_scheme",
        _ => "invalid_url",
    }
}

/// DRUM's default bucket count; the inspector reports the bucket a URL's
/// key lands in (the key's top 6 bits).
const DRUM_BUCKETS_LOG2: u32 = 6;
const PREVIEW_BYTES: usize = 4 * 1024;
const TRAP_SAMPLES: usize = 5;
const LINK_SAMPLES: usize = 12;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub struct InspectConfig {
    pub user_agent: String,
    pub signer: Option<HttpSigner>,
    /// Origins allowed to call the API from a browser (CORS).
    pub allowed_origins: Vec<String>,
    /// Uncached inspections allowed per client IP per `rate_window`.
    pub rate_limit: usize,
    pub rate_window: Duration,
    /// Minimum gap between uncached inspections of one target host.
    pub host_cooldown: Duration,
    /// Inspections running at once, across all clients.
    pub max_concurrent: usize,
    /// End-to-end limit for one inspection.
    pub timeout: Duration,
    /// Page body cap; reading aborts past it.
    pub max_body_bytes: usize,
    pub max_redirects: usize,
    pub cache_ttl: Duration,
    pub cache_capacity: usize,
    /// Take the client IP from `Fly-Client-IP` (only behind Fly's proxy,
    /// which sets it; elsewhere a client could forge it).
    pub trust_fly_client_ip: bool,
    /// Render NEEDS_JS pages with cdp-escalator. `None`: never.
    pub cdp: Option<CdpConfig>,
    /// Tests and local fixtures only: exact `ip:port` pairs exempt from the
    /// address and port rules. Empty in production.
    pub allow_exact: Vec<SocketAddr>,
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
                "https://ktsomani.github.io".into(),
                "http://localhost:3100".into(),
                "http://localhost:3000".into(),
            ],
            rate_limit: 5,
            rate_window: Duration::from_secs(600),
            host_cooldown: Duration::from_secs(10),
            max_concurrent: 3,
            timeout: Duration::from_secs(8),
            max_body_bytes: 2 * 1024 * 1024,
            max_redirects: 3,
            cache_ttl: Duration::from_secs(300),
            cache_capacity: 256,
            trust_fly_client_ip: false,
            cdp: None,
            allow_exact: Vec::new(),
        }
    }
}

type Events = Arc<Vec<(String, Value)>>;

/// Finished inspections by normalized URL: TTL plus least-recently-used
/// eviction. 256 entries, so a linear scan to evict is fine.
struct Cache {
    ttl: Duration,
    capacity: usize,
    tick: u64,
    map: HashMap<String, (Instant, u64, Events)>,
}

impl Cache {
    fn get(&mut self, key: &str) -> Option<(Events, Duration)> {
        let now = Instant::now();
        self.tick += 1;
        let tick = self.tick;
        match self.map.get_mut(key) {
            Some((at, _, _)) if now.duration_since(*at) >= self.ttl => {
                self.map.remove(key);
                None
            }
            Some((at, used, ev)) => {
                *used = tick;
                Some((Arc::clone(ev), now.duration_since(*at)))
            }
            None => None,
        }
    }

    fn put(&mut self, key: String, events: Events) {
        let now = Instant::now();
        self.tick += 1;
        let ttl = self.ttl;
        self.map
            .retain(|_, (at, _, _)| now.duration_since(*at) < ttl);
        while self.map.len() >= self.capacity.max(1) {
            let oldest = self
                .map
                .iter()
                .min_by_key(|(_, (_, used, _))| *used)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => self.map.remove(&k),
                None => break,
            };
        }
        self.map.insert(key, (now, self.tick, events));
    }
}

struct AppState {
    cfg: InspectConfig,
    per_ip: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
    per_host: Mutex<HashMap<String, Instant>>,
    slots: Arc<Semaphore>,
    cdp_slot: Semaphore,
    cache: Mutex<Cache>,
}

/// The API's routes, ready to serve.
pub fn router(cfg: InspectConfig) -> Router {
    let state = Arc::new(AppState {
        slots: Arc::new(Semaphore::new(cfg.max_concurrent.max(1))),
        cdp_slot: Semaphore::new(1),
        cache: Mutex::new(Cache {
            ttl: cfg.cache_ttl,
            capacity: cfg.cache_capacity,
            tick: 0,
            map: HashMap::new(),
        }),
        cfg,
        per_ip: Mutex::new(HashMap::new()),
        per_host: Mutex::new(HashMap::new()),
    });
    Router::new()
        .route("/api/inspect", get(inspect))
        .route("/api/health", get(health))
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

async fn health(State(st): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "cdp_enabled": st.cfg.cdp.is_some(),
        "version": env!("CARGO_PKG_VERSION"),
    }))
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
            let h = res.headers_mut();
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, v);
            h.insert(header::VARY, HeaderValue::from_static("Origin"));
            h.insert(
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
    let body = json!({ "code": code, "message": message, "retry_after": retry_after });
    let mut res = (status, Json(body)).into_response();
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

/// Sliding window per IP. `Err(seconds)` when over the limit.
fn take_rate_slot(st: &AppState, ip: IpAddr) -> Result<(), u64> {
    let now = Instant::now();
    let window = st.cfg.rate_window;
    let mut map = st.per_ip.lock().unwrap();
    let q = map.entry(ip).or_default();
    while q.front().is_some_and(|t| now.duration_since(*t) >= window) {
        q.pop_front();
    }
    if q.len() >= st.cfg.rate_limit {
        let oldest = *q.front().expect("non-empty");
        let wait = window.saturating_sub(now.duration_since(oldest)).as_secs();
        return Err(wait.max(1));
    }
    q.push_back(now);
    if map.len() > 10_000 {
        map.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
    }
    Ok(())
}

fn sse(rx: mpsc::Receiver<Event>) -> Response {
    let stream = ReceiverStream::new(rx).map(Ok::<Event, Infallible>);
    let mut res = Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response();
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    res
}

fn event(name: &str, data: &Value) -> Event {
    Event::default().event(name).data(data.to_string())
}

/// A stream of ready-made events (cache replays, early errors).
fn sse_now(events: Vec<(String, Value)>) -> Response {
    let (tx, rx) = mpsc::channel(events.len().max(1));
    for (name, data) in &events {
        let _ = tx.try_send(event(name, data));
    }
    sse(rx)
}

async fn inspect(
    State(st): State<Arc<AppState>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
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
    let key = match normalize(&raw) {
        Ok(n) => n.as_str().to_owned(),
        Err(e) => {
            return sse_now(vec![(
                "error".into(),
                json!({ "code": norm_code(&e), "message": e.to_string(), "elapsed_ms": 0 }),
            )]);
        }
    };

    // Replays cost the target nothing, so they skip the rate limit.
    let hit = st.cache.lock().unwrap().get(&key);
    if let Some((events, age)) = hit {
        let replay = events
            .iter()
            .map(|(name, data)| {
                let mut d = data.clone();
                if let Value::Object(m) = &mut d {
                    m.insert("cached".into(), json!(true));
                    m.insert("cache_age_s".into(), json!(age.as_secs()));
                }
                (name.clone(), d)
            })
            .collect();
        return sse_now(replay);
    }

    let ip = client_ip(&st, &headers, peer);
    if let Err(wait) = take_rate_slot(&st, ip) {
        return error_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            format!(
                "That is {} live inspections in {} minutes from your address. Try again in {wait} s; recently inspected URLs still replay from cache.",
                st.cfg.rate_limit,
                st.cfg.rate_window.as_secs() / 60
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

    let (tx, rx) = mpsc::channel::<Event>(32);
    let st2 = Arc::clone(&st);
    tokio::spawn(async move {
        let _permit = permit;
        let mut em = Emitter {
            tx,
            t0: Instant::now(),
            log: Vec::new(),
        };
        let limit = st2.cfg.timeout;
        if tokio::time::timeout(limit, run(&st2, &raw, &mut em))
            .await
            .is_err()
        {
            let msg = format!(
                "The inspection passed its {} s limit and was stopped.",
                limit.as_secs()
            );
            em.error("timeout", msg, json!({})).await;
        }
        if em.log.last().is_some_and(|(name, _)| name == "done") {
            st2.cache.lock().unwrap().put(key, Arc::new(em.log));
        }
    });
    sse(rx)
}

struct Emitter {
    tx: mpsc::Sender<Event>,
    t0: Instant,
    /// Everything sent, for the cache.
    log: Vec<(String, Value)>,
}

impl Emitter {
    fn elapsed(&self) -> Duration {
        self.t0.elapsed()
    }
    async fn send(&mut self, name: &str, mut data: Value, stage_start: Option<Instant>) {
        if let Value::Object(m) = &mut data {
            m.insert(
                "elapsed_ms".into(),
                json!(self.t0.elapsed().as_millis() as u64),
            );
            if let Some(s) = stage_start {
                m.insert("stage_ms".into(), json!(s.elapsed().as_millis() as u64));
            }
        }
        // A closed channel means the visitor left; the log still fills.
        let _ = self.tx.send(event(name, &data)).await;
        self.log.push((name.to_owned(), data));
    }
    async fn stage(&mut self, name: &str, start: Instant, mut data: Value) {
        if let Value::Object(m) = &mut data {
            m.entry("ok").or_insert(json!(true));
        }
        self.send(name, data, Some(start)).await;
    }
    async fn done(&mut self, outcome: &str, data: Value) {
        let mut data = obj(data);
        data.insert("outcome".into(), json!(outcome));
        self.send("done", Value::Object(data), None).await;
    }
    async fn error(&mut self, code: &str, message: String, extra: Value) {
        let mut data = obj(extra);
        data.insert("code".into(), json!(code));
        data.insert("message".into(), json!(message));
        self.send("error", Value::Object(data), None).await;
    }
}

fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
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
                // NAT64: judge the embedded IPv4 address.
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

/// A URL that passed validation, with the one address to connect to.
#[derive(Debug, Clone)]
struct Target {
    url: Url,
    ip: IpAddr,
    addresses: Vec<IpAddr>,
    dns_ms: u64,
}

/// A URL that failed validation.
#[derive(Debug)]
struct Blocked {
    code: &'static str,
    message: String,
    extra: Value,
}

/// Scheme, port, DNS and address checks; run for the first URL and again
/// for every redirect hop.
async fn check_target(cfg: &InspectConfig, url: &Url) -> Result<Target, Blocked> {
    let block = |code, message: String, extra| {
        Err(Blocked {
            code,
            message,
            extra,
        })
    };
    if !matches!(url.scheme(), "http" | "https") {
        return block(
            "unsupported_scheme",
            format!("Only http and https are inspected, not {}:.", url.scheme()),
            json!({}),
        );
    }
    let port = url.port_or_known_default().unwrap_or(0);
    let default_port = port == 80 || port == 443;
    if !default_port && !cfg.allow_exact.iter().any(|a| a.port() == port) {
        return block(
            "port_not_allowed",
            format!("Only ports 80 and 443 are fetched, not {port}."),
            json!({ "port": port }),
        );
    }
    let t = Instant::now();
    let addresses: Vec<IpAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![IpAddr::V4(ip)],
        Some(Host::Ipv6(ip)) => vec![IpAddr::V6(ip)],
        Some(Host::Domain(d)) => {
            match tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((d, port)))
                .await
            {
                Ok(Ok(it)) => {
                    let mut v: Vec<IpAddr> = it.map(|a| a.ip()).collect();
                    v.dedup();
                    v
                }
                _ => Vec::new(),
            }
        }
        None => Vec::new(),
    };
    let dns_ms = t.elapsed().as_millis() as u64;
    if addresses.is_empty() {
        let host = url.host_str().unwrap_or("");
        return block(
            "dns_failed",
            format!("Could not resolve {host}."),
            json!({ "dns_ms": dns_ms }),
        );
    }
    let exempt = |ip: IpAddr| cfg.allow_exact.contains(&SocketAddr::new(ip, port));
    // Every address must pass: a resolver could hand back any of them.
    for &ip in &addresses {
        if let Some(kind) = forbidden_ip(ip).filter(|_| !exempt(ip)) {
            return block(
                "ssrf_blocked",
                format!(
                    "{ip} is a {kind} address; the inspector never connects to internal targets."
                ),
                json!({ "address": ip.to_string(), "address_kind": kind, "dns_ms": dns_ms }),
            );
        }
    }
    let ip = *addresses
        .iter()
        .find(|a| a.is_ipv4())
        .unwrap_or(&addresses[0]);
    if !default_port && !exempt(ip) {
        return block(
            "port_not_allowed",
            format!("Only ports 80 and 443 are fetched, not {port}."),
            json!({ "port": port }),
        );
    }
    Ok(Target {
        url: url.clone(),
        ip,
        addresses,
        dns_ms,
    })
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

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// robots.txt for `target`'s origin, fetched from its checked address.
struct Robots {
    url: Url,
    status: Option<u16>,
    note: &'static str,
    rules: RobotsRules,
    timing: Option<Value>,
    /// Longer than RFC 9309's 500 KiB parse limit; the rest was ignored.
    truncated: bool,
    /// Redirect targets followed (or refused) on the way to the file.
    redirects: Vec<String>,
}

async fn fetch_robots(cfg: &InspectConfig, target: &Target, token: &str) -> Robots {
    let url = target.url.join("/robots.txt").expect("http(s) URLs join");
    let headers = [("user-agent".to_owned(), cfg.user_agent.clone())];
    let (mut at, mut ip, mut dns_ms) = (url.clone(), target.ip, target.dns_ms);
    let mut redirects: Vec<String> = Vec::new();
    // RFC 9309 §2.3.1.2: follow redirects (at least five); here the page
    // limit applies, and every hop passes the same SSRF checks as a page.
    let (status, note, rules, timing, truncated) = loop {
        let got = fetch::get(
            &at,
            ip,
            &headers,
            MAX_ROBOTS_BYTES,
            OverCap::Truncate,
            CONNECT_TIMEOUT,
        )
        .await;
        let r = match got {
            Ok(r) => r,
            Err(_) => {
                break (
                    None,
                    "unreachable: assume disallow",
                    RobotsRules::disallow_all(),
                    None,
                    false,
                )
            }
        };
        let timing = Some(r.timings.json(dns_ms));
        if (300..=399).contains(&r.status) {
            let next = r.header("location").and_then(|l| at.join(l).ok());
            let Some(next) = next else {
                break (
                    Some(r.status),
                    "redirect without a usable Location: assume disallow",
                    RobotsRules::disallow_all(),
                    timing,
                    false,
                );
            };
            if redirects.len() >= cfg.max_redirects {
                break (
                    Some(r.status),
                    "too many redirects: assume disallow",
                    RobotsRules::disallow_all(),
                    timing,
                    false,
                );
            }
            match check_target(cfg, &next).await {
                Ok(t) => {
                    redirects.push(next.to_string());
                    (at, ip, dns_ms) = (next, t.ip, t.dns_ms);
                    continue;
                }
                Err(_) => {
                    redirects.push(next.to_string());
                    break (
                        Some(r.status),
                        "redirect refused by the SSRF guard: assume disallow",
                        RobotsRules::disallow_all(),
                        timing,
                        false,
                    );
                }
            }
        }
        let (note, rules) = match r.status {
            200..=299 => (
                "parsed",
                RobotsRules::parse(&String::from_utf8_lossy(&r.body), token),
            ),
            429 => ("429: assume disallow", RobotsRules::disallow_all()),
            400..=499 => (
                "no robots.txt: everything allowed (RFC 9309)",
                RobotsRules::allow_all(),
            ),
            _ => ("server error: assume disallow", RobotsRules::disallow_all()),
        };
        break (Some(r.status), note, rules, timing, r.truncated);
    };
    Robots {
        url,
        status,
        note,
        rules,
        timing,
        truncated,
        redirects,
    }
}

/// Request headers for one page request: User-Agent plus, with a signer,
/// fresh RFC 9421 signature headers. Also returns the signature report.
fn page_headers(cfg: &InspectConfig, url: &Url) -> (Vec<(String, String)>, Value) {
    let base = vec![("user-agent".to_owned(), cfg.user_agent.clone())];
    let Some(signer) = &cfg.signer else {
        return (
            base,
            json!({ "signed": false, "message": "No signing key is configured on this server." }),
        );
    };
    match signer.sign("GET", url, &base, unix_now()) {
        Ok(added) => {
            let get = |k: &str| added.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            let mut all = base;
            all.extend(added.iter().cloned());
            let input = get("signature-input").unwrap_or_default();
            let verified = verify_request(&signer.verifying_key(), "GET", url, &all).is_ok();
            let wba =
                get("signature-agent").map(|_| check_web_bot_auth(&input, unix_now()).is_ok());
            let report = json!({
                "signed": true,
                "alg": "ed25519",
                "keyid": signer.keyid(),
                "signature_input": input,
                "signature": get("signature"),
                "signature_agent": get("signature-agent"),
                "verified_locally": verified,
                "web_bot_auth_conformant": wba,
            });
            (all, report)
        }
        Err(e) => (base, json!({ "signed": false, "message": e.to_string() })),
    }
}

/// The longest prefix of `s` that fits in `max` bytes on a char boundary.
fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn validation_json(raw: &str, url: &Url) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("input".into(), json!(raw));
    m.insert("normalized".into(), json!(url.as_str()));
    m.insert("scheme".into(), json!(url.scheme()));
    m.insert("host".into(), json!(url.host_str()));
    m.insert("port".into(), json!(url.port_or_known_default()));
    m
}

async fn run(st: &AppState, raw: &str, em: &mut Emitter) {
    let cfg = &st.cfg;
    let token = token_of(&cfg.user_agent);

    // ---- validation -------------------------------------------------------
    let s = Instant::now();
    let n = match normalize(raw) {
        Ok(n) => n,
        Err(e) => return em.error(norm_code(&e), e.to_string(), json!({})).await,
    };
    let url = Url::parse(n.as_str()).expect("normalized URLs parse");
    let mut v = validation_json(raw, &url);
    v.insert("registrable_domain".into(), json!(n.registrable_domain()));
    v.insert("key".into(), json!(format!("{:016x}", n.key())));
    let target = match check_target(cfg, &url).await {
        Ok(t) => t,
        Err(b) => {
            v.insert("ok".into(), json!(false));
            v.insert(
                "ssrf_check".into(),
                json!(if b.code == "ssrf_blocked" {
                    "blocked"
                } else {
                    "not_reached"
                }),
            );
            v.extend(obj(b.extra.clone()));
            v.insert("code".into(), json!(b.code));
            v.insert("message".into(), json!(b.message));
            em.stage("validation", s, Value::Object(v)).await;
            return em
                .error(
                    b.code,
                    b.message,
                    json!({ "stage": "validation", "page_requests_sent": 0 }),
                )
                .await;
        }
    };
    let cooldown_wait = {
        let mut hosts = st.per_host.lock().unwrap();
        let now = Instant::now();
        let host = n.host().to_owned();
        match hosts.get(&host).map(|last| now.duration_since(*last)) {
            Some(since) if since < cfg.host_cooldown => {
                Some((cfg.host_cooldown - since).as_secs().max(1))
            }
            _ => {
                hosts.insert(host, now);
                if hosts.len() > 10_000 {
                    hosts.retain(|_, t| now.duration_since(*t) < cfg.host_cooldown);
                }
                None
            }
        }
    };
    v.insert("resolved_ip".into(), json!(target.ip.to_string()));
    v.insert(
        "addresses".into(),
        json!(target
            .addresses
            .iter()
            .map(IpAddr::to_string)
            .collect::<Vec<_>>()),
    );
    v.insert("dns_ms".into(), json!(target.dns_ms));
    v.insert("ssrf_check".into(), json!("passed"));
    if let Some(wait) = cooldown_wait {
        let msg = format!(
            "{} was inspected moments ago; like the crawler, the inspector waits between requests to one host. Try again in {wait} s.",
            n.host()
        );
        v.insert("ok".into(), json!(false));
        v.insert("code".into(), json!("host_cooldown"));
        v.insert("message".into(), json!(msg));
        em.stage("validation", s, Value::Object(v)).await;
        return em
            .error(
                "host_cooldown",
                msg,
                json!({ "stage": "validation", "retry_after": wait, "page_requests_sent": 0 }),
            )
            .await;
    }
    em.stage("validation", s, Value::Object(v)).await;

    // ---- robots -------------------------------------------------------------
    let s = Instant::now();
    let robots = fetch_robots(cfg, &target, &token).await;
    let d = robots.rules.decide(&url);
    em.stage("robots", s, robots_json(&robots, &d)).await;
    if !d.allowed {
        return em
            .done(
                "polite_stop",
                json!({ "page_requests_sent": 0, "robots_requests": 1, "matched_rule": d.rule, "group": d.group }),
            )
            .await;
    }
    let mut robots_requests = 1;

    // ---- signature ----------------------------------------------------------
    let s = Instant::now();
    let (first_headers, report) = page_headers(cfg, &url);
    em.stage("signature", s, report).await;

    // ---- fetch (with re-validated redirect hops) ----------------------------
    let s = Instant::now();
    let mut hops: Vec<Value> = Vec::new();
    let mut cur = target;
    let mut headers = first_headers;
    let mut page_requests = 0usize;
    let resp: Fetched = loop {
        page_requests += 1;
        let got = fetch::get(
            &cur.url,
            cur.ip,
            &headers,
            cfg.max_body_bytes,
            OverCap::Abort,
            CONNECT_TIMEOUT,
        )
        .await;
        let r = match got {
            Ok(r) => r,
            Err(e) => {
                let (code, message) = (e.code(), e.message());
                let cap_hit = matches!(e, FetchError::TooLarge { .. });
                em.stage("fetch", s, json!({ "ok": false, "url": cur.url.as_str(), "redirects": hops, "code": code, "message": message, "body_cap_bytes": cap_hit.then_some(cfg.max_body_bytes) })).await;
                return em
                    .error(
                        code,
                        message,
                        json!({ "stage": "fetch", "page_requests_sent": page_requests }),
                    )
                    .await;
            }
        };
        let location = r.header("location").map(str::to_owned);
        let (300..=399, Some(location)) = (r.status, location) else {
            break r;
        };
        let Ok(next) = resolve(cur.url.as_str(), &location)
            .map(|n| Url::parse(n.as_str()).expect("normalized URLs parse"))
        else {
            break r; // an unusable Location: report the 3xx itself
        };
        let mut hop = json!({ "status": r.status, "from": cur.url.as_str(), "to": next.as_str(), "timing": r.timings.json(cur.dns_ms) });
        if hops.len() >= cfg.max_redirects {
            hops.push(hop);
            let msg = format!(
                "More than {} redirects; the inspector stops there.",
                cfg.max_redirects
            );
            em.stage("fetch", s, json!({ "ok": false, "redirects": hops, "code": "too_many_redirects", "message": msg })).await;
            return em
                .error(
                    "too_many_redirects",
                    msg,
                    json!({ "stage": "fetch", "page_requests_sent": page_requests }),
                )
                .await;
        }
        // Every hop is validated from scratch: scheme, port, DNS, SSRF.
        let checked = match check_target(cfg, &next).await {
            Ok(t) => t,
            Err(b) => {
                hop["blocked"] = json!(b.code);
                hops.push(hop);
                let msg = format!("Redirect to {} refused: {}", next.as_str(), b.message);
                let mut data =
                    obj(json!({ "ok": false, "redirects": hops, "code": b.code, "message": msg }));
                data.extend(obj(b.extra));
                em.stage("fetch", s, Value::Object(data)).await;
                return em.error(b.code, msg, json!({ "stage": "fetch", "page_requests_sent": page_requests, "redirect_to": next.as_str() })).await;
            }
        };
        hop["resolved_ip"] = json!(checked.ip.to_string());
        // A new origin has its own robots.txt.
        let rules_for_next = if same_origin(&cur.url, &next) {
            None
        } else {
            robots_requests += 1;
            Some(fetch_robots(cfg, &checked, &token).await)
        };
        let decision = match &rules_for_next {
            Some(r) => r.rules.decide(&next),
            None => robots.rules.decide(&next),
        };
        hops.push(hop);
        if !decision.allowed {
            em.stage("fetch", s, json!({ "redirects": hops, "stopped_at": next.as_str(), "matched_rule": decision.rule })).await;
            return em
                .done(
                    "polite_stop",
                    json!({ "page_requests_sent": page_requests, "robots_requests": robots_requests, "at_redirect": next.as_str(), "matched_rule": decision.rule, "group": decision.group }),
                )
                .await;
        }
        headers = page_headers(cfg, &next).0;
        cur = checked;
    };

    let content_type = resp.header("content-type").unwrap_or("").to_owned();
    let html_like = {
        let ct = content_type.to_ascii_lowercase();
        ct.is_empty() || ct.contains("html")
    };
    let html = if html_like {
        String::from_utf8_lossy(&resp.body).into_owned()
    } else {
        String::new()
    };
    let scanned = extract(&html);
    let x_robots: Vec<&str> = resp
        .headers
        .iter()
        .filter(|(k, _)| k == "x-robots-tag")
        .map(|(_, v)| v.as_str())
        .collect();
    let meta_robots: Vec<&str> = scanned
        .meta
        .iter()
        .filter(|(name, _)| name == "robots" || *name == token)
        .map(|(_, c)| c.as_str())
        .collect();
    let hd = header_directives(&resp.headers, &token);
    let md = meta_directives(&scanned.meta, &token);
    let (noindex, nofollow) = (hd.noindex || md.noindex, hd.nofollow || md.nofollow);
    let page = classify_as(resp.status, &resp.headers, &html, &token);

    // JS escalation, the crawler's rule: only NEEDS_JS is ever rendered.
    let mut rendered = None;
    let (escalation, cdp_report) = if !html_like || page.class != PageClass::NeedsJs {
        ("http_only", Value::Null)
    } else if let Some(cdp_cfg) = &cfg.cdp {
        let _slot = st.cdp_slot.acquire().await.expect("never closed");
        let budget = cfg.timeout.saturating_sub(em.elapsed());
        match cdp::render(cdp_cfg, &cur.url, cur.ip, &cfg.user_agent, budget).await {
            Ok(r) => {
                let rep = json!({
                    "status": r.status,
                    "render_ms": r.render_ms,
                    "bytes_downloaded": r.bytes_downloaded,
                    "blocked_by_url": r.blocked_by_url,
                    "blocked_by_resource_type": r.blocked_by_resource_type,
                    "cdp_pauses": r.cdp_pauses,
                    "reason": r.reason,
                });
                rendered = Some(r);
                ("cdp_escalated", rep)
            }
            Err(e) => ("cdp_failed", json!({ "message": e })),
        }
    } else {
        ("cdp_skipped_disabled", Value::Null)
    };

    em.stage(
        "fetch",
        s,
        json!({
            "status": resp.status,
            "url": cur.url.as_str(),
            "redirects": hops,
            "resolved_ip": cur.ip.to_string(),
            "timing": resp.timings.json(cur.dns_ms),
            "raw_bytes": resp.body.len(),
            "content_type": content_type,
            "directives": {
                "x_robots_tag": x_robots,
                "meta_robots": meta_robots,
                "noindex": noindex,
                "nofollow": nofollow,
            },
            "class": page.class.as_str(),
            "class_reasons": page.reasons,
            "escalation": escalation,
            "cdp": cdp_report,
            "page_requests_sent": page_requests,
        }),
    )
    .await;
    if !html_like {
        return em
            .done("not_html", json!({ "page_requests_sent": page_requests, "robots_requests": robots_requests, "status": resp.status, "content_type": content_type }))
            .await;
    }

    // ---- frontier -------------------------------------------------------------
    let s = Instant::now();
    let canonical = normalize(cur.url.as_str()).expect("validated URLs normalize");
    let link_base = scanned
        .base
        .as_deref()
        .and_then(|b| resolve(cur.url.as_str(), b).ok())
        .map_or_else(|| cur.url.to_string(), |b| b.as_str().to_owned());
    let raw_links: &[String] = if nofollow { &[] } else { &scanned.links };
    let mut seen = HashSet::new();
    let (mut internal, mut external, mut traps) = (0usize, 0usize, 0usize);
    let (mut trap_samples, mut sample) = (Vec::new(), Vec::new());
    for href in raw_links {
        let Ok(l) = resolve(&link_base, href) else {
            continue;
        };
        if !seen.insert(l.key()) {
            continue;
        }
        if let Some(why) = trap_reason(l.as_str()) {
            traps += 1;
            if trap_samples.len() < TRAP_SAMPLES {
                trap_samples.push(json!({ "url": l.as_str(), "reason": why }));
            }
            continue;
        }
        if l.registrable_domain() == canonical.registrable_domain() {
            internal += 1;
        } else {
            external += 1;
        }
        if sample.len() < LINK_SAMPLES {
            sample.push(l.as_str().to_owned());
        }
    }
    em.stage(
        "frontier",
        s,
        json!({
            "canonical_url": canonical.as_str(),
            "key": format!("{:016x}", canonical.key()),
            "drum_bucket": canonical.key() >> (64 - DRUM_BUCKETS_LOG2),
            "drum_buckets": 1u32 << DRUM_BUCKETS_LOG2,
            "links_found": raw_links.len(),
            "unique_links": seen.len(),
            "outgoing_links": internal + external,
            "internal": internal,
            "external": external,
            "trap_dropped": traps,
            "trap_samples": trap_samples,
            "nofollow": nofollow,
            "sample": sample,
        }),
    )
    .await;

    // ---- extract -------------------------------------------------------------
    let s = Instant::now();
    let (source, title, text) = match &rendered {
        Some(r) => ("cdp", r.title.clone(), r.text.as_str()),
        None if !page.text.is_empty() => ("http", page.title.clone(), page.text.as_str()),
        None => ("http", page.title.clone(), scanned.text.as_str()),
    };
    let preview = if noindex {
        ""
    } else {
        clip(text, PREVIEW_BYTES)
    };
    let raw_bytes = resp.body.len();
    let ratio = if raw_bytes == 0 {
        0.0
    } else {
        text.len() as f64 / raw_bytes as f64
    };
    em.stage(
        "extract",
        s,
        json!({
            "source": source,
            "class": page.class.as_str(),
            "title": title,
            "noindex": noindex,
            "extracted_bytes": text.len(),
            "raw_bytes": raw_bytes,
            "signal_ratio": (ratio * 10_000.0).round() / 10_000.0,
            "preview": preview,
            "preview_bytes": preview.len(),
            "preview_truncated": !noindex && preview.len() < text.len(),
        }),
    )
    .await;
    em.done(
        "ok",
        json!({
            "page_requests_sent": page_requests,
            "robots_requests": robots_requests,
            "status": resp.status,
            "escalation": escalation,
        }),
    )
    .await;
}

fn robots_json(r: &Robots, d: &crate::crawl::robots::RobotsDecision) -> Value {
    let rule_type = d
        .rule
        .as_deref()
        .and_then(|r| r.split(':').next())
        .filter(|t| *t == "Allow" || *t == "Disallow");
    json!({
        "robots_url": r.url.as_str(),
        "status": r.status,
        "note": r.note,
        "allowed": d.allowed,
        "matched_rule": d.rule,
        "rule_type": rule_type,
        "group": d.group,
        "crawl_delay": r.rules.crawl_delay,
        "timing": r.timing,
        "truncated": r.truncated,
        "redirects": r.redirects,
    })
}

#[cfg(test)]
mod tests;
