//! Tier 2: render a page in headless Chromium when plain HTTP brought back
//! an empty JavaScript shell. Raw Chrome DevTools Protocol over one
//! WebSocket per browser; no driver, no Node.
//!
//! **Bounded.** A fixed number of browsers, started when first needed, with
//! four tabs in all; every page gets its own browser context (no shared
//! cookies or storage) and a hard deadline. A browser that dies is started
//! again; if none can be started, the tier turns itself off and the crawl
//! goes on without it.
//!
//! **Cheap.** Every request a page makes is paused (`Fetch` domain) and
//! images, fonts, stylesheets, media and known trackers are refused before
//! they are sent.
//!
//! **Fenced.** Pages run untrusted code, so Chromium has no network of its
//! own: all of it goes through a proxy in this process, which resolves names
//! with the crawler's [`DnsCache`] and so refuses private addresses, for
//! every request and every redirect. Chromium's sandbox stays on. A page
//! may not navigate away from the URL we were allowed to fetch, and requests
//! to the page's own origin obey its robots.txt.
//!
//! **Honest.** Same user agent and signature as the crawler, no
//! fingerprint tricks, and pages that are bot challenges are never sent here.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::task::AbortHandle;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::crawl::classify::TINY_TEXT_CHARS;
use crate::crawl::robots::RobotsRules;
use crate::crawl::signing::HttpSigner;
use crate::http::{Dial, Sockets};
use crate::politeness::DnsCache;

/// Tabs open at once, over all browsers.
pub const MAX_TABS: usize = 4;
/// From navigation to extracted HTML.
pub const PAGE_DEADLINE: Duration = Duration::from_secs(15);
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const LAUNCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Launches that may fail in a row before the tier is turned off.
const MAX_LAUNCH_FAILURES: u32 = 3;
/// The page is settled when it has made no request for this long...
const QUIET: Duration = Duration::from_millis(500);
/// ...or for this long while some request hangs (long polling).
const QUIET_BUSY: Duration = Duration::from_secs(2);
/// A settled page with almost no text gets this long to show some.
const TEXT_GRACE: Duration = Duration::from_secs(3);

/// Analytics, ads and session recording; subdomains included.
const TRACKERS: &[&str] = &[
    "adnxs.com",
    "adsrvr.org",
    "amazon-adsystem.com",
    "amplitude.com",
    "bat.bing.com",
    "chartbeat.com",
    "clarity.ms",
    "connect.facebook.net",
    "criteo.com",
    "doubleclick.net",
    "fullstory.com",
    "google-analytics.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "googletagservices.com",
    "hotjar.com",
    "mixpanel.com",
    "newrelic.com",
    "nr-data.net",
    "outbrain.com",
    "quantserve.com",
    "scorecardresearch.com",
    "segment.com",
    "segment.io",
    "sentry.io",
    "taboola.com",
];

#[derive(Debug, Clone)]
pub struct JsConfig {
    /// Browser processes, 1 to [`MAX_TABS`].
    pub workers: usize,
    /// Look for a browser when not given.
    pub chrome: Option<PathBuf>,
    /// Browser profiles go here, and are deleted afterwards.
    pub profiles: PathBuf,
    pub page_deadline: Duration,
    pub max_html_bytes: usize,
    pub user_agent: String,
    pub signer: Option<HttpSigner>,
    pub dial: Dial,
}

/// Is there a browser on this machine? `CHROME_PATH` wins; then Playwright's
/// Chromium, Chrome, Chromium and Edge in their usual places.
pub fn find_chrome() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("CHROME_PATH") {
        return Some(PathBuf::from(p)).filter(|p| p.is_file());
    }
    let var = |name: &str| std::env::var_os(name).map(PathBuf::from);
    let mut tries = Vec::new();
    // Newest Playwright build first; the headless shell is the lightest.
    let cache = if cfg!(windows) {
        var("LOCALAPPDATA").map(|d| d.join("ms-playwright"))
    } else if cfg!(target_os = "macos") {
        var("HOME").map(|d| d.join("Library/Caches/ms-playwright"))
    } else {
        var("HOME").map(|d| d.join(".cache/ms-playwright"))
    };
    let mut builds: Vec<PathBuf> = cache
        .and_then(|d| std::fs::read_dir(d).ok())
        .into_iter()
        .flatten()
        .filter_map(|e| Some(e.ok()?.path()))
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("chromium"))
        })
        .collect();
    builds.sort_by_key(|p| std::cmp::Reverse(p.file_name().map(|n| n.to_owned())));
    for b in builds {
        for inner in [
            "chrome-headless-shell-win64/chrome-headless-shell.exe",
            "chrome-win64/chrome.exe",
            "chrome-win/chrome.exe",
            "chrome-headless-shell-linux64/chrome-headless-shell",
            "chrome-linux64/chrome",
            "chrome-linux/chrome",
            "chrome-linux/headless_shell",
        ] {
            tries.push(b.join(inner));
        }
    }
    for root in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
        if let Some(d) = var(root).filter(|_| cfg!(windows)) {
            tries.push(d.join("Google/Chrome/Application/chrome.exe"));
            tries.push(d.join("Chromium/Application/chrome.exe"));
            tries.push(d.join("Microsoft/Edge/Application/msedge.exe"));
        }
    }
    tries.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome".into());
    if cfg!(unix) {
        for dir in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
            for name in [
                "google-chrome-stable",
                "google-chrome",
                "chromium",
                "chromium-browser",
            ] {
                tries.push(dir.join(name));
            }
        }
    }
    tries.into_iter().find(|p| p.is_file())
}

pub struct Rendered {
    pub html: String,
    /// Without the wait for a tab.
    pub took: Duration,
}

pub struct JsTier {
    cfg: JsConfig,
    chrome: PathBuf,
    proxy: SocketAddr,
    proxy_task: AbortHandle,
    tabs: Semaphore,
    browsers: Vec<tokio::sync::Mutex<Option<Arc<Browser>>>>,
    turn: AtomicUsize,
    launches: AtomicU64,
    failed_launches: AtomicU32,
    off: AtomicBool,
}

impl Drop for JsTier {
    fn drop(&mut self) {
        self.proxy_task.abort();
    }
}

impl JsTier {
    /// Find the browser and start the proxy. Browsers start when needed.
    pub async fn start(
        cfg: JsConfig,
        dns: Arc<DnsCache>,
        sockets: Sockets,
    ) -> Result<JsTier, String> {
        let chrome = match &cfg.chrome {
            Some(p) if p.is_file() => p.clone(),
            Some(p) => return Err(format!("no browser at {}", p.display())),
            None => find_chrome().ok_or("no Chrome or Chromium found (set CHROME_PATH)")?,
        };
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|e| e.to_string())?;
        let proxy = listener.local_addr().map_err(|e| e.to_string())?;
        let proxy_task = tokio::spawn(run_proxy(listener, dns, sockets, cfg.dial)).abort_handle();
        // Profiles of a run that was killed.
        let _ = std::fs::remove_dir_all(&cfg.profiles);
        let workers = cfg.workers.clamp(1, MAX_TABS);
        Ok(JsTier {
            chrome,
            proxy,
            proxy_task,
            tabs: Semaphore::new(MAX_TABS),
            browsers: (0..workers)
                .map(|_| tokio::sync::Mutex::new(None))
                .collect(),
            turn: AtomicUsize::new(0),
            launches: AtomicU64::new(0),
            failed_launches: AtomicU32::new(0),
            off: AtomicBool::new(false),
            cfg,
        })
    }

    /// End the browsers and delete their profiles.
    pub async fn close(&self) {
        self.off.store(true, Ordering::Relaxed);
        for b in &self.browsers {
            if let Some(b) = b.lock().await.take() {
                let _ = b.child.lock().unwrap().start_kill();
            }
        }
        // On Windows their files stay locked until the processes are gone;
        // elsewhere helpers that outlive the browser by a moment may write
        // the directory anew. So: deleted, and still gone a little later.
        let mut gone = 0;
        for _ in 0..50 {
            let _ = std::fs::remove_dir_all(&self.cfg.profiles);
            gone = if self.cfg.profiles.exists() {
                0
            } else {
                gone + 1
            };
            if gone == 4 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub fn chrome(&self) -> &Path {
        &self.chrome
    }

    /// Whether rendering is still worth asking for.
    pub fn is_on(&self) -> bool {
        !self.off.load(Ordering::Relaxed)
    }

    /// Browser processes started so far.
    pub fn launches(&self) -> u64 {
        self.launches.load(Ordering::Relaxed)
    }

    /// The page's HTML after its scripts have run. `rules` are the robots
    /// rules of the page's own origin.
    pub async fn render(
        &self,
        url: &Url,
        rules: Option<Arc<RobotsRules>>,
    ) -> Result<Rendered, &'static str> {
        let _tab = self.tabs.acquire().await.map_err(|_| "js_off")?;
        let worker = self.turn.fetch_add(1, Ordering::Relaxed) % self.browsers.len();
        // Twice: a browser may die under a page through no fault of it.
        for last in [false, true] {
            let browser = self.browser(worker).await?;
            let started = Instant::now();
            let page = render_in(&browser.cdp, &self.cfg, url, rules.clone());
            let result = tokio::time::timeout(self.cfg.page_deadline, page).await;
            match result.unwrap_or(Err("js_timeout")) {
                Err(_) if browser.cdp.is_dead() && !last => {}
                Ok(html) => {
                    let took = started.elapsed();
                    return Ok(Rendered { html, took });
                }
                Err(e) => return Err(e),
            }
        }
        Err("js_crash")
    }

    /// A worker's browser, started (again) if it is not running.
    async fn browser(&self, worker: usize) -> Result<Arc<Browser>, &'static str> {
        let mut slot = self.browsers[worker].lock().await;
        if let Some(b) = slot.as_ref().filter(|b| !b.cdp.is_dead()) {
            return Ok(Arc::clone(b));
        }
        if !self.is_on() {
            return Err("js_off");
        }
        *slot = None;
        let n = self.launches.fetch_add(1, Ordering::Relaxed);
        let profile = self.cfg.profiles.join(n.to_string());
        let launch = Browser::launch(&self.chrome, profile, self.proxy);
        match tokio::time::timeout(LAUNCH_TIMEOUT, launch).await {
            Ok(Ok(b)) => {
                self.failed_launches.store(0, Ordering::Relaxed);
                let b = Arc::new(b);
                *slot = Some(Arc::clone(&b));
                Ok(b)
            }
            failed => {
                let why = match failed {
                    Ok(Err(e)) => e,
                    _ => "it did not open its debugging port".into(),
                };
                let failures = self.failed_launches.fetch_add(1, Ordering::Relaxed) + 1;
                eprintln!("warning: could not start {}: {why}", self.chrome.display());
                if failures >= MAX_LAUNCH_FAILURES && !self.off.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "warning: JavaScript rendering is off; the crawl goes on over plain HTTP"
                    );
                }
                Err("js_launch")
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn kill_browsers(&self) {
        for b in &self.browsers {
            if let Some(b) = b.lock().await.as_ref() {
                b.child.lock().unwrap().start_kill().unwrap();
            }
        }
    }
}

// ---- Browser process -------------------------------------------------------------

struct Browser {
    cdp: Cdp,
    /// Killed on drop.
    child: Mutex<Child>,
    profile: PathBuf,
}

impl Drop for Browser {
    fn drop(&mut self) {
        let _ = self.child.lock().unwrap().start_kill();
        // Its files are locked until it is gone.
        let profile = self.profile.clone();
        std::thread::spawn(move || {
            for _ in 0..20 {
                if std::fs::remove_dir_all(&profile).is_ok() || !profile.exists() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        });
    }
}

impl Browser {
    async fn launch(chrome: &Path, profile: PathBuf, proxy: SocketAddr) -> Result<Browser, String> {
        std::fs::create_dir_all(&profile).map_err(|e| e.to_string())?;
        let mut cmd = Command::new(chrome);
        cmd.arg("--headless")
            .arg("--remote-debugging-port=0")
            .arg(format!("--user-data-dir={}", absolute(&profile).display()))
            .arg(format!("--proxy-server=http://{proxy}"))
            .args([
                // Loopback through the proxy too, which refuses it.
                "--proxy-bypass-list=<-loopback>",
                "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-background-networking",
                "--disable-client-side-phishing-detection",
                "--disable-component-update",
                "--disable-default-apps",
                "--disable-domain-reliability",
                "--disable-extensions",
                "--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication",
                "--disable-gpu",
                "--disable-sync",
                "--metrics-recording-only",
                "--mute-audio",
                "about:blank",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        // A console of its own, out of reach of the Ctrl+C that asks the
        // crawl to finish. (A lower priority class was tried, and starved
        // pages past their deadline on a busy machine.)
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = cmd.spawn().map_err(|e| e.to_string())?;
        #[cfg(windows)]
        if let Some(h) = child.raw_handle() {
            job::adopt(h);
        }

        let ready = profile.join("DevToolsActivePort");
        let address = loop {
            if let Some((port, path)) = std::fs::read_to_string(&ready)
                .ok()
                .as_deref()
                .and_then(|s| s.split_once('\n'))
                .filter(|(_, path)| !path.trim().is_empty())
            {
                break format!("ws://127.0.0.1:{}{}", port.trim(), path.trim());
            }
            if let Ok(Some(status)) = child.try_wait() {
                return Err(format!("it exited with {status}"));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        let cdp = Cdp::connect(&address).await?;
        Ok(Browser {
            cdp,
            child: Mutex::new(child),
            profile,
        })
    }
}

fn absolute(p: &Path) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| p.to_owned())
}

/// A Windows job object that ends its processes when this process ends,
/// however it ends: otherwise a crawler killed outright would leave its
/// browsers running.
#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimits {
        process_time: i64,
        job_time: i64,
        flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_processes: u32,
        affinity: usize,
        priority: u32,
        scheduling: u32,
    }

    // JOBOBJECT_EXTENDED_LIMIT_INFORMATION from winnt.h.
    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io_counters: [u64; 6],
        process_memory: usize,
        job_memory: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
    }

    const EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const KILL_ON_JOB_CLOSE: u32 = 0x2000;

    /// Best effort: on failure the browser is still killed on a normal exit.
    pub fn adopt(process: *mut c_void) {
        static JOB: OnceLock<usize> = OnceLock::new();
        let job = *JOB.get_or_init(|| {
            let limits = ExtendedLimits {
                basic: BasicLimits {
                    flags: KILL_ON_JOB_CLOSE,
                    ..BasicLimits::default()
                },
                ..ExtendedLimits::default()
            };
            // SAFETY: null attributes and name are allowed; `limits` is a
            // correctly laid out, live structure of the length given. The
            // handle is kept open on purpose, until this process ends.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if !job.is_null() {
                    SetInformationJobObject(
                        job,
                        EXTENDED_LIMIT_INFORMATION,
                        std::ptr::from_ref(&limits).cast(),
                        std::mem::size_of::<ExtendedLimits>() as u32,
                    );
                }
                job as usize
            }
        });
        if job != 0 {
            // SAFETY: `process` is a live handle owned by the caller.
            unsafe { AssignProcessToJobObject(job as *mut c_void, process) };
        }
    }
}

// ---- DevTools protocol -----------------------------------------------------------

type Reply = oneshot::Sender<Result<Value, String>>;

#[derive(Default)]
struct Wires {
    calls: Mutex<HashMap<u64, Reply>>,
    /// Events by session.
    sessions: Mutex<HashMap<String, mpsc::Sender<Value>>>,
    dead: AtomicBool,
}

/// One WebSocket to a browser, shared by its pages (flat sessions).
struct Cdp {
    out: mpsc::UnboundedSender<String>,
    next: AtomicU64,
    wires: Arc<Wires>,
}

impl Cdp {
    async fn connect(address: &str) -> Result<Cdp, String> {
        let limits = WebSocketConfig::default()
            .max_message_size(Some(64 << 20))
            .max_frame_size(Some(64 << 20));
        let (ws, _) = tokio_tungstenite::connect_async_with_config(address, Some(limits), true)
            .await
            .map_err(|e| e.to_string())?;
        let (mut tx, mut rx) = ws.split();
        let (out, mut outbox) = mpsc::unbounded_channel::<String>();
        let wires = Arc::new(Wires::default());
        let shared = Arc::clone(&wires);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = outbox.recv() => match msg {
                        Some(m) => if tx.send(Message::text(m)).await.is_err() { break },
                        None => break, // the browser was dropped
                    },
                    msg = rx.next() => match msg {
                        Some(Ok(Message::Text(t))) => shared.deliver(&t),
                        Some(Ok(_)) => {}
                        _ => break, // it died
                    },
                }
            }
            shared.dead.store(true, Ordering::SeqCst);
            shared.calls.lock().unwrap().clear();
            shared.sessions.lock().unwrap().clear();
        });
        Ok(Cdp {
            out,
            next: AtomicU64::new(1),
            wires,
        })
    }

    fn is_dead(&self) -> bool {
        self.wires.dead.load(Ordering::SeqCst)
    }

    /// Send a command without waiting for its result.
    fn send(&self, session: Option<&str>, method: &str, params: Value) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut m = json!({"id": id, "method": method, "params": params});
        if let Some(s) = session {
            m["sessionId"] = json!(s);
        }
        let _ = self.out.send(m.to_string());
        id
    }

    async fn call(
        &self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let (tx, rx) = oneshot::channel();
        {
            // Under the lock, so the answer cannot come before the entry.
            let mut calls = self.wires.calls.lock().unwrap();
            if self.is_dead() {
                return Err("the browser is gone".into());
            }
            let id = self.send(session, method, params);
            calls.insert(id, tx);
        }
        rx.await.map_err(|_| "the browser is gone".to_owned())?
    }
}

impl Wires {
    fn deliver(&self, text: &str) {
        let Ok(mut m) = serde_json::from_str::<Value>(text) else {
            return;
        };
        if let Some(id) = m["id"].as_u64() {
            if let Some(reply) = self.calls.lock().unwrap().remove(&id) {
                let _ = reply.send(match m.get("error") {
                    Some(e) => Err(e["message"].as_str().unwrap_or("error").to_owned()),
                    None => Ok(m["result"].take()),
                });
            }
        } else if let Some(s) = m["sessionId"].as_str() {
            if let Some(tx) = self.sessions.lock().unwrap().get(s) {
                // A page flooding us with events loses some, and time.
                let _ = tx.try_send(m);
            }
        }
    }
}

// ---- One page --------------------------------------------------------------------

/// Closes a page's browser context, also when rendering is cut short.
struct Context<'a> {
    cdp: &'a Cdp,
    id: Value,
    session: Option<String>,
}

impl Drop for Context<'_> {
    fn drop(&mut self) {
        if let Some(s) = &self.session {
            self.cdp.wires.sessions.lock().unwrap().remove(s);
        }
        let params = json!({"browserContextId": self.id});
        self.cdp.send(None, "Target.disposeBrowserContext", params);
    }
}

async fn render_in(
    cdp: &Cdp,
    cfg: &JsConfig,
    url: &Url,
    rules: Option<Arc<RobotsRules>>,
) -> Result<String, &'static str> {
    let started = Instant::now();
    let lost = |_| "js_crash";
    let context = cdp
        .call(
            None,
            "Target.createBrowserContext",
            json!({"disposeOnDetach": true}),
        )
        .await
        .map_err(lost)?["browserContextId"]
        .take();
    let mut context = Context {
        cdp,
        id: context,
        session: None,
    };
    let deny = json!({"behavior": "deny", "browserContextId": context.id});
    cdp.send(None, "Browser.setDownloadBehavior", deny);
    let target = json!({"url": "about:blank", "browserContextId": context.id});
    let target = cdp
        .call(None, "Target.createTarget", target)
        .await
        .map_err(lost)?["targetId"]
        .take();
    let attach = json!({"targetId": target, "flatten": true});
    let attached = cdp
        .call(None, "Target.attachToTarget", attach)
        .await
        .map_err(lost)?;
    let session = attached["sessionId"].as_str().ok_or("js_crash")?.to_owned();
    let (tx, events) = mpsc::channel(4_096);
    cdp.wires
        .sessions
        .lock()
        .unwrap()
        .insert(session.clone(), tx);
    context.session = Some(session.clone());

    let mut page = PageRun {
        cdp,
        cfg,
        url,
        rules,
        session,
        // The main frame's id is its target's.
        main_frame: target.as_str().unwrap_or("").to_owned(),
        events,
        navigated: false,
        status: None,
        loaded: None,
        requests: HashSet::new(),
        active: Instant::now(),
        crashed: false,
    };
    for (method, params) in [
        ("Page.enable", json!({})),
        ("Network.enable", json!({})),
        (
            "Network.setUserAgentOverride",
            json!({"userAgent": cfg.user_agent}),
        ),
        // Requests of service workers would not be paused.
        ("Network.setBypassServiceWorker", json!({"bypass": true})),
        ("Fetch.enable", json!({"patterns": [{"urlPattern": "*"}]})),
    ] {
        page.call(method, params).await?;
    }
    let nav = page
        .call("Page.navigate", json!({"url": url.as_str()}))
        .await?;
    if nav.get("errorText").is_some() {
        return Err("js_navigation");
    }

    // Leave time to take the page as it is before the deadline hits.
    let latest = started + cfg.page_deadline.mul_f32(0.85);
    while Instant::now() < latest && !page.settled().await? {
        page.pump(tokio::time::sleep(Duration::from_millis(50)))
            .await?;
    }
    // What a site answers the browser may be an error page instead.
    if !page.status.is_some_and(|s| (200..300).contains(&s)) {
        return Err("js_status");
    }
    // `<noscript>` holds what a browser with scripts does not show.
    let html = page
        .evaluate(&format!(
            "(() => {{ const d = document.documentElement; if (!d) return ''; \
             const c = d.cloneNode(true); \
             c.querySelectorAll('noscript').forEach(e => e.remove()); \
             return '<!DOCTYPE html>' + c.outerHTML.slice(0, {}); }})()",
            cfg.max_html_bytes
        ))
        .await?;
    match html {
        Value::String(s) if !s.is_empty() => Ok(s),
        _ => Err("js_empty"),
    }
}

struct PageRun<'a> {
    cdp: &'a Cdp,
    cfg: &'a JsConfig,
    url: &'a Url,
    rules: Option<Arc<RobotsRules>>,
    session: String,
    main_frame: String,
    events: mpsc::Receiver<Value>,
    /// The page's own document was requested; the main frame gets no other.
    navigated: bool,
    /// The HTTP status of that document.
    status: Option<u64>,
    loaded: Option<Instant>,
    requests: HashSet<String>,
    /// When a request last started or ended.
    active: Instant,
    crashed: bool,
}

impl PageRun<'_> {
    /// Wait for `f` while answering the page's events: a paused request can
    /// hold up the very command we are waiting for.
    async fn pump<T>(&mut self, f: impl Future<Output = T>) -> Result<T, &'static str> {
        tokio::pin!(f);
        loop {
            tokio::select! {
                out = &mut f => return Ok(out),
                event = self.events.recv() => match event {
                    Some(e) => self.on_event(&e),
                    None => return Err("js_crash"),
                },
            }
            if self.crashed {
                return Err("js_crash");
            }
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, &'static str> {
        let (cdp, session) = (self.cdp, self.session.clone());
        let r = self.pump(cdp.call(Some(&session), method, params)).await?;
        r.map_err(|_| "js_protocol")
    }

    async fn evaluate(&mut self, js: &str) -> Result<Value, &'static str> {
        let params = json!({"expression": js, "returnByValue": true});
        let mut r = self.call("Runtime.evaluate", params).await?;
        Ok(r["result"]["value"].take())
    }

    /// Loaded, quiet, and showing text (or not going to).
    async fn settled(&mut self) -> Result<bool, &'static str> {
        let Some(loaded) = self.loaded else {
            return Ok(false);
        };
        let quiet = self.active.elapsed();
        if quiet < QUIET || (quiet < QUIET_BUSY && !self.requests.is_empty()) {
            return Ok(false);
        }
        if loaded.elapsed() >= TEXT_GRACE {
            return Ok(true);
        }
        let n = self
            .evaluate("document.body ? document.body.innerText.trim().length : 0")
            .await?;
        Ok(n.as_u64().unwrap_or(0) >= TINY_TEXT_CHARS as u64)
    }

    fn send(&self, method: &str, params: Value) {
        self.cdp.send(Some(&self.session), method, params);
    }

    fn on_event(&mut self, e: &Value) {
        let p = &e["params"];
        let id = || p["requestId"].as_str().unwrap_or("").to_owned();
        match e["method"].as_str().unwrap_or("") {
            "Fetch.requestPaused" => self.on_request(p),
            "Network.requestWillBeSent" => {
                self.requests.insert(id());
                self.active = Instant::now();
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                self.requests.remove(&id());
                self.active = Instant::now();
            }
            "Network.responseReceived" if self.is_main(p) => {
                self.status = p["response"]["status"].as_u64();
            }
            "Page.loadEventFired" => self.loaded = Some(Instant::now()),
            "Page.javascriptDialogOpening" => {
                self.send("Page.handleJavaScriptDialog", json!({"accept": false}));
            }
            "Inspector.targetCrashed" => self.crashed = true,
            _ => {}
        }
    }

    fn is_main(&self, p: &Value) -> bool {
        let kind = p["type"].as_str().or(p["resourceType"].as_str());
        kind == Some("Document") && p["frameId"].as_str() == Some(&self.main_frame)
    }

    /// Let a paused request go, or refuse it.
    fn on_request(&mut self, p: &Value) {
        let id = &p["requestId"];
        let kind = p["resourceType"].as_str().unwrap_or("");
        let main = self.is_main(p);
        let refuse = if main {
            // `Aborted` keeps the current page; other reasons would replace
            // it with an error page.
            std::mem::replace(&mut self.navigated, true).then_some("Aborted")
        } else {
            let url = p["request"]["url"].as_str().unwrap_or("");
            (!self.wanted(kind, url)).then_some("BlockedByClient")
        };
        if let Some(reason) = refuse {
            self.send(
                "Fetch.failRequest",
                json!({"requestId": id, "errorReason": reason}),
            );
            return;
        }
        let mut go = json!({"requestId": id});
        if let Some(signer) = self.cfg.signer.as_ref().filter(|_| main) {
            let now = crate::frontier::unix_ms() / 1_000;
            if let Ok(signature) = signer.sign("GET", self.url, &[], now) {
                let own = p["request"]["headers"].as_object().into_iter().flatten();
                let own = own.filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())));
                let all = own.chain(signature);
                go["headers"] = all.map(|(k, v)| json!({"name": k, "value": v})).collect();
            }
        }
        self.send("Fetch.continueRequest", go);
    }

    fn wanted(&self, kind: &str, url: &str) -> bool {
        if matches!(
            kind,
            "Image" | "Font" | "Stylesheet" | "Media" | "Ping" | "Prefetch"
        ) {
            return false;
        }
        let Ok(url) = Url::parse(url) else {
            return false;
        };
        // Full Chrome asks for the icon by itself; the headless shell does not.
        if is_tracker(&url) || url.path() == "/favicon.ico" {
            return false;
        }
        let own = url.origin() == self.url.origin();
        !own || self.rules.as_ref().is_none_or(|r| r.allowed(&url))
    }
}

fn is_tracker(url: &Url) -> bool {
    let host = url.host_str().unwrap_or("");
    TRACKERS.iter().any(|t| {
        host.strip_suffix(t)
            .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
    })
}

// ---- Proxy -----------------------------------------------------------------------

/// Longest request head accepted from the browser.
const MAX_HEAD: usize = 64 * 1024;

/// Chromium's only way out: `CONNECT` and plain `http://` requests, to
/// addresses the SSRF guard allows.
async fn run_proxy(listener: TcpListener, dns: Arc<DnsCache>, sockets: Sockets, dial: Dial) {
    loop {
        let Ok((conn, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (dns, sockets) = (Arc::clone(&dns), sockets.clone());
        tokio::spawn(async move {
            // Errors are the page's problem: Chromium sees a failed request.
            let _ = serve(conn, &dns, &sockets, dial).await;
        });
    }
}

async fn serve(
    mut conn: TcpStream,
    dns: &DnsCache,
    sockets: &Sockets,
    dial: Dial,
) -> io::Result<()> {
    let mut buf = Vec::new();
    let end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > MAX_HEAD || conn.read_buf(&mut buf).await? == 0 {
            return Ok(());
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let connect = method == "CONNECT";
    let url = if connect {
        Url::parse(&format!("https://{target}"))
    } else {
        Url::parse(target)
    };
    // To refuse is to hang up: an answer of our own would look to Chromium
    // like the site's page.
    let Ok(url) = url else {
        return Ok(());
    };
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    let port = url.port_or_known_default().unwrap_or(80);
    let Ok(ips) = dns.lookup(host).await else {
        return Ok(());
    };
    let Ok(mut server) = dial.connect(&ips, port, Duration::from_secs(5)).await else {
        return Ok(());
    };
    let _open = sockets.guard();
    if connect {
        conn.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
        server.write_all(&buf[end..]).await?;
        tokio::io::copy_bidirectional(&mut conn, &mut server).await?;
        return Ok(());
    }

    // Plain HTTP: one request per connection, so that the next one, maybe
    // for another host, passes the check above again.
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let mut out = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    let mut body = 0;
    for l in lines.filter(|l| !l.is_empty()) {
        let (name, value) = l.split_once(':').unwrap_or((l, ""));
        match name.to_ascii_lowercase().as_str() {
            "connection" | "proxy-connection" | "keep-alive" => continue,
            "content-length" => body = value.trim().parse().unwrap_or(0),
            _ => {}
        }
        out.push_str(l);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    server.write_all(out.as_bytes()).await?;
    let early = &buf[end..];
    let early = &early[..early.len().min(body)];
    server.write_all(early).await?;
    let (mut from, mut to) = conn.split();
    let mut rest = (&mut from).take((body - early.len()) as u64);
    tokio::io::copy(&mut rest, &mut server).await?;
    tokio::io::copy(&mut server, &mut to).await?;
    to.shutdown().await
}

#[cfg(test)]
pub(crate) mod tests;
