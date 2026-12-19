//! Escalate one NEEDS_JS page to `cdp-escalator` (headless Chromium, raw-CDP
//! resource blocking), as the crawl pipeline does, but for a single URL.
//!
//! Chromium does its own DNS and would load whatever the page asks for, so
//! the escalator is started with `--pin-host host=ip`: the target host
//! resolves only to the address the SSRF guard checked, and every other
//! request (other hosts, IP literals, loopback) goes to an unreachable
//! proxy and fails.

use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;
use url::Url;

#[derive(Debug, Clone)]
pub struct CdpConfig {
    /// Node.js executable.
    pub node: String,
    /// `cdp-escalator/dist/src/cli.js`.
    pub script: PathBuf,
}

/// One render's result, as cdp-escalator wrote it.
#[derive(Debug, Clone)]
pub struct Rendered {
    pub status: String,
    pub title: Option<String>,
    pub text: String,
    pub render_ms: u64,
    pub bytes_downloaded: u64,
    pub blocked_by_url: u64,
    pub blocked_by_resource_type: u64,
    pub cdp_pauses: u64,
    pub reason: Option<String>,
}

/// Deletes the temporary directory when dropped (also on timeout).
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub async fn render(
    cfg: &CdpConfig,
    url: &Url,
    ip: IpAddr,
    user_agent: &str,
    budget: Duration,
) -> Result<Rendered, String> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "inspect-cdp-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dir = TempDir(dir);
    let input = dir.0.join("escalate.jsonl");
    let output = dir.0.join("escalated.jsonl");
    let row = serde_json::json!({ "url": url.as_str(), "class": "NEEDS_JS" });
    std::fs::write(&input, format!("{row}\n")).map_err(|e| e.to_string())?;

    let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
    // Leave Chromium about a second to start and shut down.
    let nav_ms = budget.as_millis().saturating_sub(1_000).clamp(500, 15_000) as u64;
    let child = Command::new(&cfg.node)
        .arg(&cfg.script)
        .args(["--input".as_ref(), input.as_os_str()])
        .args(["--output".as_ref(), output.as_os_str()])
        .args(["--concurrency", "1", "--include-text"])
        .args(["--nav-timeout-ms", &nav_ms.to_string()])
        .args(["--hydrate-timeout-ms", &(nav_ms / 2).max(300).to_string()])
        .args(["--user-agent", user_agent])
        .args(["--pin-host", &format!("{host}={ip}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("could not start cdp-escalator: {e}"))?;
    let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "cdp-escalator failed: {}",
            err.trim().lines().last().unwrap_or("")
        ));
    }
    let text = std::fs::read_to_string(&output).map_err(|e| e.to_string())?;
    let v: Value = serde_json::from_str(text.lines().next().unwrap_or(""))
        .map_err(|e| format!("cdp-escalator output: {e}"))?;
    let n = |k: &str| v[k].as_u64().unwrap_or(0);
    let s = |k: &str| v[k].as_str().map(str::to_owned);
    Ok(Rendered {
        status: s("status").unwrap_or_default(),
        title: s("title"),
        text: s("text").unwrap_or_default(),
        render_ms: n("render_ms"),
        bytes_downloaded: n("bytes_downloaded"),
        blocked_by_url: n("blocked_by_url"),
        blocked_by_resource_type: n("blocked_by_resource_type"),
        cdp_pauses: n("cdp_pauses"),
        reason: s("reason"),
    })
}
