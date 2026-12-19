//! `drum-frontier serve`: run the Live Inspector API.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use drum_frontier::crawl::signing::HttpSigner;
use drum_frontier::inspect::{serve, InspectConfig};

const USAGE: &str = "\
usage: drum-frontier serve [options]

Serve the Live Inspector API: GET /api/inspect?url=... streams each crawl
stage (validation, robots, signature, fetch, frontier, extract) as
Server-Sent Events. Private and loopback targets are refused, only ports
80/443 are fetched, redirects are not followed, and clients are rate-limited.

options:
  --bind ADDR                address to listen on      (default 127.0.0.1)
  --port N                   port                      (default 8080)
  --allow-origin URL         browser origin allowed by CORS; repeatable
                             (default http://localhost:3000 and
                             https://ktsomani.github.io)
  --per-ip-per-minute N      inspections per client IP (default 6)
  --host-cooldown-secs S     gap between inspections of one host (default 10)
  --max-concurrent N         inspections at once       (default 4)
  --sign-key FILE.pem        Ed25519 key for RFC 9421 signatures
                             (or set INSPECT_SIGN_KEY_PEM to the PEM text)
  --signature-agent URL      Web Bot Auth key directory (https)
  --trust-fly-client-ip      take the client IP from Fly-Client-IP
                             (only when running behind Fly.io's proxy)
  --dev-allow-private        LOCAL TESTING ONLY: allow private addresses
                             and any port
";

pub fn main(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == USAGE => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut cfg = InspectConfig::default();
    let mut bind = "127.0.0.1".to_owned();
    let mut port: u16 = 8080;
    let mut origins: Vec<String> = Vec::new();
    let mut key_path: Option<String> = None;
    let mut agent: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let num = |v: String| v.parse::<u64>().map_err(|e| format!("{arg} {v}: {e}"));
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.into()),
            "--bind" => bind = val()?,
            "--port" => {
                port = num(val()?)?
                    .try_into()
                    .map_err(|_| "--port out of range".to_string())?
            }
            "--allow-origin" => origins.push(val()?),
            "--per-ip-per-minute" => cfg.per_ip_per_minute = num(val()?)?.max(1) as usize,
            "--host-cooldown-secs" => cfg.host_cooldown = Duration::from_secs(num(val()?)?),
            "--max-concurrent" => cfg.max_concurrent = num(val()?)?.max(1) as usize,
            "--sign-key" => key_path = Some(val()?),
            "--signature-agent" => agent = Some(val()?),
            "--trust-fly-client-ip" => cfg.trust_fly_client_ip = true,
            "--dev-allow-private" => cfg.dev_allow_private = true,
            other => return Err(format!("unknown option `{other}`\n\n{USAGE}")),
        }
    }
    if !origins.is_empty() {
        cfg.allowed_origins = origins;
    }
    let pem = match key_path {
        Some(p) => Some(std::fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?),
        None => std::env::var("INSPECT_SIGN_KEY_PEM")
            .ok()
            .filter(|s| !s.trim().is_empty()),
    };
    if let Some(pem) = pem {
        let mut signer = HttpSigner::from_pem(&pem).map_err(|e| format!("signing key: {e}"))?;
        if let Some(a) = agent {
            signer = signer.with_signature_agent(&a).map_err(|e| e.to_string())?;
        }
        eprintln!("signing requests as keyid {}", signer.keyid());
        cfg.signer = Some(signer);
    } else if agent.is_some() {
        return Err("--signature-agent needs a signing key".into());
    } else {
        eprintln!("note: no signing key; requests will be unsigned");
    }
    if cfg.dev_allow_private {
        eprintln!("WARNING: --dev-allow-private: private addresses and any port allowed. Never expose this server.");
    }
    let addr: SocketAddr = format!("{bind}:{port}")
        .parse()
        .map_err(|e| format!("--bind {bind}: {e}"))?;
    eprintln!("allowed origins: {}", cfg.allowed_origins.join(", "));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    runtime
        .block_on(serve(addr, cfg))
        .map_err(|e| e.to_string())
}
