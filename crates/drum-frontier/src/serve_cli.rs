//! `drum-frontier serve`: run the Live Inspector API.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use drum_frontier::crawl::signing::HttpSigner;
use drum_frontier::inspect::{serve, CdpConfig, InspectConfig};

const USAGE: &str = "\
usage: drum-frontier serve [options]

Serve the Live Inspector API. GET /api/inspect?url=... streams each crawl
stage (validation, robots, signature, fetch, frontier, extract) as
Server-Sent Events; GET /api/health reports status. Private and loopback
targets are refused on every redirect hop, only ports 80/443 are fetched,
and uncached inspections are rate-limited per client.

environment (flags below override):
  PORT                   port to listen on                  (default 8080)
  ALLOWED_ORIGINS        comma-separated CORS origins
                         (default https://ktsomani.github.io,
                          http://localhost:3100,http://localhost:3000)
  ENABLE_CDP             true: render NEEDS_JS pages with cdp-escalator,
                         one at a time                      (default false)
  CDP_ESCALATOR          cdp-escalator/dist/src/cli.js      (needed with ENABLE_CDP)
  CDP_NODE               Node.js executable                 (default node)
  INSPECT_SIGN_KEY_PEM   Ed25519 PEM text for RFC 9421 signatures
  FLY_APP_NAME           set by Fly.io; then Fly-Client-IP is trusted

options:
  --bind ADDR                address to listen on          (default 127.0.0.1)
  --port N
  --allow-origin URL         CORS origin; repeatable, replaces ALLOWED_ORIGINS
  --rate-limit N             uncached inspections per client per 10 min (default 5)
  --host-cooldown-secs S     gap between inspections of one host (default 10)
  --sign-key FILE.pem        signing key file (instead of INSPECT_SIGN_KEY_PEM)
  --signature-agent URL      Web Bot Auth key directory (https)
  --trust-fly-client-ip      trust Fly-Client-IP even without FLY_APP_NAME
  --dev-allow IP:PORT        LOCAL FIXTURES ONLY: exempt this exact address
                             from the SSRF and port rules; repeatable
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

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn run(args: &[String]) -> Result<(), String> {
    let mut cfg = InspectConfig::default();
    let mut bind = "127.0.0.1".to_owned();
    let mut port: u16 = match env("PORT") {
        Some(p) => p.trim().parse().map_err(|e| format!("PORT={p}: {e}"))?,
        None => 8080,
    };
    let mut origins: Vec<String> = Vec::new();
    let mut key_path: Option<String> = None;
    let mut agent: Option<String> = None;
    cfg.trust_fly_client_ip = env("FLY_APP_NAME").is_some();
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
            "--rate-limit" => cfg.rate_limit = num(val()?)?.max(1) as usize,
            "--host-cooldown-secs" => cfg.host_cooldown = Duration::from_secs(num(val()?)?),
            "--sign-key" => key_path = Some(val()?),
            "--signature-agent" => agent = Some(val()?),
            "--trust-fly-client-ip" => cfg.trust_fly_client_ip = true,
            "--dev-allow" => {
                let v = val()?;
                cfg.allow_exact
                    .push(v.parse().map_err(|e| format!("--dev-allow {v}: {e}"))?);
            }
            other => return Err(format!("unknown option `{other}`\n\n{USAGE}")),
        }
    }
    if !origins.is_empty() {
        cfg.allowed_origins = origins;
    } else if let Some(list) = env("ALLOWED_ORIGINS") {
        cfg.allowed_origins = list
            .split(',')
            .map(|o| o.trim().trim_end_matches('/').to_owned())
            .filter(|o| !o.is_empty())
            .collect();
    }

    let pem = match key_path {
        Some(p) => Some(std::fs::read_to_string(&p).map_err(|e| format!("{p}: {e}"))?),
        None => env("INSPECT_SIGN_KEY_PEM"),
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
        eprintln!("note: no signing key; page requests will be unsigned");
    }

    let cdp_on = env("ENABLE_CDP")
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if cdp_on {
        let script = env("CDP_ESCALATOR")
            .ok_or("ENABLE_CDP=true needs CDP_ESCALATOR=<path to cdp-escalator/dist/src/cli.js>")?;
        let script = PathBuf::from(script);
        if !script.is_file() {
            return Err(format!("CDP_ESCALATOR: {} is not a file", script.display()));
        }
        let node = env("CDP_NODE").unwrap_or_else(|| "node".into());
        eprintln!("CDP escalation on: {node} {}", script.display());
        cfg.cdp = Some(CdpConfig { node, script });
    }
    if !cfg.allow_exact.is_empty() {
        eprintln!(
            "WARNING: --dev-allow exempts {:?} from the SSRF guard. Never expose this server.",
            cfg.allow_exact
        );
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
