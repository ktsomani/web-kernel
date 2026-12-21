//! `drum-frontier census` and `drum-frontier census-report`.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use drum_frontier::census::{report, run, CensusConfig, RESULTS_FILE, TELEMETRY_FILE};
use drum_frontier::crawl::signing::HttpSigner;

use crate::sysmem::{current_rss_bytes, peak_rss_bytes};

const USAGE: &str = "\
usage: drum-frontier census --input tranco.csv [options]

One polite pass over a Tranco list (`rank,domain` per line): robots.txt
(AI-bot blocks, Content-Signal, RSL License, Cloudflare managed block),
optional llms.txt, then the homepage if robots.txt allows us. Writes
results.jsonl and telemetry.jsonl to --out; re-running resumes.

options:
  --input FILE             Tranco CSV (required)
  --out-format jsonl       the only format of the census   (default jsonl)
  --limit N                only the first N domains
  --out DIR                output directory                 (default census-out)
  --concurrency N          domains in flight at once        (default 200)
  --ip-max-inflight N      requests in flight per IP         (default 4)
  --ip-delay-ms MS         minimum gap per IP, ms            (default 75)
  --dns-mode MODE          doh | dot | udp | system          (default doh)
                           doh, dot: 1.1.1.1 and 9.9.9.9 over HTTPS or TLS;
                           udp: plain DNS to 1.1.1.1, 8.8.8.8 and 9.9.9.9;
                           system: the OS resolver, also used if the public
                           ones cannot be reached
  --probe-llms-txt BOOL    GET and validate /llms.txt too    (default false)
  --user-agent UA          (default web-kernel/<version> (+repo URL))
  --sign-key FILE.pem      Ed25519 key: sign requests (RFC 9421)
  --signature-agent URL    Web Bot Auth key directory (sets tag web-bot-auth)
  --quiet                  no live progress line
";

const REPORT_USAGE: &str = "\
usage: drum-frontier census-report --input OUT/results.jsonl [options]

Summarize a census: reachability, per-bot robots.txt blocks by rank tier,
AI-signal adoption, hard vs. soft blocks, MinHash/LSH near-duplicate
clusters, hidden prompt-injection hits and run telemetry. Writes report.md
and, next to it, summary.json.

options:
  --input FILE        results.jsonl (required)
  --telemetry FILE    telemetry.jsonl (default: next to --input)
  --out FILE          report path    (default: report.md next to --input)
";

fn finish(r: Result<(), String>, usage: &str) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e == usage => {
            print!("{usage}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}

pub fn main(args: &[String]) -> ExitCode {
    finish(run_census(args), USAGE)
}

pub fn report_main(args: &[String]) -> ExitCode {
    finish(run_report(args), REPORT_USAGE)
}

fn parse_bool(flag: &str, v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "true" | "yes" | "1" | "on" => Ok(true),
        "false" | "no" | "0" | "off" => Ok(false),
        _ => Err(format!("{flag} takes true or false, got {v:?}")),
    }
}

fn run_census(args: &[String]) -> Result<(), String> {
    let mut input: Option<PathBuf> = None;
    let mut cfg = CensusConfig::new("", "census-out");
    let mut sign_key: Option<PathBuf> = None;
    let mut agent: Option<String> = None;

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{arg} needs a value"));
        let num = |v: String| v.replace(['_', ','], "").parse::<u64>().map_err(|e| format!("{arg} {v}: {e}"));
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.into()),
            "--quiet" => cfg.progress = false,
            "--input" => input = Some(PathBuf::from(val()?)),
            "--limit" => cfg.limit = Some(num(val()?)?),
            "--out" => cfg.out_dir = PathBuf::from(val()?),
            "--concurrency" => cfg.concurrency = num(val()?)?.clamp(1, 2_000) as usize,
            "--ip-max-inflight" => cfg.ip.max_inflight = num(val()?)?.clamp(1, 64) as usize,
            "--ip-delay-ms" => cfg.ip.delay = Duration::from_millis(num(val()?)?),
            "--out-format" => match val()?.as_str() {
                "jsonl" => {}
                other => {
                    return Err(format!(
                        "--out-format {other}: the census writes jsonl only, which its resume and \
                         census-report read; parquet and warc are for crawl --state-dir"
                    ))
                }
            },
            "--dns-mode" => cfg.dns_mode = val()?.parse().map_err(|e| format!("{arg}: {e}"))?,
            "--probe-llms-txt" => cfg.probe_llms_txt = parse_bool(arg, &val()?)?,
            "--user-agent" => cfg.user_agent = val()?,
            "--sign-key" => sign_key = Some(PathBuf::from(val()?)),
            "--signature-agent" => agent = Some(val()?),
            other => return Err(format!("unknown option `{other}`\n\n{USAGE}")),
        }
    }
    cfg.input = input.ok_or_else(|| format!("--input is required\n\n{USAGE}"))?;
    if let Some(path) = &sign_key {
        let pem = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut signer = HttpSigner::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(a) = agent {
            signer = signer.with_signature_agent(&a).map_err(|e| e.to_string())?;
        }
        cfg.signer = Some(signer);
    } else if agent.is_some() {
        return Err("--signature-agent needs --sign-key".into());
    }
    cfg.rss_now = current_rss_bytes;
    cfg.rss_peak = peak_rss_bytes;

    eprintln!(
        "census: {} -> {} | {} domains in flight, <= {} per IP, {} ms apart | dns {} | UA {:?}{}{}",
        cfg.input.display(),
        cfg.out_dir.display(),
        cfg.concurrency,
        cfg.ip.max_inflight,
        cfg.ip.delay.as_millis(),
        cfg.dns_mode.as_str(),
        cfg.user_agent,
        if cfg.signer.is_some() { " | signed" } else { " | unsigned (no --sign-key)" },
        if cfg.probe_llms_txt { " | llms.txt" } else { "" },
    );
    let out = cfg.out_dir.clone();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let s = runtime.block_on(run(cfg)).map_err(|e| e.to_string())?;

    println!(
        "census: {} domains in {:.1} s ({:.1}/s), {} skipped as already done",
        s.surveyed,
        s.elapsed.as_secs_f64(),
        s.surveyed as f64 / s.elapsed.as_secs_f64().max(1e-3),
        s.skipped_done
    );
    println!(
        "  unique IPs {}, IP backoff events {}, peak RSS {}",
        s.unique_ips,
        s.ip_backoff_events,
        s.peak_rss_bytes
            .map_or("unavailable".into(), |b| format!("{} MB", b / (1024 * 1024)))
    );
    println!("  {}", out.join(RESULTS_FILE).display());
    println!("  {}", out.join(TELEMETRY_FILE).display());
    println!(
        "next: drum-frontier census-report --input {}",
        out.join(RESULTS_FILE).display()
    );
    Ok(())
}

fn run_report(args: &[String]) -> Result<(), String> {
    let mut input: Option<PathBuf> = None;
    let mut telemetry: Option<PathBuf> = None;
    let mut out: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "-h" | "--help" => return Err(REPORT_USAGE.into()),
            "--input" => input = Some(PathBuf::from(val()?)),
            "--telemetry" => telemetry = Some(PathBuf::from(val()?)),
            "--out" => out = Some(PathBuf::from(val()?)),
            other => return Err(format!("unknown option `{other}`\n\n{REPORT_USAGE}")),
        }
    }
    let input = input.ok_or_else(|| format!("--input is required\n\n{REPORT_USAGE}"))?;
    let dir = input.parent().map(PathBuf::from).unwrap_or_default();
    let telemetry = telemetry.unwrap_or_else(|| dir.join(TELEMETRY_FILE));
    let out = out.unwrap_or_else(|| dir.join("report.md"));
    let summary_path = out
        .parent()
        .map(PathBuf::from)
        .unwrap_or_default()
        .join("summary.json");

    let (summary, md) =
        report::build(&input, Some(&telemetry)).map_err(|e| format!("{}: {e}", input.display()))?;
    let pretty = serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
    std::fs::write(&summary_path, pretty + "\n").map_err(|e| format!("{}: {e}", summary_path.display()))?;
    std::fs::write(&out, md).map_err(|e| format!("{}: {e}", out.display()))?;
    println!("wrote {}\nwrote {}", out.display(), summary_path.display());
    Ok(())
}
