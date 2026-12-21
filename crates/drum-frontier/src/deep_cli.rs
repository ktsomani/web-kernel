//! `drum-frontier crawl --state-dir`: the deep crawl from the command line.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use drum_frontier::crawl::signing::HttpSigner;
use drum_frontier::deep::{crawl, DeepConfig};

const USAGE: &str = "\
usage: drum-frontier crawl --state-dir DIR [--seeds FILE] [URL ...] [options]

Follow links from the seeds over a frontier kept on disk. Ctrl+C stops
cleanly; run the same command again to continue, also after a crash.
Writes Parquet, WARC or JSON lines to DIR.

options:
  --state-dir DIR             frontier, crawl metadata and output (required)
  --seeds FILE                seed URLs or domains, one per line
  --max-pages N               stop after N page requests in this run
  --max-depth N               link hops from a seed          (default 10)
  --concurrency N             requests in flight             (default 128)
  --default-domain-budget N   pages per registrable domain   (default 100);
                              grows only with links from other domains
  --recrawl                   fetch known pages again, with If-None-Match
                              and If-Modified-Since
  --seed-domains-only         do not follow links to other domains
  --out-format FORMAT         parquet | warc | both | jsonl  (default parquet)
                              parquet: DIR/pages-*.parquet
                              warc:    DIR/crawl-*.warc.gz, bodies to 512 KiB
                              jsonl:   DIR/pages.jsonl
  --enable-js-fallback        render pages that are empty without JavaScript
                              in headless Chrome/Chromium, if there is one
  --max-js-per-domain N       renderings per domain and crawl (default 10)
  --js-workers N              browser processes, 1 to 4      (default 2);
                              four tabs in all
  --chrome PATH               browser to use (default: CHROME_PATH, then
                              Playwright's Chromium, Chrome, Chromium, Edge)
  --dns-mode MODE             doh | dot | udp | system       (default doh)
  --user-agent UA             (default web-kernel/<version> (+repo URL))
  --sign-key FILE.pem         Ed25519 key: sign requests (RFC 9421)
  --signature-agent URL       Web Bot Auth key directory
  --quiet                     no telemetry every five seconds

Ctrl+C (or Ctrl+Break, or SIGTERM) waits up to 10 s for running requests,
then saves everything. If the network goes down, the crawl pauses instead
of counting failures against the sites.

Without --state-dir, `crawl` is the single-run crawler; see
`drum-frontier crawl --help`.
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

/// A seed line: a URL, or a bare domain.
fn seed(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        None
    } else if line.contains("://") {
        Some(line.to_owned())
    } else {
        Some(format!("https://{line}/"))
    }
}

fn parse(args: &[String]) -> Result<DeepConfig, String> {
    let mut cfg = DeepConfig::new("");
    let mut state_dir = None;
    let mut sign_key: Option<PathBuf> = None;
    let mut agent: Option<String> = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs a value"))
        };
        let num = |v: String| {
            v.replace(['_', ','], "")
                .parse::<u32>()
                .map_err(|e| format!("{arg} {v}: {e}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.into()),
            "--state-dir" => state_dir = Some(PathBuf::from(val()?)),
            "--seeds" => {
                let path = val()?;
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
                cfg.seeds.extend(text.lines().filter_map(seed));
            }
            "--max-pages" => cfg.max_pages = Some(num(val()?)?.into()),
            "--max-depth" => cfg.max_depth = num(val()?)?,
            "--concurrency" => cfg.concurrency = num(val()?)?.clamp(1, 2_000) as usize,
            "--default-domain-budget" => cfg.frontier.domain_budget = num(val()?)?.max(1),
            "--recrawl" => cfg.recrawl = true,
            "--seed-domains-only" => cfg.seed_domains_only = true,
            "--dns-mode" => cfg.dns_mode = val()?.parse().map_err(|e| format!("{arg}: {e}"))?,
            "--user-agent" => cfg.user_agent = val()?,
            "--sign-key" => sign_key = Some(PathBuf::from(val()?)),
            "--signature-agent" => agent = Some(val()?),
            "--out-format" => {
                cfg.out_format = val()?.parse().map_err(|e| format!("{arg}: {e}"))?;
            }
            "--enable-js-fallback" => cfg.js_fallback = true,
            "--max-js-per-domain" => cfg.max_js_per_domain = num(val()?)?,
            "--js-workers" => cfg.js_workers = num(val()?)?.clamp(1, 4) as usize,
            "--chrome" => cfg.chrome = Some(PathBuf::from(val()?)),
            "--quiet" => cfg.progress = false,
            flag if flag.starts_with('-') => {
                return Err(format!(
                    "unknown option `{flag}` with --state-dir\n\n{USAGE}"
                ))
            }
            url => cfg.seeds.extend(seed(url)),
        }
    }
    cfg.rss_now = crate::sysmem::current_rss_bytes;
    cfg.state_dir = state_dir.ok_or("--state-dir is required")?;
    if let Some(path) = &sign_key {
        let pem = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut signer =
            HttpSigner::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(a) = agent {
            signer = signer.with_signature_agent(&a).map_err(|e| e.to_string())?;
        }
        cfg.signer = Some(signer);
    } else if agent.is_some() {
        return Err("--signature-agent needs --sign-key".into());
    }
    if cfg.seeds.is_empty() && !cfg.state_dir.join("frontier").is_dir() {
        return Err(format!(
            "no seeds, and no crawl to continue in {}",
            cfg.state_dir.display()
        ));
    }
    Ok(cfg)
}

fn run(args: &[String]) -> Result<(), String> {
    let cfg = parse(args)?;
    let files = match cfg.out_format.as_str() {
        "jsonl" => "pages.jsonl",
        "parquet" => "pages-*.parquet",
        "warc" => "crawl-*.warc.gz",
        _ => "pages-*.parquet, crawl-*.warc.gz",
    };
    let out = format!("{} ({files})", cfg.state_dir.display());
    eprintln!(
        "crawl: {} seed(s) -> {} | {} in flight, {} pages per domain | dns {} | UA {:?}{}",
        cfg.seeds.len(),
        cfg.state_dir.display(),
        cfg.concurrency,
        cfg.frontier.domain_budget,
        cfg.dns_mode.as_str(),
        cfg.user_agent,
        if cfg.signer.is_some() {
            " | signed"
        } else {
            ""
        },
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let stop = stop_signal();
    let s = runtime
        .block_on(crawl(cfg, stop))
        .map_err(|e| e.to_string())?;

    let f = s.frontier;
    println!(
        "crawl {}: {} page requests in {:.1} s (+{} robots.txt, {} reused, {} sitemaps)",
        s.generation,
        s.page_requests,
        started.elapsed().as_secs_f64(),
        s.robots_requests,
        s.robots_reused,
        s.sitemap_requests
    );
    println!(
        "  pages              {} read, {} unchanged (304), {} need JavaScript, {} bot walls",
        s.ok_html, s.unchanged_304, s.needs_js, s.soft_blocked
    );
    println!(
        "  duplicates         {} by canonical URL, {} near-duplicates",
        s.canonical_duplicates, s.near_duplicates
    );
    println!(
        "  redirects          {}; HTTP errors {}, fetch errors {}, retries {}, hosts given up {}",
        s.redirects, s.http_errors, s.fetch_errors, s.retries, s.hosts_dropped
    );
    println!(
        "  frontier           {} queued, {} over budget, {} rejected, {} disallowed, {} promoted",
        f.queued, f.over_budget, f.rejected, f.robots_disallowed, f.promoted
    );
    println!(
        "  leases             {} taken back (expired, or left by a stopped run); {} requests cut short now",
        f.leases_recovered, s.interrupted
    );
    if s.network_pauses > 0 {
        println!(
            "  network            paused {} times: no server was reachable",
            s.network_pauses
        );
    }
    if s.js_rendered + s.js_failed + s.js_over_budget > 0 {
        println!(
            "  JavaScript         {} rendered, {} gave text ({:.0}%), {} failed, {} over budget",
            s.js_rendered,
            s.js_rescued,
            s.last.js_rescue_rate(),
            s.js_failed,
            s.js_over_budget
        );
    }
    println!("  output             {out}");
    println!("{}", s.last);
    Ok(())
}

/// Ctrl+C; also Ctrl+Break on Windows and SIGTERM elsewhere.
async fn stop_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(windows)]
    let other = async {
        match tokio::signal::windows::ctrl_break() {
            Ok(mut s) => drop(s.recv().await),
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(unix)]
    let other = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut s) => drop(s.recv().await),
            Err(_) => std::future::pending().await,
        }
    };
    #[cfg(not(any(windows, unix)))]
    let other = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = other => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drum_frontier::sink::OutFormat;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn parses_options_and_seeds() {
        let c = parse(&args(
            "--state-dir d example.com https://a.test/x --max-pages 5,000 --max-depth 3 --concurrency 16 \
             --default-domain-budget 7 --recrawl --dns-mode system",
        ))
        .unwrap();
        assert_eq!(c.seeds, ["https://example.com/", "https://a.test/x"]);
        assert_eq!(
            (c.max_pages, c.max_depth, c.concurrency),
            (Some(5_000), 3, 16)
        );
        assert_eq!((c.frontier.domain_budget, c.recrawl), (7, true));
        assert_eq!((c.out_format, c.js_fallback), (OutFormat::Parquet, false));
        let c = parse(&args(
            "--state-dir d a.test --out-format both --enable-js-fallback --max-js-per-domain 3 --js-workers 9",
        ))
        .unwrap();
        assert_eq!((c.out_format, c.js_fallback), (OutFormat::Both, true));
        assert_eq!((c.max_js_per_domain, c.js_workers), (3, 4));
        assert!(parse(&args("--state-dir d a.test --out-format csv")).is_err());
        for bad in [
            "a.test",
            "--state-dir",
            "--state-dir d a.test --out x",
            "--state-dir no-such-dir-here",
            "--state-dir d a.test --signature-agent https://x/",
        ] {
            assert!(parse(&args(bad)).is_err(), "{bad}");
        }
        assert_eq!(seed(" # note"), None);
    }
}
