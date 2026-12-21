//! `drum-frontier crawl`: run the async crawl pipeline from the command line.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use drum_frontier::crawl::scheduler::BudgetConfig;
use drum_frontier::crawl::signing::HttpSigner;
use drum_frontier::crawl::{crawl, CrawlConfig, Follow};

const USAGE: &str = "\
usage: drum-frontier crawl [URL ...] [options]

Crawl politely from seed URLs: robots.txt, one request in flight per host,
per-domain page budgets, conditional re-fetching, optional signed requests.
Writes pages.jsonl and escalate.jsonl to --out.

options:
  --seeds FILE                 more seed URLs, one per line
  --out DIR                    output directory            (default crawl-out)
  --user-agent UA              please include a contact URL or email
                               (default drum-frontier/<version>)
  --concurrency N              requests in flight overall  (default 32)
  --max-pages N                stop after N page requests
  --max-depth N                link hops from a seed        (default 10)
  --all-domains                follow links off the seed domains
  --max-pages-per-domain N     hard cap per registrable domain (default 500)
  --budget-base N              pages a domain starts with   (default 50)
  --budget-per-referrer N      extra pages per linking domain (default 25)
  --politeness-secs S          minimum gap per host, seconds (default 1.0)
  --max-crawl-delay-secs S     skip hosts asking for more   (default 60)
  --timeout-secs S             per request                  (default 20)
  --ram-mb M                   DRUM frontier RAM ceiling    (default 64)
  --sign-key FILE.pem          Ed25519 key: sign requests (RFC 9421)
                               (make one: openssl genpkey -algorithm ed25519 -out bot.pem)
  --signature-agent URL        Web Bot Auth: send Signature-Agent: sig1=\"URL\"
                               (https key directory), cover it, tag web-bot-auth
  --sign-tag TAG               add tag=\"TAG\" (only web-bot-auth with an agent)
  --sign-validity-secs S       signature lifetime, 1..86400 (default 300)
  --print-jwk                  print the key's public JWK and exit
  --fifo                       fetch in arrival order (no URL scoring or
                               coverage bonus); for A/B comparisons
  --no-revisit                 only follow links; do not re-queue URLs
                               fetched by earlier runs in --out

With --state-dir DIR, `crawl` is the resumable deep crawler instead, with
other options: drum-frontier crawl --state-dir DIR --help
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

fn secs(flag: &str, v: &str) -> Result<Duration, String> {
    let s: f64 = v.parse().map_err(|e| format!("{flag} {v}: {e}"))?;
    if !s.is_finite() || s < 0.0 {
        return Err(format!("{flag} must be a non-negative number of seconds"));
    }
    Ok(Duration::from_secs_f64(s))
}

fn run(args: &[String]) -> Result<(), String> {
    let mut cfg = CrawlConfig::new("crawl-out");
    let mut seeds: Vec<String> = Vec::new();
    let mut sign_key: Option<PathBuf> = None;
    let mut agent: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut validity: Option<u64> = None;
    let mut print_jwk = false;
    let mut budget = BudgetConfig::default();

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
            "--all-domains" => cfg.follow = Follow::All,
            "--print-jwk" => print_jwk = true,
            "--no-revisit" => cfg.revisit_known = false,
            "--fifo" => cfg.priority = drum_frontier::crawl::scheduler::Priority::Fifo,
            "--seeds" => {
                let path = val()?;
                let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
                seeds.extend(
                    text.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .map(str::to_owned),
                );
            }
            "--out" => cfg.out_dir = PathBuf::from(val()?),
            "--user-agent" => cfg.user_agent = val()?,
            "--concurrency" => cfg.concurrency = num(val()?)?.max(1) as usize,
            "--max-pages" => cfg.max_pages = Some(num(val()?)?),
            "--max-depth" => cfg.max_depth = num(val()?)? as u32,
            "--max-pages-per-domain" => budget.max_pages = num(val()?)? as u32,
            "--budget-base" => budget.base = num(val()?)? as u32,
            "--budget-per-referrer" => budget.per_referrer = num(val()?)? as u32,
            "--politeness-secs" => cfg.politeness_floor = secs(arg, &val()?)?,
            "--max-crawl-delay-secs" => cfg.max_crawl_delay = secs(arg, &val()?)?,
            "--timeout-secs" => cfg.timeout = secs(arg, &val()?)?,
            "--ram-mb" => cfg.ram_mb = num(val()?)? as usize,
            "--sign-key" => sign_key = Some(PathBuf::from(val()?)),
            "--signature-agent" => agent = Some(val()?),
            "--sign-tag" => tag = Some(val()?),
            "--sign-validity-secs" => validity = Some(num(val()?)?),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown option `{flag}`\n\n{USAGE}"))
            }
            url => seeds.push(url.to_owned()),
        }
    }
    budget.base = budget.base.min(budget.max_pages);
    cfg.budget = budget;

    if let Some(path) = &sign_key {
        let pem = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut signer =
            HttpSigner::from_pem(&pem).map_err(|e| format!("{}: {e}", path.display()))?;
        if let Some(a) = agent {
            signer = signer.with_signature_agent(&a).map_err(|e| e.to_string())?;
        }
        if let Some(t) = tag {
            signer = signer.with_tag(&t).map_err(|e| e.to_string())?;
        }
        if let Some(v) = validity {
            signer = signer.with_validity(v).map_err(|e| e.to_string())?;
        }
        if print_jwk {
            println!("keyid: {}\n{}", signer.keyid(), signer.public_jwk());
            return Ok(());
        }
        cfg.signer = Some(signer);
    } else if print_jwk || agent.is_some() || tag.is_some() || validity.is_some() {
        return Err(
            "--print-jwk, --signature-agent, --sign-tag and --sign-validity-secs need --sign-key"
                .into(),
        );
    }
    if seeds.is_empty() {
        return Err(format!("no seed URLs\n\n{USAGE}"));
    }
    if cfg.politeness_floor < Duration::from_secs(1) {
        eprintln!("note: politeness below 1 s per host; only do this against servers you run");
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    eprintln!(
        "crawl: {} seed(s), UA {:?}, out {}{}",
        seeds.len(),
        cfg.user_agent,
        cfg.out_dir.display(),
        if cfg.signer.is_some() { ", signed" } else { "" }
    );
    let started = Instant::now();
    let out = cfg.out_dir.clone();
    let s = runtime
        .block_on(crawl(cfg, &seeds))
        .map_err(|e| e.to_string())?;
    let secs = started.elapsed().as_secs_f64();

    println!("crawled in {secs:.1} s");
    println!(
        "  page requests      {} (+{} robots.txt)",
        s.page_requests, s.robots_fetches
    );
    println!(
        "  OK_HTML            {}  ({} with unchanged text)",
        s.ok_html, s.same_content
    );
    println!("  UNCHANGED_304      {}", s.unchanged_304);
    println!("  NEEDS_JS           {}", s.needs_js);
    println!(
        "  SOFT_BLOCKED       {}  ({} domain(s) dropped)",
        s.soft_blocked, s.domains_blocked
    );
    println!("  redirects          {}", s.redirects);
    println!("  not HTML           {}", s.not_html);
    println!("  HTTP errors        {}", s.http_errors);
    println!("  fetch errors       {}", s.fetch_errors);
    println!("  robots disallowed  {}", s.robots_disallowed);
    println!("  noindex            {}", s.noindex);
    println!("  crawl-delay skips  {}", s.skipped_crawl_delay);
    println!(
        "  links              {} seen, {} new URLs, {} deferred, {} over budget",
        s.links_seen, s.urls_discovered, s.deferred, s.dropped_by_budget
    );
    println!(
        "  displaced          {} (queued URLs replaced by better ones on capped domains)",
        s.displaced_by_priority
    );
    println!("  outputs            {}", out.join("pages.jsonl").display());
    println!(
        "                     {}",
        out.join("escalate.jsonl").display()
    );
    Ok(())
}
