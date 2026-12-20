//! `census-report`: stream `results.jsonl` (and `telemetry.jsonl`) into
//! `summary.json` and a Markdown `report.md`.
//!
//! Memory: counters per field, plus one 64-byte sketch, a domain name and a
//! 100-character preview per `2xx` page for the near-duplicate pass (about
//! 25 MB for 100,000 pages). Raw records are never held.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

use serde_json::{json, Value};

use super::signals::{BOTS, BOTS_SINCE_V2, SHELL_MAX_TEXT_BYTES};
use super::TRANSPORT_ERRORS;
use crate::shingle::{lsh_clusters, sketch_from_hex, Sketch};

/// Rank tiers: Top 1K, Top 10K, Top 100K, and everything.
pub const TIERS: &[(&str, u64)] = &[
    ("Top 1K", 1_000),
    ("Top 10K", 10_000),
    ("Top 100K", 100_000),
    ("All", u64::MAX),
];

/// Jaccard (on the 16-hash sketch) a candidate pair must reach.
pub const DUP_JACCARD: f64 = 0.75;
/// Clusters this size or larger count as "inside a duplicate cluster".
pub const DUP_MIN_CLUSTER: usize = 3;

#[derive(Default, Clone)]
struct Tier {
    domains: u64,
    /// Domains serving a robots.txt that is not a soft 404.
    with_robots: u64,
    /// Of those, the ones whose record checked the newer bots too.
    with_robots_v2: u64,
    blocked: Vec<u64>,
    named: Vec<u64>,
}

impl Tier {
    /// Robots files in which bot `i` was looked for.
    fn checked(&self, i: usize) -> u64 {
        if BOTS_SINCE_V2.contains(&BOTS[i]) {
            self.with_robots_v2
        } else {
            self.with_robots
        }
    }
}

/// What a `2xx` answer for robots.txt was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Robots {
    /// A robots file (checked by body, or it holds a directive).
    File,
    /// A web page, seen in the response.
    Soft404,
    /// An older record whose robots.txt and homepage have the same size and
    /// no directive: the site answers every URL with one page.
    Soft404Inferred,
    /// An older record with no directive: a plain file, or an HTML page
    /// that nothing in the record gives away. Counted as a file.
    Unverified,
}

fn robots_kind(v: &Value) -> Option<Robots> {
    let n = |k: &str| v.get(k).and_then(Value::as_u64);
    if !n("robots_status").is_some_and(|s| (200..300).contains(&s)) {
        return None;
    }
    if let Some(soft) = v.get("robots_soft_404").and_then(Value::as_bool) {
        return Some(if soft { Robots::Soft404 } else { Robots::File });
    }
    let filled = |k: &str| v.get(k).and_then(Value::as_array).is_some_and(|a| !a.is_empty());
    let directive = filled("bots_named")
        || filled("bots_blocked")
        || ["cf_managed", "content_signal", "rsl_license"].iter().any(|k| v.get(k).is_some());
    Some(if directive {
        Robots::File
    } else if n("robots_bytes").is_some_and(|b| b > 0 && n("raw_bytes") == Some(b)) {
        Robots::Soft404Inferred
    } else {
        Robots::Unverified
    })
}

#[derive(Default)]
struct Acc {
    records: u64,
    bad_lines: u64,
    outcomes: BTreeMap<String, u64>,
    home_status: BTreeMap<String, u64>,
    robots_status: BTreeMap<String, u64>,
    tiers: Vec<Tier>,
    content_signal: u64,
    content_signal_pairs: BTreeMap<String, u64>,
    content_signal_use: u64,
    cf_managed: u64,
    robots_soft_404: u64,
    robots_soft_404_inferred: u64,
    robots_unverified: u64,
    /// Sites blocking at least one AI bot: any, those that leave `*` open,
    /// and how many of the latter use Cloudflare's managed file.
    ai_blocked: u64,
    ai_selective: u64,
    ai_selective_cf: u64,
    usage_robots: u64,
    usage_header: u64,
    usage_pairs: BTreeMap<String, u64>,
    rsl: u64,
    llms_probed: u64,
    llms_found: u64,
    llms_reject: BTreeMap<String, u64>,
    pay402: BTreeMap<String, u64>,
    page_class: BTreeMap<String, u64>,
    cdn: BTreeMap<String, u64>,
    ips: HashMap<String, u64>,
    /// Per IP: domains whose visit failed at the network level, and up to
    /// five of them.
    ip_failures: HashMap<String, (u64, Vec<String>)>,
    truncated: u64,
    injections: Vec<(String, String, String, String)>,
    // Near-duplicate pass.
    dup_domains: Vec<String>,
    dup_previews: Vec<String>,
    dup_sketches: Vec<Sketch>,
    exact_hashes: HashMap<String, u64>,
}

fn bump(m: &mut BTreeMap<String, u64>, k: impl Into<String>) {
    *m.entry(k.into()).or_default() += 1;
}

fn status_bucket(s: u64) -> String {
    match s {
        200 => "200".into(),
        402 | 403 | 404 | 410 | 429 | 451 => s.to_string(),
        201..=299 => "2xx other".into(),
        300..=399 => "3xx".into(),
        400..=499 => "4xx other".into(),
        _ => "5xx".into(),
    }
}

impl Acc {
    fn new() -> Acc {
        Acc {
            tiers: vec![
                Tier {
                    blocked: vec![0; BOTS.len()],
                    named: vec![0; BOTS.len()],
                    ..Tier::default()
                };
                TIERS.len()
            ],
            ..Acc::default()
        }
    }

    fn add(&mut self, v: &Value) {
        self.records += 1;
        let s = |k: &str| v.get(k).and_then(Value::as_str);
        let n = |k: &str| v.get(k).and_then(Value::as_u64);
        // Results written before the `thin` class existed called these `ok`.
        let thin = s("page_class") == Some("ok")
            && n("text_bytes").is_some_and(|b| b < SHELL_MAX_TEXT_BYTES as u64);
        let outcome = if thin { "thin" } else { s("outcome").unwrap_or("unknown") };
        bump(&mut self.outcomes, outcome);
        if let Some(h) = n("home_status") {
            bump(&mut self.home_status, status_bucket(h));
        }
        match (n("robots_status"), s("robots_error")) {
            (Some(st), _) => bump(&mut self.robots_status, status_bucket(st)),
            (None, Some(e)) => bump(&mut self.robots_status, e),
            _ => {}
        }

        // Bot leaderboard by rank tier.
        let rank = n("rank").unwrap_or(u64::MAX);
        let kind = robots_kind(v);
        match kind {
            Some(Robots::Soft404) => self.robots_soft_404 += 1,
            Some(Robots::Soft404Inferred) => self.robots_soft_404_inferred += 1,
            Some(Robots::Unverified) => self.robots_unverified += 1,
            _ => {}
        }
        let has_robots = matches!(kind, Some(Robots::File | Robots::Unverified));
        let v2 = v.get("robots_soft_404").is_some();
        let list = |k: &str| -> Vec<&str> {
            v.get(k)
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default()
        };
        let (blocked, named) = (list("bots_blocked"), list("bots_named"));
        for (t, (_, max)) in self.tiers.iter_mut().zip(TIERS) {
            if rank > *max {
                continue;
            }
            t.domains += 1;
            if has_robots {
                t.with_robots += 1;
                t.with_robots_v2 += u64::from(v2);
            }
            for (i, bot) in BOTS.iter().enumerate() {
                if blocked.contains(bot) {
                    t.blocked[i] += 1;
                }
                if named.contains(bot) {
                    t.named[i] += 1;
                }
            }
        }

        if blocked.iter().any(|b| *b != "*") {
            self.ai_blocked += 1;
            if !blocked.contains(&"*") {
                self.ai_selective += 1;
                self.ai_selective_cf += u64::from(v.get("cf_managed").is_some());
            }
        }

        // AI-era signals.
        for (key, place) in [("content_usage_robots", "robots.txt"), ("content_usage_header", "header")] {
            let Some(usage) = v.get(key).and_then(Value::as_object) else {
                continue;
            };
            if key == "content_usage_robots" {
                self.usage_robots += 1;
            } else {
                self.usage_header += 1;
            }
            for (k, allowed) in usage {
                let yn = if allowed.as_bool() == Some(true) { "y" } else { "n" };
                bump(&mut self.usage_pairs, format!("{place}: {k}={yn}"));
            }
        }
        if let Some(cs) = v.get("content_signal").and_then(Value::as_object) {
            self.content_signal += 1;
            if cs.contains_key("use") {
                self.content_signal_use += 1;
            }
            for (k, val) in cs {
                bump(&mut self.content_signal_pairs, format!("{k}={}", val.as_str().unwrap_or("?")));
            }
        }
        if v.get("cf_managed").and_then(Value::as_bool) == Some(true) {
            self.cf_managed += 1;
        }
        if v.get("rsl_license").is_some() {
            self.rsl += 1;
        }
        if let Some(found) = v.get("llms_txt").and_then(Value::as_bool) {
            self.llms_probed += 1;
            if found {
                self.llms_found += 1;
            }
            if let Some(why) = s("llms_txt_reject") {
                bump(&mut self.llms_reject, why);
            }
        }
        if let Some(p) = s("pay402") {
            bump(&mut self.pay402, p);
        }
        if let Some(c) = s("page_class") {
            bump(&mut self.page_class, if thin { "thin" } else { c });
        }
        if n("home_status").is_some() {
            bump(&mut self.cdn, s("cdn").unwrap_or("none / unknown"));
        }
        if let Some(ip) = s("ip") {
            *self.ips.entry(ip.to_owned()).or_default() += 1;
            if TRANSPORT_ERRORS.contains(&outcome) {
                let e = self.ip_failures.entry(ip.to_owned()).or_default();
                e.0 += 1;
                if e.1.len() < 5 {
                    e.1.push(s("domain").unwrap_or("").to_owned());
                }
            }
        }
        if v.get("truncated").and_then(Value::as_bool) == Some(true) {
            self.truncated += 1;
        }
        if let Some(inj) = v.get("injection") {
            let g = |k: &str| inj.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
            self.injections.push((
                s("domain").unwrap_or("").to_owned(),
                g("phrase"),
                g("location"),
                g("snippet"),
            ));
        }
        if let Some(sk) = s("minhash").and_then(sketch_from_hex) {
            self.dup_sketches.push(sk);
            self.dup_domains.push(s("domain").unwrap_or("").to_owned());
            self.dup_previews.push(s("preview").unwrap_or("").to_owned());
            if let Some(h) = s("content_hash") {
                *self.exact_hashes.entry(h.to_owned()).or_default() += 1;
            }
        }
    }
}

/// Telemetry across one or more runs (a resumed census appends a new run
/// whose `elapsed_s` starts again from zero).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct TelemetrySummary {
    pub snapshots: u64,
    pub runs: u64,
    pub wall_time_s: f64,
    pub completed_domains: u64,
    pub avg_domains_per_sec: f64,
    pub peak_rss_mb: u64,
    pub unique_ips: u64,
    pub ip_backoff_events: u64,
    pub peak_active_tasks: u64,
    pub last_error_rate: f64,
    pub dns_degraded_events: u64,
    pub dns_degraded_s: u64,
    pub nx_deferred: u64,
    pub nx_recovered: u64,
}

pub fn summarize_telemetry(path: &Path) -> io::Result<TelemetrySummary> {
    let mut t = TelemetrySummary::default();
    let mut last: Option<Value> = None;
    let close_run = |t: &mut TelemetrySummary, v: &Value| {
        let f = |k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        t.runs += 1;
        t.wall_time_s += f("elapsed_s");
        t.completed_domains += f("completed_domains") as u64;
        t.ip_backoff_events += f("ip_backoff_events") as u64;
        t.unique_ips = t.unique_ips.max(f("unique_ips_seen") as u64);
        t.last_error_rate = f("error_rate");
        t.dns_degraded_events += f("dns_degraded_events") as u64;
        t.dns_degraded_s += f("dns_degraded_s") as u64;
        t.nx_deferred += f("nx_deferred") as u64;
        t.nx_recovered += f("nx_recovered") as u64;
    };
    for line in BufReader::new(File::open(path)?).lines() {
        let Ok(v) = serde_json::from_str::<Value>(&line?) else {
            continue;
        };
        t.snapshots += 1;
        let f = |k: &str| v.get(k).and_then(Value::as_f64).unwrap_or(0.0);
        t.peak_rss_mb = t.peak_rss_mb.max(f("rss_mb") as u64).max(f("peak_rss_mb") as u64);
        t.peak_active_tasks = t.peak_active_tasks.max(f("active_tasks") as u64);
        if let Some(prev) = &last {
            if f("elapsed_s") < prev.get("elapsed_s").and_then(Value::as_f64).unwrap_or(0.0) {
                close_run(&mut t, prev);
            }
        }
        last = Some(v);
    }
    if let Some(prev) = &last {
        close_run(&mut t, prev);
    }
    if t.wall_time_s > 0.0 {
        t.avg_domains_per_sec = t.completed_domains as f64 / t.wall_time_s;
    }
    Ok(t)
}

/// An address that many domains resolve to and that fails for nearly all
/// of them. Either an ISP or national DNS block (unrelated brands on one
/// sinkhole) or one provider's dead infrastructure names; the report shows
/// samples so a person can tell which.
#[derive(Debug, Clone, PartialEq)]
pub struct SuspectedBlock {
    pub ip: String,
    pub domains: u64,
    pub failed: u64,
    pub samples: Vec<String>,
}

pub const BLOCK_MIN_DOMAINS: u64 = 5;
pub const BLOCK_MIN_FAIL_SHARE: f64 = 0.8;

fn suspected_blocks(acc: &Acc) -> Vec<SuspectedBlock> {
    let mut out: Vec<SuspectedBlock> = acc
        .ip_failures
        .iter()
        .filter_map(|(ip, (failed, samples))| {
            let domains = *acc.ips.get(ip)?;
            (domains >= BLOCK_MIN_DOMAINS && *failed as f64 >= BLOCK_MIN_FAIL_SHARE * domains as f64)
                .then(|| SuspectedBlock {
                    ip: ip.clone(),
                    domains,
                    failed: *failed,
                    samples: samples.clone(),
                })
        })
        .collect();
    out.sort_by(|a, b| b.domains.cmp(&a.domains).then(a.ip.cmp(&b.ip)));
    out
}

/// Tier columns worth showing: drop a tier that holds exactly the same
/// domains as the one before it (a 1K run has one meaningful tier).
fn distinct_tiers(acc: &Acc) -> Vec<usize> {
    let mut keep: Vec<usize> = Vec::new();
    for (i, t) in acc.tiers.iter().enumerate() {
        if t.domains == 0 {
            continue;
        }
        if keep.last().is_some_and(|&j| acc.tiers[j].domains == t.domains) {
            continue;
        }
        keep.push(i);
    }
    keep
}

/// A near-duplicate cluster for the report.
#[derive(Debug, Clone, PartialEq)]
pub struct Cluster {
    pub size: usize,
    pub samples: Vec<String>,
    pub preview: String,
}

/// Build `summary.json` (as a value) and `report.md` from the inputs.
pub fn build(results: &Path, telemetry: Option<&Path>) -> io::Result<(Value, String)> {
    let mut acc = Acc::new();
    for line in BufReader::new(File::open(results)?).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(v) => acc.add(&v),
            Err(_) => acc.bad_lines += 1,
        }
    }
    let tele = match telemetry {
        Some(p) if p.exists() => Some(summarize_telemetry(p)?),
        _ => None,
    };

    // Near-duplicate clustering.
    let raw_clusters = lsh_clusters(&acc.dup_sketches, DUP_JACCARD);
    let pages = acc.dup_sketches.len();
    let in_big: usize = raw_clusters
        .iter()
        .filter(|c| c.len() >= DUP_MIN_CLUSTER)
        .map(Vec::len)
        .sum();
    let big_count = raw_clusters.iter().filter(|c| c.len() >= DUP_MIN_CLUSTER).count();
    let top: Vec<Cluster> = raw_clusters
        .iter()
        .filter(|c| c.len() >= DUP_MIN_CLUSTER)
        .take(15)
        .map(|c| Cluster {
            size: c.len(),
            samples: c.iter().take(5).map(|&i| acc.dup_domains[i].clone()).collect(),
            preview: c
                .iter()
                .map(|&i| acc.dup_previews[i].as_str())
                .find(|p| !p.is_empty())
                .unwrap_or("")
                .to_owned(),
        })
        .collect();
    let exact_dupe_pages: u64 = acc.exact_hashes.values().filter(|&&n| n > 1).sum();

    let mut top_ips: Vec<(&String, &u64)> = acc.ips.iter().collect();
    top_ips.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    top_ips.truncate(10);

    let transport: u64 = acc
        .outcomes
        .iter()
        .filter(|(k, _)| TRANSPORT_ERRORS.contains(&k.as_str()))
        .map(|(_, v)| v)
        .sum();
    let pct = |a: u64, b: u64| if b == 0 { 0.0 } else { (a as f64 * 1000.0 / b as f64).round() / 10.0 };

    let blocks = suspected_blocks(&acc);
    let tiers_json: Vec<Value> = distinct_tiers(&acc)
        .into_iter()
        .map(|i| (&acc.tiers[i], &TIERS[i]))
        .map(|(t, (name, _))| {
            let bots: Vec<Value> = BOTS
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    if t.checked(i) == 0 {
                        return json!({"bot": b, "measured": false});
                    }
                    json!({"bot": b, "blocked": t.blocked[i], "named": t.named[i],
                           "blocked_pct_of_robots": pct(t.blocked[i], t.checked(i))})
                })
                .collect();
            json!({"tier": name, "domains": t.domains, "with_robots_txt": t.with_robots, "bots": bots})
        })
        .collect();

    let files = acc.tiers.last().map_or(0, |t| t.with_robots);
    let manual = acc.ai_selective - acc.ai_selective_cf;
    let measured_v2 = acc.tiers.last().is_some_and(|t| t.with_robots_v2 > 0);
    let summary = json!({
        "records": acc.records,
        "unparseable_lines": acc.bad_lines,
        "outcomes": acc.outcomes,
        "transport_errors": transport,
        "home_status": acc.home_status,
        "robots_status": acc.robots_status,
        "robots_txt": {
            "answered_2xx": files + acc.robots_soft_404 + acc.robots_soft_404_inferred,
            "robots_soft_404": acc.robots_soft_404 + acc.robots_soft_404_inferred,
            "robots_soft_404_inferred": acc.robots_soft_404_inferred,
            "files": files,
            "files_unverified": acc.robots_unverified,
        },
        "ai_blocking": {
            "any_ai_bot": acc.ai_blocked,
            "any_ai_bot_pct": pct(acc.ai_blocked, files),
            "selective": acc.ai_selective,
            "selective_pct": pct(acc.ai_selective, files),
            "selective_cloudflare_managed": acc.ai_selective_cf,
            "selective_cloudflare_managed_pct": pct(acc.ai_selective_cf, files),
            "selective_manual": manual,
            "selective_manual_pct": pct(manual, files),
        },
        "bot_blocks_by_tier": tiers_json,
        "adoption": {
            "content_signal": acc.content_signal,
            "content_signal_with_use": acc.content_signal_use,
            "content_signal_pairs": acc.content_signal_pairs,
            "cloudflare_managed_robots": acc.cf_managed,
            "content_usage": measured_v2.then(|| json!({
                "robots_txt": acc.usage_robots,
                "header": acc.usage_header,
                "values": acc.usage_pairs,
            })),
            "rsl_license": acc.rsl,
            "llms_txt_probed": acc.llms_probed,
            "llms_txt_found": acc.llms_found,
            "llms_txt_rejected": acc.llms_reject,
            "http_402": acc.pay402,
        },
        "page_class": acc.page_class,
        "bodies_truncated_at_cap": acc.truncated,
        "cdn": acc.cdn,
        "suspected_network_blocks": blocks.iter().map(|b| json!({"ip": b.ip, "domains": b.domains, "failed": b.failed, "samples": b.samples})).collect::<Vec<_>>(),
        "domains_behind_suspected_blocks": blocks.iter().map(|b| b.domains).sum::<u64>(),
        "top_ips": top_ips.iter().map(|(ip, n)| json!({"ip": ip, "domains": n})).collect::<Vec<_>>(),
        "near_duplicates": {
            "pages_with_sketch": pages,
            "clusters_size_3_plus": big_count,
            "domains_in_clusters_size_3_plus": in_big,
            "pct_of_pages": pct(in_big as u64, pages as u64),
            "exact_duplicate_pages": exact_dupe_pages,
            "jaccard_threshold": DUP_JACCARD,
            "top_clusters": top.iter().map(|c| json!({"size": c.size, "samples": c.samples, "preview": c.preview})).collect::<Vec<_>>(),
        },
        "prompt_injection": acc.injections.iter().map(|(d, p, l, s)| json!({"domain": d, "phrase": p, "location": l, "snippet": s})).collect::<Vec<_>>(),
        "telemetry": tele.as_ref().map(|t| json!({
            "runs": t.runs,
            "wall_time_s": (t.wall_time_s * 10.0).round() / 10.0,
            "completed_domains": t.completed_domains,
            "avg_domains_per_sec": (t.avg_domains_per_sec * 100.0).round() / 100.0,
            "peak_rss_mb": t.peak_rss_mb,
            "unique_ips": t.unique_ips,
            "ip_backoff_events": t.ip_backoff_events,
            "peak_active_tasks": t.peak_active_tasks,
            "dns_degraded_events": t.dns_degraded_events,
            "dns_degraded_s": t.dns_degraded_s,
            "nxdomain_rechecked": t.nx_deferred,
            "nxdomain_recovered_on_recheck": t.nx_recovered,
        })),
    });

    let md = markdown(&acc, &summary, &top, tele.as_ref(), &blocks);
    Ok((summary, md))
}

fn table(out: &mut String, header: &[&str], rows: Vec<Vec<String>>) {
    let _ = writeln!(out, "| {} |", header.join(" | "));
    let _ = writeln!(
        out,
        "|{}|",
        header.iter().map(|_| "---").collect::<Vec<_>>().join("|")
    );
    for r in rows {
        let _ = writeln!(out, "| {} |", r.join(" | "));
    }
    out.push('\n');
}

fn md_escape(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ").replace('`', "'")
}

fn counts_table(out: &mut String, title: &str, m: &BTreeMap<String, u64>, total: u64) {
    let mut rows: Vec<(&String, &u64)> = m.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    table(
        out,
        &[title, "domains", "%"],
        rows.into_iter()
            .map(|(k, v)| {
                vec![
                    md_escape(k),
                    v.to_string(),
                    format!("{:.1}", *v as f64 * 100.0 / total.max(1) as f64),
                ]
            })
            .collect(),
    );
}

fn markdown(
    acc: &Acc,
    summary: &Value,
    top: &[Cluster],
    tele: Option<&TelemetrySummary>,
    blocks: &[SuspectedBlock],
) -> String {
    let nd = &summary["near_duplicates"];
    let count = |k: &str| nd[k].as_u64().unwrap_or(0) as usize;
    let (in_big, pages, big_count) = (
        count("domains_in_clusters_size_3_plus"),
        count("pages_with_sketch"),
        count("clusters_size_3_plus"),
    );
    let mut o = String::new();
    let total = acc.records;
    let pct = |a: u64, b: u64| if b == 0 { 0.0 } else { a as f64 * 100.0 / b as f64 };
    let _ = writeln!(o, "# web-kernel census report\n");
    let _ = writeln!(
        o,
        "{total} domains surveyed{}.\n",
        if acc.bad_lines > 0 {
            format!(" ({} unparseable lines skipped)", acc.bad_lines)
        } else {
            String::new()
        }
    );

    let _ = writeln!(o, "## Reachability\n");
    counts_table(&mut o, "outcome", &acc.outcomes, total);
    let _ = writeln!(o, "Homepage HTTP status (domains where `/` was fetched):\n");
    counts_table(&mut o, "status", &acc.home_status, acc.home_status.values().sum());
    let _ = writeln!(o, "robots.txt status or failure:\n");
    counts_table(&mut o, "robots.txt", &acc.robots_status, total);

    let all = acc.tiers.last().cloned().unwrap_or_default();
    let files = all.with_robots;
    let soft = acc.robots_soft_404 + acc.robots_soft_404_inferred;
    let _ = writeln!(o, "## Who blocks AI crawlers\n");
    let _ = writeln!(
        o,
        "{} sites answered for robots.txt. {soft} of those answers were web pages (soft 404s) and are \
         left out below.\n",
        files + soft
    );
    if acc.robots_soft_404_inferred + acc.robots_unverified > 0 {
        let _ = writeln!(
            o,
            "Some records predate the HTML check. {} soft 404s are inferred (robots.txt and homepage \
             have the same size, and no directive was found); {} more files hold no directive this \
             report looks for, and some of them may be web pages too. That makes the percentages \
             slightly low.\n",
            acc.robots_soft_404_inferred, acc.robots_unverified
        );
    }
    let row = |name: &str, n: u64| vec![name.to_owned(), n.to_string(), format!("{:.1}", pct(n, files))];
    table(
        &mut o,
        &["robots.txt at `/`", "sites", "% of files"],
        vec![
            row("blocks at least one AI bot", acc.ai_blocked),
            row("... but not crawlers in general (`*`)", acc.ai_selective),
            row("...... with Cloudflare's managed file", acc.ai_selective_cf),
            row("...... without it", acc.ai_selective - acc.ai_selective_cf),
        ],
    );

    let _ = writeln!(o, "## robots.txt blocks at `/`, by bot and rank tier\n");
    let _ = writeln!(
        o,
        "Plain RFC 9309 per bot (its own group, else `*`). Percent of domains in the tier \
         that serve a real robots.txt; \"named\" = the file has a group for that bot.\n"
    );
    let tiers: Vec<(&Tier, &str)> = distinct_tiers(acc)
        .into_iter()
        .map(|i| (&acc.tiers[i], TIERS[i].0))
        .collect();
    let mut header = vec!["bot".to_owned()];
    for (t, n) in &tiers {
        header.push(format!("{n} (n={})", t.with_robots));
    }
    header.push("named (all)".into());
    let mut order: Vec<usize> = (0..BOTS.len()).collect();
    order.sort_by(|&a, &b| all.blocked[b].cmp(&all.blocked[a]).then(a.cmp(&b)));
    let rows = order
        .iter()
        .map(|&i| {
            let mut r = vec![format!("`{}`", BOTS[i])];
            for (t, _) in &tiers {
                r.push(match t.checked(i) {
                    0 => "not measured".into(),
                    n => format!("{} ({:.1}%)", t.blocked[i], pct(t.blocked[i], n)),
                });
            }
            r.push(if all.checked(i) == 0 { "-".into() } else { all.named[i].to_string() });
            r
        })
        .collect();
    table(&mut o, &header.iter().map(String::as_str).collect::<Vec<_>>(), rows);

    let _ = writeln!(o, "## AI-era signals\n");
    let mut rows = vec![
        vec!["`Content-Signal` in robots.txt".into(), acc.content_signal.to_string()],
        vec!["... with `use=`".into(), acc.content_signal_use.to_string()],
        vec!["Cloudflare managed robots.txt".into(), acc.cf_managed.to_string()],
        vec![
            "`Content-Usage` (IETF AIPREF) in robots.txt / as a header".into(),
            if all.with_robots_v2 == 0 {
                "not measured".into()
            } else {
                format!("{} / {}", acc.usage_robots, acc.usage_header)
            },
        ],
        vec!["RSL `License:` directive".into(), acc.rsl.to_string()],
        vec![
            "`llms.txt` (200, text/plain or text/markdown)".into(),
            if acc.llms_probed == 0 {
                "not probed".into()
            } else {
                format!("{} of {} probed", acc.llms_found, acc.llms_probed)
            },
        ],
    ];
    for (k, v) in &acc.pay402 {
        rows.push(vec![format!("HTTP 402: `{k}`"), v.to_string()]);
    }
    table(&mut o, &["signal", "domains"], rows);
    if !acc.llms_reject.is_empty() {
        let _ = writeln!(o, "`/llms.txt` answers rejected as not a real llms.txt (a plain 404 is not counted):\n");
        counts_table(&mut o, "rejection", &acc.llms_reject, acc.llms_reject.values().sum());
    }
    if !acc.usage_pairs.is_empty() {
        counts_table(&mut o, "Content-Usage value for `/`", &acc.usage_pairs, acc.usage_robots + acc.usage_header);
    }
    if !acc.content_signal_pairs.is_empty() {
        counts_table(&mut o, "Content-Signal value", &acc.content_signal_pairs, acc.content_signal);
    }

    let _ = writeln!(o, "## Hard blocks vs. soft blocks\n");
    let get = |k: &str| acc.outcomes.get(k).copied().unwrap_or(0);
    let pc = |k: &str| acc.page_class.get(k).copied().unwrap_or(0);
    table(
        &mut o,
        &["kind", "domains"],
        vec![
            vec!["hard: 403".into(), get("http_403").to_string()],
            vec!["hard: 429".into(), get("http_429").to_string()],
            vec!["hard: 451".into(), get("http_451").to_string()],
            vec!["hard: 402".into(), get("http_402").to_string()],
            vec!["soft: `200` challenge / captcha wall".into(), pc("challenge").to_string()],
            vec!["soft: `200` empty JS shell (>20 KB HTML, <250 B text)".into(), pc("js_shell").to_string()],
            vec!["`200` needing JS (SPA markers, little text)".into(), pc("needs_js").to_string()],
            vec!["`200` cut at 512 KiB before any text (undecided)".into(), pc("truncated").to_string()],
            vec!["`200` near-empty (<250 B text: blank, \"OK\", script-only redirect)".into(), pc("thin").to_string()],
            vec!["`200` real content".into(), pc("ok").to_string()],
        ],
    );

    let _ = writeln!(o, "## Near-duplicate clusters (Broder MinHash + LSH)\n");
    let _ = writeln!(
        o,
        "16 x u32 MinHash over 5-word shingles, 8 bands x 2 rows, candidates verified at \
         Jaccard >= {DUP_JACCARD} on the full sketch, merged with union-find.\n\n\
         **{in_big} of {pages} pages ({:.1}%) sit in {big_count} clusters of size >= {DUP_MIN_CLUSTER}.** \
         {} pages share an exact normalized-content hash with another page.\n",
        pct(in_big as u64, pages as u64),
        summary["near_duplicates"]["exact_duplicate_pages"]
    );
    table(
        &mut o,
        &["size", "sample domains", "preview"],
        top.iter()
            .map(|c| {
                vec![
                    c.size.to_string(),
                    md_escape(&c.samples.join(", ")),
                    md_escape(&c.preview),
                ]
            })
            .collect(),
    );

    let _ = writeln!(o, "## Hidden prompt-injection text\n");
    let _ = writeln!(
        o,
        "Instruction-override phrases inside HTML comments or hidden elements. \
         {} hits; verify by hand before citing.\n",
        acc.injections.len()
    );
    if !acc.injections.is_empty() {
        table(
            &mut o,
            &["domain", "phrase", "where", "snippet (redacted)"],
            acc.injections
                .iter()
                .take(200)
                .map(|(d, p, l, s)| vec![md_escape(d), md_escape(p), md_escape(l), md_escape(s)])
                .collect(),
        );
    }

    let _ = writeln!(o, "## Infrastructure\n");
    if !blocks.is_empty() {
        let _ = writeln!(
            o,
            "**Dead shared addresses.** Each answers for >= {BLOCK_MIN_DOMAINS} domains and fails for \
             >= {:.0}% of them ({} domains in all). Three different things look like this: an ISP or \
             national DNS block (unrelated brands on one sinkhole: a property of the network this \
             census ran from), one provider's dead infrastructure names (e.g. a registry's or a CDN's \
             apex domains), or live sites whose shared redirect leads to a firewall that never \
             answers. Check the samples before reading either into the site numbers.\n",
            BLOCK_MIN_FAIL_SHARE * 100.0,
            blocks.iter().map(|b| b.domains).sum::<u64>()
        );
        table(
            &mut o,
            &["IP", "domains", "failed", "samples"],
            blocks
                .iter()
                .map(|b| vec![b.ip.clone(), b.domains.to_string(), b.failed.to_string(), md_escape(&b.samples.join(", "))])
                .collect(),
        );
    }
    counts_table(&mut o, "CDN (homepage headers)", &acc.cdn, acc.cdn.values().sum());
    let mut top_ips: Vec<(&String, &u64)> = acc.ips.iter().collect();
    top_ips.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    table(
        &mut o,
        &["IP", "domains"],
        top_ips
            .into_iter()
            .take(10)
            .map(|(ip, n)| vec![ip.clone(), n.to_string()])
            .collect(),
    );

    let _ = writeln!(o, "## Systems & politeness telemetry\n");
    match tele {
        Some(t) => table(
            &mut o,
            &["metric", "value"],
            vec![
                vec!["runs (resumes count as new runs)".into(), t.runs.to_string()],
                vec!["total wall time".into(), format!("{:.0} s", t.wall_time_s)],
                vec!["domains completed".into(), t.completed_domains.to_string()],
                vec!["average domains/s".into(), format!("{:.2}", t.avg_domains_per_sec)],
                vec!["peak RSS".into(), format!("{} MB", t.peak_rss_mb)],
                vec!["peak tasks in flight".into(), t.peak_active_tasks.to_string()],
                vec!["unique IPs hit".into(), t.unique_ips.to_string()],
                vec!["IP backoff events (429/503)".into(), t.ip_backoff_events.to_string()],
                vec!["resolver marked degraded (dispatch paused)".into(), format!("{} times, {} s", t.dns_degraded_events, t.dns_degraded_s)],
                vec!["NXDOMAIN re-checked at end / resolved on re-check".into(), format!("{} / {}", t.nx_deferred, t.nx_recovered)],
                vec!["homepage bodies cut at 512 KiB".into(), acc.truncated.to_string()],
            ],
        ),
        None => {
            let _ = writeln!(o, "No telemetry file given.\n");
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn soft_404s_leave_the_denominator() {
        let mut acc = Acc::new();
        // Current records say what the answer was.
        acc.add(&json!({"rank": 1, "robots_status": 200, "robots_soft_404": false, "bots_named": ["GPTBot"],
                        "bots_blocked": ["GPTBot", "OAI-SearchBot"], "content_usage_robots": {"train-ai": false}}));
        acc.add(&json!({"rank": 2, "robots_status": 200, "robots_soft_404": true, "robots_bytes": 900}));
        // Older ones: managed block, same size as the homepage, and unknown.
        acc.add(&json!({"rank": 3, "robots_status": 200, "robots_bytes": 50, "raw_bytes": 50, "cf_managed": true,
                        "bots_named": ["CCBot"], "bots_blocked": ["CCBot"]}));
        acc.add(&json!({"rank": 4, "robots_status": 200, "robots_bytes": 900, "raw_bytes": 900, "bots_named": [], "bots_blocked": []}));
        acc.add(&json!({"rank": 5, "robots_status": 200, "robots_bytes": 30, "raw_bytes": 900, "bots_named": [], "bots_blocked": []}));
        acc.add(&json!({"rank": 6, "robots_status": 404}));
        let t = acc.tiers.last().unwrap();
        assert_eq!((t.domains, t.with_robots, t.with_robots_v2), (6, 3, 1));
        assert_eq!((acc.robots_soft_404, acc.robots_soft_404_inferred, acc.robots_unverified), (1, 1, 1));
        assert_eq!((acc.ai_blocked, acc.ai_selective, acc.ai_selective_cf), (2, 2, 1));
        // A bot only newer records looked for has its own denominator.
        let at = |b: &str| BOTS.iter().position(|x| *x == b).unwrap();
        assert_eq!((t.checked(at("GPTBot")), t.checked(at("OAI-SearchBot"))), (3, 1));
        assert_eq!(acc.usage_pairs["robots.txt: train-ai=n"], 1);
    }

    #[test]
    fn older_results_get_the_thin_class() {
        let mut acc = Acc::new();
        for text in [0, 249, 250, 9_000] {
            acc.add(&json!({"domain": "a.com", "outcome": "ok", "page_class": "ok", "home_status": 200, "text_bytes": text}));
        }
        assert_eq!((acc.outcomes["thin"], acc.outcomes["ok"]), (2, 2));
        assert_eq!((acc.page_class["thin"], acc.page_class["ok"]), (2, 2));
    }

    #[test]
    fn flags_isp_block_ips_and_collapses_equal_tiers() {
        let mut acc = Acc::new();
        for i in 0..6 {
            // Six unrelated domains on one dead address (one even answers).
            let outcome = if i == 0 { "ok" } else { "timeout" };
            acc.add(&json!({"rank": i + 1, "domain": format!("blocked{i}.com"), "ip": "49.44.79.236", "outcome": outcome}));
        }
        for i in 0..6 {
            // A healthy shared host: many domains, all fine.
            acc.add(&json!({"rank": 10 + i, "domain": format!("shared{i}.com"), "ip": "151.101.1.1", "outcome": "ok"}));
        }
        acc.add(&json!({"rank": 20, "domain": "lonely.com", "ip": "1.2.3.4", "outcome": "timeout"}));
        let b = suspected_blocks(&acc);
        assert_eq!(b.len(), 1);
        assert_eq!((b[0].ip.as_str(), b[0].domains, b[0].failed), ("49.44.79.236", 6, 5));
        // Every rank is <= 1000: the 10K/100K/All columns repeat Top 1K.
        assert_eq!(distinct_tiers(&acc), vec![0]);
        acc.add(&json!({"rank": 5000, "domain": "mid.com", "outcome": "ok"}));
        assert_eq!(distinct_tiers(&acc), vec![0, 1]);
    }

    #[test]
    fn telemetry_across_resumed_runs() {
        let dir = std::env::temp_dir().join(format!("census-tele-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("telemetry.jsonl");
        std::fs::write(
            &p,
            r#"{"elapsed_s":5,"completed_domains":50,"rss_mb":40,"unique_ips_seen":30,"ip_backoff_events":1,"active_tasks":200}
{"elapsed_s":10,"completed_domains":100,"rss_mb":55,"unique_ips_seen":70,"ip_backoff_events":2,"active_tasks":150}
{"elapsed_s":5,"completed_domains":40,"rss_mb":38,"peak_rss_mb":60,"unique_ips_seen":20,"ip_backoff_events":3,"active_tasks":100}
"#,
        )
        .unwrap();
        let t = summarize_telemetry(&p).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(t.runs, 2);
        assert_eq!(t.wall_time_s, 15.0);
        assert_eq!(t.completed_domains, 140);
        assert_eq!(t.ip_backoff_events, 5);
        assert_eq!(t.peak_rss_mb, 60);
        assert_eq!(t.unique_ips, 70);
        assert_eq!(t.peak_active_tasks, 200);
    }
}
