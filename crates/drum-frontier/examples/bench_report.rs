//! Turns the files that `benchmarks/run_v2_bench.ps1` leaves behind into a
//! Markdown report, and checks the claims in it. Exits with 1 if any check
//! fails; a failed check is written down like any other.
//!
//! ```sh
//! bench_report a DIR OUT.md --domains 500 --pages 150 --budget 50 --machine "..."
//! bench_report b DIR OUT.md --machine "..."
//! ```

#[allow(dead_code)]
#[path = "trap_farm/farm.rs"]
mod farm;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::error::Error;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arrow_array::cast::AsArray;
use arrow_array::types::{Int32Type, TimestampMillisecondType};
use arrow_array::Array;
use farm::{Kind, Shape};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ProjectionMask;
use serde_json::Value;

type Res<T> = Result<T, Box<dyn Error>>;

// ---- Input -------------------------------------------------------------------------

struct Row {
    url: String,
    host: String,
    status: Option<i32>,
    crawl: i32,
    at: i64,
}

#[derive(Default)]
struct Table {
    rows: Vec<Row>,
    compressed: i64,
    uncompressed: i64,
}

fn table(state: &Path) -> Res<Table> {
    let mut t = Table::default();
    let mut files: Vec<PathBuf> = fs::read_dir(state)?
        .filter_map(|e| Some(e.ok()?.path()))
        .collect();
    files.retain(|p| p.extension().is_some_and(|x| x == "parquet"));
    files.sort();
    for path in files {
        let reader = ParquetRecordBatchReaderBuilder::try_new(File::open(&path)?)?;
        for g in reader.metadata().row_groups() {
            t.compressed += g.compressed_size();
            t.uncompressed += g.total_byte_size();
        }
        let columns = ["url", "host", "status", "crawl", "fetched_at"];
        let mask = ProjectionMask::columns(reader.parquet_schema(), columns);
        for b in reader.with_projection(mask).build()? {
            let b = b?;
            let col = |n: &str| b.column_by_name(n).ok_or(format!("no column {n}"));
            let (url, host) = (
                col("url")?.as_string::<i32>(),
                col("host")?.as_string::<i32>(),
            );
            let status = col("status")?.as_primitive::<Int32Type>();
            let crawl = col("crawl")?.as_primitive::<Int32Type>();
            let at = col("fetched_at")?.as_primitive::<TimestampMillisecondType>();
            t.rows.extend((0..b.num_rows()).map(|i| Row {
                url: url.value(i).to_owned(),
                host: host.value(i).to_owned(),
                status: (!status.is_null(i)).then(|| status.value(i)),
                crawl: crawl.value(i),
                at: at.value(i) / 1_000,
            }));
        }
    }
    Ok(t)
}

fn json(path: &Path) -> Res<Value> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(serde_json::from_str(text.trim_start_matches('\u{feff}'))?)
}

/// The largest value of each column of a sampler's CSV.
fn peaks(path: &Path) -> HashMap<String, f64> {
    let text = fs::read_to_string(path).unwrap_or_default();
    let mut lines = text.trim_start_matches('\u{feff}').lines();
    let names: Vec<&str> = lines.next().unwrap_or("").split(',').collect();
    let mut out = HashMap::new();
    for l in lines {
        for (n, v) in names.iter().zip(l.split(',')) {
            let v: f64 = v.trim().parse().unwrap_or(0.0);
            let e = out.entry((*n).to_owned()).or_insert(v);
            *e = v.max(*e);
        }
    }
    out
}

fn num(v: &Value, key: &str) -> f64 {
    v[key].as_f64().unwrap_or(f64::NAN)
}

/// Seconds until 95% of the rows were in, and the most rows per second over
/// any ten seconds.
fn pace(rows: &[&Row]) -> (f64, f64) {
    let mut at: Vec<i64> = rows.iter().map(|r| r.at).collect();
    at.sort_unstable();
    let Some(&first) = at.first() else {
        return (0.0, 0.0);
    };
    let t95 = at[(at.len() * 95 / 100).min(at.len() - 1)] - first;
    let (mut best, mut lo) = (0, 0);
    for hi in 0..at.len() {
        while at[hi] - at[lo] >= 10 {
            lo += 1;
        }
        best = best.max(hi + 1 - lo);
    }
    (t95 as f64, best as f64 / 10.0)
}

fn group(n: f64) -> String {
    let digits = format!("{n:.0}");
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn percent(part: f64, whole: f64) -> f64 {
    if whole > 0.0 {
        100.0 * part / whole
    } else {
        0.0
    }
}

// ---- Report ------------------------------------------------------------------------

#[derive(Default)]
struct Report {
    text: String,
    checks: Vec<(bool, String, String)>,
}

impl Report {
    fn check(&mut self, ok: bool, claim: impl Into<String>, found: impl Into<String>) {
        self.checks.push((ok, claim.into(), found.into()));
    }

    fn table(&mut self, head: &[&str], rows: &[Vec<String>]) {
        let line = |cells: &[String]| format!("| {} |\n", cells.join(" | "));
        self.text += &line(&head.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>());
        self.text += &format!("|{}\n", "---|".repeat(head.len()));
        for r in rows {
            self.text += &line(r);
        }
        self.text.push('\n');
    }

    fn latency(&mut self, s: &Value, names: &[(&str, &str)]) {
        let rows: Vec<Vec<String>> = names
            .iter()
            .filter(|(k, _)| num(&s[*k], "count") > 0.0)
            .map(|(k, name)| {
                let q = |p| format!("{:.1}", num(&s[*k], p));
                vec![
                    (*name).to_owned(),
                    group(num(&s[*k], "count")),
                    q("p50"),
                    q("p95"),
                    q("p99"),
                ]
            })
            .collect();
        self.table(&["ms", "requests", "p50", "p95", "p99"], &rows);
    }

    fn finish(mut self, title: &str, out: &Path) -> Res<bool> {
        let failed = self.checks.iter().filter(|c| !c.0).count();
        let mut head = format!("# {title}\n\n");
        let _ = match (self.checks.len(), failed) {
            (0, _) => Ok(()),
            (n, 0) => write!(head, "All {n} checks passed.\n\n"),
            (n, f) => write!(head, "**{f} of {n} checks FAILED.**\n\n"),
        };
        let rows: Vec<Vec<String>> = std::mem::take(&mut self.checks)
            .into_iter()
            .map(|(ok, claim, found)| {
                vec![claim, found, if ok { "pass" } else { "**FAIL**" }.into()]
            })
            .collect();
        let rest = std::mem::take(&mut self.text);
        if !rows.is_empty() {
            self.table(&["check", "measured", ""], &rows);
        }
        let text = format!("{head}{}{}\n", self.text, rest.trim_end());
        fs::write(out, &text)?;
        print!("{text}");
        Ok(failed == 0)
    }
}

const LATENCIES: [(&str, &str); 6] = [
    ("dns_ms", "DNS query (cache misses only)"),
    ("dns_wait_ms", "wait for a DNS slot (misses only)"),
    ("tls_ms", "TLS handshake (new connections only)"),
    ("ttfb_ms", "first byte"),
    ("total_ms", "whole request"),
    ("render_ms", "Chromium render"),
];

struct Options {
    shape: Shape,
    budget: usize,
    machine: String,
}

/// Benchmark A. Runs are `js1`, `plain1`, ... (as many as there are), then
/// `recrawl` on the state of `js1`, and `int1`, `int2`, ... on one state.
fn trap_farm(dir: &Path, o: &Options) -> Res<Report> {
    let mut r = Report::default();
    let load = |name: &str| -> Res<(Value, Value)> {
        Ok((
            json(&dir.join(format!("{name}.json")))?,
            json(&dir.join(format!("{name}-farm.json")))?,
        ))
    };
    let runs = |kind: &str| {
        (1..)
            .map(|i| format!("{kind}{i}"))
            .take_while(|n| dir.join(format!("{n}.json")).exists())
            .collect::<Vec<_>>()
    };
    let (js_runs, plain_runs) = (runs("js"), runs("plain"));
    if js_runs.is_empty() || plain_runs.is_empty() {
        return Err("no js1.json or plain1.json".into());
    }
    let (js, farm) = load("js1")?;
    let first = table(&dir.join("js1"))?;
    let hosts = |farm: &Value| farm["hosts"].as_array().cloned().unwrap_or_default();

    // The crawl as a whole.
    let _ = write!(
        r.text,
        "{} simulated domains on one local port, {} ordinary pages among endless and broken ones. {}\n\n",
        o.shape.domains,
        group(o.shape.content_urls().count() as f64),
        o.machine
    );
    r.check(
        num(&js, "page_requests") >= 50_000.0,
        "at least 50,000 page requests",
        group(num(&js, "page_requests")),
    );

    // Traps: the farm's own log, over every fresh crawl.
    let mut per_kind: BTreeMap<&str, (usize, f64, f64, f64)> = BTreeMap::new();
    let (mut lowest, mut highest, mut traps) = (f64::MAX, 0f64, 0);
    let (mut disallowed, mut together) = (0.0, 0f64);
    for name in js_runs.iter().chain(&plain_runs) {
        let (_, farm) = load(name)?;
        for h in hosts(&farm) {
            let kind = Kind::ALL
                .into_iter()
                .find(|k| h["kind"] == k.name())
                .ok_or("unknown kind")?;
            let pages = num(&h, "distinct_pages");
            disallowed += num(&h, "disallowed");
            // The farm only notices a dropped tarpit connection later.
            if kind != Kind::Tarpit {
                together = together.max(num(&h, "most_in_flight"));
            }
            if kind.is_endless() {
                traps += 1;
                (lowest, highest) = (lowest.min(pages), highest.max(pages));
            }
        }
    }
    for h in hosts(&farm) {
        let kind = Kind::ALL
            .into_iter()
            .find(|k| h["kind"] == k.name())
            .ok_or("unknown kind")?;
        let pages = num(&h, "distinct_pages");
        let e = per_kind
            .entry(kind.name())
            .or_insert((0, f64::MAX, 0.0, 0.0));
        *e = (
            e.0 + 1,
            e.1.min(pages),
            e.2.max(pages),
            e.3 + num(&h, "page_requests"),
        );
    }
    let budget = o.budget as f64;
    r.check(
        lowest == budget && highest == budget,
        format!("every endless site stops at exactly {budget} pages"),
        format!(
            "{lowest} to {highest} pages on {traps} sites in {} crawls",
            js_runs.len() + plain_runs.len()
        ),
    );
    r.check(
        disallowed == 0.0,
        "no request to a disallowed URL",
        group(disallowed),
    );
    r.check(
        together <= 1.0,
        "never two requests at once to one host",
        format!("at most {together}"),
    );

    // Memory.
    let (mut rss, mut private) = (0f64, 0f64);
    let names = js_runs.iter().chain(&plain_runs).cloned();
    for name in names.chain(["recrawl".into()]).chain(runs("int")) {
        let s = json(&dir.join(format!("{name}.json")))?;
        rss = rss.max(num(&s, "peak_rss_mb"));
        private = private.max(num(&s, "peak_private_mb"));
    }
    r.check(
        rss < 450.0 && private < 450.0,
        "peak memory of the crawler under 450 MB, in any run",
        // The second cannot be made to look small by a machine short of RAM.
        format!("{rss:.0} MB resident, {private:.0} MB private"),
    );

    // Rendering.
    let rescue = percent(
        num(&js, "js_rescued"),
        num(&js, "js_rendered") + num(&js, "js_failed"),
    );
    r.check(
        rescue > 80.0,
        "over 80% of rendered shells give text",
        format!(
            "{rescue:.1}% of {}",
            num(&js, "js_rendered") + num(&js, "js_failed")
        ),
    );
    let mean = |names: &[String], f: &dyn Fn(&str) -> Res<f64>| -> Res<f64> {
        let v = names.iter().map(|n| f(n)).collect::<Res<Vec<f64>>>()?;
        Ok(v.iter().sum::<f64>() / v.len() as f64)
    };
    let wall = |n: &str| Ok(num(&json(&dir.join(format!("{n}.json")))?, "wall_s"));
    let t95 = |n: &str| {
        let t = table(&dir.join(n))?;
        Ok(pace(&t.rows.iter().filter(|r| r.crawl == 1).collect::<Vec<_>>()).0)
    };
    let (wall_js, wall_plain) = (mean(&js_runs, &wall)?, mean(&plain_runs, &wall)?);
    let (t95_js, t95_plain) = (mean(&js_runs, &t95)?, mean(&plain_runs, &t95)?);
    let more = |a: f64, b: f64| 100.0 * (a - b) / b;
    r.check(
        more(wall_js, wall_plain) < 15.0,
        "rendering adds under 15% wall time",
        format!(
            "{:+.1}% ({wall_js:.0} s against {wall_plain:.0} s)",
            more(wall_js, wall_plain)
        ),
    );

    // Recrawl.
    let (again, _) = load("recrawl")?;
    let hits = percent(
        num(&again, "unchanged_304"),
        num(&again, "conditional_requests"),
    );
    let of_all = percent(num(&again, "unchanged_304"), num(&again, "page_requests"));
    r.check(
        hits > 90.0,
        "over 90% of conditional requests answered 304",
        format!(
            "{hits:.1}% of {} ({of_all:.1}% of all page requests)",
            group(num(&again, "conditional_requests"))
        ),
    );

    // Interruption.
    let cut = runs("int");
    let t = table(&dir.join("int"))?;
    let stops = cut.len().saturating_sub(1);
    let distinct: HashSet<&str> = t.rows.iter().map(|r| r.url.as_str()).collect();
    r.check(
        t.rows.len() == distinct.len(),
        format!("no record twice after {stops} Ctrl+C stops"),
        format!(
            "{} rows, {} URLs",
            group(t.rows.len() as f64),
            group(distinct.len() as f64)
        ),
    );
    let read = |rows: &[Row]| -> HashSet<String> {
        rows.iter()
            .filter(|r| r.status == Some(200))
            .map(|r| r.url.clone())
            .collect()
    };
    let missing =
        |have: &HashSet<String>| o.shape.content_urls().filter(|u| !have.contains(u)).count();
    let total = o.shape.content_urls().count();
    let (lost_cut, lost_whole) = (missing(&read(&t.rows)), missing(&read(&first.rows)));
    r.check(
        lost_cut == 0,
        format!("no ordinary page lost after {stops} Ctrl+C stops"),
        format!("{lost_cut} of {} missing", group(total as f64)),
    );
    r.check(
        lost_whole == 0,
        "no ordinary page lost without a stop",
        format!("{lost_whole} of {} missing", group(total as f64)),
    );
    let caps = |t: &[Row]| -> bool {
        let mut n: HashMap<&str, usize> = HashMap::new();
        t.iter()
            .for_each(|r| *n.entry(r.host.as_str()).or_default() += 1);
        o.shape
            .hosts()
            .filter(|(k, _)| k.is_endless())
            .all(|(_, h)| n.get(h.as_str()) == Some(&o.budget))
    };
    r.check(
        caps(&t.rows),
        "budgets hold across the stops",
        if caps(&t.rows) {
            format!("{budget} on every endless site")
        } else {
            "not on every site".into()
        },
    );
    if stops < 2 {
        r.check(
            false,
            "the crawl was stopped at least twice",
            format!("{stops} stops"),
        );
    }

    // Numbers.
    let list = |names: &[String]| -> Res<String> {
        let v = names
            .iter()
            .map(|n| Ok(format!("{:.0}", t95(n)?)))
            .collect::<Res<Vec<_>>>()?;
        Ok(v.join(", "))
    };
    let each = format!(
        " Seconds to 95%, run by run: {} with, {} without.",
        list(&js_runs)?,
        list(&plain_runs)?
    );
    let plain = json(&dir.join("plain1.json"))?;
    let cell = |s: &Value, name: &str, fast: (String, String)| {
        let p = peaks(&dir.join(format!("{name}-samples.csv")));
        let peak = |k: &str| p.get(k).map_or("-".into(), |v| group(*v));
        let q = |k: &str, q: &str| format!("{:.1}", num(&s[k], q));
        [
            group(num(s, "page_requests")),
            format!("{:.0} s", num(s, "wall_s")),
            fast.0,
            fast.1,
            format!(
                "{} / {} / {} ms",
                q("ttfb_ms", "p50"),
                q("ttfb_ms", "p95"),
                q("ttfb_ms", "p99")
            ),
            format!(
                "{} / {} / {} ms",
                q("total_ms", "p50"),
                q("total_ms", "p95"),
                q("total_ms", "p99")
            ),
            format!("{} MB", num(s, "peak_rss_mb")),
            format!("{} MB", num(s, "peak_private_mb")),
            format!("{} MB", peak("browser_mb")),
            group(num(s, "peak_sockets")),
            peak("time_wait"),
        ]
    };
    let labels = [
        "page requests",
        "wall time",
        "95% of pages in after",
        "pages/s, busiest 10 s",
        "first byte p50 / p95 / p99",
        "whole request p50 / p95 / p99",
        "peak RSS, crawler",
        "peak private memory, crawler",
        "peak RSS, Chromium",
        "peak open sockets",
        "peak `TIME_WAIT`",
    ];
    let fast = |t: &Table, crawl: i32| {
        let (t95, best) = pace(
            &t.rows
                .iter()
                .filter(|r| r.crawl == crawl)
                .collect::<Vec<_>>(),
        );
        (format!("{t95:.0} s"), group(best))
    };
    let cols = [
        cell(&js, "js1", fast(&first, 1)),
        cell(&plain, "plain1", fast(&table(&dir.join("plain1"))?, 1)),
        cell(&again, "recrawl", fast(&first, 2)),
    ];
    let body: Vec<Vec<String>> = labels
        .iter()
        .enumerate()
        .map(|(i, l)| {
            [
                vec![(*l).to_owned()],
                cols.iter().map(|c| c[i].clone()).collect(),
            ]
            .concat()
        })
        .collect();
    r.text += "## Runs\n\n";
    r.table(&["", "with rendering", "without", "recrawl"], &body);
    let _ = write!(
        r.text,
        "- **Rendering is not free.** Wall time hides its cost, because every run ends with a minute of tarpits running into their 15 s \
         timeouts while rendering catches up. 95% of pages were in after {t95_js:.0} s with rendering and {t95_plain:.0} s without ({:+.0}%): \
         here Chromium and the crawler compete for the same cores.\n\
         - Both comparisons use the means of {} runs with and {} without rendering, taken in turns.{}\n\
         - {} pages rendered at p50 {:.0} ms, {} shells were over their domain's budget.\n\
         - {} URLs refused by budget, {} as traps by their form, {} by robots.txt.\n\
         - Parquet: {:.1} MB for the {} rows of both crawls, {:.1} times smaller than uncompressed.\n\n",
        more(t95_js, t95_plain),
        js_runs.len(),
        plain_runs.len(),
        each,
        num(&js, "js_rendered"),
        num(&js["render_ms"], "p50"),
        group(num(&js, "js_over_budget")),
        group(num(&js, "over_budget")),
        group(num(&js, "traps_rejected")),
        group(num(&js, "robots_disallowed")),
        first.compressed as f64 / 1e6,
        group(first.rows.len() as f64),
        first.uncompressed as f64 / first.compressed.max(1) as f64,
    );
    r.text += "## Per kind of site (first run, as logged by the farm)\n\n";
    let rows: Vec<Vec<String>> = per_kind
        .iter()
        .map(|(k, (n, lo, hi, reqs))| {
            let pages = if lo == hi {
                format!("{lo}")
            } else {
                format!("{lo} to {hi}")
            };
            vec![(*k).to_owned(), n.to_string(), pages, group(*reqs)]
        })
        .collect();
    r.table(
        &["kind", "sites", "distinct pages per site", "page requests"],
        &rows,
    );
    Ok(r)
}

/// Benchmark B: figures only; the live web makes no promises to check.
fn live(dir: &Path, o: &Options) -> Res<Report> {
    let mut r = Report::default();
    let s = json(&dir.join("live.json"))?;
    let t = table(&dir.join("live"))?;
    let p = peaks(&dir.join("live-samples.csv"));
    let rows: Vec<&Row> = t.rows.iter().collect();
    let urls: HashSet<&str> = t.rows.iter().map(|r| r.url.as_str()).collect();
    let hosts: HashSet<&str> = t.rows.iter().map(|r| r.host.as_str()).collect();
    let mut seconds: HashMap<(&str, i64), u32> = HashMap::new();
    t.rows
        .iter()
        .for_each(|r| *seconds.entry((r.host.as_str(), r.at)).or_default() += 1);
    r.check(
        urls.len() == t.rows.len(),
        "no record twice",
        format!(
            "{} rows, {} URLs",
            group(t.rows.len() as f64),
            group(urls.len() as f64)
        ),
    );
    let busy = seconds.values().max().copied().unwrap_or(0);
    r.check(
        busy <= 2,
        "at most one page a second per host",
        format!("at most {busy} within one clock second"),
    );
    let _ = write!(
        r.text,
        "Live web, seeds: the first 500 Tranco domains. {}\n\n",
        o.machine
    );
    let (_, busiest) = pace(&rows);
    let ok = t.rows.iter().filter(|r| r.status == Some(200)).count();
    let peak = |k: &str| p.get(k).map_or("-".into(), |v| group(*v));
    let line = |a: &str, b: String| vec![a.to_owned(), b];
    r.table(
        &["", ""],
        &[
            line("page requests", group(num(&s, "page_requests"))),
            line("wall time", format!("{:.0} s", num(&s, "wall_s"))),
            line(
                "pages/s, whole run",
                format!("{:.1}", num(&s, "page_requests") / num(&s, "wall_s")),
            ),
            line("pages/s, busiest 10 s", format!("{busiest:.1}")),
            line("answered 200", group(ok as f64)),
            line("hosts", group(hosts.len() as f64)),
            line("robots.txt requests", group(num(&s, "robots_requests"))),
            line("peak RSS", format!("{} MB", num(&s, "peak_rss_mb"))),
            line(
                "peak private memory",
                format!("{} MB", num(&s, "peak_private_mb")),
            ),
            line("peak open sockets", group(num(&s, "peak_sockets"))),
            line("peak `TIME_WAIT`", peak("time_wait")),
            line(
                "Parquet",
                format!(
                    "{:.1} MB, {:.2}x compression",
                    t.compressed as f64 / 1e6,
                    t.uncompressed as f64 / t.compressed.max(1) as f64
                ),
            ),
            line(
                "HTTP / fetch errors",
                format!(
                    "{} / {}",
                    group(num(&s, "http_errors")),
                    group(num(&s, "fetch_errors"))
                ),
            ),
            line(
                "pauses for our own network",
                group(num(&s, "network_pauses")),
            ),
        ],
    );
    r.latency(&s, &LATENCIES);
    let timed = num(&s["total_ms"], "count");
    let missed = num(&s["dns_ms"], "count");
    let shook = num(&s["tls_ms"], "count");
    let _ = write!(
        r.text,
        "- **DNS:** {:.1}% of {} requests (robots.txt and sitemaps included) found their address in the cache, in well under a \
         millisecond; these are not in the DNS rows. Of {} lookups, {} were for names whose record had expired \
         (records are kept for their TTL, 1 to 60 minutes).\n\
         - **Connections:** {:.1}% of requests needed no TLS handshake, nearly all because they reused a connection.\n\n",
        100.0 - percent(missed, timed),
        group(timed),
        group(num(&s, "dns_misses")),
        group(num(&s, "dns_expired")),
        100.0 - percent(shook, timed),
    );
    Ok(r)
}

fn run() -> Res<bool> {
    let mut args = std::env::args().skip(1);
    let mut next = |what: &str| args.next().ok_or(format!("missing {what}"));
    let (which, dir, out) = (
        next("a or b")?,
        PathBuf::from(next("DIR")?),
        PathBuf::from(next("OUT.md")?),
    );
    let mut o = Options {
        shape: Shape {
            domains: 500,
            pages: 150,
        },
        budget: 50,
        machine: String::new(),
    };
    while let Ok(flag) = next("flag") {
        let v = next("value")?;
        match flag.as_str() {
            "--domains" => o.shape.domains = v.parse()?,
            "--pages" => o.shape.pages = v.parse()?,
            "--budget" => o.budget = v.parse()?,
            "--machine" => o.machine = v,
            _ => return Err(format!("unknown option {flag}").into()),
        }
    }
    match which.as_str() {
        "a" => trap_farm(&dir, &o)?.finish("Benchmark A: trap farm", &out),
        "b" => live(&dir, &o)?.finish("Benchmark B: live multi-hop crawl", &out),
        _ => Err("first argument: a or b".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(2)
        }
    }
}
