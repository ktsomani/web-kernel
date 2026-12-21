//! A small trap farm crawled end to end: the checks of Benchmark A that do
//! not need a browser or a big machine.
#![cfg(feature = "deep")]

#[allow(dead_code)]
#[path = "../examples/trap_farm/farm.rs"]
mod farm;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use drum_frontier::deep::{crawl, DeepConfig, DeepStats};
use drum_frontier::sink::OutFormat;
use farm::{Farm, Kind, Shape};
use serde_json::Value;

const SHAPE: Shape = Shape {
    domains: 40,
    pages: 30,
};
const BUDGET: u32 = 12;

async fn run(cfg: &DeepConfig, stop_after: Option<Duration>) -> DeepStats {
    let stop = async {
        match stop_after {
            Some(d) => tokio::time::sleep(d).await,
            None => std::future::pending().await,
        }
    };
    let done = tokio::time::timeout(Duration::from_secs(90), crawl(cfg.clone(), stop));
    done.await.expect("the crawl ends").unwrap()
}

fn urls(dir: &Path) -> HashMap<String, usize> {
    let mut out = HashMap::new();
    for l in std::fs::read_to_string(dir.join("pages.jsonl"))
        .unwrap()
        .lines()
    {
        let l: Value = serde_json::from_str(l).unwrap();
        if l["crawl"] == 1 {
            *out.entry(l["url"].as_str().unwrap().to_owned())
                .or_default() += 1;
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hostile_web_is_crawled_completely_politely_and_once() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let farm = Farm::new(SHAPE);
    tokio::spawn(farm.clone().serve(listener));

    let dir: PathBuf = std::env::temp_dir().join(format!("trap-farm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut cfg = DeepConfig::new(&dir);
    cfg.seeds = SHAPE.seeds();
    cfg.farm = Some(at);
    cfg.host_delay = Duration::from_millis(10);
    cfg.request_timeout = Duration::from_millis(700);
    cfg.drain = Duration::from_millis(500);
    cfg.frontier.domain_budget = BUDGET;
    cfg.frontier.expected_urls = 10_000;
    cfg.out_format = OutFormat::Jsonl;
    cfg.progress = false;

    // Stopped early on, then finished.
    run(&cfg, Some(Duration::from_millis(400))).await;
    run(&cfg, None).await;
    let seen = urls(&dir);
    let twice: Vec<_> = seen.iter().filter(|(_, n)| **n > 1).collect();
    assert!(twice.is_empty(), "written twice: {twice:?}");
    let lost: Vec<String> = SHAPE
        .content_urls()
        .filter(|u| !seen.contains_key(u))
        .collect();
    assert!(
        lost.is_empty(),
        "{} lost: {:?}",
        lost.len(),
        &lost[..lost.len().min(5)]
    );

    let stats = farm.stats();
    for h in stats["hosts"].as_array().unwrap() {
        let kind = Kind::ALL
            .into_iter()
            .find(|k| h["kind"] == k.name())
            .unwrap();
        assert_eq!(h["disallowed"], 0, "{h}");
        if kind.is_endless() {
            assert_eq!(h["distinct_pages"], BUDGET, "{h}");
        }
        if kind != Kind::Tarpit {
            assert_eq!(h["most_in_flight"], 1, "{h}");
        }
    }

    // Nearly everything with a validator is unchanged.
    cfg.recrawl = true;
    let s = run(&cfg, None).await;
    assert!(s.conditional_requests > 500, "{s:?}");
    assert_eq!(s.unchanged_304, s.conditional_requests);

    // A farm elsewhere is refused: this mode drops the address check.
    cfg.farm = Some("192.0.2.1:80".parse().unwrap());
    assert!(crawl(cfg, std::future::pending()).await.is_err());
    let _ = std::fs::remove_dir_all(&dir);
}
