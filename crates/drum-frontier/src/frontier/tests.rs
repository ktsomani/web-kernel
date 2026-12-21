use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        Dir(std::env::temp_dir().join(format!("frontier-{}-{n}", std::process::id())))
    }

    fn open(&self, cfg: FrontierConfig) -> Frontier {
        Frontier::open(&self.0, cfg).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn cfg() -> FrontierConfig {
    FrontierConfig {
        expected_urls: 10_000,
        ..FrontierConfig::default()
    }
}

fn seed(f: &mut Frontier, url: &str) -> Offer {
    f.offer(&normalize(url).unwrap(), 0, 1.0, Source::Seed)
        .unwrap()
}

fn link(f: &mut Frontier, from: &str, url: &str, depth: u32, cash: f32) -> Offer {
    let source = Source::Link { from_domain: from };
    f.offer(&normalize(url).unwrap(), depth, cash, source)
        .unwrap()
}

/// The next URL to fetch at `now`, answering robots.txt with "allow all".
fn fetch(f: &mut Frontier, now: &mut Instant) -> Option<Entry> {
    loop {
        match f.next(*now).unwrap() {
            Turn::Fetch(e) => return Some(*e),
            Turn::Robots { slot, .. } => {
                f.set_rules(
                    slot,
                    RobotsRules::allow_all(),
                    *now,
                    Duration::from_secs(86_400),
                );
                f.release(slot, *now, Duration::ZERO).unwrap();
            }
            Turn::Wait(Some(at)) => *now = at,
            Turn::Wait(None) => panic!("only one request at a time here"),
            Turn::Empty => return None,
        }
    }
}

fn done(f: &mut Frontier, e: &Entry, now: Instant) {
    f.finish(e).unwrap();
    f.release(e.slot, now, Duration::ZERO).unwrap();
    f.commit().unwrap();
}

/// Fetch everything there is, in order.
fn drain(f: &mut Frontier) -> Vec<String> {
    let mut now = Instant::now();
    let mut out = Vec::new();
    while let Some(e) = fetch(f, &mut now) {
        done(f, &e, now);
        out.push(e.url);
    }
    out
}

#[test]
fn one_request_per_host_spaced_by_its_delay() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    let delays = BTreeMap::from([("a.test", 1_000), ("b.test", 300), ("c.test", 70)]);
    for i in 0..12 {
        for h in delays.keys() {
            seed(&mut f, &format!("https://{h}/p{i:02}"));
        }
    }
    let start = Instant::now();
    let mut now = start;
    let mut in_flight: VecDeque<(Instant, Entry)> = VecDeque::new();
    let mut last_end: BTreeMap<String, Instant> = BTreeMap::new();
    let mut order: BTreeMap<String, Vec<String>> = BTreeMap::new();
    loop {
        let wait = match f.next(now).unwrap() {
            Turn::Robots { slot, origin } => {
                assert!(origin.starts_with("https://"));
                f.set_rules(
                    slot,
                    RobotsRules::allow_all(),
                    now,
                    Duration::from_secs(86_400),
                );
                f.release(slot, now, Duration::ZERO).unwrap();
                continue;
            }
            Turn::Fetch(e) => {
                assert!(
                    in_flight.iter().all(|(_, o)| o.host != e.host),
                    "two requests to {}",
                    e.host
                );
                if let Some(end) = last_end.get(&e.host) {
                    assert!(
                        now - *end >= Duration::from_millis(delays[e.host.as_str()]),
                        "{} asked early",
                        e.host
                    );
                }
                order.entry(e.host.clone()).or_default().push(e.url.clone());
                in_flight.push_back((now + Duration::from_millis(40), *e));
                continue;
            }
            Turn::Wait(at) => at,
            Turn::Empty => break,
        };
        // The earliest of: a response arrives, or a host becomes due.
        let response = in_flight.front().map(|(t, _)| *t);
        now = wait.into_iter().chain(response).min().unwrap().max(now);
        if response.is_some_and(|t| t <= now) {
            let (_, e) = in_flight.pop_front().unwrap();
            f.finish(&e).unwrap();
            f.release(e.slot, now, Duration::from_millis(delays[e.host.as_str()]))
                .unwrap();
            last_end.insert(e.host, now);
        }
    }
    for (h, urls) in order {
        let want: Vec<String> = (0..12).map(|i| format!("https://{h}/p{i:02}")).collect();
        assert_eq!(urls, want, "first in, first out");
    }
    // Hosts run side by side: total time is the slowest host's.
    assert!(now - start < Duration::from_millis(12 * 1_040 + 1));
}

#[test]
fn politeness_survives_a_restart() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    seed(&mut f, "https://a.test/1");
    seed(&mut f, "https://a.test/2");
    let mut now = Instant::now();
    let e = fetch(&mut f, &mut now).unwrap();
    f.finish(&e).unwrap();
    f.release(e.slot, now, Duration::from_secs(30)).unwrap();
    f.commit().unwrap();
    drop(f);

    let mut f = dir.open(cfg());
    let now = Instant::now();
    let Turn::Wait(Some(at)) = f.next(now).unwrap() else {
        panic!("asked early")
    };
    assert!(at - now > Duration::from_secs(25), "{:?}", at - now);
}

#[test]
fn dedup_traps_and_spellings() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    assert_eq!(
        seed(&mut f, "https://a.test/p?b=2&a=1"),
        Offer::Queued { tier: 0 }
    );
    f.commit().unwrap();
    assert_eq!(
        seed(&mut f, "https://A.test/p?a=1&b=2&utm_source=x&ref=y#top"),
        Offer::Known
    );
    assert_eq!(
        seed(&mut f, "https://a.test/cal/2026/01/02/"),
        Offer::Rejected("calendar")
    );
    assert_eq!(
        seed(&mut f, "https://a.test/a/b/a/b/"),
        Offer::Rejected("repeating_path")
    );
    assert_eq!(
        seed(&mut f, "https://a.test/photo.jpg"),
        Offer::Rejected("binary")
    );
    f.commit().unwrap();
    assert_eq!(
        f.budget_of("a.test").unwrap().1,
        1,
        "rejected URLs cost no budget"
    );
    assert_eq!(drain(&mut f), ["https://a.test/p?a=1&b=2"]);
    // Still known after it was fetched, and after a restart.
    assert_eq!(seed(&mut f, "https://a.test/p?a=1&b=2"), Offer::Known);
    drop(f);
    let mut f = dir.open(cfg());
    assert_eq!(seed(&mut f, "https://a.test/p?a=1&b=2"), Offer::Known);
}

#[test]
fn budget_is_a_hard_cap_per_registrable_domain() {
    let dir = Dir::new();
    let mut f = dir.open(FrontierConfig {
        domain_budget: 10,
        ..cfg()
    });
    // A spammer inventing subdomains, linking to itself as much as it likes.
    let mut queued = 0;
    for i in 0..200 {
        let o = link(
            &mut f,
            "spam.com",
            &format!("https://s{i}.spam.com/x{i}"),
            1,
            0.1,
        );
        queued += u32::from(matches!(o, Offer::Queued { .. }));
        f.commit().unwrap();
    }
    assert_eq!(queued, 10);
    assert_eq!(f.stats.over_budget, 190);
    assert_eq!(drain(&mut f).len(), 10);
    assert_eq!(
        link(&mut f, "spam.com", "https://t.spam.com/", 1, 0.1),
        Offer::OverBudget,
        "used up for good"
    );
}

#[test]
fn budgets_grow_with_referrers_unless_pages_repeat() {
    let dir = Dir::new();
    let mut f = dir.open(FrontierConfig {
        domain_budget: 20,
        ..cfg()
    });
    let sketch = |n: u32| -> Sketch { std::array::from_fn(|i| n * 100 + i as u32) };
    for (domain, distinct) in [("good.com", true), ("farm.com", false)] {
        for i in 0..8 {
            // Eight other domains link to it; repeats and self-links do not count.
            for from in [format!("ref{i}.org"), "ref0.org".into(), domain.into()] {
                link(&mut f, &from, &format!("https://{domain}/{i}"), 1, 0.1);
                f.commit().unwrap();
            }
        }
        assert_eq!(
            f.budget_of(domain).unwrap().0,
            20,
            "no growth before pages were seen"
        );
        for n in 0..10 {
            f.record_page(domain, Some(&sketch(if distinct { n } else { 1 })))
                .unwrap();
        }
    }
    assert_eq!(
        f.budget_of("good.com").unwrap().0,
        60,
        "20 + 8 referrers x 5"
    );
    assert_eq!(
        f.budget_of("farm.com").unwrap().0,
        20,
        "near-duplicates earn nothing"
    );
    for n in 0..10 {
        for i in 0..100 {
            link(
                &mut f,
                &format!("many{n}x{i}.org"),
                "https://good.com/0",
                1,
                0.0,
            );
            f.commit().unwrap();
        }
    }
    assert_eq!(
        f.budget_of("good.com").unwrap().0,
        200,
        "capped at ten times the default"
    );
}

#[test]
fn tiers_follow_source_and_cash() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    assert_eq!(seed(&mut f, "https://a.test/"), Offer::Queued { tier: 0 });
    assert_eq!(
        link(&mut f, "a.test", "https://a.test/x", 1, 0.1),
        Offer::Queued { tier: 2 }
    );
    assert_eq!(
        link(&mut f, "a.test", "https://b.test/", 1, 0.1),
        Offer::Queued { tier: 1 },
        "other domain"
    );
    assert_eq!(
        link(&mut f, "a.test", "https://a.test/deep", 5, 0.1),
        Offer::Queued { tier: 3 }
    );
    assert_eq!(
        link(&mut f, "a.test", "https://a.test/list?page=2", 1, 9.0),
        Offer::Queued { tier: 3 },
        "pagination"
    );
    assert_eq!(
        link(&mut f, "a.test", "https://a.test/rich", 5, 0.9),
        Offer::Queued { tier: 1 }
    );
    f.commit().unwrap();
    // Each of these links alone is ordinary; together they promote the page.
    for _ in 0..2 {
        link(&mut f, "a.test", "https://a.test/deep", 5, 0.2);
        f.commit().unwrap();
    }
    assert_eq!(f.stats.promoted, 1);
    let of_a: Vec<String> = drain(&mut f)
        .into_iter()
        .filter(|u| u.contains("a.test"))
        .collect();
    let want = ["/", "/rich", "/deep", "/x", "/list?page=2"].map(|p| format!("https://a.test{p}"));
    assert_eq!(of_a, want);
}

#[test]
fn a_promotion_never_fetches_twice() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    for p in ["1", "2", "3"] {
        link(&mut f, "a.test", &format!("https://a.test/{p}"), 9, 0.1);
    }
    f.commit().unwrap();
    let mut now = Instant::now();
    // The host's queue is now in memory, with /2 and /3 in it.
    let e = fetch(&mut f, &mut now).unwrap();
    link(&mut f, "a.test", "https://a.test/3", 9, 5.0);
    done(&mut f, &e, now);
    assert_eq!(f.stats.promoted, 1);
    let mut rest = drain(&mut f);
    rest.sort();
    assert_eq!(rest, ["https://a.test/2", "https://a.test/3"]);
}

#[test]
fn canonical_pages_are_not_fetched_again() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    let canonical = normalize("https://a.test/tea").unwrap();
    seed(&mut f, "https://a.test/tea?color=green");
    seed(&mut f, "https://a.test/tea?color=black");
    seed(&mut f, "https://a.test/tea");
    f.commit().unwrap();
    let mut now = Instant::now();
    let green = fetch(&mut f, &mut now).unwrap();
    assert!(
        !f.absorb_canonical(&canonical).unwrap(),
        "first copy of the page"
    );
    done(&mut f, &green, now);
    let black = fetch(&mut f, &mut now).unwrap();
    assert!(f.absorb_canonical(&canonical).unwrap(), "a duplicate");
    done(&mut f, &black, now);
    assert!(
        fetch(&mut f, &mut now).is_none(),
        "the pending canonical URL was withdrawn"
    );
    assert_eq!(f.budget_of("a.test").unwrap().1, 2);
}

#[test]
fn robots_rules_are_applied_without_a_request() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    for p in ["private/1", "private/2", "open", "private/3"] {
        seed(&mut f, &format!("https://a.test/{p}"));
    }
    let now = Instant::now();
    let Turn::Robots { slot, origin } = f.next(now).unwrap() else {
        panic!("robots.txt first")
    };
    assert_eq!(origin, "https://a.test");
    assert!(
        matches!(f.next(now).unwrap(), Turn::Wait(None)),
        "the host is busy"
    );
    let rules = RobotsRules::parse(
        "User-agent: *\nDisallow: /private/\nCrawl-delay: 7\n",
        "web-kernel",
    );
    f.set_rules(slot, rules, now, Duration::from_secs(60));
    assert_eq!(f.crawl_delay(slot), Some(7.0));
    f.release(slot, now, Duration::ZERO).unwrap();
    let Turn::Fetch(e) = f.next(now).unwrap() else {
        panic!("allowed page")
    };
    assert_eq!(e.url, "https://a.test/open");
    done(&mut f, &e, now);
    assert!(matches!(f.next(now).unwrap(), Turn::Empty));
    assert_eq!(f.stats.robots_disallowed, 3);
    assert_eq!(
        f.budget_of("a.test").unwrap().1,
        1,
        "unfetched pages cost no budget"
    );
    // Rules expire.
    seed(&mut f, "https://a.test/later");
    assert!(matches!(
        f.next(now + Duration::from_secs(61)).unwrap(),
        Turn::Robots { .. }
    ));
}

#[test]
fn leases_outlive_a_crash() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    for p in ["1", "2", "3"] {
        seed(&mut f, &format!("https://a.test/{p}"));
    }
    let mut now = Instant::now();
    let first = fetch(&mut f, &mut now).unwrap();
    done(&mut f, &first, now);
    let cut_short = fetch(&mut f, &mut now).unwrap();
    assert_eq!(cut_short.url, "https://a.test/2");
    drop(f); // no finish, no shutdown

    let mut f = dir.open(cfg());
    assert_eq!(f.stats.leases_recovered, 1);
    let mut again = Vec::new();
    while let Some(e) = fetch(&mut f, &mut now) {
        assert_eq!(e.attempts, 0, "an interruption is not a failed try");
        done(&mut f, &e, now);
        again.push(e.url);
    }
    again.sort();
    assert_eq!(
        again,
        ["https://a.test/2", "https://a.test/3"],
        "not /1, which was finished"
    );
    drop(f);
    assert_eq!(dir.open(cfg()).stats.leases_recovered, 0);
}

#[test]
fn stuck_leases_expire_and_failures_are_bounded() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    seed(&mut f, "https://a.test/slow");
    let mut now = Instant::now();
    let e = fetch(&mut f, &mut now).unwrap();
    assert!(f
        .expire_leases(Instant::now() + Duration::from_secs(119))
        .unwrap()
        .is_empty());
    assert!(f.holds(&e));
    assert_eq!(
        f.expire_leases(Instant::now() + Duration::from_secs(121))
            .unwrap(),
        [e.id]
    );
    assert!(!f.holds(&e), "a late result must be ignored");
    f.release(e.slot, now, Duration::ZERO).unwrap();

    let e = fetch(&mut f, &mut now).unwrap();
    assert_eq!(e.attempts, 1);
    assert!(f.retry(&e).unwrap(), "one more try");
    f.release(e.slot, now, Duration::ZERO).unwrap();
    let e = fetch(&mut f, &mut now).unwrap();
    assert_eq!(e.attempts, 2);
    assert!(!f.retry(&e).unwrap(), "{MAX_ATTEMPTS} tries are enough");
    f.release(e.slot, now, Duration::ZERO).unwrap();
    assert!(fetch(&mut f, &mut now).is_none());
}

#[test]
fn a_dropped_host_is_gone_for_this_crawl_only() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    for i in 0..100 {
        seed(&mut f, &format!("https://dead.test/{i}"));
    }
    seed(&mut f, "https://live.test/");
    let mut now = Instant::now();
    loop {
        match f.next(now).unwrap() {
            Turn::Robots { slot, origin } if origin.contains("dead") => {
                assert_eq!(f.drop_host(slot).unwrap(), 100);
                f.release(slot, now, Duration::ZERO).unwrap();
                break;
            }
            Turn::Robots { slot, .. } => f.release(slot, now, Duration::from_secs(1)).unwrap(),
            Turn::Wait(at) => now = at.unwrap(),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        seed(&mut f, "https://dead.test/new"),
        Offer::Rejected("host_dropped")
    );
    assert_eq!(drain(&mut f), ["https://live.test/"]);
    f.begin_recrawl().unwrap();
    assert!(matches!(
        seed(&mut f, "https://dead.test/new"),
        Offer::Queued { .. }
    ));
}

#[test]
fn recrawl_queues_known_pages_and_restarts_budgets() {
    let dir = Dir::new();
    let small = FrontierConfig {
        domain_budget: 3,
        ..cfg()
    };
    let mut f = dir.open(small.clone());
    for p in ["1", "2", "3"] {
        seed(&mut f, &format!("https://a.test/{p}"));
    }
    let mut now = Instant::now();
    while let Some(e) = fetch(&mut f, &mut now) {
        let m = Meta {
            url: e.url.clone(),
            etag: Some("\"v1\"".into()),
            ..Meta::default()
        };
        f.put_meta(e.id, &m);
        done(&mut f, &e, now);
    }
    assert_eq!(seed(&mut f, "https://a.test/4"), Offer::OverBudget);
    assert_eq!(f.begin_recrawl().unwrap(), 3);
    assert_eq!(
        (f.generation(), f.budget_of("a.test").unwrap()),
        (2, (3, 3))
    );
    drop(f);
    // The new generation and its queue are on disk.
    let mut f = dir.open(small);
    assert_eq!(f.generation(), 2);
    let e = fetch(&mut f, &mut now).unwrap();
    assert_eq!(
        f.meta(e.id).unwrap().unwrap().etag.as_deref(),
        Some("\"v1\"")
    );
    done(&mut f, &e, now);
    assert_eq!(drain(&mut f).len(), 2);
    assert_eq!(seed(&mut f, &e.url), Offer::Known, "once per generation");
}

/// Far more hosts than slots, random deaths of the process at any point
/// between steps: every URL is fetched to completion exactly once.
#[test]
fn random_crashes_lose_and_repeat_nothing() {
    let dir = Dir::new();
    let small = FrontierConfig {
        active_hosts: 7,
        domain_budget: 1_000,
        ..cfg()
    };
    let mut rng = 0x2545_F491_4F6C_DD1Du64;
    let mut random = move |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    let mut f = dir.open(small.clone());
    let mut offered = HashSet::new();
    let mut finished: HashMap<String, u32> = HashMap::new();
    let mut in_flight: Vec<Entry> = Vec::new();
    let mut now = Instant::now();
    let mut crashes = 0;
    for h in 0..40 {
        let u = format!("https://h{h}.test/");
        seed(&mut f, &u);
        offered.insert(u);
    }
    f.commit().unwrap();
    loop {
        if crashes < 25 && random(60) == 0 {
            crashes += 1;
            in_flight.clear();
            drop(f);
            f = dir.open(small.clone());
            continue;
        }
        let finish_one = !in_flight.is_empty() && random(3) == 0;
        if !finish_one {
            match f.next(now).unwrap() {
                Turn::Fetch(e) => {
                    in_flight.push(*e);
                    continue;
                }
                Turn::Robots { slot, .. } => {
                    f.set_rules(
                        slot,
                        RobotsRules::allow_all(),
                        now,
                        Duration::from_secs(1 << 20),
                    );
                    f.release(slot, now, Duration::ZERO).unwrap();
                    continue;
                }
                Turn::Wait(Some(at)) => now = at,
                Turn::Wait(None) => {}
                Turn::Empty => break,
            }
        }
        if in_flight.is_empty() {
            continue;
        }
        // One step: finish a page and offer its links, all or nothing.
        let e = in_flight.swap_remove(random(in_flight.len() as u64) as usize);
        if finished.len() < 900 {
            for _ in 0..random(5) {
                let u = format!("https://h{}.test/p{}", random(60), random(40));
                link(&mut f, &e.domain, &u, e.depth + 1, 0.1 * random(30) as f32);
                offered.insert(u);
            }
        }
        f.finish(&e).unwrap();
        f.release(e.slot, now, Duration::from_millis(random(3)))
            .unwrap();
        f.commit().unwrap();
        *finished.entry(e.url).or_default() += 1;
    }
    assert_eq!(crashes, 25);
    assert!(finished.len() > 500, "{}", finished.len());
    assert!(finished.values().all(|n| *n == 1), "fetched twice");
    let missing: Vec<_> = offered
        .iter()
        .filter(|u| !finished.contains_key(*u))
        .collect();
    assert!(missing.is_empty(), "lost: {missing:?}");
}

#[test]
fn disallowed_urls_do_not_use_up_the_budget() {
    let dir = Dir::new();
    let mut f = dir.open(FrontierConfig {
        domain_budget: 5,
        ..cfg()
    });
    seed(&mut f, "https://a.test/");
    f.commit().unwrap();
    let now = Instant::now();
    let Turn::Robots { slot, .. } = f.next(now).unwrap() else {
        panic!("robots.txt first");
    };
    let rules = RobotsRules::parse("User-agent: *\nDisallow: /private/", "web-kernel");
    f.set_rules(slot, rules, now, Duration::from_secs(60));
    f.release(slot, now, Duration::ZERO).unwrap();
    for i in 0..20 {
        link(
            &mut f,
            "a.test",
            &format!("https://a.test/private/{i}"),
            1,
            0.1,
        );
    }
    for i in 0..4 {
        link(
            &mut f,
            "a.test",
            &format!("https://a.test/open/{i}"),
            1,
            0.1,
        );
    }
    f.commit().unwrap();
    assert_eq!(f.budget_of("a.test").unwrap(), (5, 5));
    assert_eq!((f.stats.robots_disallowed, f.stats.over_budget), (20, 0));
}

#[test]
fn every_spelling_of_a_url_is_fetched_once() {
    let dir = Dir::new();
    let mut f = dir.open(cfg());
    let mut fetched = Vec::new();
    for spelling in [
        "https://a.test/",
        "https://info@a.test/",
        "https://user:secret@a.test/",
        "https://a.test:443/",
        "https://A.test./",
        "https://a.test/?",
        "https://a.test/#top",
        "https://a.test/x?",
        "https://me@a.test/x",
        "https://a.test/x?utm_source=q",
    ] {
        seed(&mut f, spelling);
        f.commit().unwrap();
        loop {
            match f.next(Instant::now()).unwrap() {
                Turn::Fetch(e) => {
                    fetched.push(e.url.clone());
                    f.finish(&e).unwrap();
                    f.release(e.slot, Instant::now(), Duration::ZERO).unwrap();
                }
                Turn::Robots { slot, .. } => {
                    let day = Duration::from_secs(86_400);
                    f.set_rules(slot, RobotsRules::allow_all(), Instant::now(), day);
                    f.release(slot, Instant::now(), Duration::ZERO).unwrap();
                }
                Turn::Wait(_) => {}
                Turn::Empty => break,
            }
        }
    }
    assert_eq!(fetched, ["https://a.test/", "https://a.test/x"]);
}
