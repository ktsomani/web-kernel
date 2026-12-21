# web-kernel

[![CI](https://github.com/ktsomani/web-kernel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ktsomani/web-kernel/actions/workflows/ci.yml)

`web-kernel` is a polite web crawler for one machine, written in Rust. It comes in two generations that share their parsing, robots.txt, signing and classification code:

- **v1**: a single-run crawl on a hand-built deduplicator (DRUM), and a **census** that visited 100,000 domains once each in 24.5 minutes.
- **v2**: a deep crawl that follows links for as long as you let it, survives being killed, and keeps its footing on a hostile web.

| | v1 `crawl --out`, `census` | v2 `crawl --state-dir` |
|---|---|---|
| Purpose | one bounded crawl; one visit per domain | many hops, many runs, recrawls |
| URLs seen | DRUM: sorted disk buckets, merged in batches | Bloom filter over an LSM store ([fjall](https://github.com/fjall-rs/fjall)) |
| Frontier | one scheduler in memory | Mercator: four priority tiers on disk, per-host queues in memory, 200 at a time |
| After a crash | the census skips finished domains | URL leases and an output outbox: every page is written exactly once |
| Traps | URL shape rules; 50 pages per domain, 25 more per linking domain | stricter rules; 100 pages, 25 more per linking domain, but only while few pages are near-duplicates |
| Priority | URL shape and depth, hosts seen least first | OPIC cash, seeds and sitemaps first |
| JavaScript | list for `cdp-escalator` (TypeScript) | headless Chromium in the crawl, with a budget per domain |
| Output | JSON lines | Zstd Parquet, WARC 1.1 or JSON lines |
| Latency | not measured | p50 / p95 / p99 for DNS, TLS, first byte, total |

Both obey robots.txt (RFC 9309) and `noindex`, send one request at a time to a host, can sign requests (Web Bot Auth), and never try to get past a bot wall. The census and v2 also refuse private addresses; the v1 `crawl` does not, so give it only seeds you trust.

```mermaid
flowchart LR
    S[seeds, links,<br/>sitemaps, redirects] --> T{trap rules,<br/>seen?, budget}
    T -->|new, within budget| F[(front queues<br/>4 tiers on disk)]
    F -->|by weight| B[back queues<br/>one per host, min-heap<br/>on next allowed time]
    B -->|lease| H[HTTP fetch<br/>robots.txt, per-IP limit,<br/>conditional GET]
    H --> C{classify}
    C -->|JavaScript shell,<br/>within budget| J[Chromium pool<br/>behind guarded proxy]
    J --> C
    C -->|links, OPIC cash| T
    C -->|record + end of lease,<br/>one atomic write| O[(outbox)]
    O --> W[writer thread<br/>Parquet / WARC]
```

*v2. The v1 pipeline is [drawn below](#v1-pipeline).*

## Try it

```powershell
# v1: census of the first 1,000 domains of a Tranco list (https://tranco-list.eu)
cargo run --release -p drum-frontier --features census -- census --input tranco.csv --limit 1000 --out census-out

# v2: a live deep crawl; run it again to continue
cargo run --release -p drum-frontier --features deep -- crawl --state-dir crawl-state --max-pages 1000 https://www.rust-lang.org

# v2 against the trap farm, offline: every table in the next section (Windows, about 20 minutes)
powershell -ExecutionPolicy Bypass -File benchmarks/run_v2_bench.ps1
```

On Linux or macOS, start the farm and point a crawl at it by hand:

```sh
cargo run --release -p drum-frontier --features deep --example trap_farm -- --seeds-out seeds.txt &
cargo run --release -p drum-frontier --features deep -- crawl --state-dir farm-state --seeds seeds.txt \
  --test-farm 127.0.0.1:8077 --test-farm-delay-ms 100 --default-domain-budget 50
```

## v2 on a hostile web: the trap farm

`examples/trap_farm` serves 500 made-up sites from one local port: 60% ordinary interlinked sites with sitemaps, 10% endless agendas and shop filters, 10% near-duplicates that differ in a ray ID and a time, and 5% each of tarpits (10 bytes a second), redirect chains and loops, script-only shells, and rate-limited sites with forbidden areas. It is deterministic, so what a perfect crawl fetches is known beforehand, and it keeps its own log of what it was asked. Full report: [benchmarks/results/trap-farm.md](benchmarks/results/trap-farm.md).

| check | measured |  |
|---|---|---|
| at least 50,000 page requests | 53,700 | pass |
| every endless site stops at exactly 50 pages | 50 to 50 pages on 600 sites in 6 crawls | pass |
| no request to a disallowed URL | 0 | pass |
| never two requests at once to one host | at most 1 | pass |
| peak memory of the crawler under 450 MB, in any run | 187 MB resident, 185 MB private | pass |
| over 80% of rendered shells give text | 100.0% of 250 | pass |
| rendering adds under 15% wall time | +0.8% (80 s against 80 s) | pass |
| over 90% of conditional requests answered 304 | 100.0% of 48,775 (91.0% of all page requests) | pass |
| no record twice after 2 Ctrl+C stops | 53,400 rows, 53,400 URLs | pass |
| no ordinary page lost after 2 Ctrl+C stops | 0 of 45,000 missing | pass |
| no ordinary page lost without a stop | 0 of 45,000 missing | pass |
| budgets hold across the stops | 50 on every endless site | pass |

|  | with rendering | without | recrawl |
|---|---|---|---|
| page requests | 53,700 | 53,700 | 53,575 |
| wall time | 80 s | 80 s | 32 s |
| 95% of pages in after | 29 s | 21 s | 18 s |
| pages/s, busiest 10 s | 2,028 | 2,664 | 2,926 |
| first byte p50 / p95 / p99 | 1.7 / 6.4 / 10.1 ms | 2.3 / 7.3 / 11.4 ms | 1.7 / 8.2 / 10.9 ms |
| whole request p50 / p95 / p99 | 1.9 / 6.8 / 12.6 ms | 2.5 / 7.8 / 16.6 ms | 1.8 / 8.3 / 11.1 ms |
| peak RSS, crawler | 187 MB | 180 MB | 184 MB |
| peak private memory, crawler | 185 MB | 178 MB | 180 MB |
| peak RSS, Chromium | 636 MB | 0 MB | 0 MB |
| peak open sockets | 502 | 500 | 500 |
| peak `TIME_WAIT` | 1,181 | 1,523 | 678 |

> i7-1355U laptop, 8 GB RAM (about 1.5 GB free), on mains power, Windows 11, 21 December 2026, commit `705a0f9`. 256 requests in flight, 1,024 active hosts, 100 ms between requests to a host (1 s, the live minimum, would measure waiting).

- **Rendering is not free.** Total time hides that, because each run ends with a minute of tarpits timing out. 95% of pages were in after 29 s with rendering against 21 s without (means of three runs each): the crawler and Chromium share twelve threads. In an earlier run on battery with less free memory it was 46 s against 24 s, and Chromium alone took up to 1.5 GB. On the live web, where the network sets the pace, this matters far less.
- **Budgets do the work, not URL rules.** The farm's endless sites mostly use URLs that look harmless. Links from other sites raise a budget, up to 10 times; nothing on the farm links to its traps. A ring of trap sites linking to each other would earn more than 50 pages each, though never without limit.
- **Exact counts found a bug.** Runs differed by one page in 53,700. URLs that robots.txt forbids held places in their site's budget until their turn came, and once crowded out a page. All six runs now agree.
- **The allocator held more memory than the crawl.** With mimalloc, the default until then, this benchmark peaked at 311 MB of private memory; with Windows' own allocator, 185 MB. On 400 live pages it was 483 MB against 204 MB (one run each). mimalloc was no faster, so it is now off by default (`--features mimalloc`). Linux and macOS are not measured.

## v2 on the live web: 25,000 pages

Seeds: the first 500 domains of Tranco list `YZQXG`. DNS over HTTPS, Parquet output, 128 requests in flight, at least 1 s between requests to a host, 100 pages per domain to start with, rendering off. The same laptop, on battery, over a home connection, 21 December 2026; one run each, so expect some noise. Full report of the second: [benchmarks/results/live.md](benchmarks/results/live.md).

| | 1,024 active hosts, idle 3 s (`78e1fa8`) | 200 active hosts, idle 15 s (`6b57829`, now the default) |
|---|---|---|
| 25,000 page requests in | 715 s (35.0/s) | 415 s (60.2/s) |
| Requests without a new TLS handshake | 3.1% | 89.0% |
| Peak `TIME_WAIT` / open sockets | 4,104 / 559 | 482 / 392 |
| Whole request p50 / p95 / p99 | 1,637 / 7,295 / 15,008 ms | 599 / 4,330 / 15,008 ms |
| First byte p50 / p95 / p99 | 648 / 2,527 / 6,582 ms | 464 / 1,757 / 5,030 ms |
| TLS handshake p50 / p95 / p99, new connections only | 308 / 1,613 / 3,740 ms | 174 / 1,073 / 2,189 ms |
| DNS p50 / p95 / p99, **cache misses only** | 397 / 1,685 / 3,883 ms | 261 / 1,852 / 3,076 ms |
| Pages written, all different | 24,046 | 24,456 |
| Hosts | 2,312 | 828 |
| Peak memory, resident / private | 398 / 387 MB | 327 / 332 MB |
| Parquet compression | 3.04x | 3.23x |

- **Fewer hosts at a time is faster.** With 1,024 hosts taking turns, a host came round about every 30 s, after its connection had been closed, and nearly every request paid for a new handshake. The price is breadth: a third as many hosts in the same number of pages. `--active-hosts 1024` brings it back.
- **Slow DNS is not a broken cache.** In the second run 94.6% of requests found their address in the cache, in well under a millisecond; the DNS row is about the rest. A query to Cloudflare or Quad9 takes 100 to 200 ms from here with the line idle, and more while a crawl fills it. Waiting for one of the 64 lookup slots took 0 ms at the median and 447 ms at p95. About a third of the lookups were for records that had expired.
- **Going faster needed better manners.** A first run with 200 hosts took 339 s, but drew 2,309 answers of `403`: sites of one hoster served us, then shut us out, and the crawler kept asking. It now gives up a host after five refusals in a row and slows down for the rest of its network. With that: 180.
- **That run also wrote one page twice.** A link to `https://info@example.com/` and the plain address counted as two pages. The benchmark's check caught it; both spellings are now one.

Reproduce with `benchmarks/run_v2_bench.ps1 -Benchmark B -Tranco tranco.csv`.

## v1 on the real web: 100,000 domains

| | |
|---|---|
| Domains | 100,000 |
| Time | 24.5 minutes, 68 domains/s |
| Peak memory | 339 MB |
| Servers contacted | 57,410 IP addresses |
| Answered for robots.txt | 61,192 |
| Homepage answered | 74,265 |

What the sites said about AI crawlers is in the [write-up](docs/census-100k.md). How the census got faster and steadier with v2's networking is in [v1 against v2](#v1-against-v2-5000-domains).

## v1 pipeline

DRUM deduplication on disk (IRLbot), with 3 dependencies in the default build. Pages that need JavaScript go to **`cdp-escalator`**, a TypeScript renderer that drives headless Chromium over raw CDP.

```mermaid
flowchart LR
    S[seeds / links / redirects] --> N[url_norm<br/>canonical URL + xxh3 key]
    N --> D[(DRUM disk buckets<br/>bucket_XX.bin)]
    D -->|unseen only| Q[RobotsCache +<br/>per-host scheduler +<br/>STAR/BEAST budgets]
    Q --> F[HTTP fetcher<br/>conditional GET,<br/>RFC 9421 / Web Bot Auth]
    F --> C{Classifier}
    C -->|OK_HTML| P[pages.jsonl + links]
    P --> N
    C -->|304| V[delta.tsv revisit state]
    C -->|NEEDS_JS / SOFT_BLOCKED| E[escalate.jsonl]
    E --> X{cdp-escalator}
    X -->|SOFT_BLOCKED| W[SKIPPED_BOT_WALL<br/>no request]
    X -->|NEEDS_JS| H[hybrid CDP pool<br/>setBlockedURLs + scoped Fetch]
    H --> R[escalated_results.jsonl]
```

## v1 benchmarks

Every number below is copied from command output on this machine; nothing is estimated.

> 13th Gen Intel Core i7-1355U (12 logical cores), 7 GiB RAM, Windows 11 Home 10.0.26300 (MINGW64), rustc 1.100.1, Node 22.17.0, Playwright 1.65.2 / Chromium 159.0.8154.6. Release builds.

**DRUM vs SQLite on real Common Crawl data.** `bench-cc`, first 100 MB of `CC-MAIN-2026-47/indexes/cdx-00000.gz` (1,118,206 CDX lines), 64 MiB RAM cap per engine, each engine in its own process:

| Engine | URLs processed | Unique URLs | Wall-clock (s) | URLs/s | Peak RSS (MiB) | On-disk (MiB) |
|:--|--:|--:|--:|--:|--:|--:|
| gunzip + parse + url_norm only (floor) | 1,118,197 | — | 3.19 | 350,760 | 5.6 | 0.0 |
| DRUM (K=16 auto, 64 MiB buffers) | 1,118,197 | 1,095,151 | 4.07 | 274,598 | 50.8 | 8.4 |
| SQLite (WAL, INTEGER PRIMARY KEY, 64 MiB cache) | 1,118,197 | 1,095,151 | 8.11 | 137,881 | 25.7 | 16.2 |

**DRUM at 5M synthetic URLs.** `bench-synth --count 5000000 --ram-mb 64`, 40% duplicates in four spellings that url_norm must merge:

| Metric | Result |
|:--|:--|
| Throughput | 372,868 URLs/s end to end; 2,207,240 URLs/s inside DRUM |
| Unique | 2,998,294, equal to what the generator minted |
| Duplicates | 2,001,706 (763,733 in-batch, 1,237,973 on disk) = 40.0% |
| Merge passes | 96 (81.8 MiB written in total) |
| Disk | 23,986,352 bytes = 8 × unique |
| DRUM peak RAM | 67,108,856 bytes, under the 67,108,864-byte ceiling |
| Process peak RSS | 67.2 MiB |

**Crawl, then re-crawl.** `scripts/run_hybrid_bench.sh` against the bundled fixture site, with signed requests:

| Metric | Run 1 | Run 2 |
|:--|--:|--:|
| page requests | 9 | 7 |
| OK_HTML | 5 | 0 |
| UNCHANGED_304 | 0 | 5 |
| NEEDS_JS | 2 | 2 |
| SOFT_BLOCKED | 1 | 0 |
| redirects | 1 | 0 |
| robots disallowed | 1 | 0 |
| robots.txt fetches | 1 | 0 |

- Run 2's hub page answers `304`, so it has no links to follow; the five pages behind it are still revalidated (all `304`) from persisted revisit state. robots.txt comes from the disk cache.
- Run 1 took 61.5 s and run 2 took 1.3 s. Most of run 1 is the crawler's default 60 s backoff on a host after it serves a bot wall (`/wall`).
- The fixture server's own log: `/private/admin` (robots `Disallow`) got 0 requests; `/wall` got 1 from the crawler and 0 from cdp-escalator.

**CDP block modes.** `cdp-escalator --benchmark-modes` on run 1's two NEEDS_JS pages, 5 runs, a fresh browser context per render:

| Mode | P50 ms | P95 ms | Total KB | Bytes Saved % | Blocked (URL) | Blocked (ResType) | CDP Pauses | Text Match |
|:--|--:|--:|--:|--:|--:|--:|--:|:--|
| none | 703 | 817 | 1313.9 | — | 0 | 0 | 0 | baseline |
| url-only | 714 | 782 | 883.2 | 32.8 | 30 | 0 | 0 | ✓ 10/10 |
| resource-only | 709 | 780 | 121.3 | 90.8 | 0 | 40 | 40 | ✓ 10/10 |
| hybrid | 711 | 747 | 3.7 | 99.7 | 30 | 20 | 20 | ✓ 10/10 |

Total KB is per pass over both pages, averaged over the 5 runs; blocked and pause counts are summed over runs. The fixture is local, so latency differences between modes are small. The byte and pause columns are the signal.

**Real-world crawl.** 2026-12-18, against the [toscrape.com](https://toscrape.com) sandbox sites, which exist for crawler practice. Seeds were `books.toscrape.com/`, `quotes.toscrape.com/` and `quotes.toscrape.com/js/`. Settings: default 1 s politeness floor per host, user agent `drum-frontier/0.1 (+https://github.com/ktsomani/web-kernel)`, 120 page requests per run, 120-page cap on the shared `toscrape.com` domain, unsigned (no public key directory is hosted).

| Metric | Run 1 | Run 2 |
|:--|--:|--:|
| page requests | 120 | 120 |
| OK_HTML | 111 | 44 (39 with unchanged text) |
| UNCHANGED_304 | 0 | 72 |
| NEEDS_JS | 1 | 1 |
| redirects | 8 | 3 |
| fetch / HTTP errors | 0 / 0 | 0 / 0 |
| robots.txt fetches | 2 | 0 |
| wall-clock | 142.3 s | 103.7 s |

- **Politeness on the live sites.** Both sites return 404 for robots.txt, which RFC 9309 treats as no restrictions. In `pages.jsonl`, no host ever got more than one request within the same second (72 pages from `books`, 40 from `quotes` in run 1). The 120-page domain cap rejected 606 of 726 newly found URLs.
- **Revalidation.** `books.toscrape.com` sends `ETag` and `Last-Modified`: all 72 of its pages came back `304` in run 2. `quotes.toscrape.com` sends neither, so its 39 pages were downloaded again, and SimHash rated all 39 unchanged.
- **The JS page.** `quotes.toscrape.com/js/` was classified NEEDS_JS (79 chars of text; scripts over half the document). cdp-escalator rendered it in hybrid mode to 1,485 chars with all ten quotes. Its links to later `/js/` pages exist only after JavaScript runs, so the crawler never saw them. Rendered pages do not feed links back into the frontier yet.

`cdp-escalator --benchmark-modes` on that page, 3 runs, `--concurrency 1`:

| Mode | P50 ms | P95 ms | Total KB | Bytes Saved % | Blocked (URL) | Blocked (ResType) | CDP Pauses | Text Match |
|:--|--:|--:|--:|--:|--:|--:|--:|:--|
| none | 3196 | 3589 | 272.3 | — | 0 | 0 | 0 | baseline |
| url-only | 2344 | 2374 | 88.5 | 67.5 | 6 | 0 | 0 | ✓ 3/3 |
| resource-only | 2334 | 2336 | 88.5 | 67.5 | 0 | 6 | 6 | ✓ 3/3 |
| hybrid | 2226 | 2481 | 88.5 | 67.5 | 6 | 0 | 0 | ✓ 3/3 |

The only blockable assets on this page are two `.css` files. URL patterns catch them inside Chromium, so hybrid never needs a CDP pause and the three blocking modes download the same bytes. The extensionless-CDN case from the fixture benchmark does not occur on this site.

**Many-domain crawl, FIFO vs prioritized.** 2026-12-18, seeds `https://<domain>/` for the top 2,000 domains of the [Tranco](https://tranco-list.eu) list (17 Dec 2026). Same settings for both runs: hard cap of 3 pages per registrable domain (no referrer bonus), 4,000 page requests max, one link hop, links followed only within seed domains, 64 requests in flight, default 1 s per-host floor, user agent as above. Run A used `--fifo`. Run B used the default prioritization and reused run A's robots.txt cache.

| Crawler summary | Run A: FIFO | Run B: prioritized |
|:--|--:|--:|
| page requests (+ robots.txt) | 2,788 (+2,880) | 2,779 (+811) |
| OK_HTML | 1,309 | 1,266 |
| NEEDS_JS / SOFT_BLOCKED | 59 / 15 | 61 / 11 |
| redirects | 1,141 | 1,147 |
| HTTP errors / fetch errors | 246 / 7 | 265 / 23 |
| robots disallowed (URLs) | 723 | 725 |
| noindex | 31 | 26 |
| queued URLs displaced by better ones | — | 320 |
| wall-clock | 232.4 s | 184.9 s |

What each run spent its page slots on, from `pages.jsonl`:

| Metric | Run A: FIFO | Run B: prioritized |
|:--|--:|--:|
| hosts with ≥1 indexable OK_HTML page | 881 | 990 |
| hosts with ≥2 | 240 | 154 |
| indexable OK_HTML pages | 1,283 | 1,243 |
| non-root pages fetched | 565 | 370 |
| … with a query string | 8.3% | 3.0% |
| … trap-like (pagination / sort / session / date archive) | 4.6% | 0.3% |
| … deeper than 4 path segments | 1.8% | 0.3% |
| … boilerplate (login / cart / privacy / terms) | 8.3% | 10.0% |

- Prioritization spread the budget: 109 more sites got at least one indexable page, and trap-like URLs nearly disappeared. The cost is fewer second pages per site and 3% fewer pages overall. Boilerplate went *up*: the scoring has no notion of login or legal pages.
- This is one run of each mode against a live web that changed between runs (fetch errors 7 vs 23), so treat the differences as indicative, not statistically tested.
- Politeness: in both runs no host got more than one page request within the same second (962 and 1,075 hosts in `pages.jsonl`). Run B still fetched 811 robots.txt files: "unreachable" results are cached for only 10 minutes so they get retried, and run B reached some different hosts through different pages and redirects.
- The run found a design flaw that unit tests had not: the per-domain cap was applied when a URL was admitted, so a capped domain got its *first* 3 URLs whatever the scheduler preferred. Over-budget URLs now displace the domain's worst unfetched URL, which is where the 320 displacements come from.

**cdp-escalator on run B's 60 NEEDS_JS pages** (one hybrid render each, 4 at a time), before and after fixing two bugs that this crawl exposed:

| Status | Before | After |
|:--|--:|--:|
| RENDERED | 17 | 23 |
| STILL_EMPTY | 34 | 36 |
| ERROR | 9 | 1 |

- 8 of the 9 errors were `Execution context was destroyed`: the page navigated itself mid-poll. Hydration polling now waits for the new document and continues; booking.com and binance.com report `recovered from 1 mid-poll navigation`. The remaining error is a renderer crash.
- archive.org rendered 822 KB and yielded 0 characters: its content lives in shadow DOM, which `innerText` does not enter. Extraction now walks open shadow roots and slots when the normal pass finds little text: archive.org now gives 164 characters, still under the 250-character threshold.
- Many STILL_EMPTY pages are genuinely sparse first screens: Google's homepage, a Kahoot PIN prompt, SSO logins, logged-out app shells. Two pages went from RENDERED to STILL_EMPTY between the two renders (auth0 marketplace, naver). The fixes only add text, so that change came from the live sites.

## Deep crawl: resumable, multi-hop

`drum-frontier crawl --state-dir DIR` (feature `deep`) follows links for as long as you let it, and picks up where it stopped after Ctrl+C, a crash or `kill -9`. Without `--state-dir`, `crawl` is still the single-run crawler above, with the same flags and files.

```sh
cargo run --release -p drum-frontier --features deep -- crawl \
  --state-dir crawl-state --seeds seeds.txt --max-depth 5 --default-domain-budget 100
# Run the same command again to continue; add --recrawl to revisit with conditional GETs.
```

How it is built (`src/frontier/`, `src/deep.rs`):

- **Mercator two-level frontier.** Four priority tiers in an embedded [fjall](https://github.com/fjall-rs/fjall) LSM store (LZ4): seeds and sitemap URLs, high-OPIC and cross-domain links, shallow same-host links, deep links. In memory, at most 200 hosts (`--active-hosts`) are active, each with one FIFO of prefix-compressed `/path?query` bytes (the host is stored once), ordered by a min-heap on the time the host may next be asked. An empty host queue refills from its tiers by weight (8:4:2:1).
- **Leases.** Popping a URL writes a lease in the same atomic batch. Leases left by a stopped or crashed process go back to the queue on start without costing the URL a try. A lease older than 120 s is taken back during a run.
- **Exactly once.** Each output record is saved in the same atomic batch as the step that made it, and kept until a file holding it is on disk (see Output below). Tests kill the crawl process 5 times with JSON lines and 4 times with Parquet and WARC; every page is written exactly once.
- **Dedup and traps.** Canonical URLs (lowercase host, no fragment, no `utm_*`/`fbclid`/`gclid`/`ref`, sorted query) are checked against a Bloom filter (16 MiB for 10M URLs), then the seen-set on disk. `<link rel="canonical">` to an already-fetched page on the same domain stops link-following. Rejected before queueing: over 512 bytes, over 12 path segments, over 6 query parameters, binary extensions, repeating segments (`/a/b/a/b/`), calendar paths (`/cal/2026/01/02/`).
- **BEAST budgets.** Each registrable domain may admit `--default-domain-budget` URLs (default 100), checked before queueing. Links from other domains raise it, by 25% of the default per distinct referring domain up to 10×, but only after 5 pages and while at most 20% of its pages are near-duplicates (MinHash, `shingle.rs`).
- **OPIC.** Seeds start with 1.0 cash; a page splits its cash among its links, a cross-domain link getting a double share. Cash picks the tier, and a URL found again with more cash moves up.
- **Sitemaps.** `Sitemap:` lines in robots.txt are fetched as their own queue entries (same registrable domain only, one level of index nesting). `.xml` and `.xml.gz` are parsed as a stream, capped at 10 MiB decompressed and 10,000 entries per file, 10 files per domain.
- **Recrawl.** ETag, Last-Modified, content hash and fetch time are kept per URL. `--recrawl` queues every known page again with `If-None-Match`/`If-Modified-Since`; a `304` is recorded as unchanged and its body is never sent.
- **Politeness.** robots.txt per host (RFC 9309; 5 redirects; unreachable means disallow, host given up after 3 failures), one request per host at a time, then `max(1 s, Crawl-delay)`; hosts asking over 60 s are skipped. `429`/`503` wait for `Retry-After` (cap 10 min). Per-IP limits, SSRF checks on every address, DoH, and optional Web Bot Auth signing as in the census. Redirects are queued, not followed, so each target passes its own robots.txt and budget.
- **Our outage is not their fault.** When a request fails and no server has answered since it started, the crawler checks whether servers that answered before are still reachable. If not, the URL goes back without costing a try and the crawl pauses (5 s, doubling to 60 s), then probes with one request at a time. I added this after a live run hit a network drop: requests stalled in DNS, and the crawler started giving up on healthy hosts.
- **Stopping.** Ctrl+C, Ctrl+Break or SIGTERM: nothing new starts, running requests get 10 s, the rest are put back, and the output and store are synced.

**Live run.** 2026-12-20, 30 seeds (wikipedia.org, mozilla.org, python.org, gov.uk, arxiv.org, ...), 64 requests in flight, budget 60 pages per domain, DoH, unsigned. I ran it for 60 s, stopped it with Ctrl+C, resumed for 60 s, stopped it again, then resumed for 300 more page requests.

| | |
|---|---|
| Page requests | 3,086 in 3 runs (about 24/s while running) |
| Lines in `pages.jsonl` | 3,074, no URL repeated |
| Registrable domains reached | 1,007 |
| Link depth | 0: 47, 1: 856, 2: 1,145, 3: 788, 4: 218, 5: 20 |
| Statuses | 200: 2,357; redirects: 620; 403: 81; 404: 12 |
| Host-seconds with two requests to one host | 0 |
| Ctrl+C to exit | 9.0 s and 10.2 s (64 requests were running) |
| State on disk | 19 MB |

The first live run, before the outage check existed, stalled after 40 s with every request waiting on DNS, and the connection itself was down. I cannot tell whether the crawl's own load caused the drop; the crawl now survives it either way, and a test takes its fixture server down for 8 s mid-crawl.

### JavaScript rendering, output files, telemetry

```sh
cargo run --release -p drum-frontier --features deep -- crawl --state-dir crawl-state \
  --seeds seeds.txt --enable-js-fallback --max-js-per-domain 10 --js-workers 2 --out-format both
duckdb -c "select render_tier, count(*), sum(js_rescued::int) from 'crawl-state/pages-*.parquet' group by 1"
```

- **Two tiers (`js_tier.rs`).** Pages are read over plain HTTP. Only a page classified NEEDS_JS (almost no text, plus a script-shell marker) goes to headless Chromium, if its domain has budget left. The host gets its usual pause first, and the rendered HTML runs through the same extractor, classifier and near-duplicate check. `render_tier` is `http` or `cdp`; `js_rescued` means the render gave at least 250 characters of real text. **Bot challenges are never rendered**: using a browser to get past them would be evading a block.
- **Bounded.** Raw CDP over one WebSocket per browser, `--js-workers` browsers started on first need, four tabs in all, a fresh browser context per page, a 15 s deadline. A dead browser is started again; after three failed starts, or with no browser installed, the crawl warns and goes on over HTTP. On Windows a job object ends the browsers even if the crawler is killed.
- **Fenced.** Chromium's only network is a proxy inside the crawler, which resolves names through the same SSRF-checked DNS cache, so page scripts cannot reach loopback or private addresses. Images, fonts, styles, media and 26 tracker domains are refused before they are sent. The page may not navigate away, and requests to its own origin obey its robots.txt. Requests to other origins are not checked against theirs.
- **Output (`sink.rs`).** One writer thread behind a 256-record channel; when it is full, no new fetch starts. `parquet` (default): Zstd level 3, row groups of 1,000, a new file every 10,000 rows or 5 minutes, under a `.tmp` name until complete. `warc`: WARC 1.1, one gzip member per record, bodies as sent up to 512 KiB, `revisit` records for `304`. `both`, or `jsonl` for the old `pages.jsonl`. Each record is stored in the frontier in the same atomic step as the crawl, and deleted once a complete file holds it. That is why killing the process never loses or repeats a row, even though a half-written Parquet file cannot be read.
- **`simhash_cluster`** is the near-duplicate cluster within a domain. It comes from the crawler's MinHash sketches, not from SimHash.
- **Telemetry (`telemetry.rs`).** Every 5 s and at the end: p50/p95/p99 from HDR histograms for DNS, TLS, time to first byte, total and rendering; HTTP and Chromium page counts, rescue rate, `304` hit rate, queue depths on disk and in memory, budget and trap rejections, open sockets, memory. A small `hyper` connector times TLS apart from TCP. Cached lookups and reused connections are left out of the DNS and TLS percentiles rather than counted as zero.

**Live run.** 2026-12-21, the same 30 seeds, rendering on, `--out-format both`, 64 in flight. 45 s, then Ctrl+C: 829 page requests. DuckDB read 815 unique rows, and `warcio` verified the digest of every WARC record. Then I killed the crawler outright 28 s into a second run and resumed for 30 s: 1,095 unique URLs, the same set in both formats, and none of the 12 Chromium processes left behind.

| First run | p50 | p95 | p99 |
|---|---|---|---|
| DNS (uncached) | 134 ms | 709 ms | 1,802 ms |
| TLS handshake | 128 ms | 1,091 ms | 2,560 ms |
| Time to first byte | 260 ms | 1,431 ms | 3,647 ms |
| Whole request | 641 ms | 3,301 ms | 6,271 ms |

Rendering was rare: 13 attempts among 582 HTML pages. 12 rendered, 6 of them with at least 250 characters of text that plain HTTP had not shown (Auth0 Marketplace, scoop.sh, a NASA image page), at a median of 7.4 s each. The telemetry also showed up to 692 open sockets for 64 running requests. Connections idled for 10 s while hosts mostly came back later than that. Shorter idle times cut the sockets; fewer active hosts (see the 25,000-page run) then made the connections useful.

Tests (`deep/tests.rs`, `frontier/tests.rs`) run against local servers: multi-hop discovery and depth limit, strict per-host spacing, the budget cap on an endless site, trap rejection, gzip sitemap indexes with CDATA, `304` recrawl, Retry-After, canonical duplicates, bot walls, unreachable robots.txt, the network outage, Ctrl+C draining, `--max-pages` as a pause, lease recovery after a stop, and 25 simulated crashes plus 5 real process kills with nothing lost or repeated.

robots.txt files are kept in the frontier for up to 24 hours, as fetched, so a resumed run neither asks for them again nor misses a change of user agent. From two copies of one saved crawl (one run each, 30 s and then Ctrl+C), a resume without this made 291 page requests and 1,023 for robots.txt; with it, 711 and 79.

Limits: Memory in that run was 300 to 490 MB, not counting Chromium, with the mimalloc allocator that was the default then; see the trap farm section. One coordinator task owns the frontier; it spent 52 ms per minute in a 128-request run, so it is far from the bottleneck at these rates.

## Live Inspector API

`drum-frontier serve` (feature `serve`; the Docker image installs it as `web-kernel`) runs one URL through the crawler's own modules and streams each stage as Server-Sent Events. My [site](https://ktsomani.github.io) has a front end for it.

```sh
cargo run --release -p drum-frontier --features serve -- serve
curl -N 'http://localhost:8080/api/inspect?url=https://www.google.com/search?q=crawler'
curl http://localhost:8080/api/health   # {"status":"ok","cdp_enabled":false,"version":"0.1.0"}
```

| Event | What runs |
|---|---|
| `validation` | `url_norm`; scheme and port rule; timed DNS; SSRF check on every resolved address |
| `robots` | robots.txt (redirects followed and re-checked) and the RFC 9309 decision: matched `Allow`/`Disallow` rule, group, `Crawl-delay` |
| `signature` | RFC 9421 / Web Bot Auth headers for the page request: `Signature-Input`, `Signature`, Ed25519 `keyid`, `verified_locally` |
| `fetch` | pinned GET with DNS/TCP/TLS/TTFB/total timings, up to 3 redirect hops (each re-validated), `X-Robots-Tag` and meta robots, the classifier's JS decision (`http_only`, `cdp_escalated`, `cdp_skipped_disabled`) and CDP blocking stats |
| `frontier` | `url_norm` canonical URL, links deduplicated by key, crawl-trap URLs dropped with reasons, DRUM bucket |
| `extract` | clean text preview (4 KiB), extracted bytes, signal-to-HTML ratio |
| `done` / `error` | `done`: `ok`, `polite_stop` (0 page requests), `not_html`. `error`: `{ code, message }`, e.g. `ssrf_blocked`, `port_not_allowed`, `too_many_redirects`, `body_too_large`, `timeout` |

The server fetches URLs that strangers choose, so it is locked down:
- **Resolve, then pin.** Only `http`/`https` on ports 80 and 443. DNS is resolved once and every address is checked: loopback, RFC 1918, link-local (cloud metadata), CGNAT, unspecified, multicast, ULA, and IPv4-mapped and NAT64 forms of those. The inspector's own HTTP/1.1 client connects to the checked address and nothing else, so DNS rebinding cannot swap it. Redirects are followed by hand, and every hop goes through the same checks.
- **Rendering is fenced too.** With `ENABLE_CDP=true`, one page at a time is rendered by `cdp-escalator --pin-host host=ip`. Chromium can then reach only that host at that address: other names do not resolve, and every other request (IP literals, loopback) goes to a proxy that refuses it. A test shows a page reaching an internal server without the pin and failing with it.
- **Limits.** 2 MiB body cap (the read aborts), 8 s per inspection, 3 at once, a per-target-host cooldown, and 5 uncached inspections per client per 10 minutes (`429` + `Retry-After`; `Fly-Client-IP` is trusted only on Fly). Finished inspections are cached for 5 minutes (256 entries, LRU) and replayed without contacting the site.
- **Config** via `PORT`, `ALLOWED_ORIGINS` (CORS allowlist), `ENABLE_CDP`, `CDP_ESCALATOR` and `INSPECT_SIGN_KEY_PEM`. `Dockerfile` and `fly.toml` run it on one 512 MB machine with CDP off.

## Census: one polite pass over a Tranco list

`drum-frontier census` (feature `census`) surveys 100K–250K domains from one laptop in bounded memory, and `census-report` turns the results into `report.md` and `summary.json`.

**[Results for 100,000 domains](docs/census-100k.md)**: 24.5 minutes, 339 MB peak memory. 17% of sites that answered for robots.txt block at least one AI crawler without blocking crawlers in general, and Cloudflare's managed robots.txt accounts for a third of them.

```sh
cargo run --release -p drum-frontier --features census -- census \
  --input tranco.csv --limit 100000 --out census-out \
  --concurrency 200 --ip-max-inflight 4 --ip-delay-ms 75 --probe-llms-txt true \
  --sign-key bot.pem --signature-agent https://me.example/.well-known/http-message-signatures-directory
cargo run --release -p drum-frontier --features census -- census-report --input census-out/results.jsonl
```

Per domain, strictly in sequence: `robots.txt` (https, then http on a TLS/connect failure), optionally `GET /llms.txt` (4 KiB, validated), then `GET /` only if robots.txt allows it, signed with the existing RFC 9421 / Web Bot Auth signer. The homepage is extracted while it streams in, in one pass over the chunks (`lol_html` tokenizer plus one multi-pattern search), so its HTML is never held; what remains is one JSON line.

- **Two-level politeness, BUbiNG-style.** Each host gets 2–3 sequential requests. Each resolved IP has its own semaphore (`--ip-max-inflight`), a minimum gap between dispatches (`--ip-delay-ms`), and exponential backoff after a `429`/`503` (1 s, 2 s, 4 s, capped at 10 s). That way 3,000 parked domains on one shared-hosting IP get a trickle, not a burst. Redirects are followed one hop at a time, and each hop waits for its own address's slot and backoff. A global semaphore (200) keeps sockets well under a home router's NAT table.
- **DNS once.** A bounded cache (50K entries) keeps positive and negative answers, so a dead name is never asked twice. Entries live as long as their DNS records say, between 60 s and an hour. At most 64 lookups run at once, each gets 5 s and one retry: on a first 1K run, 200 simultaneous getaddrinfo calls on Windows turned youtube.com and netflix.com into 72 false DNS timeouts. A home ISP resolver under sustained load can also start answering NXDOMAIN for everything: on a 30K run that once wrote about 21,800 false "no such host" records in 15 s. So a circuit breaker watches the last 200 answers; above 70% failures it pauses all lookups (and with them all dispatch) and probes known-good names with backoff until they resolve again. Every NXDOMAIN is also held back and re-checked from scratch at the end of the run before it is written.
- **Choice of resolver.** `--dns-mode doh` (default) asks 1.1.1.1 and 9.9.9.9 over HTTPS from inside the process (`hickory-resolver`); `dot` does so over TLS, and `udp` asks 1.1.1.1, 8.8.8.8 and 9.9.9.9 in plain DNS. All three avoid ISP rate limits and, unless plain DNS is intercepted, DNS sinkholes. `system` uses the machine's resolver, and is the fallback if the public ones cannot be reached. A timeout or SERVFAIL moves on to the next resolver, and an NXDOMAIN needs a second resolver to agree, because Quad9 gives that answer for names on its blocklist. On one Tranco top-1K comparison from an Indian home connection, 19 of the 20 names that the ISP's resolver sent to a dead address reached a live server through `doh` (the other does not resolve), and timeouts fell from 88 to 51. Every address passes the same SSRF guard as the Live Inspector, on every redirect hop, including redirects to a literal IP.
- **Hard limits.** 3 s connect/TLS, 6 s per request, 3 redirects, 256 KiB robots.txt, and 512 KiB homepage bodies (the stream is dropped at the cap).
- **Measured per site.** Plain RFC 9309 verdicts at `/` for `*`, GPTBot, OAI-SearchBot, ClaudeBot, Claude-SearchBot, PerplexityBot, ExaSearchBot, Google-Extended, CCBot, Bytespider, Applebot-Extended and Amazonbot, and whether each bot is named. A web page served as robots.txt is counted apart, as a soft 404. Also: `Content-Signal` (incl. `use=`), IETF AIPREF `Content-Usage` (robots.txt rules and response header), Cloudflare's managed block, RSL `License:`, `llms.txt`, and `402` split into `crawler-price` (Pay Per Crawl) and `x402`. The existing classifier separates real content from `200` challenge walls, empty JS shells, SPA shells and near-empty pages (under 250 bytes of text). A scan looks for instruction-override phrases in comments or hidden elements and stores a 120-character redacted snippet. The CDN is read from headers.
- **Near-duplicates (Broder 1997).** Text is normalized: digit-bearing tokens are dropped, so dates and ray IDs don't split a template. It is cut into 5-word shingles and sketched as 16 × u32 MinHash (64 bytes per page). The report bands sketches 8 × 2 for LSH, verifies candidates at Jaccard ≥ 0.75 and merges them with union-find. Within a bucket, each page is compared with the first page and with the previous one, so 10,000 identical parked pages cost 20,000 comparisons, not 50 million.
- **Crash-safe resume.** On start, an existing `results.jsonl` is scanned into a set of 8-byte hashes, a torn last line is truncated, and finished domains are skipped. `telemetry.jsonl` (every 5 s) records completed domains, rate, active tasks, current and peak RSS, unique IPs, IP backoff events and error rate. The report sums wall time across resumed runs.

### v1 against v2, 5,000 domains

The same top 5,000 Tranco domains (`YZQXG`), one laptop and home connection, 200 in flight, runs alternated v1, v2, v2, v1 on 20 December 2026. Each figure is the mean of two runs.

| | v1 (`--dns-mode system`) | v2 (`--dns-mode doh`, mimalloc) |
|---|---|---|
| Wall time | 93 s | 80 s |
| Domains/s | 54 | 62 |
| Peak RSS | 247 MB | 306 MB |
| DNS errors | 0.51% | 0.17% |
| Timeouts | 8.7% | 6.1% |
| `TIME_WAIT` peak | 4,266 | 4,459 |

- **mimalloc costs memory here.** v2 with the Windows allocator, now the default, peaked at 259 MB in one run, with the same DNS error rate.
- **Speed is within the noise of the network.** The two v2 runs took 90 s and 70 s. The DNS gain is steadier: 105 domains that the ISP's resolver sent to a dead address resolved normally in v2.
- **Streaming did not lower the peak.** Page bodies were not what filled memory, and what does is not yet known.
- **Classifications agree** on 99.4% of pages fetched by both, the same as between two v1 runs. On 30 of 2,707 pages (1.1%) v2 consistently reads more text: v1 dropped everything after a stray quote inside a tag.

An end-to-end test runs the census against nine local fixture sites. It checks robots gating (a `Disallow: /` site never gets `GET /`), signing, `402`/`429`/challenge/injection detection, resume and the report.

## Key engineering decisions and bugs caught

- **Crash-safe DRUM without a database.** Each bucket is merged sequentially: sorted batch + sorted `bucket_XX.bin` → `.tmp`, `sync_all()`, atomic rename, and only then are new URLs reported. Buffers are charged against a hard RAM ceiling and allocated once per bucket. An earlier version grew them by doubling and measured 110 MiB of process RSS under a 64 MiB ceiling, because the allocator kept every outgrown block.
- **Web Bot Auth signing, checked against `draft-ietf-webbotauth-httpsig-protocol-01` (Oct 2026).** Ed25519 RFC 9421 signatures with a Structured Field Dictionary `Signature-Agent` (`sig1="https://…"`), the member covered as `"signature-agent";key="sig1"`, `tag="web-bot-auth"`, and `expires` capped at 24 h (default 5 min). Unit tests reproduce the RFC 9421 §B.2.6 signature and the RFC 8037 thumbprint exactly.
- **Fixed re-crawl starvation behind `304` hubs.** A `304` has no body, so an unchanged hub hid every page behind it on re-crawls. Revisit state (`delta.tsv`) now stores URLs, and a regression test covers it. Redirects are never followed inline: `Location` goes back through `url_norm` → DRUM → scheduler → `RobotsCache` like any link.
- **No CAPTCHA false positives on short real articles.** Widget signals (a reCAPTCHA div, a challenge script) count only on pages under 250 characters of text; bot-wall wording counts up to 1,500. A domain is dropped after 2 bot walls. Nothing attempts a bypass: walls are recorded and passed through as `SKIPPED_BOT_WALL`.
- **Never more permissive than the site meant.** robots.txt: a group for our crawler wins outright; without one, a URL must be allowed by `*` *and* by any Googlebot/Bingbot groups, so "block everyone, admit Googlebot" keeps us out. `noindex` (meta robots, a meta tag naming our crawler, or `X-Robots-Tag`) is honored: the page is still fetched and its links followed, but it is written as a tombstone (`"noindex": true`, no text) and never sent for rendering.
- **Prioritized scheduling with displacement.** Within a host, URLs are scored (shallow and clean first; pagination, sort/session parameters and date archives last). Across hosts, a coverage bonus shrinks with each page already fetched from a host. When a domain's page budget is full, a better URL replaces its worst unfetched one, so the cap buys a domain's best pages rather than its first. Politeness is untouched, and `--fifo` keeps arrival order for A/B runs.
- **Hybrid raw-CDP blocking.** `Network.setBlockedURLs` with `urlPatterns` blocks inside Chromium (no IPC). `Fetch.enable` is scoped to Image/Font/Media/Stylesheet at the request stage, which catches extensionless CDN assets. `serviceWorkers: "block"` stops service workers from bypassing both, and `page.route()` is never used. In the table above, hybrid needs half of resource-only's CDP pauses (20 vs 40).

## Reproduce

```sh
# Rust: 317 tests with all features (4 need Chrome or Chromium and skip without it); 82 in the default build
cargo test --all-features
cargo test
cargo clippy --all-targets --all-features -- -D warnings

# TypeScript: 19 end-to-end tests against local Node servers
cd cdp-escalator && npm ci && npx playwright install chromium && npm test && cd ..

# Build, crawl the fixture twice (signed), benchmark the four CDP modes
scripts/run_hybrid_bench.sh
scripts/run_hybrid_bench.sh --seeds my-permitted-urls.txt --user-agent "mybot/1.0 (+https://me.example/bot)"

# DRUM alone, and DRUM vs SQLite on a free Common Crawl slice
cargo run --release -p drum-frontier -- bench-synth --count 5000000 --ram-mb 64
curl -fL -r 0-104857599 -o cdx-00000-100mb.gz \
  https://data.commoncrawl.org/cc-index/collections/CC-MAIN-2026-47/indexes/cdx-00000.gz
cargo run --release -p drum-frontier --features bench-cc -- bench-cc cdx-00000-100mb.gz --ram-mb 64
```

Needs Rust, Node ≥ 22, npm and `openssl` (for the throwaway signing key, created under `/tmp` and deleted when the script exits). The script honors `CARGO_TARGET_DIR`. A first build compiles reqwest/rustls (and bundled SQLite for `bench-cc`), so it takes longer than later runs.

## Layout

```
crates/drum-frontier/   url_norm, drum, crawl/ (robots, scheduler, delta, signing, stream, classify), inspect (SSE API),
                        census/ (signals, report), frontier/ (Mercator tiers on fjall, leases, budgets, sitemaps),
                        deep (resumable crawl), js_tier (CDP), sink/ (Parquet, WARC),
                        telemetry, http, politeness, shingle, net_guard, CLI
cdp-escalator/          TypeScript + Playwright: render NEEDS_JS, pass SOFT_BLOCKED through
                        examples/trap_farm (hostile test web), examples/bench_report
benchmarks/             run_v2_bench.ps1 and its results
scripts/                run_hybrid_bench.sh, fixture-server.mjs
docs/census-100k.md     what the 100,000-domain census found
ARCHITECTURE.md         single-node limits and the path to 100M+ pages/day
Dockerfile, fly.toml    container and Fly.io config for the inspect API
```

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.
