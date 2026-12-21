# Benchmark A: trap farm

All 12 checks passed.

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

500 simulated domains on one local port, 45,000 ordinary pages among endless and broken ones. 13th Gen Intel(R) Core(TM) i7-1355U, 8 GB RAM (1531 MB free at the start), Windows, on mains power; 2026-12-21, commit 705a0f9.

## Runs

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

- **Rendering is not free.** Wall time hides its cost, because every run ends with a minute of tarpits running into their 15 s timeouts while rendering catches up. 95% of pages were in after 29 s with rendering and 21 s without (+37%): here Chromium and the crawler compete for the same cores.
- Both comparisons use the means of 3 runs with and 3 without rendering, taken in turns. Seconds to 95%, run by run: 29, 28, 29 with, 21, 20, 22 without.
- 250 pages rendered at p50 672 ms, 1,000 shells were over their domain's budget.
- 35,143 URLs refused by budget, 3,750 as traps by their form, 2,000 by robots.txt.
- Parquet: 42.4 MB for the 106,775 rows of both crawls, 2.8 times smaller than uncompressed.

## Per kind of site (first run, as logged by the farm)

| kind | sites | distinct pages per site | page requests |
|---|---|---|---|
| content | 300 | 150 | 45,000 |
| limited | 25 | 41 | 1,225 |
| neardup | 50 | 50 | 2,500 |
| redirect | 25 | 43 | 1,075 |
| spa | 25 | 50 | 1,500 |
| tarpit | 25 | 5 | 150 |
| trap | 50 | 50 | 2,500 |
