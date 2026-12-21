# Benchmark A: trap farm

All 12 checks passed.

| check | measured |  |
|---|---|---|
| at least 50,000 page requests | 53,700 | pass |
| every endless site stops at exactly 50 pages | 50 to 50 pages on 600 sites in 6 crawls | pass |
| no request to a disallowed URL | 0 | pass |
| never two requests at once to one host | at most 1 | pass |
| peak memory of the crawler under 450 MB, in any run | 213 MB resident, 311 MB private | pass |
| over 80% of rendered shells give text | 100.0% of 250 | pass |
| rendering adds under 15% wall time | +1.9% (81 s against 80 s) | pass |
| over 90% of conditional requests answered 304 | 100.0% of 48,775 (91.0% of all page requests) | pass |
| no record twice after 2 Ctrl+C stops | 53,400 rows, 53,400 URLs | pass |
| no ordinary page lost after 2 Ctrl+C stops | 0 of 45,000 missing | pass |
| no ordinary page lost without a stop | 0 of 45,000 missing | pass |
| budgets hold across the stops | 50 on every endless site | pass |

500 simulated domains on one local port, 45,000 ordinary pages among endless and broken ones. 13th Gen Intel(R) Core(TM) i7-1355U, 8 GB RAM (1115 MB free at the start), Windows, on battery; 2026-12-21, commit 9bcca8a.

## Runs

|  | with rendering | without | recrawl |
|---|---|---|---|
| page requests | 53,700 | 53,700 | 53,575 |
| wall time | 83 s | 80 s | 33 s |
| 95% of pages in after | 72 s | 25 s | 19 s |
| pages/s, busiest 10 s | 916 | 2,434 | 2,902 |
| first byte p50 / p95 / p99 | 2.7 / 11.5 / 19.6 ms | 3.0 / 9.8 / 14.5 ms | 1.9 / 7.8 / 11.2 ms |
| whole request p50 / p95 / p99 | 3.1 / 12.4 / 32.0 ms | 3.2 / 10.3 / 18.9 ms | 1.9 / 8.2 / 13.2 ms |
| peak RSS, crawler | 188 MB | 206 MB | 184 MB |
| peak private memory, crawler | 289 MB | 297 MB | 276 MB |
| peak RSS, Chromium | 1,500 MB | 0 MB | 0 MB |
| peak open sockets | 502 | 500 | 500 |
| peak `TIME_WAIT` | 1,290 | 1,560 | 684 |

- **Rendering is not free.** Wall time hides its cost, because every run ends with a minute of tarpits running into their 15 s timeouts while rendering catches up. 95% of pages were in after 46 s with rendering and 24 s without (+96%): here Chromium and the crawler compete for the same cores.
- Both comparisons use the means of 3 runs with and 3 without rendering, taken in turns. Seconds to 95%, run by run: 72, 36, 31 with, 25, 24, 22 without.
- 250 pages rendered at p50 866 ms, 1,000 shells were over their domain's budget.
- 35,192 URLs refused by budget, 3,750 as traps by their form, 2,000 by robots.txt.
- Parquet: 42.5 MB for the 106,775 rows of both crawls, 2.8 times smaller than uncompressed.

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
