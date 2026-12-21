# Benchmark B: live multi-hop crawl

All 2 checks passed.

| check | measured |  |
|---|---|---|
| no record twice | 24,046 rows, 24,046 URLs | pass |
| at most one page a second per host | at most 1 within one clock second | pass |

Live web, seeds: the first 500 Tranco domains. 13th Gen Intel(R) Core(TM) i7-1355U, 8 GB RAM (1116 MB free at the start), Windows, on battery; 2026-12-21, commit 78e1fa8.

|  |  |
|---|---|
| page requests | 25,000 |
| wall time | 715 s |
| pages/s, whole run | 35.0 |
| pages/s, busiest 10 s | 68.5 |
| answered 200 | 19,093 |
| hosts | 2,312 |
| robots.txt requests | 3,329 |
| peak RSS | 398 MB |
| peak private memory | 387 MB |
| peak open sockets | 559 |
| peak `TIME_WAIT` | 4,104 |
| Parquet | 56.6 MB, 3.04x compression |
| HTTP / fetch errors | 644 / 28 |
| pauses for our own network | 0 |

| ms | requests | p50 | p95 | p99 |
|---|---|---|---|---|
| DNS (uncached) | 5,990 | 396.5 | 1684.5 | 3883.0 |
| TLS handshake | 29,355 | 308.2 | 1612.8 | 3739.6 |
| first byte | 30,300 | 647.7 | 2527.2 | 6582.3 |
| whole request | 30,300 | 1637.4 | 7295.0 | 15007.7 |
