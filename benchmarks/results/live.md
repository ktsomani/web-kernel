# Benchmark B: live multi-hop crawl

All 2 checks passed.

| check | measured |  |
|---|---|---|
| no record twice | 24,456 rows, 24,456 URLs | pass |
| at most one page a second per host | at most 1 within one clock second | pass |

Live web, seeds: the first 500 Tranco domains. 13th Gen Intel(R) Core(TM) i7-1355U, 8 GB RAM (2777 MB free at the start), Windows, on battery; 2026-12-21, commit 6b57829 (the only local change was the previous version of this report).

|  |  |
|---|---|
| page requests | 25,000 |
| wall time | 415 s |
| pages/s, whole run | 60.2 |
| pages/s, busiest 10 s | 102.9 |
| answered 200 | 20,129 |
| hosts | 828 |
| robots.txt requests | 1,467 |
| peak RSS | 327 MB |
| peak private memory | 332 MB |
| peak open sockets | 392 |
| peak `TIME_WAIT` | 482 |
| Parquet | 54.7 MB, 3.23x compression |
| HTTP / fetch errors | 543 / 22 |
| pauses for our own network | 0 |

| ms | requests | p50 | p95 | p99 |
|---|---|---|---|---|
| DNS query (cache misses only) | 1,481 | 260.6 | 1852.4 | 3076.1 |
| wait for a DNS slot (misses only) | 1,481 | 0.0 | 446.7 | 800.3 |
| TLS handshake (new connections only) | 3,019 | 174.5 | 1073.2 | 2189.3 |
| first byte | 27,493 | 464.1 | 1757.2 | 5029.9 |
| whole request | 27,493 | 599.0 | 4329.5 | 15007.7 |

- **DNS:** 94.6% of 27,493 requests (robots.txt and sitemaps included) found their address in the cache, in well under a millisecond; these are not in the DNS rows. Of 1,689 lookups, 522 were for names whose record had expired (records are kept for their TTL, 1 to 60 minutes).
- **Connections:** 89.0% of requests needed no TLS handshake, nearly all because they reused a connection.
