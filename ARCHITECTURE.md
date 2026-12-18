# Architecture: single-node limits and scaling paths

The system today is one process with one coordinator task that owns all state (DRUM, scheduler, revisit store, outputs), plus up to `concurrency` fetch tasks and a separate Chromium pool. This page lists what stops scaling first and how each part changes for a 100M+ pages/day deployment.

**(a) Revisit state (`delta.tsv`).** Today the whole file is read into a `HashMap` at startup and appended to per fetch. Memory is one entry per URL ever fetched (validators, SimHash, URL, depth). That is fine for local runs and tens of millions of URLs. At 100M+ URLs the map no longer fits a node's RAM, and a flat-file reload costs minutes. In production, revisit records are partitioned by the same top-bits hash buckets as DRUM, sorted by key within each bucket. A revisit pass sorts the bucket's due URLs by key and stream-merges them against that bucket's validator file, the same sequential merge DRUM already does. RAM stays bounded by one batch, and validator updates are written as a new bucket file with temp file + `sync_all()` + rename.

**(b) Horizontal frontier sharding.** Assign each registrable domain (`url_norm`'s `registrable_domain`, falling back to the host) to one node by consistent hashing. Everything politeness-related is keyed by domain or host, so `RobotsCache`, per-host "not before" timers and STAR/BEAST budgets stay local to one node with no cross-node locks. A node that discovers a link to a domain it doesn't own sends it to the owning node in batches; the receiver runs it through its own DRUM. STAR referrer counts travel with those batches. Rebalancing moves whole domains: DRUM buckets and revisit files for the moved range, robots cache optional.

**(c) Signature scope (Web Bot Auth).** We sign `@method`, `@authority`, `@path` and the `"signature-agent";key="sig1"` member. A captured signature therefore replays only against the same host, method and path, and only until `expires` (default 5 min, cap 24 h). The working-group draft's minimum is `@authority` plus the Signature-Agent member. That minimum lets a crawler sign once per host per validity window and reuse the signature across paths, which removes an Ed25519 signature per request at very high QPS, at the cost of replay against any path on that host until expiry. At our rates the per-request signing cost is negligible, so we keep the stricter scope. A high-QPS fleet would choose per host.

**(d) Browser and CDP bottlenecks.**
- Cross-site iframes run out of process (OOPIFs). `Network.setBlockedURLs` and `Fetch.enable` apply per CDP target, so today they do not cover those frames. Fixes: `Target.setAutoAttach` with `flatten: true`, applying the same blocking to each attached target, or filtering at a forward proxy.
- Long-lived Chromium processes accumulate V8/Blink memory. We already use a fresh context per page; the browser itself should also be recycled every N pages or above an RSS threshold.
- At high fetch rates, DNS resolution saturates first: a local caching resolver plus a per-node in-process cache is needed. TLS handshakes dominate per-request CPU unless sessions are reused, so connection pools should be per host and kept warm.
- One coordinator task is the single-node ceiling for scheduling. Sharding (b) removes the need to make it concurrent.

**(e) Poisoning protection.** A crawler that stores whatever returns `200` will overwrite good documents with bot walls and empty SPA shells. Downstream search and embedding pipelines then index "Just a moment..." or a blank page under the real URL. The classifier blocks this at the source:
- `SOFT_BLOCKED` (a 200 that is a challenge) and `NEEDS_JS` (an empty shell) rows in `pages.jsonl` carry their class and no text. A consumer that only accepts `OK_HTML` as content keeps its previous version of the document.
- Bot walls never touch revisit state. A `NEEDS_JS` page stores its validators so re-crawls revisit it, but with SimHash 0. A production store should keep the last good SimHash instead; this is a known gap.
- cdp-escalator applies the same check to the rendered DOM. A page that turns into a challenge after JavaScript runs is recorded as `POST_JS_BLOCKED`, not as content.
- Bot walls are never rendered or retried around. The domain is dropped after 2.

**Known gaps at this size.** Robots.txt fetch failures disallow the host for 10 minutes rather than retrying sooner. Text extraction in the crawler is a small purpose-built scanner, not a full HTML parser. Crawls are only verified on Windows.
