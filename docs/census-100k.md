# What 100,000 popular websites tell AI crawlers

On 20 December 2026 I visited the top 100,000 domains of the [Tranco list](https://tranco-list.eu) (ID `YZQXG`) once each, from one laptop on a home connection in India. The crawler read each site's robots.txt, looked for an `llms.txt`, and fetched the homepage only if robots.txt allowed it.

**17% of sites that answered for robots.txt shut out at least one AI crawler while leaving the door open to crawlers in general.** About a third of those use a robots.txt managed by Cloudflare, so part of what looks like many separate decisions is one company's product setting.

| | |
|---|---|
| Domains | 100,000 |
| Time | 24.5 minutes, 68 domains/s |
| Peak memory | 339 MB |
| Servers contacted | 57,410 IP addresses |
| Answered for robots.txt | 61,192 |
| Homepage answered | 74,265 |

## Who gets blocked

Share of sites whose robots.txt disallows the homepage for each bot, following RFC 9309: the bot's own group if there is one, otherwise `*`.

| Bot | Top 1,000 | 1,001–10,000 | 10,001–100,000 | All |
|---|---|---|---|---|
| CCBot | 21.2% | 17.6% | 16.5% | 16.7% |
| GPTBot | 19.2% | 16.4% | 16.6% | 16.6% |
| Bytespider | 22.2% | 17.4% | 16.4% | 16.5% |
| ClaudeBot | 19.5% | 15.7% | 15.6% | 15.6% |
| Amazonbot | 14.8% | 14.2% | 14.5% | 14.5% |
| Google-Extended | 16.1% | 13.8% | 14.2% | 14.2% |
| Applebot-Extended | 16.5% | 14.0% | 14.2% | 14.2% |
| PerplexityBot | 14.9% | 9.3% | 6.9% | 7.2% |
| ExaSearchBot | 8.5% | 5.0% | 4.0% | 4.1% |
| every crawler (`*`) | 6.5% | 3.6% | 3.2% | 3.2% |
| *Sites in tier* | *589* | *5,713* | *54,890* | *61,192* |

- **Selective blocking is far more common than blocking everyone.** 10,419 sites (17.0%) block at least one of the nine AI bots but not `*`. Only 1,983 (3.2%) block `*`.
- **Cloudflare accounts for 35% of it.** Its managed robots.txt appears on 3,643 sites, and 98.5% of those block GPTBot. Without them, selective blocking falls from 17.0% to 11.1% of sites.
- **PerplexityBot and ExaSearchBot are blocked much less.** The most common selective set, on 3,852 sites, is the other seven bots.

## Newer signals

| Signal | Sites |
|---|---|
| Valid `llms.txt` | 10,570 of 74,896 checked (14.1%) |
| `Content-Signal` in robots.txt | 5,080 |
| ... saying `ai-train=no` / `ai-train=yes` | 4,331 / 713 |
| RSL `License:` in robots.txt | 97 |
| HTTP 402 on the homepage | 18, none recognised as Pay Per Crawl or x402 |

- **`llms.txt` needs checking, not just a 200.** Another 5,231 sites redirected the request elsewhere and 4,140 sent the wrong content type, usually a normal web page. Counting those would nearly double the total.
- **`Content-Signal` is mostly Cloudflare too.** 3,642 of the 5,080 sites use its managed file.
- **Hidden instructions to AI agents are rare.** 14 domains had text matching my phrases inside comments or hidden elements. Read by hand, some try to override the reader's instructions, some politely point agents to a Markdown version, and at least one is a false positive.

## What the homepages return

| Result | Domains |
|---|---|
| Page with real text | 52,440 |
| Domain does not resolve | 13,370 |
| 403 Forbidden | 11,025 |
| Timed out | 7,027 |
| Near-empty page (under 250 bytes of text) | 3,330 |
| Needs JavaScript to show text | 3,368 |
| Kept out by robots.txt | 2,139 |
| Bot challenge sent as a success | at least 1,014 |
| Everything else | 6,287 |

Of the 60,316 pages I could fingerprint, 7.3% sit in groups of three or more near-identical pages: one company's regional sites, parked domains, expired registrations and default server pages.

## The run that lied

An earlier run over 30,000 domains finished suspiciously fast. After 75 seconds my internet provider's DNS resolver had started answering "no such host" to everything, and the crawler believed it. It wrote 26,757 such records. **About 21,800 were false:** those names resolved in the later run.

Nothing had crashed, and the output looked complete. Three changes came out of it:

1. **Stop when the answers stop making sense.** If 70% of the last 200 lookups fail, all work pauses until names that resolved earlier resolve again.
2. **Don't write a "does not exist" until it is checked twice.** Those names are held back and asked again at the end.
3. **Use another resolver.** The 100K run used DNS over HTTPS. The pause never triggered, and the second check changed 11 of 13,381 answers.

My first fix had its own bug: the second check used missing names to test whether DNS was healthy, so it would have paused forever on a large run. A 1,000-domain trial was too small to show it. There is now a test that hangs on the old code.

## What these numbers cannot tell you

- **One place, one moment.** Some sites treat a home connection in India differently. A timeout means "did not answer me", not "down".
- **The blocking rates are slightly low.** They are shares of sites that answered for robots.txt, and some answer with an ordinary web page. In a random sample of 400, 33 did, and 354 were real robots files. Counting only real files, 17.0% would be about 19%.
- **robots.txt is a request.** This measures what sites ask for, not what crawlers do, nor what firewalls enforce.
- **Challenges are undercounted.** The classifier learned several more bot walls after this run. Many of those pages are in the near-empty row, and about 30 longer ones still count as real text.
- **Domains are not companies.** One owner can have hundreds, and the list includes infrastructure names that never had a website.

## How it behaved

Each site got one request at a time: robots.txt, `llms.txt`, homepage. Each IP address got at most four at once, at least 75 ms apart, backing off after a 429 or 503 (909 times in this run). In this version, a redirect to a different server fell outside that per-address limit. The crawler identified itself, obeyed robots.txt and made no attempt to get past a bot wall. Requests were not cryptographically signed.

## Run it yourself

```sh
curl -fLo tranco.csv https://tranco-list.eu/download/YZQXG/100000
cargo run --release -p drum-frontier --features census -- census \
  --input tranco.csv --out census-out --dns-mode doh --probe-llms-txt true
cargo run --release -p drum-frontier --features census -- census-report \
  --input census-out/results.jsonl
```

Expect different numbers: sites change, and current code recognises more bot walls than the version used here (`74c6c0f`). The design is described in the [README](../README.md#census-one-polite-pass-over-a-tranco-list).
