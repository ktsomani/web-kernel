import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, type Browser } from "playwright";

import { BLOCK_MODES, type BlockMode } from "../src/blocking.js";
import { benchmarkModes, percentile, textMatches } from "../src/benchmark.js";
import { escalateFile, escalateRows, parseEscalateJsonl, runPool } from "../src/pipeline.js";
import { DEFAULT_RENDER, renderUrl, type RenderResult } from "../src/render.js";
import { checkWall } from "../src/wall.js";
import { ARTICLE, ARTICLE_TEXT, SIZES, startServer, type TestServer } from "./server.js";

const OPTS = { ...DEFAULT_RENDER, navTimeoutMs: 8_000, hydrateTimeoutMs: 5_000 };

/** Subresource paths by class (see test/server.ts). */
const A = ["/hero.png", "/site.css"];
const B = ["/cdn/img?id=99", "/cdn/typeface?v=4"];
const C = ["/analytics/collect.js"];
const D = "/api/article";

let server: TestServer;
let browser: Browser;
const byMode = new Map<BlockMode, { r: RenderResult; hits: Map<string, number> }>();

before(async () => {
  server = await startServer();
  browser = await chromium.launch({ headless: true });
  // Render the SPA once per mode, recording what reached the server.
  for (const mode of BLOCK_MODES) {
    server.reset();
    const r = await renderUrl(browser, `${server.base}/spa`, "NEEDS_JS", { ...OPTS, blockMode: mode });
    const hits = new Map<string, number>();
    for (const h of server.hits) hits.set(h.path, (hits.get(h.path) ?? 0) + 1);
    byMode.set(mode, { r, hits });
  }
});

after(async () => {
  await browser?.close();
  await server?.close();
});

function run(mode: BlockMode) {
  const v = byMode.get(mode);
  assert.ok(v, `no run for ${mode}`);
  return v;
}

const reached = (hits: Map<string, number>, paths: string[]) => paths.filter((p) => hits.has(p));

describe("block modes against the SPA", () => {
  it("none: everything downloads, nothing is blocked or paused", () => {
    const { r, hits } = run("none");
    assert.equal(r.status, "RENDERED", r.reason ?? "");
    assert.deepEqual(reached(hits, [...A, ...B, ...C, D]), [...A, ...B, ...C, D]);
    assert.equal(r.blocked_by_url, 0);
    assert.equal(r.cdp_pauses, 0);
    assert.equal(r.text, ARTICLE_TEXT);
  });

  it("url-only: blocks (a) and (c) in Chromium with zero CDP pauses, leaks (b)", () => {
    const { r, hits } = run("url-only");
    assert.equal(r.debug?.urlBlockApi, "urlPatterns");
    assert.deepEqual(reached(hits, [...A, ...C]), [], "extension assets and tracker must not reach the server");
    assert.deepEqual(reached(hits, B), B, "extensionless CDN payloads slip past URL patterns");
    assert.equal(r.cdp_pauses, 0);
    assert.equal(r.blocked_by_resource_type, 0);
    assert.equal(r.blocked_by_url, A.length + C.length);
    assert.ok(hits.has(D));
    assert.equal(r.text, ARTICLE_TEXT);
  });

  it("resource-only: blocks (a) and (b) by type, never pauses (d), leaks (c)", () => {
    const { r, hits } = run("resource-only");
    assert.deepEqual(reached(hits, [...A, ...B]), []);
    assert.deepEqual(reached(hits, C), C, "a tracker script is a Script: not intercepted");
    assert.ok(hits.has(D));
    const paused = r.debug?.pausedUrls ?? [];
    assert.ok(!paused.some((u) => u.includes(D)), `data fetch was paused: ${paused.join(", ")}`);
    for (const t of r.debug?.pausedTypes ?? []) assert.ok(["Image", "Font", "Media", "Stylesheet"].includes(t), t);
    assert.equal(r.cdp_pauses, A.length + B.length);
    assert.equal(r.blocked_by_resource_type, r.cdp_pauses);
    assert.equal(r.blocked_by_url, 0, "Fetch failures are not counted as URL blocks");
    assert.equal(r.text, ARTICLE_TEXT);
  });

  it("hybrid: blocks (a), (b) and (c), never pauses (d), lowest bytes, exact text", () => {
    const { r, hits } = run("hybrid");
    assert.deepEqual(reached(hits, [...A, ...B, ...C]), []);
    assert.ok(hits.has(D));
    const paused = r.debug?.pausedUrls ?? [];
    assert.ok(!paused.some((u) => u.includes(D)));
    // URL patterns catch (a) and (c) inside Chromium; only (b) costs a pause.
    assert.equal(r.blocked_by_url, A.length + C.length);
    assert.equal(r.cdp_pauses, B.length);
    assert.deepEqual(paused.map((u) => new URL(u).pathname + new URL(u).search).sort(), [...B].sort());
    for (const mode of ["none", "url-only", "resource-only"] as const) {
      assert.ok(r.bytes_downloaded < run(mode).r.bytes_downloaded, `hybrid ${r.bytes_downloaded} vs ${mode} ${run(mode).r.bytes_downloaded}`);
    }
    assert.equal(r.title, ARTICLE.title);
    assert.equal(r.text, ARTICLE_TEXT);
    assert.equal(r.text_chars, ARTICLE_TEXT.length);
  });

  it("byte counts reflect what each mode let through", () => {
    const none = run("none").r.bytes_downloaded;
    // none counts every payload byte (headers on top); hybrid avoids all of them.
    const payload = Object.values(SIZES).reduce((a, b) => a + b, 0);
    assert.ok(none >= payload, `none counted ${none} < ${payload} payload bytes`);
    assert.ok(none - run("hybrid").r.bytes_downloaded >= payload, `saved ${none - run("hybrid").r.bytes_downloaded}`);
    assert.ok(run("url-only").r.bytes_downloaded < none);
    assert.ok(run("resource-only").r.bytes_downloaded < none);
  });
});

describe("pipeline", () => {
  it("passes SOFT_BLOCKED through with zero requests and renders only NEEDS_JS", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cdp-escalator-"));
    try {
      const input = join(dir, "escalate.jsonl");
      const output = join(dir, "escalated_results.jsonl");
      await writeFile(
        input,
        [
          { url: `${server.base}/spa`, class: "NEEDS_JS", status: 200, reasons: ["empty #root"], text_chars: 0, title: null, fetched: 1 },
          { url: `${server.base}/walled`, class: "SOFT_BLOCKED", status: 200, reasons: ["Cloudflare challenge"], text_chars: 0, title: "Just a moment...", fetched: 1 },
          { url: `${server.base}/challenge`, class: "NEEDS_JS", status: 200, reasons: ["empty #root"], text_chars: 0, title: null, fetched: 1 },
        ]
          .map((r) => JSON.stringify(r))
          .join("\n") + "\nnot json\n",
      );
      server.reset();
      const { results, parseErrors } = await escalateFile(input, output, { render: OPTS, concurrency: 4, browser });
      assert.equal(server.count("/walled"), 0, "a SOFT_BLOCKED URL must never be requested");
      assert.equal(parseErrors.length, 1);

      const lines = (await readFile(output, "utf8")).trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
      assert.deepEqual(lines.map((l) => l.status), ["RENDERED", "SKIPPED_BOT_WALL", "POST_JS_BLOCKED"], "input order kept");
      assert.deepEqual(Object.keys(lines[0] ?? {}), [
        "url", "input_class", "block_mode", "status", "title", "text_chars", "render_ms",
        "bytes_downloaded", "blocked_by_url", "blocked_by_resource_type", "cdp_pauses", "reason",
      ]);
      const wall = lines[1] ?? {};
      assert.equal(wall.input_class, "SOFT_BLOCKED");
      assert.equal(wall.block_mode, null);
      assert.equal(wall.bytes_downloaded, 0);
      assert.equal(results[0]?.text, ARTICLE_TEXT);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("never launches Chromium when every row is a bot wall", async () => {
    let launches = 0;
    const rows = parseEscalateJsonl(`{"url":"${server.base}/walled","class":"SOFT_BLOCKED"}\n`).rows;
    server.reset();
    const out = await escalateRows(rows, {
      render: OPTS,
      concurrency: 4,
      launch: async () => {
        launches += 1;
        return browser;
      },
    });
    assert.equal(launches, 0);
    assert.equal(out[0]?.status, "SKIPPED_BOT_WALL");
    assert.equal(server.hits.length, 0);
  });
});

describe("post-JS challenge", () => {
  it("a page that turns into a bot wall after JS is POST_JS_BLOCKED", async () => {
    const r = await renderUrl(browser, `${server.base}/challenge`, "NEEDS_JS", { ...OPTS, blockMode: "hybrid" });
    assert.equal(r.status, "POST_JS_BLOCKED");
    assert.equal(r.title, "Just a moment...");
    assert.match(r.reason ?? "", /bot-wall page title/);
    assert.match(r.reason ?? "", /verify you are human/);
  });
});

describe("real-web regressions", () => {
  it("reads text inside open shadow roots and slots, skipping hidden parts", async () => {
    const r = await renderUrl(browser, `${server.base}/shadow`, "NEEDS_JS", { ...OPTS, blockMode: "hybrid" });
    assert.equal(r.status, "RENDERED", r.reason ?? "");
    assert.equal(r.title, "Shadow article");
    assert.ok(r.text.startsWith("Slotted heading\n"), r.text.slice(0, 80));
    for (const p of ARTICLE.paragraphs) assert.ok(r.text.includes(p));
    assert.ok(!r.text.includes("HIDDEN SHADOW TEXT"));
  });

  it("follows a client-side redirect instead of failing", async () => {
    const r = await renderUrl(browser, `${server.base}/jsredirect`, "NEEDS_JS", { ...OPTS, blockMode: "hybrid" });
    assert.equal(r.status, "RENDERED", r.reason ?? "");
    assert.equal(r.text, ARTICLE_TEXT);
    assert.match(r.reason ?? "", /^ended at http:\/\/127\.0\.0\.1:\d+\/spa/);
  });
});

describe("lifecycle", () => {
  it("a hung tab is cut off by the timeouts and its context closed", async () => {
    const before = browser.contexts().length;
    const r = await renderUrl(browser, `${server.base}/hang`, "NEEDS_JS", {
      ...OPTS,
      blockMode: "hybrid",
      navTimeoutMs: 1_500,
      hydrateTimeoutMs: 1_000,
    });
    assert.equal(r.status, "ERROR");
    assert.ok(r.render_ms < 10_000, `took ${r.render_ms} ms`);
    assert.equal(browser.contexts().length, before, "context leaked");
  });

  it("the pool never exceeds its concurrency", async () => {
    let live = 0;
    let peak = 0;
    await runPool(Array.from({ length: 12 }, (_, i) => i), 4, async () => {
      live += 1;
      peak = Math.max(peak, live);
      await new Promise((r) => setTimeout(r, 20));
      live -= 1;
    });
    assert.equal(peak, 4);
  });
});

describe("benchmark", () => {
  it("compares all four modes and text matches the none baseline", async () => {
    const { rows, table } = await benchmarkModes(browser, [`${server.base}/spa`], {
      runs: 2,
      concurrency: 2,
      render: { ...OPTS },
    });
    assert.deepEqual(rows.map((r) => r.mode), [...BLOCK_MODES]);
    for (const r of rows) {
      assert.equal(r.failures, 0, r.mode);
      assert.equal(r.textMatched, r.textCompared, `${r.mode} text drifted`);
    }
    const hybrid = rows.find((r) => r.mode === "hybrid");
    assert.ok(hybrid && rows.every((r) => hybrid.totalBytes <= r.totalBytes));
    assert.ok(hybrid && hybrid.bytesSavedPct > 50);
    assert.equal(rows.find((r) => r.mode === "url-only")?.cdpPauses, 0);
    assert.match(
      table,
      /\| Mode \| P50 ms \| P95 ms \| Total KB \| Bytes Saved % \| Blocked \(URL\) \| Blocked \(ResType\) \| CDP Pauses \| Text Match \|/,
    );
    assert.match(table, /\| hybrid \|.*✓ 2\/2 \|/);
  });
});

describe("units", () => {
  it("wall check mirrors the crawler's thresholds", () => {
    assert.ok(checkWall("<div class='g-recaptcha'></div>", "", 10).blocked);
    assert.ok(!checkWall("<div class='g-recaptcha'></div>", "", 900).blocked, "widget under real text is fine");
    assert.ok(checkWall("<p>please verify you are human</p>", "", 900).blocked);
    assert.ok(checkWall("<script>window._cf_chl_opt={}</script>", "", 50_000).blocked, "strong markers always count");
    assert.ok(!checkWall("<p>article</p>", "Bridge news", 3_000).blocked);
  });

  it("percentiles and text tolerance", () => {
    assert.equal(percentile([5, 1, 4, 2, 3], 50), 3);
    assert.equal(percentile([5, 1, 4, 2, 3], 95), 5);
    assert.equal(percentile([], 50), 0);
    assert.ok(textMatches(1000, 1015));
    assert.ok(!textMatches(1000, 900));
  });

  it("parses escalate.jsonl and reports bad lines", () => {
    const { rows, errors } = parseEscalateJsonl('{"url":"https://a/","class":"NEEDS_JS"}\n\n{"url":1}\n[]\n');
    assert.deepEqual(rows, [{ url: "https://a/", inputClass: "NEEDS_JS", line: 1 }]);
    assert.equal(errors.length, 2);
  });
});
