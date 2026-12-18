/**
 * `--benchmark-modes`: render the same NEEDS_JS URLs under all four block
 * modes and compare.
 *
 * Every render uses a fresh context (empty HTTP cache, no shared state).
 * With several runs, the mode order rotates each run so no mode always
 * goes first or last.
 *
 * `Text Match` compares each URL's extracted `text_chars` with the `none`
 * run of the same pass: equal within max(20 chars, 2%) means blocking did
 * not break hydration.
 */
import type { Browser } from "playwright";

import { BLOCK_MODES, type BlockMode } from "./blocking.js";
import { runPool } from "./pipeline.js";
import { renderUrl, type RenderOptions, type RenderResult } from "./render.js";

export interface ModeRow {
  mode: BlockMode;
  p50Ms: number;
  p95Ms: number;
  /** Bytes per pass over all URLs, averaged over runs. */
  totalBytes: number;
  bytesSavedPct: number;
  blockedByUrl: number;
  blockedByResType: number;
  cdpPauses: number;
  textMatched: number;
  textCompared: number;
  failures: number;
}

export interface BenchmarkResult {
  rows: ModeRow[];
  results: Map<BlockMode, RenderResult[][]>;
  table: string;
}

/** Nearest-rank percentile. */
export function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const rank = Math.max(1, Math.ceil((p / 100) * sorted.length));
  return sorted[rank - 1] as number;
}

export function textMatches(a: number, b: number): boolean {
  return Math.abs(a - b) <= Math.max(20, 0.02 * Math.max(a, b));
}

export interface BenchmarkOptions {
  runs: number;
  concurrency: number;
  render: Omit<RenderOptions, "blockMode">;
}

export async function benchmarkModes(browser: Browser, urls: readonly string[], o: BenchmarkOptions): Promise<BenchmarkResult> {
  const results = new Map<BlockMode, RenderResult[][]>(BLOCK_MODES.map((m) => [m, []]));
  for (let run = 0; run < o.runs; run++) {
    const order = BLOCK_MODES.map((_, i) => BLOCK_MODES[(i + run) % BLOCK_MODES.length] as BlockMode);
    for (const mode of order) {
      const pass = await runPool(urls, o.concurrency, (url) => renderUrl(browser, url, "NEEDS_JS", { ...o.render, blockMode: mode }));
      results.get(mode)?.push(pass);
    }
  }

  const sum = (rs: RenderResult[][], f: (r: RenderResult) => number) =>
    rs.reduce((acc, pass) => acc + pass.reduce((a, r) => a + f(r), 0), 0);
  const noneBytes = sum(results.get("none") ?? [], (r) => r.bytes_downloaded) / Math.max(1, o.runs);

  const rows: ModeRow[] = BLOCK_MODES.map((mode) => {
    const passes = results.get(mode) ?? [];
    const all = passes.flat();
    const ok = all.filter((r) => r.status === "RENDERED" || r.status === "STILL_EMPTY" || r.status === "POST_JS_BLOCKED");
    const totalBytes = sum(passes, (r) => r.bytes_downloaded) / Math.max(1, o.runs);
    let matched = 0;
    let compared = 0;
    passes.forEach((pass, run) => {
      const base = results.get("none")?.[run];
      pass.forEach((r, i) => {
        const b = base?.[i];
        if (!b) return;
        compared += 1;
        if (textMatches(r.text_chars, b.text_chars)) matched += 1;
      });
    });
    return {
      mode,
      p50Ms: percentile(ok.map((r) => r.render_ms), 50),
      p95Ms: percentile(ok.map((r) => r.render_ms), 95),
      totalBytes,
      bytesSavedPct: noneBytes > 0 ? (100 * (noneBytes - totalBytes)) / noneBytes : 0,
      blockedByUrl: sum(passes, (r) => r.blocked_by_url),
      blockedByResType: sum(passes, (r) => r.blocked_by_resource_type),
      cdpPauses: sum(passes, (r) => r.cdp_pauses),
      textMatched: matched,
      textCompared: compared,
      failures: all.length - ok.length,
    };
  });
  return { rows, results, table: renderTable(rows, urls.length, o.runs) };
}

export function renderTable(rows: readonly ModeRow[], urls: number, runs: number): string {
  const lines = [
    `### Block modes: ${urls} NEEDS_JS URL(s) x ${runs} run(s), fresh context per render`,
    "",
    "| Mode | P50 ms | P95 ms | Total KB | Bytes Saved % | Blocked (URL) | Blocked (ResType) | CDP Pauses | Text Match |",
    "|:--|--:|--:|--:|--:|--:|--:|--:|:--|",
  ];
  for (const r of rows) {
    const match = r.mode === "none" ? "baseline" : `${r.textMatched === r.textCompared ? "✓" : "✗"} ${r.textMatched}/${r.textCompared}`;
    lines.push(
      `| ${r.mode} | ${r.p50Ms} | ${r.p95Ms} | ${(r.totalBytes / 1024).toFixed(1)} | ${r.mode === "none" ? "—" : r.bytesSavedPct.toFixed(1)} | ${r.blockedByUrl} | ${r.blockedByResType} | ${r.cdpPauses} | ${match}${r.failures ? ` (${r.failures} failed)` : ""} |`,
    );
  }
  lines.push("", "Total KB is per pass (all URLs once), averaged over runs; blocked and pause counts are summed over runs.");
  return lines.join("\n");
}
