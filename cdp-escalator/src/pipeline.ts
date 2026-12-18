/**
 * escalate.jsonl → escalated_results.jsonl.
 *
 * - SOFT_BLOCKED rows pass straight through as SKIPPED_BOT_WALL: no
 *   browser, no page, no request. If every row is a bot wall, Chromium is
 *   never even launched.
 * - NEEDS_JS rows are rendered by a pool of `concurrency` workers sharing
 *   one headless Chromium, each URL in its own fresh context.
 * - Output has one row per input row, in input order, written as soon as
 *   all earlier rows are done.
 */
import { createWriteStream } from "node:fs";
import { readFile } from "node:fs/promises";
import { once } from "node:events";
import { chromium, type Browser } from "playwright";

import { renderUrl, skipped, type RenderOptions, type RenderResult } from "./render.js";

export interface InputRow {
  url: string;
  inputClass: string;
  line: number;
}

export interface ParseResult {
  rows: InputRow[];
  errors: string[];
}

/** Parse drum-frontier's escalate.jsonl (`{"url": ..., "class": ..., ...}` per line). */
export function parseEscalateJsonl(text: string): ParseResult {
  const rows: InputRow[] = [];
  const errors: string[] = [];
  text.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line) return;
    try {
      const v = JSON.parse(line) as unknown;
      if (typeof v !== "object" || v === null) throw new Error("not an object");
      const { url, class: cls } = v as Record<string, unknown>;
      if (typeof url !== "string" || typeof cls !== "string") throw new Error("needs string fields url and class");
      rows.push({ url, inputClass: cls, line: i + 1 });
    } catch (e) {
      errors.push(`line ${i + 1}: ${e instanceof Error ? e.message : String(e)}`);
    }
  });
  return { rows, errors };
}

/** Run `fn` over `items` with at most `concurrency` in flight. */
export async function runPool<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
  onResult?: (result: R, index: number) => void,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      const r = await fn(items[i] as T, i);
      results[i] = r;
      onResult?.(r, i);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, items.length)) }, worker));
  return results;
}

/** The JSONL row: the documented fields, plus `text` when asked for. */
export function toJsonl(r: RenderResult, includeText: boolean): string {
  const out: Record<string, unknown> = {
    url: r.url,
    input_class: r.input_class,
    block_mode: r.block_mode,
    status: r.status,
    title: r.title,
    text_chars: r.text_chars,
    render_ms: r.render_ms,
    bytes_downloaded: r.bytes_downloaded,
    blocked_by_url: r.blocked_by_url,
    blocked_by_resource_type: r.blocked_by_resource_type,
    cdp_pauses: r.cdp_pauses,
    reason: r.reason,
  };
  if (includeText) out.text = r.text;
  return JSON.stringify(out);
}

export interface EscalateOptions {
  render: RenderOptions;
  concurrency: number;
  includeText?: boolean;
  /** Supply a running browser (it is left open), or one is launched as needed. */
  browser?: Browser;
  launch?: () => Promise<Browser>;
}

/** Process parsed rows; returns results in input order. */
export async function escalateRows(
  rows: readonly InputRow[],
  o: EscalateOptions,
  onResult?: (r: RenderResult, index: number) => void,
): Promise<RenderResult[]> {
  const toRender = rows.some((r) => r.inputClass === "NEEDS_JS");
  let browser = o.browser;
  const owned = !browser && toRender;
  if (owned) browser = await (o.launch ?? (() => chromium.launch({ headless: true })))();
  try {
    return await runPool(
      rows,
      o.concurrency,
      async (row) => {
        if (row.inputClass === "SOFT_BLOCKED") {
          return skipped(row.url, row.inputClass, "SKIPPED_BOT_WALL", "crawler saw a bot wall; not rendered by policy");
        }
        if (row.inputClass !== "NEEDS_JS") {
          return skipped(row.url, row.inputClass, "SKIPPED_UNSUPPORTED", `input class ${row.inputClass} is not rendered`);
        }
        return renderUrl(browser as Browser, row.url, row.inputClass, o.render);
      },
      onResult,
    );
  } finally {
    if (owned) await browser?.close().catch(() => {});
  }
}

/** Read `inputPath`, write `outputPath`, return the results. */
export async function escalateFile(inputPath: string, outputPath: string, o: EscalateOptions): Promise<{ results: RenderResult[]; parseErrors: string[] }> {
  const { rows, errors } = parseEscalateJsonl(await readFile(inputPath, "utf8"));
  const out = createWriteStream(outputPath, { encoding: "utf8" });
  // Reorder buffer: write row i once rows 0..i are all done.
  const done = new Map<number, RenderResult>();
  let written = 0;
  const results = await escalateRows(rows, o, (r, i) => {
    done.set(i, r);
    while (done.has(written)) {
      out.write(toJsonl(done.get(written) as RenderResult, o.includeText ?? false) + "\n");
      done.delete(written);
      written += 1;
    }
  });
  out.end();
  await once(out, "finish");
  return { results, parseErrors: errors };
}
