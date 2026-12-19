#!/usr/bin/env node
/**
 * cdp-escalator: render drum-frontier's NEEDS_JS pages; pass bot walls through untouched.
 */
import { readFile } from "node:fs/promises";
import { chromium } from "playwright";

import { benchmarkModes } from "./benchmark.js";
import { BLOCK_MODES, isBlockMode, type BlockMode } from "./blocking.js";
import { parsePin, pinnedChromiumArgs } from "./pin.js";
import { escalateFile, parseEscalateJsonl } from "./pipeline.js";
import { DEFAULT_RENDER, type RenderOptions } from "./render.js";

const USAGE = `usage: cdp-escalator [options]

Reads escalate.jsonl from \`drum-frontier crawl\`. NEEDS_JS rows are rendered in
headless Chromium with raw-CDP resource blocking; SOFT_BLOCKED rows are passed
through as SKIPPED_BOT_WALL without any request.

options:
  --input FILE             default escalate.jsonl
  --output FILE            default escalated_results.jsonl
  --concurrency N          pages rendering at once            (default 4)
  --block-mode MODE        ${BLOCK_MODES.join("|")}  (default hybrid)
  --nav-timeout-ms N       navigation timeout                 (default 15000)
  --hydrate-timeout-ms N   longest wait for text to settle    (default 10000)
  --settle-ms N            text must be stable this long      (default 300)
  --user-agent UA          send this User-Agent (include a contact URL)
  --include-text           also write the extracted text
  --pin-host HOST=IP       confine Chromium to HOST at IP; every other request
                           fails (for servers rendering untrusted URLs)
  --benchmark-modes        compare all four block modes on the NEEDS_JS URLs
                           and print a Markdown table (no output file)
  --benchmark-runs N       passes per mode for the benchmark  (default 3)
`;

interface Args {
  input: string;
  output: string;
  concurrency: number;
  render: RenderOptions;
  includeText: boolean;
  benchmark: boolean;
  runs: number;
  /** Confine Chromium to this host at this address (see pin.ts). */
  pin: { host: string; ip: string } | null;
}

function parseArgs(argv: string[]): Args {
  const a: Args = {
    input: "escalate.jsonl",
    output: "escalated_results.jsonl",
    concurrency: 4,
    render: { ...DEFAULT_RENDER },
    includeText: false,
    benchmark: false,
    runs: 3,
    pin: null,
  };
  const int = (flag: string, v: string | undefined, min = 1): number => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < min) throw new Error(`${flag} needs an integer >= ${min}`);
    return n;
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i] as string;
    const val = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${flag} needs a value`);
      return v;
    };
    switch (flag) {
      case "-h":
      case "--help":
        process.stdout.write(USAGE);
        process.exit(0);
      case "--input": a.input = val(); break;
      case "--output": a.output = val(); break;
      case "--concurrency": a.concurrency = int(flag, val()); break;
      case "--block-mode": {
        const m = val();
        if (!isBlockMode(m)) throw new Error(`--block-mode must be one of ${BLOCK_MODES.join(", ")}`);
        a.render.blockMode = m as BlockMode;
        break;
      }
      case "--nav-timeout-ms": a.render.navTimeoutMs = int(flag, val(), 100); break;
      case "--hydrate-timeout-ms": a.render.hydrateTimeoutMs = int(flag, val(), 100); break;
      case "--settle-ms": a.render.settleMs = int(flag, val(), 10); break;
      case "--user-agent": a.render.userAgent = val(); break;
      case "--include-text": a.includeText = true; break;
      case "--pin-host": a.pin = parsePin(val()); break;
      case "--benchmark-modes": a.benchmark = true; break;
      case "--benchmark-runs": a.runs = int(flag, val()); break;
      default: throw new Error(`unknown option ${flag}\n\n${USAGE}`);
    }
  }
  return a;
}

async function main(): Promise<void> {
  const a = parseArgs(process.argv.slice(2));

  if (a.benchmark) {
    const { rows, errors } = parseEscalateJsonl(await readFile(a.input, "utf8"));
    for (const e of errors) console.error(`warning: ${a.input} ${e}`);
    const urls = rows.filter((r) => r.inputClass === "NEEDS_JS").map((r) => r.url);
    const walls = rows.filter((r) => r.inputClass === "SOFT_BLOCKED").length;
    if (walls) console.error(`skipping ${walls} SOFT_BLOCKED row(s): bot walls are never rendered`);
    if (urls.length === 0) throw new Error(`no NEEDS_JS rows in ${a.input}`);
    const browser = await chromium.launch({ headless: true });
    try {
      const { blockMode: _ignored, ...render } = a.render;
      const { table } = await benchmarkModes(browser, urls, { runs: a.runs, concurrency: a.concurrency, render });
      console.log(table);
    } finally {
      await browser.close();
    }
    return;
  }

  const pin = a.pin;
  const { results, parseErrors } = await escalateFile(a.input, a.output, {
    ...(pin ? { launch: () => chromium.launch({ headless: true, args: pinnedChromiumArgs(pin.host, pin.ip) }) } : {}),
    render: a.render,
    concurrency: a.concurrency,
    includeText: a.includeText,
  });
  for (const e of parseErrors) console.error(`warning: ${a.input} ${e}`);
  const counts = new Map<string, number>();
  for (const r of results) counts.set(r.status, (counts.get(r.status) ?? 0) + 1);
  console.log(`${results.length} row(s) -> ${a.output} (block mode ${a.render.blockMode})`);
  for (const [status, n] of [...counts].sort()) console.log(`  ${status.padEnd(20)} ${n}`);
}

main().catch((e: unknown) => {
  console.error(`error: ${e instanceof Error ? e.message : String(e)}`);
  process.exit(2);
});
