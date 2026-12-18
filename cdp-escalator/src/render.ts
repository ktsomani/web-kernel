/**
 * Render one NEEDS_JS URL in a fresh browser context with raw-CDP blocking.
 *
 * Lifecycle, per URL:
 *   newContext({ serviceWorkers: "block" })   no SW can serve around CDP
 *   → newPage → newCDPSession → installBlocking   before any request
 *   → goto (domcontentloaded, nav timeout)
 *   → poll visible main text until stable for `settleMs` (hard timeout)
 *   → wall check on the rendered DOM
 *   finally: cdp.detach() → page.close() → context.close()
 *
 * A deadline timer closes the context if anything hangs (an infinite loop
 * blocks `page.evaluate` too), which rejects whatever is pending, so a hung
 * tab can never outlive its slot in the pool.
 */
import type { Browser, BrowserContext, CDPSession, Page } from "playwright";
import { performance } from "node:perf_hooks";

import { installBlocking, type BlockMode, type Telemetry } from "./blocking.js";
import { checkWall, TINY_TEXT_CHARS } from "./wall.js";

export type Status =
  | "RENDERED"
  | "STILL_EMPTY"
  | "POST_JS_BLOCKED"
  | "SKIPPED_BOT_WALL"
  | "SKIPPED_UNSUPPORTED"
  | "ERROR";

export interface RenderOptions {
  blockMode: BlockMode;
  /** `page.goto` timeout. */
  navTimeoutMs: number;
  /** Longest wait for the text to stop changing. */
  hydrateTimeoutMs: number;
  /** Text must stay the same length this long to count as hydrated. */
  settleMs: number;
  /** Poll interval while waiting for hydration. */
  pollMs: number;
  userAgent?: string;
}

export const DEFAULT_RENDER: RenderOptions = {
  blockMode: "hybrid",
  navTimeoutMs: 15_000,
  hydrateTimeoutMs: 10_000,
  settleMs: 300,
  pollMs: 100,
};

/** One output row (the JSONL fields), plus text and debug info kept in memory. */
export interface RenderResult {
  url: string;
  input_class: string;
  block_mode: BlockMode | null;
  status: Status;
  title: string | null;
  text_chars: number;
  render_ms: number;
  bytes_downloaded: number;
  blocked_by_url: number;
  blocked_by_resource_type: number;
  cdp_pauses: number;
  reason: string | null;
  /** Extracted visible main text (written only with --include-text). */
  text: string;
  debug?: Telemetry["debug"] & { urlBlockApi: Telemetry["urlBlockApi"]; hydrated: boolean };
}

/** A row for a URL that is never rendered. */
export function skipped(url: string, inputClass: string, status: Status, reason: string): RenderResult {
  return {
    url,
    input_class: inputClass,
    block_mode: null,
    status,
    title: null,
    text_chars: 0,
    render_ms: 0,
    bytes_downloaded: 0,
    blocked_by_url: 0,
    blocked_by_resource_type: 0,
    cdp_pauses: 0,
    reason,
    text: "",
  };
}

interface Snapshot {
  title: string;
  text: string;
}

/**
 * Runs in the page: title plus visible text of the main content (the
 * first `main`/`article`/`[role=main]` with real text, else `body`).
 * `innerText` skips hidden elements, scripts and styles.
 */
function extractInPage(): Snapshot {
  const tidy = (s: string) =>
    s
      .split("\n")
      .map((l) => l.replace(/\s+/g, " ").trim())
      .filter((l) => l.length > 0)
      .join("\n");
  const candidate = document.querySelector("main, article, [role=main]");
  const main = candidate instanceof HTMLElement ? tidy(candidate.innerText) : "";
  let text = main.length >= 200 ? main : tidy(document.body?.innerText ?? "");

  // `innerText` stops at shadow roots, so pages built from web components
  // (archive.org, Lit/Stencil sites) look empty. When little text was
  // found, walk the composed tree: open shadow roots and slotted content,
  // skipping hidden elements.
  if (text.length < 200 && document.body) {
    const skip = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "SVG", "HEAD", "IFRAME"]);
    const block = /^(P|DIV|LI|H[1-6]|SECTION|ARTICLE|HEADER|FOOTER|MAIN|NAV|TR|BR|UL|OL|TABLE|BLOCKQUOTE|PRE)$/;
    const out: string[] = [];
    const walk = (n: Node): void => {
      if (n.nodeType === Node.TEXT_NODE) {
        out.push(n.textContent ?? "");
        return;
      }
      if (!(n instanceof Element)) {
        n.childNodes.forEach(walk); // a shadow root (DocumentFragment)
        return;
      }
      const tag = n.tagName.toUpperCase();
      if (skip.has(tag)) return;
      // Only what is really hidden. (`checkVisibility()` also rejects
      // `display: contents`, which every <slot> and many component hosts use.)
      const cs = getComputedStyle(n);
      if (cs.display === "none" || cs.visibility === "hidden") return;
      if (n instanceof HTMLSlotElement) {
        const assigned = n.assignedNodes({ flatten: true });
        (assigned.length > 0 ? assigned : Array.from(n.childNodes)).forEach(walk);
        return;
      }
      const isBlock = block.test(tag);
      if (isBlock) out.push("\n");
      // With a shadow root, light children render only through slots.
      if (n.shadowRoot) walk(n.shadowRoot);
      else n.childNodes.forEach(walk);
      if (isBlock) out.push("\n");
    };
    walk(document.body);
    const deep = tidy(out.join(" "));
    if (deep.length > text.length) text = deep;
  }
  return { title: document.title.trim(), text };
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/** Await `p` for at most `ms`, ignoring its outcome: cleanup must never hang. */
async function bounded(p: Promise<unknown> | undefined, ms: number): Promise<void> {
  if (!p) return;
  let timer: NodeJS.Timeout | undefined;
  await Promise.race([p.catch(() => {}), new Promise<void>((r) => (timer = setTimeout(r, ms)))]);
  clearTimeout(timer);
}

/** How long to wait, after hydration, for requests already in flight. */
const QUIET_GRACE_MS = 1_000;

/** Let in-flight requests finish (so their bytes are counted), up to `graceMs`. */
async function waitForQuiet(tel: Telemetry, graceMs: number): Promise<void> {
  const until = performance.now() + graceMs;
  while (tel.inFlight > 0 && performance.now() < until) await sleep(25);
}

/** Poll until the text length is non-zero and unchanged for `settleMs`. */
/** Client-side navigations followed before giving up. */
const MAX_NAVIGATIONS = 5;

function isNavigationError(e: unknown): boolean {
  const m = e instanceof Error ? e.message : String(e);
  return /Execution context was destroyed|navigat/i.test(m);
}

/**
 * Poll until the text length is non-zero and unchanged for `settleMs`.
 * If the page navigates itself (a JS redirect), wait for the new document
 * and keep polling it, up to MAX_NAVIGATIONS times.
 */
async function waitForHydration(
  page: Page,
  o: RenderOptions,
): Promise<Snapshot & { hydrated: boolean; navigations: number }> {
  const start = performance.now();
  let navigations = 0;
  const snapshot = async (): Promise<Snapshot | null> => {
    try {
      return await page.evaluate(extractInPage);
    } catch (e) {
      if (!isNavigationError(e) || ++navigations > MAX_NAVIGATIONS) throw e;
      const left = Math.max(100, o.hydrateTimeoutMs - (performance.now() - start));
      await page.waitForLoadState("domcontentloaded", { timeout: left }).catch(() => {});
      return null;
    }
  };
  let snap: Snapshot = (await snapshot()) ?? { title: "", text: "" };
  let lastLen = snap.text.length;
  let stableSince = performance.now();
  while (performance.now() - start < o.hydrateTimeoutMs) {
    await sleep(o.pollMs);
    const next = await snapshot();
    const now = performance.now();
    if (next === null) {
      lastLen = -1; // new document: stability starts over
      stableSince = now;
      continue;
    }
    snap = next;
    if (snap.text.length !== lastLen) {
      lastLen = snap.text.length;
      stableSince = now;
    } else if (lastLen > 0 && now - stableSince >= o.settleMs) {
      return { ...snap, hydrated: true, navigations };
    }
  }
  return { ...snap, hydrated: false, navigations };
}

/** `page.content()`, retried once if a navigation is in progress. */
async function contentOf(page: Page, timeoutMs: number): Promise<string> {
  try {
    return await page.content();
  } catch (e) {
    if (!isNavigationError(e)) throw e;
    await page.waitForLoadState("domcontentloaded", { timeout: timeoutMs }).catch(() => {});
    return page.content();
  }
}

/** Render `url` and classify the result. Never throws. */
export async function renderUrl(browser: Browser, url: string, inputClass: string, o: RenderOptions): Promise<RenderResult> {
  const t0 = performance.now();
  let context: BrowserContext | undefined;
  let page: Page | undefined;
  let cdp: CDPSession | undefined;
  let tel: Telemetry | undefined;
  let deadlineHit = false;
  const deadline = setTimeout(() => {
    deadlineHit = true;
    void context?.close().catch(() => {});
  }, o.navTimeoutMs + o.hydrateTimeoutMs + 5_000);

  const row = (status: Status, reason: string | null, snap?: Snapshot, hydrated = false): RenderResult => ({
    url,
    input_class: inputClass,
    block_mode: o.blockMode,
    status,
    title: snap?.title || null,
    text_chars: snap?.text.length ?? 0,
    render_ms: Math.round(performance.now() - t0),
    bytes_downloaded: tel?.bytesDownloaded ?? 0,
    blocked_by_url: tel?.blockedByUrl ?? 0,
    blocked_by_resource_type: tel?.blockedByResourceType ?? 0,
    cdp_pauses: tel?.cdpPauses ?? 0,
    reason,
    text: snap?.text ?? "",
    ...(tel ? { debug: { ...tel.debug, urlBlockApi: tel.urlBlockApi, hydrated } } : {}),
  });

  try {
    if (!/^https?:\/\//i.test(url)) return row("ERROR", "not an http(s) URL");
    context = await browser.newContext({
      serviceWorkers: "block",
      ...(o.userAgent ? { userAgent: o.userAgent } : {}),
    });
    page = await context.newPage();
    page.setDefaultTimeout(o.navTimeoutMs);
    cdp = await context.newCDPSession(page);
    tel = await installBlocking(cdp, o.blockMode);

    const resp = await page.goto(url, { waitUntil: "domcontentloaded", timeout: o.navTimeoutMs });
    const snap = await waitForHydration(page, o);
    await waitForQuiet(tel, QUIET_GRACE_MS);
    const html = await contentOf(page, o.navTimeoutMs);
    const wall = checkWall(html, snap.title, snap.text.length);
    const httpStatus = resp?.status() ?? 0;
    // Where the render ended, if not where it started (HTTP or JS redirect).
    const strip = (u: string) => u.replace(/#.*$/, "");
    const finalUrl = page.url();
    const navNote =
      strip(finalUrl) !== strip(new URL(url).href)
        ? `ended at ${finalUrl}${snap.navigations > 0 ? ` (recovered from ${snap.navigations} mid-poll navigation(s))` : ""}`
        : null;

    if (wall.blocked) return row("POST_JS_BLOCKED", wall.reasons.join("; "), snap, snap.hydrated);
    if (httpStatus >= 400) return row("ERROR", `HTTP ${httpStatus}`, snap, snap.hydrated);
    if (snap.text.length < TINY_TEXT_CHARS) {
      return row(
        "STILL_EMPTY",
        `only ${snap.text.length} chars of text after ${snap.hydrated ? "hydration" : `${o.hydrateTimeoutMs} ms`}`,
        snap,
        snap.hydrated,
      );
    }
    const notes = [navNote, snap.hydrated ? null : "text still changing at the hydration timeout"].filter((n) => n);
    return row("RENDERED", notes.length > 0 ? notes.join("; ") : null, snap, snap.hydrated);
  } catch (e) {
    const msg = e instanceof Error ? e.message.split("\n")[0] ?? e.message : String(e);
    return row("ERROR", deadlineHit ? `deadline exceeded; page closed (${msg})` : msg);
  } finally {
    clearTimeout(deadline);
    // Detach first, as the CDP lifecycle requires, but bounded: with the
    // renderer stuck in a busy loop, detach never resolves, while closing
    // the page and context still works and frees everything.
    await bounded(cdp?.detach(), 1_000);
    await bounded(page?.close(), 5_000);
    await bounded(context?.close(), 5_000);
  }
}
