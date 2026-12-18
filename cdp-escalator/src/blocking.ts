/**
 * Raw-CDP resource blocking and network telemetry for one page.
 *
 * Two mechanisms, deliberately different in cost:
 *
 * - `Network.setBlockedURLs` (url-only, hybrid): Chromium matches URLs
 *   itself and fails them before they leave the renderer. No round-trip to
 *   Node, so it costs nothing per request. Blind to URLs without a telling
 *   extension or host.
 * - `Fetch.enable` scoped to `requestStage: "Request"` and the resource
 *   types Image, Font, Media, Stylesheet (resource-only, hybrid): Chromium
 *   pauses each matching request and waits for Node to fail it. Catches
 *   extensionless CDN URLs, at one IPC round-trip per request. Document,
 *   Script, XHR and Fetch are never intercepted, so pages keep working.
 *
 * `page.route()` is never used: it drives the same Fetch domain and would
 * fight with our own `Fetch.enable`.
 */
import type { CDPSession } from "playwright";

export const BLOCK_MODES = ["none", "url-only", "resource-only", "hybrid"] as const;
export type BlockMode = (typeof BLOCK_MODES)[number];

export function isBlockMode(s: string): s is BlockMode {
  return (BLOCK_MODES as readonly string[]).includes(s);
}

/** Extensions that never carry page text. */
export const BLOCKED_EXTENSIONS = [
  "png", "jpg", "jpeg", "webp", "gif", "svg", "ico", "woff", "woff2", "ttf", "mp4", "webm", "css",
] as const;

/** Analytics and ad hosts (each also blocks its subdomains). */
export const TRACKER_HOSTS = [
  "doubleclick.net",
  "googletagmanager.com",
  "google-analytics.com",
  "connect.facebook.net",
  "hotjar.com",
  "googlesyndication.com",
  "scorecardresearch.com",
  "clarity.ms",
] as const;

/** First-party tracker paths. */
export const TRACKER_PATHS = ["/analytics/*", "/gtag/js*", "/gtm.js*"] as const;

/** Resource types `Fetch.enable` pauses (and we fail). */
export const BLOCKED_RESOURCE_TYPES = ["Image", "Font", "Media", "Stylesheet"] as const;

/**
 * URLPattern-syntax patterns for `Network.setBlockedURLs({ urlPatterns })`.
 * The port is wildcarded explicitly: a pattern string without one only
 * matches default ports. Query strings match by default.
 */
export function urlPatterns(): string[] {
  return [
    ...BLOCKED_EXTENSIONS.map((ext) => `*://*:*/*.${ext}`),
    ...TRACKER_HOSTS.flatMap((h) => [`*://${h}:*/*`, `*://*.${h}:*/*`]),
    ...TRACKER_PATHS.map((p) => `*://*:*${p}`),
  ];
}

/** The same list as legacy `urls` globs, for Chromium builds without `urlPatterns`. */
export function legacyGlobs(): string[] {
  return [
    ...BLOCKED_EXTENSIONS.flatMap((ext) => [`*.${ext}`, `*.${ext}?*`]),
    ...TRACKER_HOSTS.flatMap((h) => [`*://${h}/*`, `*.${h}/*`, `*://${h}:*`, `*.${h}:*`]),
    ...TRACKER_PATHS.map((p) => `*${p}`),
  ];
}

export interface Telemetry {
  /** Sum of `encodedDataLength` over `Network.loadingFinished`. */
  bytesDownloaded: number;
  /** `Network.loadingFailed` with `blockedReason === "inspector"`, excluding our Fetch failures. */
  blockedByUrl: number;
  /** Requests paused by `Fetch.requestPaused` and failed. */
  blockedByResourceType: number;
  /** `Fetch.requestPaused` events: one Node round-trip each. */
  cdpPauses: number;
  /** Which `setBlockedURLs` parameter Chromium accepted. */
  urlBlockApi: "urlPatterns" | "urls" | null;
  /** Requests sent but not yet finished or failed. */
  inFlight: number;
  /** For tests and debugging; not written to JSONL. */
  debug: { blockedUrls: string[]; pausedUrls: string[]; pausedTypes: string[]; finishedUrls: string[] };
}

/** Benign: the page or session went away while a request was paused. */
function ignoreClosed(): void {}

/**
 * Enable telemetry and the blocking `mode` on a fresh page's CDP session.
 * Call before navigating.
 */
export async function installBlocking(cdp: CDPSession, mode: BlockMode): Promise<Telemetry> {
  const t: Telemetry = {
    bytesDownloaded: 0,
    blockedByUrl: 0,
    blockedByResourceType: 0,
    cdpPauses: 0,
    urlBlockApi: null,
    inFlight: 0,
    debug: { blockedUrls: [], pausedUrls: [], pausedTypes: [], finishedUrls: [] },
  };
  const urlOf = new Map<string, string>();
  const failedByFetch = new Set<string>();
  const pending = new Set<string>();
  const settle = (id: string) => {
    pending.delete(id);
    t.inFlight = pending.size;
  };

  cdp.on("Network.requestWillBeSent", (e) => {
    urlOf.set(e.requestId, e.request.url);
    pending.add(e.requestId);
    t.inFlight = pending.size;
  });
  cdp.on("Network.loadingFinished", (e) => {
    settle(e.requestId);
    t.bytesDownloaded += e.encodedDataLength;
    t.debug.finishedUrls.push(urlOf.get(e.requestId) ?? "?");
  });
  cdp.on("Network.loadingFailed", (e) => {
    settle(e.requestId);
    if (e.blockedReason === "inspector" && !failedByFetch.has(e.requestId)) {
      t.blockedByUrl += 1;
      t.debug.blockedUrls.push(urlOf.get(e.requestId) ?? "?");
    }
  });
  await cdp.send("Network.enable");

  if (mode === "url-only" || mode === "hybrid") {
    try {
      await cdp.send("Network.setBlockedURLs", {
        urlPatterns: urlPatterns().map((urlPattern) => ({ urlPattern, block: true })),
      });
      t.urlBlockApi = "urlPatterns";
    } catch {
      // Older Chromium: only the deprecated glob list exists.
      await cdp.send("Network.setBlockedURLs", { urls: legacyGlobs() });
      t.urlBlockApi = "urls";
    }
  }

  if (mode === "resource-only" || mode === "hybrid") {
    cdp.on("Fetch.requestPaused", (e) => {
      t.cdpPauses += 1;
      t.blockedByResourceType += 1;
      if (e.networkId) failedByFetch.add(e.networkId);
      t.debug.pausedUrls.push(e.request.url);
      t.debug.pausedTypes.push(e.resourceType);
      cdp.send("Fetch.failRequest", { requestId: e.requestId, errorReason: "BlockedByClient" }).catch(ignoreClosed);
    });
    await cdp.send("Fetch.enable", {
      patterns: BLOCKED_RESOURCE_TYPES.map((resourceType) => ({
        urlPattern: "*",
        resourceType,
        requestStage: "Request" as const,
      })),
    });
  }
  return t;
}
