import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { chromium } from "playwright";

import { parsePin, pinnedChromiumArgs } from "../src/pin.js";
import { DEFAULT_RENDER, renderUrl } from "../src/render.js";

/** Records every request; the page's would-be SSRF targets live here. */
let secret: Server;
let secretPort = 0;
let secretHits: string[] = [];
/** Serves the page that tries to reach `secret`. */
let site: Server;
let sitePort = 0;

const PAGE = (port: number): string => `<!DOCTYPE html><html><head><title>Pinned</title></head><body>
<main id="app"></main>
<img src="http://other.test:${port}/via-name.png">
<img src="http://127.0.0.1:${port}/via-ip.png">
<script>
  fetch("http://127.0.0.1:${port}/fetch-ip").catch(() => {});
  fetch("http://localhost:${port}/fetch-localhost").catch(() => {});
  document.getElementById("app").textContent =
    "Rendered by script. ".repeat(30) + "The page tried to reach an internal server.";
</script></body></html>`;

function listen(s: Server): Promise<number> {
  return new Promise((resolve) => s.listen(0, "127.0.0.1", () => resolve((s.address() as AddressInfo).port)));
}

before(async () => {
  secret = createServer((req, res) => {
    secretHits.push(req.url ?? "");
    res.end("secret");
  });
  secretPort = await listen(secret);
  site = createServer((_req, res) => {
    res.setHeader("content-type", "text/html");
    res.end(PAGE(secretPort));
  });
  sitePort = await listen(site);
});

after(() => {
  secret.close();
  site.close();
});

describe("pin-host", () => {
  it("builds flags and rejects junk", () => {
    const args = pinnedChromiumArgs("example.com", "93.184.215.14");
    assert.ok(args.includes("--host-resolver-rules=MAP example.com 93.184.215.14, MAP * ~NOTFOUND"));
    assert.ok(args.includes("--proxy-bypass-list=<-loopback>;example.com"));
    assert.ok(pinnedChromiumArgs("[::1]", "2001:db8::1")[0]?.includes("MAP ::1 [2001:db8::1]"));
    assert.deepEqual(parsePin("a.example=1.2.3.4"), { host: "a.example", ip: "1.2.3.4" });
    assert.throws(() => parsePin("a.example"));
    assert.throws(() => parsePin("a.example, MAP * 10.0.0.1=1.2.3.4"));
    assert.throws(() => parsePin("a.example=not-an-ip"));
  });

  it("control: without the pin the page does reach the internal server", async () => {
    secretHits = [];
    const browser = await chromium.launch({ headless: true });
    try {
      const r = await renderUrl(browser, `http://127.0.0.1:${sitePort}/`, "NEEDS_JS", { ...DEFAULT_RENDER, blockMode: "none" });
      assert.equal(r.status, "RENDERED");
    } finally {
      await browser.close();
    }
    assert.ok(secretHits.length > 0, "the test page must be able to leak, or the next test proves nothing");
  });

  it("with the pin the page renders and nothing else is reachable", async () => {
    secretHits = [];
    const browser = await chromium.launch({ headless: true, args: pinnedChromiumArgs("pinned.test", "127.0.0.1") });
    try {
      const r = await renderUrl(browser, `http://pinned.test:${sitePort}/`, "NEEDS_JS", { ...DEFAULT_RENDER, blockMode: "none" });
      assert.equal(r.status, "RENDERED", r.reason ?? "");
      assert.ok(r.text.includes("Rendered by script."));
    } finally {
      await browser.close();
    }
    assert.deepEqual(secretHits, [], "IP literals, localhost and other names must all fail");
  });
});
