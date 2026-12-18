/**
 * Local test site on node:http. Every request is logged so tests can see
 * exactly what reached the network.
 *
 * /spa         empty #root; /app.js hydrates it and pulls four classes of
 *              subresource:
 *   (a) extension assets      /hero.png, /site.css
 *   (b) extensionless CDN     /cdn/img?id=99 (image/webp), /cdn/typeface?v=4 (font/woff2)
 *   (c) analytics tracker     /analytics/collect.js
 *   (d) required data         /api/article (JSON; must never be blocked)
 * /challenge   becomes a bot wall only after its JavaScript runs
 * /walled      must never be requested (SOFT_BLOCKED input)
 * /hang        an inline script that never finishes
 */
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { crc32, deflateSync } from "node:zlib";

/**
 * A valid 1x1 PNG padded to about `size` bytes with a `tEXt` chunk before
 * the image data. Images must be real: Chromium's decoder stops reading a
 * body it cannot decode, which makes `encodedDataLength` vary run to run.
 * (The CDN route sends these bytes as image/webp; Chromium sniffs the
 * format from the signature, and the test is about the URL, not the codec.)
 */
export function paddedPng(size: number): Buffer {
  const chunk = (type: string, data: Buffer) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]); // 1x1 RGBA
  const idat = deflateSync(Buffer.from([0, 200, 30, 30, 255]));
  const fixed = 8 + 25 + (12 + idat.length) + 12;
  const pad = Math.max(0, size - fixed - 12 - 4);
  const text = Buffer.concat([Buffer.from("pad\0", "latin1"), Buffer.alloc(pad, 0x61)]);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("tEXt", text),
    chunk("IDAT", idat),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

export const ARTICLE = {
  title: "Harbour Bridge Reopens After Repairs",
  paragraphs: [
    "The harbour bridge reopened to traffic on Monday after eleven months of structural repairs that replaced two hundred corroded cables and resurfaced the full deck.",
    "Engineers said the new cables are rated for fifty years, and sensors installed during the work will report strain and temperature to the city every ten minutes.",
    "Cyclists get a protected lane on the eastern side for the first time, and the pedestrian walkway now has ramps at both ends instead of stairs.",
  ],
};

/** The text the renderer should extract from the hydrated SPA. */
export const ARTICLE_TEXT = [ARTICLE.title, ...ARTICLE.paragraphs].join("\n");

export const SIZES = {
  hero: 120_000,
  css: 40_000,
  cdnImg: 300_000,
  font: 150_000,
  analytics: 60_000,
};

const APP_JS = `
(async () => {
  const css = document.createElement('link');
  css.rel = 'stylesheet'; css.href = '/site.css';
  document.head.appendChild(css);                              // (a)
  const hero = new Image(); hero.src = '/hero.png';
  document.body.appendChild(hero);                             // (a)
  const cdn = new Image(); cdn.src = '/cdn/img?id=99';
  document.body.appendChild(cdn);                              // (b)
  const face = new FontFace('Body', 'url(/cdn/typeface?v=4)');
  document.fonts.add(face); face.load().catch(() => {});       // (b)
  const tracker = document.createElement('script');
  tracker.src = '/analytics/collect.js';
  document.head.appendChild(tracker);                          // (c)
  const res = await fetch('/api/article');                     // (d)
  const a = await res.json();
  await new Promise((r) => setTimeout(r, 150));
  document.title = a.title;
  document.getElementById('root').innerHTML =
    '<main><h1>' + a.title + '</h1>' + a.paragraphs.map((p) => '<p>' + p + '</p>').join('') + '</main>';
})();
`;

const CHALLENGE_JS = `
setTimeout(() => {
  document.title = 'Just a moment...';
  document.getElementById('root').innerHTML =
    '<h1>Checking your browser</h1><p>Please verify you are human to continue.</p><div class="g-recaptcha" data-sitekey="x"></div>';
}, 100);
`;

export interface Hit {
  path: string;
  at: number;
}

export interface TestServer {
  base: string;
  hits: Hit[];
  count(path: string): number;
  reset(): void;
  close(): Promise<void>;
}

const html = (body: string) => `<!doctype html><html><head><meta charset="utf-8"><title></title></head><body>${body}</body></html>`;

export async function startServer(): Promise<TestServer> {
  const hits: Hit[] = [];
  const server: Server = createServer((req, res) => {
    const path = req.url ?? "/";
    hits.push({ path, at: Date.now() });
    const send = (status: number, type: string, body: string | Buffer) => {
      res.writeHead(status, { "content-type": type, "cache-control": "no-store", "content-length": Buffer.byteLength(body) });
      res.end(body);
    };
    const bytes = (n: number, fill: number) => Buffer.alloc(n, fill);
    switch (path) {
      case "/spa":
        return send(200, "text/html; charset=utf-8", html('<div id="root"></div><script src="/app.js"></script>'));
      case "/app.js":
        return send(200, "text/javascript", APP_JS);
      case "/hero.png":
        return send(200, "image/png", paddedPng(SIZES.hero));
      case "/site.css":
        return send(200, "text/css", `body{margin:0}/*${"x".repeat(SIZES.css)}*/`);
      case "/cdn/img?id=99":
        return send(200, "image/webp", paddedPng(SIZES.cdnImg));
      case "/cdn/typeface?v=4":
        return send(200, "font/woff2", bytes(SIZES.font, 3));
      case "/analytics/collect.js":
        return send(200, "text/javascript", `window.__tracked = true;/*${"t".repeat(SIZES.analytics)}*/`);
      case "/api/article":
        return send(200, "application/json", JSON.stringify(ARTICLE));
      case "/challenge":
        return send(200, "text/html; charset=utf-8", html(`<div id="root"></div><script>${CHALLENGE_JS}</script>`));
      case "/shadow":
        // Content lives in a web component's shadow root (as on archive.org),
        // with a light-DOM heading projected through a <slot>.
        return send(
          200,
          "text/html; charset=utf-8",
          html(
            `<story-card><h2 slot="head">Slotted heading</h2></story-card><script>
             customElements.define('story-card', class extends HTMLElement {
               connectedCallback() {
                 const root = this.attachShadow({ mode: 'open' });
                 root.innerHTML = '<article><slot name="head"></slot>' +
                   ${JSON.stringify(ARTICLE.paragraphs.map((p) => `<p>${p}</p>`).join(""))} +
                   '<p style="display:none">HIDDEN SHADOW TEXT</p></article>';
               }
             });
             document.title = 'Shadow article';
             </script>`,
          ),
        );
      case "/jsredirect":
        return send(
          200,
          "text/html; charset=utf-8",
          html(`<p>Redirecting…</p><script>setTimeout(() => { location.href = '/spa'; }, 150);</script>`),
        );
      case "/hang":
        return send(200, "text/html; charset=utf-8", html("<p>loading</p><script>while (true) {}</script>"));
      default:
        return send(404, "text/plain", "not found");
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  return {
    base: `http://127.0.0.1:${port}`,
    hits,
    count: (p) => hits.filter((h) => h.path === p).length,
    reset: () => {
      hits.length = 0;
    },
    close: () =>
      new Promise<void>((r) => {
        server.closeAllConnections();
        server.close(() => r());
      }),
  };
}
