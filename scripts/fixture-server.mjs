#!/usr/bin/env node
// Local multi-page site for scripts/run_hybrid_bench.sh. No dependencies
// (Node >= 22: uses zlib.crc32). Prints its base URL on the first line of
// stdout, then serves until killed.
//
//   /robots.txt          Disallow: /private/
//   /                    hub page with an ETag (answers 304 on re-crawl)
//   /articles/1..2       static articles with ETags
//   /articles/3..4       static articles with Last-Modified
//   /old                 301 -> /articles/4?utm_source=redirect
//   /private/admin       disallowed; must never be requested
//   /spa/1, /spa/2       empty #root; /app.js hydrates them and loads
//                        (a) /hero.png, /site.css
//                        (b) /cdn/img?id=N (image/webp), /cdn/typeface?v=4 (font/woff2)
//                        (c) /analytics/collect.js
//                        (d) /api/article?id=N (JSON, required)
//   /wall                Cloudflare-style challenge served with 200
//   /__hits              JSON: request count per path (for the script)
import { createServer } from "node:http";
import { crc32, deflateSync } from "node:zlib";

const hits = new Map();

const ETAG_PAGES = { "/": '"hub-v1"', "/articles/1": '"a1-v1"', "/articles/2": '"a2-v1"' };
const LASTMOD_PAGES = { "/articles/3": "Tue, 01 Dec 2026 10:00:00 GMT", "/articles/4": "Wed, 02 Dec 2026 10:00:00 GMT" };

const words = (n) =>
  Array.from({ length: n }, (_, i) =>
    `Paragraph ${i + 1} explains how the city's transit plan changes bus routes, bike lanes and station hours for residents across every district.`,
  ).join("</p><p>");

const page = (title, body) =>
  `<!doctype html><html><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`;

const PAGES = {
  "/": page(
    "Fixture hub",
    `<main><h1>Fixture hub</h1><p>${words(2)}</p><ul>` +
      ["/articles/1", "/articles/2", "/articles/3", "/old", "/private/admin", "/spa/1", "/spa/2", "/wall"]
        .map((p) => `<li><a href="${p}">${p}</a></li>`)
        .join("") +
      `</ul></main>`,
  ),
  ...Object.fromEntries(
    [1, 2, 3, 4].map((n) => [`/articles/${n}`, page(`Article ${n}`, `<article><h1>Article ${n}</h1><p>${words(4)}</p></article>`)]),
  ),
  "/private/admin": page("Admin", "<p>This page is disallowed by robots.txt.</p>"),
  "/wall": page(
    "Just a moment...",
    `<noscript>Enable JavaScript and cookies to continue</noscript><script>window._cf_chl_opt={cZone:"fixture"};</script>`,
  ),
};

const article = (id) => ({
  title: `Hydrated story ${id}`,
  paragraphs: [
    `Story ${id}: the harbour bridge reopened after eleven months of structural repairs that replaced two hundred corroded cables.`,
    "Engineers said the new cables are rated for fifty years, and strain sensors now report to the city every ten minutes.",
    "Cyclists get a protected lane on the eastern side, and the walkway now has ramps at both ends instead of stairs.",
  ],
});

const APP_JS = `
(async () => {
  const id = location.pathname.split('/').pop();
  const css = document.createElement('link'); css.rel = 'stylesheet'; css.href = '/site.css';
  document.head.appendChild(css);
  const hero = new Image(); hero.src = '/hero.png'; document.body.appendChild(hero);
  const cdn = new Image(); cdn.src = '/cdn/img?id=' + id; document.body.appendChild(cdn);
  const face = new FontFace('Body', 'url(/cdn/typeface?v=4)'); document.fonts.add(face); face.load().catch(() => {});
  const t = document.createElement('script'); t.src = '/analytics/collect.js'; document.head.appendChild(t);
  const a = await (await fetch('/api/article?id=' + id)).json();
  await new Promise((r) => setTimeout(r, 150));
  document.title = a.title;
  document.getElementById('root').innerHTML =
    '<main><h1>' + a.title + '</h1>' + a.paragraphs.map((p) => '<p>' + p + '</p>').join('') + '</main>';
})();
`;

/** A valid 1x1 PNG padded to `size` bytes (undecodable filler makes Chromium stop reading early). */
function paddedPng(size) {
  const chunk = (type, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td));
    return Buffer.concat([len, td, crc]);
  };
  const idat = deflateSync(Buffer.from([0, 200, 30, 30, 255]));
  const pad = Math.max(0, size - (8 + 25 + 12 + idat.length + 12) - 16);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0])),
    chunk("tEXt", Buffer.concat([Buffer.from("pad\0", "latin1"), Buffer.alloc(pad, 0x61)])),
    chunk("IDAT", idat),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}
const HERO = paddedPng(120_000);
const CDN_IMG = paddedPng(300_000);
const FONT = Buffer.alloc(150_000, 3);

const server = createServer((req, res) => {
  const url = new URL(req.url ?? "/", "http://fixture");
  const path = url.pathname;
  const key = path + url.search;
  hits.set(key, (hits.get(key) ?? 0) + 1);
  const send = (status, type, body, headers = {}) => {
    res.writeHead(status, { "content-type": type, "content-length": Buffer.byteLength(body), ...headers });
    res.end(body);
  };

  if (path === "/__hits") return send(200, "application/json", JSON.stringify(Object.fromEntries(hits)));
  if (path === "/robots.txt") return send(200, "text/plain", "User-agent: *\nDisallow: /private/\n");
  if (path === "/old") {
    res.writeHead(301, { location: "/articles/4?utm_source=redirect", "content-length": 0 });
    return res.end();
  }
  if (ETAG_PAGES[path]) {
    if (req.headers["if-none-match"] === ETAG_PAGES[path]) {
      res.writeHead(304, { etag: ETAG_PAGES[path] });
      return res.end();
    }
    return send(200, "text/html; charset=utf-8", PAGES[path], { etag: ETAG_PAGES[path] });
  }
  if (LASTMOD_PAGES[path]) {
    if (req.headers["if-modified-since"]) {
      res.writeHead(304, { "last-modified": LASTMOD_PAGES[path] });
      return res.end();
    }
    return send(200, "text/html; charset=utf-8", PAGES[path], { "last-modified": LASTMOD_PAGES[path] });
  }
  if (path === "/wall") return send(200, "text/html; charset=utf-8", PAGES[path], { "cf-mitigated": "challenge" });
  if (PAGES[path]) return send(200, "text/html; charset=utf-8", PAGES[path]);
  if (path.startsWith("/spa/")) {
    return send(200, "text/html; charset=utf-8", page("", '<div id="root"></div><script src="/app.js"></script>'));
  }
  switch (path) {
    case "/app.js":
      return send(200, "text/javascript", APP_JS);
    case "/hero.png":
      return send(200, "image/png", HERO);
    case "/site.css":
      return send(200, "text/css", `body{margin:0}/*${"x".repeat(40_000)}*/`);
    case "/cdn/img":
      return send(200, "image/webp", CDN_IMG);
    case "/cdn/typeface":
      return send(200, "font/woff2", FONT);
    case "/analytics/collect.js":
      return send(200, "text/javascript", `window.__tracked=1;/*${"t".repeat(60_000)}*/`);
    case "/api/article":
      return send(200, "application/json", JSON.stringify(article(url.searchParams.get("id") ?? "1")));
    default:
      return send(404, "text/plain", "not found");
  }
});

server.listen(Number(process.env.PORT ?? 0), "127.0.0.1", () => {
  console.log(`http://127.0.0.1:${server.address().port}`);
});
for (const sig of ["SIGINT", "SIGTERM"]) process.on(sig, () => server.close(() => process.exit(0)));
