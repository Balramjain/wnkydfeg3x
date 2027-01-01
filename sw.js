/* Decrypts the site inside the browser. Every file is stored encrypted under a
   scrambled name in d/; this worker maps each page request to its file,
   decrypts it with the key saved on this device, and answers the page.
   Encrypted files are cached, so the site also works offline. */
const BUILD = "mydehk0z272d4e";
const BASE = "/wnkydfeg3x/";
const CACHE = "vault-" + BUILD;
const CORE = ["html/index.html", "html/offline.html", "css/cinema.css", "css/index.css", "css/discover.css", "css/fun.css", "js/gift-content.js", "js/site-runtime.js", "js/pengu.js", "js/journey.js", "js/cinema.js", "js/looks.js", "js/discover.js", "js/home.js", "js/fun.js", "js/birthday-mode.js", "js/vendor/gsap.min.js", "js/vendor/ScrollTrigger.min.js", "js/vendor/SplitText.min.js", "fonts/cutie-patootie.woff2", "fonts/fraunces-400.woff2", "fonts/fraunces-600.woff2", "fonts/fraunces-italic-400.woff2", "fonts/nunito-300.woff2", "fonts/nunito-400.woff2", "fonts/nunito-500.woff2", "fonts/nunito-600.woff2", "fonts/nunito-700.woff2", "fonts/nunito-800.woff2", "fonts/nunito-italic-400.woff2", "fonts/dancing-script.woff2", "fonts/bagel-fat-one.woff2", "manifest.webmanifest"];
const TYPES = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8", mjs: "text/javascript; charset=utf-8", css: "text/css; charset=utf-8", json: "application/json", webmanifest: "application/manifest+json", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", webp: "image/webp", gif: "image/gif", svg: "image/svg+xml", ico: "image/x-icon", woff2: "font/woff2", woff: "font/woff", ttf: "font/ttf", mp3: "audio/mpeg", m4a: "audio/mp4", mp4: "video/mp4", webm: "video/webm", txt: "text/plain; charset=utf-8", glb: "model/gltf-binary", task: "application/octet-stream" };

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    const old = keys.filter((k) => k.startsWith("vault-") && k !== CACHE);
    await Promise.all(old.map((k) => caches.delete(k)));
    await self.clients.claim();
    // an update: pages already open were drawn by the old version, so refresh them once
    if (old.length) (await self.clients.matchAll({ type: "window" })).forEach((c) => { try { c.navigate(c.url); } catch (e) {} });
  })());
});

// ---- the key, from this device's storage ----
let keysP = null;
function readStoredKey() {
  return new Promise((resolve) => {
    const open = indexedDB.open("vault", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("k");
    open.onerror = () => resolve(null);
    open.onsuccess = () => {
      try {
        const get = open.result.transaction("k").objectStore("k").get("master");
        get.onsuccess = () => resolve(get.result || null);
        get.onerror = () => resolve(null);
      } catch (e) { resolve(null); }
    };
  });
}
async function deriveKeys() {
  const raw = await readStoredKey();
  if (!raw) return null;
  const te = new TextEncoder();
  const join = (a, b) => { const o = new Uint8Array(a.length + b.length); o.set(a); o.set(b, a.length); return o; };
  const m = new Uint8Array(raw);
  const enc = await crypto.subtle.digest("SHA-256", join(m, te.encode("pengu-vault/enc")));
  const idk = await crypto.subtle.digest("SHA-256", join(m, te.encode("pengu-vault/id")));
  return {
    aes: await crypto.subtle.importKey("raw", enc, "AES-GCM", false, ["decrypt"]),
    hmac: await crypto.subtle.importKey("raw", idk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"])
  };
}
function keys() {
  if (!keysP) keysP = deriveKeys().then((k) => { if (!k) keysP = null; return k; });
  return keysP;
}
self.addEventListener("message", (e) => { if (e.data === "rekey") { keysP = null; warmed = false; } });

const ids = new Map();
async function idOf(k, rel) {
  if (ids.has(rel)) return ids.get(rel);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", k.hmac, new TextEncoder().encode((/^(audio|video|image|fonts)\//.test(rel) ? "keep" : BUILD) + ":" + rel)));
  const id = Array.from(sig.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  ids.set(rel, id);
  return id;
}

// ---- encrypted files: cache first (each build has new names, so they never go stale) ----
// all of an answer's bytes; bump() is called whenever some arrive
function readAll(res, bump) {
  if (!res.body || !res.body.getReader) return res.arrayBuffer();
  var rd = res.body.getReader(), parts = [], n = 0;
  return (function next() {
    return rd.read().then(function (r) {
      if (r.done) { var out = new Uint8Array(n), at = 0; parts.forEach(function (p) { out.set(p, at); at += p.length; }); return out.buffer; }
      bump(); parts.push(r.value); n += r.value.length; return next();
    });
  })();
}
// a request that stalls (nothing arrives for ms) is dropped and tried again,
// never waited on for ever; a slow one that keeps coming is left alone
function timedFetch(url, opt, ms, tries) {
  let t = 0;
  const c = new AbortController(), bump = () => { clearTimeout(t); t = setTimeout(() => c.abort(), ms); };
  bump();
  return fetch(url, Object.assign({ signal: c.signal }, opt)).then((r) => { bump(); return readAll(r, bump).then((buf) => { clearTimeout(t); return { ok: r.ok, buf }; }); })
    .catch((e) => { clearTimeout(t); if (tries > 1) return timedFetch(url, opt, ms, tries - 1); throw e; });
}

async function sealed(id) {
  const url = BASE + "d/" + id;
  const cache = await caches.open(CACHE);
  const hit = await cache.match(url);
  if (hit) return hit.arrayBuffer();
  const res = await timedFetch(url, { cache: "no-cache" }, 10000, 4);
  if (!res.ok) return null;
  cache.put(url, new Response(res.buf.slice(0), { headers: { "Content-Type": "application/octet-stream" } })).catch(() => {});
  return res.buf;
}

// recently decrypted large files (songs, video) stay in memory so that
// the many small range requests of a playing video don't decrypt again
const recent = new Map();
let recentBytes = 0;
function remember(rel, buf) {
  if (buf.byteLength < 256 * 1024) return;
  recent.set(rel, buf);
  recentBytes += buf.byteLength;
  for (const [k, v] of recent) {
    if (recentBytes <= 40 * 1048576) break;
    recent.delete(k);
    recentBytes -= v.byteLength;
  }
}

async function plain(k, rel) {
  if (recent.has(rel)) { const b = recent.get(rel); recent.delete(rel); recent.set(rel, b); return b; }
  const box = await sealed(await idOf(k, rel));
  if (!box) return null;
  const out = await crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(box, 0, 12) }, k.aes, new Uint8Array(box, 12));
  remember(rel, out);
  return out;
}

let warmed = false;
async function warm(k) {
  if (warmed) return;
  warmed = true;
  for (const rel of CORE) { try { await sealed(await idOf(k, rel)); } catch (e) {} }
}

function page(title, text) {
  return new Response(`<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><link rel="icon" href="data:,"><style>@view-transition{navigation:auto}</style><title>${title}</title><body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#120b10;color:#f4ede3;font:16px/1.6 -apple-system,system-ui,sans-serif;text-align:center;padding:24px"><p>${text}</p>`, { status: 200, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function serve(req, rel) {
  const k = await keys();
  if (!k) return req.mode === "navigate" ? Response.redirect(BASE, 302) : new Response("", { status: 404 });
  let buf;
  try { buf = await plain(k, rel); }
  catch (e) {
    // offline and never seen before
    if (req.mode === "navigate") {
      try { const off = await plain(k, "html/offline.html"); if (off) return new Response(off, { headers: { "Content-Type": TYPES.html } }); } catch (e2) {}
      return page("Offline", "You're offline, and this page hasn't been opened on this phone yet.");
    }
    return new Response("", { status: 504 });
  }
  if (!buf) {
    if (req.mode === "navigate") { self.registration.update().catch(() => {}); return page("Not found", "This page isn't here. <a style=\"color:#efdcb2\" href=\"" + BASE + "html/index.html\">Go home</a>"); }
    return new Response("", { status: 404 });
  }
  const ext = (rel.split(".").pop() || "").toLowerCase();
  const type = TYPES[ext] || "application/octet-stream";
  const size = buf.byteLength;
  const range = req.headers.get("range");
  if (range) {
    const m = /bytes=(\d*)-(\d*)/.exec(range);
    let start = m && m[1] ? +m[1] : 0;
    let end = m && m[2] ? +m[2] : size - 1;
    if (m && !m[1] && m[2]) { start = Math.max(0, size - +m[2]); end = size - 1; }
    end = Math.min(end, size - 1);
    if (start > end || start >= size) return new Response("", { status: 416, headers: { "Content-Range": "bytes */" + size } });
    return new Response(buf.slice(start, end + 1), { status: 206, headers: { "Content-Type": type, "Content-Range": `bytes ${start}-${end}/${size}`, "Content-Length": String(end - start + 1), "Accept-Ranges": "bytes" } });
  }
  return new Response(buf, { status: 200, headers: { "Content-Type": type, "Content-Length": String(size), "Accept-Ranges": "bytes" } });
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(BASE)) return;
  let rel;
  try { rel = decodeURIComponent(url.pathname.slice(BASE.length)); } catch (e) { return; }
  // the loader, this worker and the encrypted files themselves load as they are
  if (rel === "" || rel === "index.html" || rel === "404.html" || rel === "sw.js" || rel === "robots.txt" || rel.startsWith("d/")) return;
  if (rel.endsWith("/")) rel += "index.html";
  event.respondWith(serve(req, rel));
  if (req.mode === "navigate") event.waitUntil(keys().then((k) => k && warm(k)).catch(() => {}));
});
