/* Self-hosted Cross-Origin Isolation & Verified-Asset Service Worker for GitHub Pages.
 * 1. Injects COOP/COEP/CORP headers on same-origin responses so WebAssembly threads,
 *    SharedArrayBuffer, and OPFS operate cleanly with zero third-party CDNs.
 * 2. Serves SHA-256-verified unkernel SDK/WASM/rootfs files staged by vm-shell.js into
 *    same-origin Cache Storage (`deepend-vm-verified-v1`) under `./verified-assets/*`
 *    so `web.mjs` relative `import.meta.url` worker and `.wasm` resolution works natively.
 */
"use strict";

const VERIFIED_CACHE = "deepend-vm-verified-v1";

self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

function withCoiHeaders(resp) {
  if (!resp || resp.status === 0 || resp.type === "opaque" || resp.type === "opaqueredirect") {
    return resp;
  }
  const headers = new Headers(resp.headers);
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Embedder-Policy", "require-corp");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  return new Response(resp.body, {
    status: resp.status,
    statusText: resp.statusText,
    headers,
  });
}

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (req.cache === "only-if-cached" && req.mode !== "same-origin") {
    return;
  }
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) {
    return;
  }
  if (url.pathname.includes("/verified-assets/")) {
    event.respondWith(
      caches.open(VERIFIED_CACHE).then((cache) =>
        cache.match(url.pathname).then(async (hit) => {
          if (!hit) {
            return new Response("Unverified or missing VM asset", {
              status: 404,
              headers: {
                "Content-Type": "text/plain; charset=utf-8",
                "Cross-Origin-Resource-Policy": "same-origin",
              },
            });
          }
          const isHead = req.method === "HEAD";
          if (isHead) {
            const h200 = new Headers(hit.headers);
            h200.set("Cross-Origin-Opener-Policy", "same-origin");
            h200.set("Cross-Origin-Embedder-Policy", "require-corp");
            h200.set("Cross-Origin-Resource-Policy", "same-origin");
            return new Response(null, { status: hit.status, statusText: hit.statusText, headers: h200 });
          }
          const rangeHdr = req.method === "GET" ? req.headers.get("range") : null;
          if (rangeHdr) {
            const m = /^bytes=(\d*)-(\d*)$/i.exec(rangeHdr.trim());
            if (m) {
              const blob = await hit.blob();
              const total = blob.size;
              let start = NaN;
              let end = NaN;
              if (m[1] !== "" || m[2] !== "") {
                if (m[1] === "") {
                  const suffix = Number(m[2]);
                  if (Number.isSafeInteger(suffix) && suffix > 0 && total > 0) {
                    start = Math.max(0, total - suffix);
                    end = total - 1;
                  }
                } else {
                  start = Number(m[1]);
                  end = m[2] ? Math.min(Number(m[2]), total - 1) : total - 1;
                }
              }
              if (
                total > 0 &&
                Number.isSafeInteger(start) &&
                Number.isSafeInteger(end) &&
                start >= 0 &&
                start <= end &&
                start < total
              ) {
                const slice = blob.slice(start, end + 1);
                const h = new Headers(hit.headers);
                h.set("Accept-Ranges", "bytes");
                h.set("Content-Range", "bytes " + start + "-" + end + "/" + total);
                h.set("Content-Length", String(slice.size));
                h.set("Cross-Origin-Opener-Policy", "same-origin");
                h.set("Cross-Origin-Embedder-Policy", "require-corp");
                h.set("Cross-Origin-Resource-Policy", "same-origin");
                return new Response(slice, { status: 206, statusText: "Partial Content", headers: h });
              }
              const h416 = new Headers(hit.headers);
              h416.delete("Content-Type");
              h416.set("Content-Range", "bytes */" + total);
              h416.set("Content-Length", "0");
              h416.set("Cross-Origin-Opener-Policy", "same-origin");
              h416.set("Cross-Origin-Embedder-Policy", "require-corp");
              h416.set("Cross-Origin-Resource-Policy", "same-origin");
              return new Response(null, { status: 416, statusText: "Range Not Satisfiable", headers: h416 });
            }
          }
          return withCoiHeaders(hit);
        })
      )
    );
    return;
  }
  event.respondWith(fetch(req).then(withCoiHeaders));
});
