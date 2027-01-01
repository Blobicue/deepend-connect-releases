/* Hub-Agnostic Public Browser Linux VM Shell (`docs/vm/vm-shell.js`).
 * Zero external CDNs, zero hardcoded hub domains or secrets, bounded streaming fetch + gunzip,
 * mandatory SHA-256 verification via WebCrypto `crypto.subtle.digest` before staging verified
 * assets into same-origin Service Worker cache (`deepend-vm-verified-v1`) and invoking `createKernel`.
 */
"use strict";

const PINNED_ASSETS = {
  "alpineErofs": {
    "maxBytes": 134217728,
    "name": "alpine.erofs",
    "sha256": "562fe5903b78ff621cb06ba89c16a07a62eb951fbbad3a2873975a09541c28bc",
    "size": 4046848,
    "url": "https://github.com/pithings/unkernel/releases/download/v0.3.0-261211-8c60aa6/alpine.erofs"
  },
  "repo": "pithings/unkernel",
  "tag": "v0.3.0-261211-8c60aa6",
  "thirdPartyMd": {
    "maxBytes": 262144,
    "name": "THIRD-PARTY.md",
    "sha256": "3aaf44e8680f98a5c37918f47397b3b68a5ba426b5ccce21a059b04f7cc1dab4",
    "size": 7117,
    "url": "https://github.com/pithings/unkernel/releases/download/v0.3.0-261211-8c60aa6/THIRD-PARTY.md"
  },
  "unkernelTgz": {
    "maxBytes": 16777216,
    "name": "unkernel.tgz",
    "sha256": "8171889657a74a951d824f1bc9ab8b0347b3f124aa313a3cf4f6acd64ec75a74",
    "size": 6588404,
    "url": "https://github.com/pithings/unkernel/releases/download/v0.3.0-261211-8c60aa6/unkernel.tgz"
  }
};
const VERIFIED_CACHE = "deepend-vm-verified-v1";
const MAX_TAR_BYTES = 64 * 1024 * 1024;
const ALLOWED_DIST_EXTS = [".mjs", ".js", ".wasm"];

const els = {
  badgeCoi: document.getElementById("badge-coi"),
  badgeJspi: document.getElementById("badge-jspi"),
  badgeSha: document.getElementById("badge-sha"),
  badgeHub: document.getElementById("badge-hub"),
  btnBoot: document.getElementById("btn-boot"),
  btnConnectHub: document.getElementById("btn-connect-hub"),
  btnResetOpfs: document.getElementById("btn-reset-opfs"),
  localFallback: document.getElementById("local-fallback"),
  fileTgz: document.getElementById("file-tgz"),
  fileErofs: document.getElementById("file-erofs"),
  btnBootLocal: document.getElementById("btn-boot-local"),
  consoleEl: document.getElementById("vm-console"),
  cmdForm: document.getElementById("cmd-form"),
  cmdInput: document.getElementById("cmd-input"),
  btnRun: document.getElementById("btn-run"),
  hubDialog: document.getElementById("hub-dialog"),
  hubForm: document.getElementById("hub-form"),
  hubUrlInput: document.getElementById("hub-url-input"),
  hubInviteInput: document.getElementById("hub-invite-input"),
  hubStatus: document.getElementById("hub-status"),
  btnHubClose: document.getElementById("btn-hub-close"),
};

let activeVm = null;
let booting = false;
let resetting = false;

function setPill(el, text, cls) {
  el.textContent = text;
  el.className = "pill" + (cls ? " " + cls : "");
}

function appendLog(line) {
  const cur = els.consoleEl.textContent || "";
  const next = cur + String(line) + "\n";
  els.consoleEl.textContent = next.length > 120000 ? next.slice(next.length - 120000) : next;
  els.consoleEl.scrollTop = els.consoleEl.scrollHeight;
}

async function sha256Hex(arrayBuffer) {
  const digest = await crypto.subtle.digest("SHA-256", arrayBuffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function readStreamBounded(readableStream, maxBytes, label) {
  const reader = readableStream.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const step = await reader.read();
      if (step.done) break;
      const val = step.value;
      if (!val || !val.byteLength) continue;
      total += val.byteLength;
      if (total > maxBytes) {
        throw new Error(label + " exceeded maximum allowed size (" + String(maxBytes) + " bytes)");
      }
      chunks.push(val);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.byteLength;
  }
  return out;
}

function assertCleanTarPath(rawName) {
  if (!rawName || rawName.startsWith("/") || rawName.startsWith("~") || rawName.includes("\\") || rawName.includes("\0")) {
    return null;
  }
  const stripped = rawName.startsWith("./") ? rawName.slice(2) : rawName;
  if (!stripped || stripped.startsWith("/")) {
    return null;
  }
  const parts = stripped.split("/");
  if (parts.some((p) => p === "" || p === "." || p === "..")) {
    return null;
  }
  return parts.join("/");
}

function verifyTarHeaderChecksum(tarBytes, offset) {
  const decoder = new TextDecoder("ascii", { fatal: false });
  const chkRaw = decoder.decode(tarBytes.subarray(offset + 148, offset + 156)).replace(/\0.*$/, "").trim();
  if (!/^[0-7]+$/.test(chkRaw)) {
    return false;
  }
  const expected = parseInt(chkRaw, 8);
  let sum = 0;
  for (let i = 0; i < 512; i++) {
    sum += i >= 148 && i < 156 ? 32 : tarBytes[offset + i];
  }
  return sum === expected;
}

async function gunzipBytesBounded(gzBytes) {
  if (typeof DecompressionStream !== "function") {
    throw new Error("Browser lacks DecompressionStream('gzip') required to unpack unkernel.tgz");
  }
  const ds = new DecompressionStream("gzip");
  const stream = new Blob([gzBytes]).stream().pipeThrough(ds);
  return readStreamBounded(stream, MAX_TAR_BYTES, "decompressed unkernel.tgz");
}

function mapAllowlistedUnkernelPath(normPath) {
  const rel = normPath.startsWith("package/") ? normPath.slice("package/".length) : normPath;
  if (rel.startsWith("dist/")) {
    const sub = rel.slice("dist/".length);
    if (!sub.includes("/") && !sub.startsWith(".") && ALLOWED_DIST_EXTS.some((ext) => sub.endsWith(ext))) {
      return sub;
    }
    if (sub.startsWith("_chunks/")) {
      const chunkFile = sub.slice("_chunks/".length);
      if (chunkFile && !chunkFile.includes("/") && !chunkFile.startsWith(".") && ALLOWED_DIST_EXTS.some((ext) => chunkFile.endsWith(ext))) {
        return sub;
      }
    }
    return null;
  }
  if (!rel.includes("/") && (rel === "web.mjs" || rel === "unkernel.wasm" || rel === "unkernel-smp.wasm")) {
    return rel;
  }
  return null;
}

function extractAllowlistedTar(tarBytes) {
  const files = new Map();
  let offset = 0;
  const decoder = new TextDecoder("utf-8", { fatal: false });
  while (offset + 512 <= tarBytes.length) {
    let allZero = true;
    for (let i = 0; i < 512; i++) {
      if (tarBytes[offset + i] !== 0) {
        allZero = false;
        break;
      }
    }
    if (allZero) break;

    if (!verifyTarHeaderChecksum(tarBytes, offset)) {
      throw new Error("Invalid POSIX tar header checksum inside unkernel.tgz");
    }
    const rawName = decoder.decode(tarBytes.subarray(offset, offset + 100)).replace(/\0.*$/, "");
    const prefix = decoder.decode(tarBytes.subarray(offset + 345, offset + 500)).replace(/\0.*$/, "");
    const fullName = prefix ? prefix + "/" + rawName : rawName;
    const sizeOct = decoder.decode(tarBytes.subarray(offset + 124, offset + 136)).replace(/\0.*$/, "").trim();
    const typeFlag = tarBytes[offset + 156];
    if (sizeOct && !/^[0-7]+$/.test(sizeOct)) {
      throw new Error("Non-octal POSIX tar size field inside unkernel.tgz");
    }
    const size = sizeOct ? parseInt(sizeOct, 8) : 0;
    if (!Number.isSafeInteger(size) || size < 0 || size > MAX_TAR_BYTES || offset + 512 + size > tarBytes.length) {
      throw new Error("Corrupt or oversized POSIX tar entry inside unkernel.tgz");
    }
    const dataStart = offset + 512;
    const dataEnd = dataStart + size;
    const padded = Math.ceil(size / 512) * 512;
    offset = dataStart + padded;

    // Only accept regular files (0 or '0'); strictly refuse symlinks/hardlinks.
    if (typeFlag !== 0 && typeFlag !== 48) {
      continue;
    }
    const norm = assertCleanTarPath(fullName);
    if (!norm) continue;
    const destName = mapAllowlistedUnkernelPath(norm);
    if (!destName) continue;
    if (files.has(destName)) {
      throw new Error("Duplicate allowlisted file in unkernel.tgz: " + destName);
    }
    files.set(destName, tarBytes.slice(dataStart, dataEnd));
  }
  return files;
}

async function fetchAndVerify(assetSpec) {
  appendLog("[verify] Fetching " + assetSpec.name + " from " + assetSpec.url + " ...");
  const resp = await fetch(assetSpec.url, { mode: "cors", credentials: "omit", cache: "no-store" });
  if (!resp.ok || !resp.body) {
    throw new Error("HTTP " + resp.status + " fetching " + assetSpec.name);
  }
  const bytes = await readStreamBounded(resp.body, assetSpec.maxBytes, assetSpec.name);
  const actual = await sha256Hex(bytes.buffer);
  if (actual !== assetSpec.sha256) {
    throw new Error(
      "SHA-256 mismatch for " + assetSpec.name + " (expected " + assetSpec.sha256 + ", got " + actual + ")"
    );
  }
  appendLog("[verify] SHA-256 OK: " + assetSpec.name + " (" + actual.slice(0, 16) + "...)");
  return bytes;
}

async function verifyLocalFile(file, assetSpec) {
  if (file.size > assetSpec.maxBytes) {
    throw new Error(assetSpec.name + " exceeds size cap (" + String(assetSpec.maxBytes) + " bytes)");
  }
  const bytes = new Uint8Array(await file.arrayBuffer());
  const actual = await sha256Hex(bytes.buffer);
  if (actual !== assetSpec.sha256) {
    throw new Error(
      "SHA-256 mismatch for local " + assetSpec.name + " (expected " + assetSpec.sha256 + ", got " + actual + ")"
    );
  }
  appendLog("[verify] Local SHA-256 OK: " + assetSpec.name + " (" + actual.slice(0, 16) + "...)");
  return bytes;
}

function contentTypeForAsset(name) {
  if (name.endsWith(".mjs") || name.endsWith(".js")) return "text/javascript; charset=utf-8";
  if (name.endsWith(".wasm")) return "application/wasm";
  return "application/octet-stream";
}

async function stageVerifiedAssetsInCache(extractedMap, erofsBytes) {
  if (!("caches" in window) || !navigator.serviceWorker || !navigator.serviceWorker.controller) {
    throw new Error(
      "Same-origin isolation Service Worker is not controlling this tab yet — reload once and retry."
    );
  }
  await caches.delete(VERIFIED_CACHE);
  const cache = await caches.open(VERIFIED_CACHE);
  const basePath = new URL("./verified-assets/", window.location.href).pathname;
  for (const [name, bytes] of extractedMap.entries()) {
    const resp = new Response(bytes, {
      status: 200,
      headers: {
        "Content-Type": contentTypeForAsset(name),
        "Accept-Ranges": "bytes",
        "Content-Length": String(bytes.byteLength),
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
      },
    });
    await cache.put(basePath + name, resp);
  }
  await cache.put(
    basePath + "alpine.erofs",
    new Response(erofsBytes, {
      status: 200,
      headers: {
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "Content-Length": String(erofsBytes.byteLength),
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
      },
    })
  );
  return basePath;
}

async function bootVerifiedBuffers(tgzBytes, erofsBytes) {
  setPill(els.badgeSha, "Asset SHA-256: verified", "ok");
  appendLog("[boot] Extracting allowlisted unkernel dist files from verified archive...");
  const tarBytes = await gunzipBytesBounded(tgzBytes);
  const extracted = extractAllowlistedTar(tarBytes);
  const coi = Boolean(window.crossOriginIsolated);
  const requiredChunks = [
    "_chunks/core.mjs",
    "_chunks/client.mjs",
    "_chunks/vk-host.mjs",
    "_chunks/vk-shader.mjs",
  ];
  const missingChunk = requiredChunks.find((c) => !extracted.has(c));
  if (!extracted.has("web.mjs") || missingChunk || (!extracted.has("unkernel.wasm") && !extracted.has("unkernel-smp.wasm"))) {
    throw new Error("Verified unkernel.tgz is missing required runtime files (" + (missingChunk || "web.mjs / unkernel.wasm") + ")");
  }

  const basePath = await stageVerifiedAssetsInCache(extracted, erofsBytes);
  appendLog("[boot] Importing verified unkernel MIT SDK & starting Alpine Linux 7.4 sandbox...");
  const mod = await import(basePath + "web.mjs");
  const createKernel = mod.createKernel;
  if (typeof createKernel !== "function") {
    throw new Error("Verified unkernel web.mjs did not export createKernel()");
  }
  const opts = {
    worker: coi,
    cpus: coi ? 2 : 1,
    distro: basePath + "alpine.erofs",
  };
  if (coi) {
    opts.disks = [{ kind: "data", template: "bundled", backend: "opfs" }];
  }
  activeVm = await createKernel(opts);
  els.cmdInput.disabled = false;
  els.btnRun.disabled = false;
  appendLog("[boot] Alpine Linux 7.4 sandbox ready (offline mode, coi=" + String(coi) + "). Type a command below.");
}

async function registerCoiServiceWorker() {
  if (window.crossOriginIsolated && navigator.serviceWorker && navigator.serviceWorker.controller) {
    setPill(els.badgeCoi, "Cross-Origin Isolation: active", "ok");
    return;
  }
  if (!("serviceWorker" in navigator)) {
    setPill(els.badgeCoi, "Cross-Origin Isolation: unavailable", "warn");
    return;
  }
  try {
    const triggerReloadOnce = () => {
      if (!sessionStorage.getItem("deepend_vm_coi_reloaded")) {
        sessionStorage.setItem("deepend_vm_coi_reloaded", "1");
        window.location.reload();
      }
    };
    navigator.serviceWorker.addEventListener("controllerchange", triggerReloadOnce);
    const reg = await navigator.serviceWorker.register("./coi-serviceworker.js", { scope: "./" });
    const sw = reg.installing || reg.waiting;
    if (sw) {
      setPill(els.badgeCoi, "Cross-Origin Isolation: activating...", "warn");
      sw.addEventListener("statechange", () => {
        if (sw.state === "activated") {
          triggerReloadOnce();
        }
      });
    } else if (reg.active && !window.crossOriginIsolated) {
      setPill(els.badgeCoi, "Cross-Origin Isolation: reloading...", "warn");
      triggerReloadOnce();
    } else if (window.crossOriginIsolated) {
      setPill(els.badgeCoi, "Cross-Origin Isolation: active", "ok");
    }
  } catch (err) {
    setPill(els.badgeCoi, "Cross-Origin Isolation: inactive", "warn");
    appendLog("[coi] Service Worker registration skipped: " + String(err && err.message ? err.message : err));
  }
}

function checkPreflight() {
  const hasJspi =
    typeof WebAssembly === "object" &&
    (typeof WebAssembly.Suspending === "function" || typeof WebAssembly.promising === "function");
  if (hasJspi) {
    setPill(els.badgeJspi, "WebAssembly JSPI: supported", "ok");
  } else {
    setPill(els.badgeJspi, "WebAssembly JSPI: unsupported (use Chrome/Edge 137+)", "bad");
  }
  registerCoiServiceWorker();
}

els.btnBoot.addEventListener("click", async () => {
  if (booting || resetting || activeVm) return;
  booting = true;
  els.btnBoot.disabled = true;
  els.btnBootLocal.disabled = true;
  els.btnResetOpfs.disabled = true;
  setPill(els.badgeSha, "Asset SHA-256: verifying...", "warn");
  try {
    const tgzBytes = await fetchAndVerify(PINNED_ASSETS.unkernelTgz);
    const erofsBytes = await fetchAndVerify(PINNED_ASSETS.alpineErofs);
    await bootVerifiedBuffers(tgzBytes, erofsBytes);
  } catch (err) {
    setPill(els.badgeSha, "Asset SHA-256: fetch blocked or failed", "bad");
    els.localFallback.hidden = false;
    appendLog("[error] " + String(err && err.message ? err.message : err));
    appendLog("[hint] If GitHub release redirects block CORS in your browser, download unkernel.tgz and alpine.erofs and use the verified local selector above.");
  } finally {
    booting = false;
    els.btnResetOpfs.disabled = false;
    els.btnBoot.disabled = Boolean(activeVm);
    els.btnBootLocal.disabled = Boolean(activeVm);
  }
});

els.btnBootLocal.addEventListener("click", async () => {
  if (booting || resetting || activeVm) return;
  const fTgz = els.fileTgz.files && els.fileTgz.files[0];
  const fErofs = els.fileErofs.files && els.fileErofs.files[0];
  if (!fTgz || !fErofs) {
    appendLog("[error] Select both unkernel.tgz and alpine.erofs first.");
    return;
  }
  booting = true;
  els.btnBoot.disabled = true;
  els.btnBootLocal.disabled = true;
  els.btnResetOpfs.disabled = true;
  setPill(els.badgeSha, "Asset SHA-256: verifying local files...", "warn");
  try {
    const tgzBytes = await verifyLocalFile(fTgz, PINNED_ASSETS.unkernelTgz);
    const erofsBytes = await verifyLocalFile(fErofs, PINNED_ASSETS.alpineErofs);
    await bootVerifiedBuffers(tgzBytes, erofsBytes);
  } catch (err) {
    setPill(els.badgeSha, "Asset SHA-256: mismatch (blocked)", "bad");
    appendLog("[error] " + String(err && err.message ? err.message : err));
  } finally {
    booting = false;
    els.btnResetOpfs.disabled = false;
    els.btnBoot.disabled = Boolean(activeVm);
    els.btnBootLocal.disabled = Boolean(activeVm);
  }
});

els.cmdForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const cmd = (els.cmdInput.value || "").trim();
  if (!cmd || !activeVm || resetting) return;
  els.cmdInput.value = "";
  appendLog("$ " + cmd);
  try {
    const res = await activeVm.exec("/bin/sh", ["-c", cmd]);
    if (res && res.stdout) appendLog(res.stdout);
    if (res && res.stderr) appendLog(res.stderr);
    appendLog("[exit " + String(res && typeof res.exitCode === "number" ? res.exitCode : 0) + "]");
  } catch (err) {
    appendLog("[exec error] " + String(err && err.message ? err.message : err));
  }
});

els.btnResetOpfs.addEventListener("click", async () => {
  if (booting || resetting) return;
  resetting = true;
  els.btnBoot.disabled = true;
  els.btnBootLocal.disabled = true;
  els.btnResetOpfs.disabled = true;
  els.cmdInput.disabled = true;
  els.btnRun.disabled = true;
  try {
    if (activeVm) {
      const vm = activeVm;
      activeVm = null;
      try {
        if (typeof vm.stop === "function") {
          await vm.stop();
        } else if (typeof vm.close === "function") {
          await vm.close();
        } else if (typeof vm.terminate === "function") {
          await vm.terminate();
        }
      } catch (_) {}
    }
    if ("caches" in window) {
      await caches.delete(VERIFIED_CACHE);
    }
    if (!navigator.storage || typeof navigator.storage.getDirectory !== "function") {
      appendLog("[opfs] Cleared verified asset cache. OPFS is not available in this browser.");
      return;
    }
    const root = await navigator.storage.getDirectory();
    for await (const [name] of root.entries()) {
      await root.removeEntry(name, { recursive: true });
    }
    appendLog("[opfs] Cleared persistent sandbox disk & verified asset cache. Reboot to start fresh.");
  } catch (err) {
    appendLog("[opfs error] " + String(err && err.message ? err.message : err));
  } finally {
    resetting = false;
    els.btnResetOpfs.disabled = false;
    els.btnBoot.disabled = Boolean(activeVm);
    els.btnBootLocal.disabled = Boolean(activeVm);
    els.cmdInput.disabled = !activeVm;
    els.btnRun.disabled = !activeVm;
  }
});

els.btnConnectHub.addEventListener("click", () => {
  els.hubStatus.textContent = "";
  if (typeof els.hubDialog.showModal === "function") {
    els.hubDialog.showModal();
  }
});

els.btnHubClose.addEventListener("click", () => {
  if (els.hubDialog.open) els.hubDialog.close();
});

els.hubForm.addEventListener("submit", (ev) => {
  ev.preventDefault();
  const rawUrl = (els.hubUrlInput.value || "").trim();
  const rawInvite = (els.hubInviteInput.value || "").trim();
  if (!rawUrl && !rawInvite) {
    els.hubStatus.textContent = "Enter your Deepend Hub HTTPS URL or a public deepend-invite:v1:... string.";
    return;
  }
  if (rawUrl) {
    let parsed;
    try {
      parsed = new URL(rawUrl);
    } catch (_) {
      els.hubStatus.textContent = "Invalid URL format.";
      return;
    }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) {
      els.hubStatus.textContent = "Hub URL must use https:// with no embedded credentials.";
      return;
    }
    const targetUrl = parsed.origin + "/vm/";
    setPill(els.badgeHub, "Hub configured: " + parsed.host, "ok");
    els.hubStatus.textContent = "Validated hub VM target " + targetUrl + ". Opening in an isolated window...";
    window.open(targetUrl, "_blank", "noopener,noreferrer");
    return;
  }
  if (rawInvite) {
    if (!rawInvite.startsWith("deepend-invite:v1:")) {
      els.hubStatus.textContent = "Public Hub Invite must begin with deepend-invite:v1:.";
      return;
    }
    setPill(els.badgeHub, "Public Hub Invite validated (open in Deepend Connect)", "ok");
    els.hubStatus.textContent = "Invite prefix valid (zero private keys). Import it in Deepend Connect or paste your Hub Console HTTPS URL above.";
  }
});

checkPreflight();
