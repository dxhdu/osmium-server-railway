import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { createReadStream, createWriteStream, readFileSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { Worker } from "node:worker_threads";
import { ReleaseError, requireRelease } from "./data.mjs";
import { routeRelease } from "./versions.mjs";
import {
  compareWindowsVersions, sha256, windowsArchitectures, windowsBlockName,
  windowsBlockMinimum, windowsExpandedMaximum, windowsManifestMaximum, windowsMaxFiles, windowsPackageVersion, windowsUpdatePrefix
} from "./windows-format.mjs";

const endpoint = "/api/update/windows";
const clientLifetime = 90 * 24 * 60 * 60;
const buildSetting = arch => `windows-package:${arch}`;
const versionSetting = (arch, version) => `windows-package:${arch}:${version}`;

export function isWindowsUpdateRequest(target) {
  return target?.split("?", 1)[0] === endpoint;
}

function signingKey(env) {
  if (!env.OSMIUM_WINDOWS_UPDATE_SIGNING_KEY_FILE) return null;
  const key = createPrivateKey(readFileSync(env.OSMIUM_WINDOWS_UPDATE_SIGNING_KEY_FILE));
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("Invalid Windows release signing key");
  }
  return { key, id: sha256(createPublicKey(key).export({ type: "spki", format: "der" })) };
}

function readArchive(input, signal) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(new URL("./windows-archive-worker.mjs", import.meta.url), {
      workerData: input, env: {}, resourceLimits: { maxOldGenerationSizeMb: 160 }
    });
    let result;
    const abort = () => {
      void worker.terminate();
    };
    worker.once("error", reject);
    worker.once("message", message => { result = message; });
    worker.once("exit", code => {
      signal.removeEventListener("abort", abort);
      if (signal.aborted) reject(new ReleaseError(503));
      else if (code === 0 && result?.data) resolve(result.data);
      else reject(new ReleaseError(400, result?.code?.slice(3) || 2102));
    });
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
  });
}

export async function buildWindowsPackage({ row, body, put, signal, progress }) {
  const { arch, version } = row.data.package;
  requireRelease(row.reviewer && windowsArchitectures.includes(arch), 403);
  const workspace = await mkdtemp(join(tmpdir(), "osmium-update-"));
  try {
    progress("processing", 0, 0);
    const archive = join(workspace, "source.zip");
    const hash = createHash("sha256");
    await pipeline(body, async function* (source) {
      for await (const chunk of source) {
        hash.update(chunk);
        yield chunk;
      }
    }, createWriteStream(archive, { flags: "wx", mode: 0o600 }), { signal });
    requireRelease(hash.digest("hex") === row.data.sha256, 400, 2120);
    const packed = await readArchive({ archive, workspace, version, arch }, signal);
    const inventory = Buffer.from(JSON.stringify({ format: 1, files: packed.files }));
    requireRelease(inventory.length <= windowsManifestMaximum, 400, 2102);
    const inventoryHash = sha256(inventory);
    const index = windowsIndexPath(inventoryHash);
    let done = 0;
    const total = packed.blocks.reduce((sum, block) => sum + block.storedSize, row.data.size + inventory.length);
    const report = size => progress("r2", done += size, total);
    report(0);
    for (let offset = 0; offset < packed.blocks.length; offset += 8) {
      const results = await Promise.allSettled(packed.blocks.slice(offset, offset + 8).map(async block => {
        const source = await readFile(join(workspace, block.storedSha256));
        requireRelease(source.length === block.storedSize && sha256(source) === block.storedSha256, 400, 2120);
        await put({ key: windowsBlockName(block.storedSha256), source,
          size: block.storedSize, sha256: block.storedSha256, contentType: "application/octet-stream", immutable: true });
        report(block.storedSize);
      }));
      const failure = results.find(result => result.status === "rejected");
      if (failure) throw failure.reason;
    }
    await put({ key: index, source: inventory, size: inventory.length, sha256: inventoryHash,
      contentType: "application/json", immutable: true });
    report(inventory.length);
    const original = createReadStream(archive);
    let uploaded;
    try {
      uploaded = await put({ key: row.data.object, source: original, size: row.data.size, sha256: row.data.sha256,
        contentType: "application/zip", immutable: true });
    } finally { original.destroy(); }
    report(row.data.size);
    return { etag: uploaded.ETag, arch, version, build: packed.build, indexHash: inventoryHash, indexSize: inventory.length,
      archiveHash: row.data.sha256, archiveSize: row.data.size, files: packed.files.length, chunks: packed.blocks.length };
  } finally { await rm(workspace, { recursive: true, force: true }); }
}

function windowsIndexPath(hash) {
  return windowsUpdatePrefix + "v1/manifests/" + hash + ".json";
}

export function windowsPackagePath(metadata, id) {
  return windowsUpdatePrefix + "windows/" + metadata.arch + "/" + metadata.version + "-" + id + ".zip";
}

export function openWindowsUpdates(store, env) {
  let signer;
  try { signer = signingKey(env); }
  catch { console.error("[Release] Windows release signing key could not be loaded"); }
  const working = new Set();
  const renewed = new Map();

  function signPayload(data) {
    const payload = Buffer.from(JSON.stringify(data));
    return { keyId: signer.id, payload: payload.toString("base64url"), signature:
      sign("sha256", payload, { key: signer.key, dsaEncoding: "ieee-p1363" }).toString("base64url") };
  }

  function expectPackage(input) {
    requireRelease(signer, 503, 2104);
    requireRelease(windowsArchitectures.includes(input.arch) && typeof input.name === "string" &&
      /^[a-z0-9][a-z0-9._()-]{0,155}\.zip$/i.test(input.name), 400, 2101);
    const version = windowsPackageVersion(input.version);
    const current = store.getSetting(buildSetting(input.arch), null).value;
    requireRelease(!current || compareWindowsVersions(version, current.version) > 0, 409, 2105);
    return { arch: input.arch, version, name: input.name };
  }

  function publishedPackage(arch, version) {
    const setting = version ? versionSetting(arch, version) : buildSetting(arch);
    const release = store.getSetting(setting, null).value;
    return signer && release?.keyId === signer.id ? release : null;
  }

  function publishedArchive(arch) {
    const release = publishedPackage(arch);
    if (!release) return null;
    const manifest = JSON.parse(Buffer.from(release.envelope.payload, "base64url").toString("utf8"));
    return { version: release.version, urls: manifest.archive?.urls };
  }

  function response(req, res, secure) {
    const send = (status, data) => {
      res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" });
      res.end(JSON.stringify(data));
    };
    if (!secure(req)) return send(403, { ok: false, code: "RP-403" });
    if (req.method !== "GET") return send(405, { ok: false, code: "RP-405" });
    if (req.url.length > 1024) return send(400, { ok: false, code: "RP-400" });
    const query = new URL(req.url, "https://osmium.invalid").searchParams;
    const arch = query.get("arch");
    if (!windowsArchitectures.includes(arch)) return send(400, { ok: false, code: "RP-400" });
    const route = routeRelease(env.RELEASE_UPDATES?.routes, "windows", arch, req.headers["x-client-version"]);
    const setting = route ? versionSetting(arch, route.version) : buildSetting(arch);
    const release = publishedPackage(arch, route?.version);
    if (!release) return send(200, { ok: true, data: null });
    const now = Math.floor(Date.now() / 1000);
    const current = renewed.get(setting);
    let envelope = release.envelope;
    if (current?.version === release.version && current.expires - now > 7 * 86400) envelope = current.envelope;
    else if (release.expires && release.expires - now <= 7 * 86400) {
      const signed = JSON.parse(Buffer.from(envelope.payload, "base64url").toString("utf8"));
      const expires = now + clientLifetime;
      envelope = signPayload({ ...signed, issued: now, expires });
      if (renewed.size >= 64) renewed.delete(renewed.keys().next().value);
      renewed.set(setting, { version: release.version, expires, envelope });
    }
    return send(200, { ok: true, data: envelope });
  }

  function finishPackage(row, packed, urls) {
    const { arch, version } = row.data.package;
    requireRelease(row.reviewer && signer && packed?.arch === arch && packed.version === version &&
      packed.archiveHash === row.data.sha256 && packed.archiveSize === row.data.size &&
      typeof packed.indexHash === "string" && /^[a-f0-9]{64}$/.test(packed.indexHash) &&
      Number.isInteger(packed.indexSize) && packed.indexSize > 0 && packed.indexSize <= windowsManifestMaximum &&
      typeof packed.build === "string" && /^[a-z0-9-]{1,64}$/i.test(packed.build) &&
      Number.isInteger(packed.files) && packed.files > 0 && packed.files <= windowsMaxFiles &&
      Number.isInteger(packed.chunks) && packed.chunks > 0 && packed.chunks <= windowsExpandedMaximum / windowsBlockMinimum + windowsMaxFiles,
    409, 2120);
    const setting = buildSetting(arch);
    const previous = store.getSetting(setting, null);
    requireRelease(!previous.value || compareWindowsVersions(version, previous.value.version) > 0, 409, 2105);
    const issued = Math.floor(Date.now() / 1000);
    const sequence = previous.revision + 1;
    const expires = issued + clientLifetime;
    const envelope = signPayload({ format: 1, product: "Osmium", arch, version, sequence, build: packed.build,
      issued, expires, index: { urls: urls(windowsIndexPath(packed.indexHash)), sha256: packed.indexHash, size: packed.indexSize },
      archive: { urls: urls(row.data.object), sha256: row.data.sha256, size: row.data.size },
      blocks: urls(windowsUpdatePrefix + "v1/blocks/") });
    return { ETag: packed.etag, details: { version, arch, files: packed.files, chunks: packed.chunks },
      publish() {
        requireRelease(store.getSetting(setting, null).revision === previous.revision, 409, 2105);
        const published = { version, expires, keyId: signer.id, envelope };
        store.setSetting(setting, published, previous.revision);
        store.setSetting(versionSetting(arch, version), published, 0);
        store.audit("windows-update.published", row.reviewer, 200, { id: row.id, version, arch, sequence });
      } };
  }

  async function processPackage(input) {
    const { arch } = input.row.data.package;
    requireRelease(input.row.reviewer && signer && !working.has(arch), 409, 2105);
    working.add(arch);
    try { return finishPackage(input.row, await buildWindowsPackage(input), input.urls); }
    finally { working.delete(arch); }
  }

  return { expectPackage, packagePath: windowsPackagePath, response, processPackage, finishPackage, publishedArchive, available: Boolean(signer),
    busy: arch => working.has(arch) };
}
