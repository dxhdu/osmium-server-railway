import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from "node:crypto";
import { Readable } from "node:stream";
import { setImmediate } from "node:timers/promises";
import { GetObjectCommand, HeadObjectCommand, ListObjectsV2Command, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { ReleaseError, requireRelease } from "./data.mjs";
import { httpsUrl } from "./versions.mjs";
import { windowsUpdatePrefix } from "./windows-format.mjs";

const MiB = 1024 * 1024;
const segment = /^[A-Za-z0-9_][A-Za-z0-9._()+ -]{0,127}$/;
export const releaseFileLimit = 400_000_000;
export const releaseCacheLimit = 512 * MiB;
export const releaseChunkLimit = 4 * MiB;
const objectLifetime = 2 * 60 * 60 * 1000;

export function checkFileSize(size) {
  requireRelease(Number.isSafeInteger(size) && size > 0 && size <= releaseFileLimit, 413, 2006);
}

export function objectPath(value, directory = false) {
  requireRelease(typeof value === "string" && value.length > 0 && value.length <= 512, 400, 2003);
  const path = directory && value.endsWith("/") ? value.slice(0, -1) : value;
  requireRelease(path.split("/").every(part => segment.test(part) && part === part.trim() &&
    part !== "." && part !== ".."), 400, 2003);
  return path + (directory ? "/" : "");
}

function s3(config) {
  return new S3Client({
    endpoint: `https://${config.account}.r2.cloudflarestorage.com`,
    region: "auto",
    forcePathStyle: true,
    credentials: { accessKeyId: config.accessKeyId, secretAccessKey: config.secretAccessKey },
    requestChecksumCalculation: "WHEN_REQUIRED",
    responseChecksumValidation: "WHEN_REQUIRED",
    maxAttempts: 1
  });
}

function bindingInput(input, origin, previous) {
  requireRelease(typeof input.account === "string" && /^[a-f0-9]{32}$/i.test(input.account));
  requireRelease(typeof input.bucket === "string" && /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(input.bucket));
  const account = input.account.toLowerCase();
  const same = previous?.account === account && previous.bucket === input.bucket;
  const accessKeyId = input.accessKeyId || (same && previous.accessKeyId);
  const secretAccessKey = input.secretAccessKey || (same && previous.secretAccessKey);
  requireRelease(Boolean(input.accessKeyId) === Boolean(input.secretAccessKey));
  requireRelease(typeof accessKeyId === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(accessKeyId) &&
    typeof secretAccessKey === "string" && /^[A-Za-z0-9_+=/-]{24,256}$/.test(secretAccessKey));
  requireRelease(Array.isArray(input.bases) && input.bases.length >= 1 && input.bases.length <= 6);
  const bases = input.bases.map(raw => {
    const url = httpsUrl(raw);
    requireRelease(!url.hash && !url.search && url.origin !== origin && url.href.length <= 600);
    return url.href.replace(/\/+$/, "") + "/";
  });
  return { id: same ? previous.id : randomUUID(), account, bucket: input.bucket,
    accessKeyId, secretAccessKey, bases: [...new Set(bases)] };
}

export function publicLinks(binding, object) {
  const encoded = object.split("/").map(part => encodeURIComponent(part)).join("/");
  return binding.bases.map(base => base + encoded);
}

export function releaseObjectAccess(store, getBinding) {
  function currentBinding() {
    const active = getBinding();
    requireRelease(active, 409, 2004);
    return active;
  }

  function grants(account) {
    const active = getBinding();
    return active ? store.grants(account.id, active.id).map(grant => ({ ...grant, auto: Boolean(grant.auto) })) : [];
  }

  function matchedGrant(account, path) {
    if (account.role === "admin") return { mode: "write", auto: true };
    return grants(account).filter(grant => path.startsWith(grant.prefix))
      .sort((left, right) => right.prefix.length - left.prefix.length)[0];
  }

  function permission(account, path, write = false) {
    const grant = matchedGrant(account, path);
    requireRelease(grant && (!write || grant.mode === "write"), 403);
    return grant;
  }

  function saveGrant(accountId, input) {
    const config = currentBinding();
    requireRelease(store.user(accountId)?.role === "collaborator", 404);
    const prefix = objectPath(input.prefix, true);
    requireRelease(["read", "write", "remove"].includes(input.mode));
    if (input.mode === "remove") {
      store.db.prepare("DELETE FROM release_grants WHERE user_id=? AND binding=? AND prefix=?")
        .run(accountId, config.id, prefix);
    } else {
      requireRelease(store.grants(accountId, config.id).length < 40 ||
        store.grants(accountId, config.id).some(item => item.prefix === prefix), 409);
      store.db.prepare(`INSERT INTO release_grants(user_id,binding,prefix,mode,auto_approve) VALUES(?,?,?,?,?)
        ON CONFLICT(user_id,binding,prefix) DO UPDATE SET mode=excluded.mode,auto_approve=excluded.auto_approve`)
        .run(accountId, config.id, prefix, input.mode, Number(input.mode === "write" && input.auto === true));
    }
    return { prefix, mode: input.mode, auto: input.mode === "write" && input.auto === true };
  }

  function preview(account, raw) {
    const config = currentBinding();
    const object = objectPath(raw);
    requireRelease(object !== windowsUpdatePrefix.slice(0, -1) && !object.startsWith(windowsUpdatePrefix), 403);
    const grant = permission(account, object, true);
    return { object, urls: publicLinks(config, object), approval: !grant.auto };
  }

  return { grants, permission, saveGrant, preview };
}

export function openReleaseObjects(store, env, origin, { clientFactory = s3 } = {}) {
  const cache = new Map();
  const memoryKey = randomBytes(32);
  let total = 0;
  let binding = env.OSMIUM_RELEASE_R2_ENC ? store.open("r2", env.OSMIUM_RELEASE_R2_ENC) : null;
  let client = binding ? clientFactory(binding) : null;
  const { grants, permission, saveGrant, preview } = releaseObjectAccess(store, () => binding);
  let r2InFlight = 0;
  const jobs = new Set();
  let directoryReady;
  const stopping = new AbortController();

  function currentBinding() {
    requireRelease(binding && client, 409, 2004);
    return binding;
  }

  function bindingView() {
    if (!binding) return null;
    const { account, bucket, bases } = binding;
    return { account, bucket, bases, updatesDirectory: windowsUpdatePrefix };
  }

  async function ensureDirectory(config, provider) {
    try {
      await provider.send(new PutObjectCommand({ Bucket: config.bucket, Key: windowsUpdatePrefix,
        Body: Buffer.alloc(0), ContentLength: 0, IfNoneMatch: "*" }),
      { abortSignal: AbortSignal.any([AbortSignal.timeout(15000), stopping.signal]) });
    } catch (error) {
      if (error?.$metadata?.httpStatusCode !== 412) throw error;
    }
  }

  function ensureUpdateDirectory() {
    const config = currentBinding();
    directoryReady ??= ensureDirectory(config, client).catch(error => {
      directoryReady = null;
      throw error;
    });
    return directoryReady;
  }

  async function bind(input, authorize) {
    const previous = binding;
    const next = bindingInput(input, origin, previous);
    const nextClient = clientFactory(next);
    try {
      await nextClient.send(new ListObjectsV2Command({ Bucket: next.bucket, MaxKeys: 1 }),
        { abortSignal: AbortSignal.any([AbortSignal.timeout(15000), stopping.signal]) });
      authorize();
      requireRelease(binding === previous, 409, 2001);
      await ensureDirectory(next, nextClient);
      authorize();
      requireRelease(binding === previous, 409, 2001);
      requireRelease(env.RUNTIME_SETTINGS.writeReleaseR2(store.seal("r2", next)) === 200, 503);
    } catch (error) {
      nextClient.destroy?.();
      if (error instanceof ReleaseError) throw error;
      throw new ReleaseError(502, 2005);
    }
    binding = next;
    client = nextClient;
    directoryReady = Promise.resolve();
    return bindingView();
  }

  function discard(id, status = "") {
    const entry = cache.get(id);
    if (!entry) return;
    cache.delete(id);
    total -= entry.size;
    entry.bytes.fill(0);
    if (status && (store.changeStatus(id, "pending", status) || store.changeStatus(id, "queued", status))) {
      store.audit("upload." + status, entry.actor, 410, { id });
    }
  }

  function reserve(id, size, actor) {
    checkFileSize(size);
    const victims = [];
    let capacity = releaseCacheLimit - total;
    for (const entry of cache.values()) {
      if (capacity >= size && cache.size - victims.length < 128) break;
      if (entry.busy) continue;
      capacity += entry.size;
      victims.push(entry.id);
    }
    requireRelease(capacity >= size && cache.size - victims.length < 128, 503, 2007);
    for (const victim of victims) discard(victim, "evicted");
    const entry = { id, size, actor, busy: true, created: Date.now(), bytes: Buffer.allocUnsafe(size), transferred: 0 };
    cache.set(id, entry);
    total += size;
    return entry;
  }

  function begin(ctx, id, size) {
    const entry = reserve(id, size, ctx.actor);
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", memoryKey, nonce);
    cipher.setAAD(Buffer.from(id));
    Object.assign(entry, { nonce, cipher, checksum: createHash("sha256"), received: 0, receiving: false });
  }

  async function receive(ctx, id, config, object, chunkHash) {
    const entry = cache.get(id);
    const raw = ctx.req.headers["x-release-offset"];
    const length = ctx.req.headers["content-length"];
    requireRelease(entry?.busy && entry.cipher && !entry.receiving, 409);
    requireRelease(ctx.req.headers["content-type"] === "application/octet-stream" &&
      !ctx.req.headers["content-encoding"], 415);
    requireRelease(typeof length === "string" && /^[1-9]\d{0,6}$/.test(length), 411);
    const size = Number(length);
    requireRelease(typeof raw === "string" && /^(0|[1-9]\d{0,8})$/.test(raw) && Number(raw) === entry.received, 409, 2001);
    requireRelease(size <= releaseChunkLimit && size + entry.received <= entry.size, 413, 2006);
    const bytes = Buffer.allocUnsafe(size);
    let offset = 0;
    entry.receiving = true;
    try {
      for await (const chunk of ctx.req) {
        requireRelease(offset + chunk.length <= size, 413, 2006);
        chunk.copy(bytes, offset);
        offset += chunk.length;
      }
      requireRelease(offset === size && ctx.req.complete && !ctx.req.aborted, 400);
      if (chunkHash !== undefined) requireRelease(createHash("sha256").update(bytes).digest("hex") === chunkHash, 400, 2120);
      const encrypted = entry.cipher.update(bytes);
      encrypted.copy(entry.bytes, entry.received);
      entry.checksum.update(bytes);
      entry.received += size;
      if (entry.received < entry.size) return { received: entry.received };
      entry.cipher.final();
      entry.tag = entry.cipher.getAuthTag();
      delete entry.cipher;
      entry.busy = false;
      return { received: entry.received, file: { binding: config.id, object, size: entry.size,
        sha256: entry.checksum.digest("hex"), urls: publicLinks(config, object) } };
    } finally {
      bytes.fill(0);
      entry.receiving = false;
    }
  }

  function* decrypt(entry) {
    const decipher = createDecipheriv("aes-256-gcm", memoryKey, entry.nonce);
    decipher.setAAD(Buffer.from(entry.id));
    decipher.setAuthTag(entry.tag);
    const batch = 128 * 1024;
    for (let offset = 0; offset < entry.size; offset += batch) {
      const bytes = decipher.update(entry.bytes.subarray(offset, offset + batch));
      if (offset + bytes.length === entry.size) decipher.final();
      yield bytes;
    }
  }

  async function inspect(id, tailLength, validate) {
    const entry = cache.get(id);
    requireRelease(entry?.tag && !entry.busy, 410, 2008);
    const head = Buffer.alloc(Math.min(entry.size, 32));
    const tail = Buffer.alloc(Math.min(entry.size, tailLength));
    const tailStart = entry.size - tail.length;
    entry.busy = true;
    try {
      let offset = 0;
      for (const bytes of decrypt(entry)) {
        if (offset === 0) bytes.copy(head, 0, 0, head.length);
        const start = Math.max(tailStart - offset, 0);
        if (start < bytes.length) bytes.copy(tail, offset + start - tailStart, start);
        offset += bytes.length;
        bytes.fill(0);
        if (offset % releaseChunkLimit === 0) await setImmediate();
        stopping.signal.throwIfAborted();
      }
      validate(head, tail, entry.size);
    } finally {
      head.fill(0);
      tail.fill(0);
      entry.busy = false;
    }
  }

  function startUpload(row, processPackage, contentType) {
    const config = currentBinding();
    const entry = cache.get(row.id);
    requireRelease(entry && !entry.busy, 410, 2008);
    requireRelease(row.data.binding === config.id, 409, 2001);
    const author = store.user(row.actor);
    requireRelease(author && !author.disabled, 403);
    permission(author, row.data.object, true);
    requireRelease(r2InFlight < 2, 429);
    entry.busy = true;
    r2InFlight++;
    const provider = client;
    const job = writeObject(row, config, provider, entry, processPackage, contentType).catch(() => {
      console.error("[Release] Failed to record upload result");
    }).finally(() => jobs.delete(job));
    jobs.add(job);
  }

  async function writeObject(row, config, provider, entry, processPackage, contentType = "application/octet-stream") {
    try {
      const body = Readable.from((function* () {
        for (const plain of decrypt(entry)) {
          if (!processPackage) entry.transferred += plain.length;
          yield plain;
        }
      })(), { objectMode: false });
      const abortSignal = AbortSignal.any([AbortSignal.timeout(30 * 60 * 1000), stopping.signal]);
      const updateProgress = (phase, bytes, total) => {
        entry.phase = phase;
        entry.transferred = bytes;
        entry.progressTotal = total;
      };
      const put = async ({ key, source, size, sha256, contentType, immutable = false }) => {
        requireRelease(binding?.id === config.id, 409, 2001);
        try {
          return await provider.send(new PutObjectCommand({ Bucket: config.bucket, Key: key, Body: source,
            ContentLength: size, ContentType: contentType, IfNoneMatch: "*", Metadata: { sha256 },
            ...(immutable ? { CacheControl: "public, max-age=31536000, immutable" } : {}) }), { abortSignal });
        } catch (error) {
          if (!immutable || error?.$metadata?.httpStatusCode !== 412) throw error;
          const present = await provider.send(new HeadObjectCommand({ Bucket: config.bucket, Key: key }), { abortSignal });
          requireRelease(present.ContentLength === size && present.Metadata?.sha256 === sha256, 409, 2009);
          return present;
        }
      };
      const result = processPackage ? await processPackage({ row, body, put, signal: abortSignal,
        progress: updateProgress, urls: key => publicLinks(config, key) }) : await put({
        key: row.data.object, source: body, size: entry.size, contentType, sha256: row.data.sha256 });
      store.transaction(() => {
        requireRelease(binding?.id === config.id, 409, 2001);
        if (processPackage) {
          requireRelease(!store.user(row.actor)?.disabled, 403);
          permission(store.user(row.actor), row.data.object, true);
          result.publish();
        }
        store.changeStatus(row.id, "uploading", "applied", null, { etag: result.ETag,
          bytes: entry.size, urls: publicLinks(config, row.data.object), ...result.details });
        store.audit("upload.completed", row.actor, 200, { id: row.id, object: row.data.object, bytes: entry.size });
      });
    } catch (error) {
      const conflict = error?.$metadata?.httpStatusCode === 412;
      store.transaction(() => {
        const code = error instanceof ReleaseError ? error.code : conflict ? "RP-2009" : "RP-2005";
        store.changeStatus(row.id, "uploading", "failed", null, { code });
        store.audit("upload.failed", row.actor, conflict ? 409 : 502, { id: row.id, object: row.data.object });
      });
    } finally {
      r2InFlight--;
      discard(row.id);
    }
  }

  function ensureUpload(row, requireSlot = true) {
    const entry = cache.get(row.id);
    requireRelease(entry && !entry.busy, 410, 2008);
    requireRelease(currentBinding().id === row.data.binding, 409, 2001);
    const author = store.user(row.actor);
    requireRelease(author && !author.disabled, 403);
    permission(author, row.data.object, true);
    requireRelease(!stopping.signal.aborted && (!requireSlot || r2InFlight < 2), 429);
  }

  async function list(account, raw, cursor) {
    const config = currentBinding();
    const prefix = raw ? objectPath(raw, true) : "";
    permission(account, prefix);
    requireRelease(!cursor || (typeof cursor === "string" && cursor.length <= 2048));
    const result = await client.send(new ListObjectsV2Command({ Bucket: config.bucket, Prefix: prefix,
      MaxKeys: 100, ...(cursor ? { ContinuationToken: cursor } : {}) }),
    { abortSignal: AbortSignal.any([AbortSignal.timeout(15000), stopping.signal]) });
    return { objects: (result.Contents || []).filter(item => typeof item.Key === "string" && item.Key.startsWith(prefix))
      .map(item => ({ key: item.Key, size: item.Size, time: item.LastModified })), next: result.NextContinuationToken ?? null };
  }

  async function get(account, raw) {
    const config = currentBinding();
    const object = objectPath(raw);
    permission(account, object);
    const result = await client.send(new GetObjectCommand({ Bucket: config.bucket, Key: object }),
      { abortSignal: AbortSignal.any([AbortSignal.timeout(15 * 60 * 1000), stopping.signal]) });
    return { stream: result.Body, size: result.ContentLength, filename: object.split("/").at(-1) };
  }

  function prune() {
    const cutoff = Date.now() - objectLifetime;
    for (const entry of cache.values()) if (!entry.busy && entry.created <= cutoff) discard(entry.id, "expired");
  }

  async function close() {
    stopping.abort();
    await Promise.allSettled(jobs);
    client?.destroy?.();
  }

  if (binding) void ensureUpdateDirectory().catch(() => console.error("[Release] Could not provision the Windows update directory"));

  return { currentBinding, bindingView, bind, ensureUpdateDirectory, grants, saveGrant, preview, permission, begin, receive, inspect, discard, startUpload,
    links: key => publicLinks(currentBinding(), key),
    ensureUpload, list, get, prune, progress: id => cache.get(id)?.transferred,
    progressPhase: id => ({ phase: cache.get(id)?.phase, size: cache.get(id)?.progressTotal }),
    receiving: id => Boolean(cache.get(id)?.receiving),
    usage: () => ({ total, limit: releaseCacheLimit, fileLimit: releaseFileLimit }),
    close };
}
