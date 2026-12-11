import { setTimeout as sleep } from "node:timers/promises";
import { ReleaseError, requireRelease } from "./data.mjs";
import { objectPath, publicLinks, releaseCacheLimit, releaseChunkLimit, releaseFileLimit, releaseObjectAccess } from "./objects.mjs";
import { digestPattern, openProcessorClient, processorKey, processorOrigin, processorUploadPath, uploadIdPattern } from "./processor-protocol.mjs";
import { httpsUrl } from "./versions.mjs";
import { windowsUpdatePrefix } from "./windows-format.mjs";

const bindingSetting = "r2:processor";
const jobTimeout = 31 * 60 * 1000;

export function openRemoteReleaseObjects(store, env, windows, send) {
  const origin = processorOrigin(env.OSMIUM_RELEASE_PROCESSOR_ORIGIN);
  const stop = new AbortController();
  const call = openProcessorClient(origin, processorKey(env.OSMIUM_RELEASE_PROCESSOR_KEY_FILE), stop.signal, send);
  const value = store.getSetting(bindingSetting, null);
  let binding = value.value;
  let capacity = { total: 0, limit: releaseCacheLimit, fileLimit: releaseFileLimit };
  let synchronizing;
  let lastSync = 0;
  const jobs = new Map();
  const { grants, permission, saveGrant, preview } = releaseObjectAccess(store, () => binding);

  function updateBinding(incoming) {
    if (incoming) {
      requireRelease(uploadIdPattern.test(incoming.id) && /^[a-f0-9]{32}$/i.test(incoming.account) &&
        /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(incoming.bucket) && incoming.updatesDirectory === windowsUpdatePrefix &&
        Array.isArray(incoming.bases) && incoming.bases.length > 0 && incoming.bases.length <= 6, 502, 2121);
      for (const base of incoming.bases) {
        const url = httpsUrl(base);
        requireRelease(url.href === base && !url.hash && !url.search && url.pathname.endsWith("/"), 502, 2121);
      }
    }
    if (JSON.stringify(binding) !== JSON.stringify(incoming)) {
      const { revision } = store.getSetting(bindingSetting, null);
      store.setSetting(bindingSetting, incoming, revision);
      binding = incoming;
    }
  }

  async function sync() {
    if (synchronizing) return synchronizing;
    if (Date.now() - lastSync < 15_000) return;
    lastSync = Date.now();
    synchronizing = call("info").then(info => {
      updateBinding(info.binding);
      if (Number.isSafeInteger(info.usage?.total) && info.usage.total >= 0 && info.usage.total <= releaseCacheLimit) {
        capacity = { ...capacity, total: info.usage.total };
      }
    }).catch(() => {}).finally(() => { synchronizing = undefined; });
    return synchronizing;
  }

  function currentBinding() {
    requireRelease(binding, 409, 2004);
    return binding;
  }

  function bindingView() {
    if (!binding) return null;
    const { id, ...view } = binding;
    return view;
  }

  async function bind(input, authorize) {
    authorize();
    const next = await call("bind", input, 45_000);
    updateBinding(next);
    authorize();
    return bindingView();
  }

  async function begin(_ctx, id, size, { sha256, binding, object, package: metadata, artifact }) {
    const ticket = await call("begin", { id, size, sha256, binding, object, package: metadata, artifact });
    requireRelease(ticket?.chunkSize === releaseChunkLimit && /^[A-Za-z0-9_-]{43}$/.test(ticket.capability), 502, 2121);
    return { chunkSize: ticket.chunkSize, uploadUrl: origin + processorUploadPath, capability: ticket.capability };
  }

  function matchesFile(file, expected) {
    return file && file.binding === expected.binding && file.object === expected.object &&
      file.size === expected.size && file.sha256 === expected.sha256;
  }

  async function completed(id, expected) {
    const receipt = await call("status", { id });
    requireRelease(receipt?.status === "pending", 410, 2008);
    requireRelease(matchesFile(receipt.file, expected), 409, 2120);
    return { ...receipt.file, urls: publicLinks(currentBinding(), receipt.file.object) };
  }

  function ensureUpload(row, requireSlot = true) {
    const binding = currentBinding();
    const author = store.user(row.actor);
    requireRelease(row.data.binding === binding.id && digestPattern.test(row.data.sha256), 409, 2120);
    requireRelease(author?.active && !author.disabled, 403);
    permission(author, row.data.object, true);
    requireRelease(!stop.signal.aborted && (!requireSlot || jobs.size < 2), 429);
  }

  async function publish(row, progress) {
    const expected = { id: row.id, binding: row.data.binding, object: row.data.object,
      sha256: row.data.sha256, size: row.data.size, reviewer: row.reviewer ?? null };
    const deadline = Date.now() + jobTimeout;
    let approved = false;
    while (Date.now() < deadline) {
      try {
        const state = await (approved ? call("status", { id: row.id }) : call("approve", expected));
        requireRelease(matchesFile(state?.file, expected), 410, 2008);
        progress.phase = state.phase;
        progress.size = state.size;
        progress.transferred = state.progress;
        approved = true;
        if (state.status === "applied") {
          store.transaction(() => {
            ensureUpload(row, false);
            const urls = object => publicLinks(currentBinding(), object);
            const publication = row.data.package ? windows.finishPackage(row, state.result?.package, urls) : null;
            publication?.publish();
            requireRelease(store.changeStatus(row.id, "uploading", "applied", null, {
              etag: state.result?.etag, bytes: row.data.size, urls: urls(row.data.object), ...publication?.details
            }), 409);
            store.audit("upload.completed", row.actor, 200, { id: row.id, object: row.data.object, bytes: row.data.size });
          });
          return;
        }
        if (state.status !== "uploading") {
          const code = /^RP-(\d{3,4})$/.exec(state.result?.code)?.[1];
          throw new ReleaseError(410, code ?? 2008);
        }
      } catch (error) {
        if (!(error instanceof ReleaseError) || ![429, 502, 503, 504].includes(error.status)) throw error;
      }
      await sleep(1500, undefined, { signal: stop.signal });
    }
    throw new ReleaseError(503, 2121);
  }

  function startUpload(row) {
    ensureUpload(row);
    const progress = { arch: row.data.package?.arch };
    const job = publish(row, progress).catch(error => {
      if (stop.signal.aborted) return;
      try {
        store.transaction(() => {
          store.changeStatus(row.id, "uploading", "failed", null, { code: error instanceof ReleaseError ? error.code : "RP-500" });
          store.audit("upload.failed", row.actor, error.status ?? 500, { id: row.id, object: row.data.object });
        });
      } catch { console.error("[Release] Failed to record processor upload result"); }
    }).finally(() => jobs.delete(row.id));
    jobs.set(row.id, { progress, job });
  }

  async function observe(row) {
    if (row.status !== "pending") return row;
    try {
      const state = await call("status", { id: row.id }, 4000);
      const status = ["expired", "evicted"].includes(state?.status) ? state.status : state ? null : "expired";
      if (status && store.changeStatus(row.id, "pending", status)) return store.request(row.id);
    } catch {}
    return row;
  }

  async function list(account, raw, cursor) {
    const prefix = raw ? objectPath(raw, true) : "";
    const config = currentBinding();
    permission(account, prefix);
    const result = await call("list", { binding: config.id, prefix, cursor });
    requireRelease(currentBinding().id === config.id, 409, 2001);
    const current = store.user(account.id);
    requireRelease(current && !current.disabled, 403);
    permission(current, prefix);
    return result;
  }

  function discard(id) {
    void call("discard", { id }, 4000).catch(() => {});
  }

  return { remote: true, origin, sync, currentBinding, bindingView, bind, grants, saveGrant, preview, permission,
    ensureUpdateDirectory: sync, begin, completed, discard, ensureUpload, startUpload, observe, list,
    previewDownload: (account, key) => permission(account, objectPath(key)),
    links: key => publicLinks(currentBinding(), key),
    busy: arch => [...jobs.values()].some(entry => entry.progress.arch === arch),
    prune() {}, receiving: () => false,
    progress: id => jobs.get(id)?.progress.transferred,
    progressPhase: id => ({ phase: jobs.get(id)?.progress.phase, size: jobs.get(id)?.progress.size }),
    usage: () => capacity,
    async close() {
      stop.abort();
      await Promise.allSettled([...jobs.values()].map(entry => entry.job));
      await synchronizing;
    }
  };
}
