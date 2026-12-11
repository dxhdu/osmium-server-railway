import { randomBytes } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { openReleaseStore, readReleaseKey, ReleaseError, requireRelease } from "./data.mjs";
import { expectMobileArtifact, mobileArtifactContentType, mobileArtifactPath, validateMobileArtifact } from "./mobile-artifacts.mjs";
import { checkFileSize, objectPath, openReleaseObjects, releaseChunkLimit } from "./objects.mjs";
import { digestPattern, openProcessorVerifier, processorControlPath, processorKey, processorOrigin,
  processorUploadPath, secretEquals, uploadIdPattern } from "./processor-protocol.mjs";
import { windowsArchitectures, windowsPackageVersion } from "./windows-format.mjs";
import { buildWindowsPackage, windowsPackagePath } from "./windows-updates.mjs";

const ticketLifetime = 5 * 60 * 1000;
const resultLifetime = 24 * 60 * 60 * 1000;

function idOf(value) {
  requireRelease(typeof value === "string" && uploadIdPattern.test(value));
  return value;
}

export async function openReleaseProcessor(env, { clientFactory } = {}) {
  const origin = processorOrigin(env.OSMIUM_RELEASE_CONTROLLER_ORIGIN);
  const verifier = openProcessorVerifier(processorKey(env.OSMIUM_RELEASE_PROCESSOR_KEY_FILE));
  const database = new DatabaseSync(":memory:");
  const store = openReleaseStore(database, readReleaseKey(env));
  const objects = openReleaseObjects(store, env, origin, { clientFactory });
  const actor = store.insertAccount(await store.prepareAccount("processor@example.invalid", "admin"));
  const tickets = new Map();

  function binding() {
    const view = objects.bindingView();
    return view ? { ...view, id: objects.currentBinding().id } : null;
  }

  function validateObject(id, metadata) {
    const { object } = metadata;
    requireRelease(objectPath(object) === object && !(metadata.package && metadata.artifact));
    if (metadata.package) {
      const { arch, version } = metadata.package;
      requireRelease(windowsArchitectures.includes(arch) &&
        object === windowsPackagePath({ arch, version: windowsPackageVersion(version) }, id), 400, 2120);
    } else if (metadata.artifact) {
      const artifact = expectMobileArtifact(metadata.artifact);
      requireRelease(artifact.kind === metadata.artifact.kind && object === mobileArtifactPath(artifact, id), 400, 2120);
    } else objects.preview(actor, object);
  }

  function begin(input) {
    const id = idOf(input.id);
    const config = objects.currentBinding();
    checkFileSize(input.size);
    requireRelease(input.binding === config.id && typeof input.sha256 === "string" && digestPattern.test(input.sha256), 409, 2120);
    requireRelease(!tickets.has(id) && !store.request(id) && tickets.size < 16, 429);
    validateObject(id, input);
    const capability = randomBytes(32).toString("base64url");
    const { object, binding: bindingId, size, sha256, artifact, package: metadata } = input;
    objects.begin({ actor: actor.id }, id, size);
    tickets.set(id, { id, capability, until: Date.now() + ticketLifetime, inProgress: false, object,
      binding: bindingId, size, sha256, artifact, package: metadata });
    return { capability, chunkSize: releaseChunkLimit };
  }

  function status(id) {
    const row = store.request(id);
    if (!row) return null;
    const value = store.publicRequest(row);
    const { phase, size } = objects.progressPhase(id);
    return { status: row.status, progress: objects.progress(id), phase, size: size ?? value.data.size,
      file: { binding: value.data.binding, object: value.data.object, sha256: value.data.sha256, size: value.data.size },
      result: value.result };
  }

  function approve(input) {
    const id = idOf(input.id);
    const row = store.request(id);
    requireRelease(row, 410, 2008);
    const { data } = store.publicRequest(row);
    requireRelease(data.binding === input.binding && data.object === input.object &&
      data.sha256 === input.sha256 && data.size === input.size, 409, 2120);
    if (data.package || data.artifact) idOf(input.reviewer);
    if (row.status !== "pending") {
      requireRelease(row.reviewer === (input.reviewer ?? null), 409);
      return status(id);
    }
    const task = { id, actor: actor.id, reviewer: input.reviewer ?? null, data };
    objects.ensureUpload(task);
    requireRelease(store.changeStatus(id, "pending", "uploading", task.reviewer), 409);
    try {
      const processPackage = data.package ? async params => {
        const output = await buildWindowsPackage(params);
        return { ETag: output.etag, details: { package: output }, publish() {} };
      } : undefined;
      objects.startUpload(task, processPackage, mobileArtifactContentType(data.artifact));
    } catch (error) {
      store.changeStatus(id, "uploading", "failed", null, { code: error.code || "RP-500" });
      objects.discard(id);
      throw error;
    }
    return status(id);
  }

  async function control(operation, input) {
    switch (operation) {
      case "info": return { binding: binding(), usage: objects.usage() };
      case "bind":
        requireRelease(tickets.size === 0 && !database.prepare("SELECT id FROM release_requests WHERE status='uploading' LIMIT 1").get(), 409);
        await objects.bind(input, () => {});
        return binding();
      case "begin": return begin(input);
      case "status": return status(idOf(input.id));
      case "approve": return approve(input);
      case "list": {
        const config = objects.currentBinding();
        requireRelease(input.binding === config.id, 409, 2001);
        const result = await objects.list(actor, input.prefix, input.cursor);
        requireRelease(objects.currentBinding().id === config.id, 409, 2001);
        return result;
      }
      case "discard": {
        const id = idOf(input.id);
        const ticket = tickets.get(id);
        requireRelease(!ticket?.inProgress && !objects.receiving(id), 409);
        if (store.request(id)?.status === "uploading") throw new ReleaseError(409);
        tickets.delete(id);
        objects.discard(id, "expired");
        return {};
      }
      default: throw new ReleaseError(404);
    }
  }

  async function receive(req) {
    const id = idOf(req.headers["x-release-upload"]);
    const state = tickets.get(id);
    const token = req.headers.authorization;
    requireRelease(state && state.until > Date.now() && typeof token === "string" &&
      secretEquals(token, "Bearer " + state.capability), 403);
    requireRelease(!state.inProgress, 409);
    const config = objects.currentBinding();
    requireRelease(config.id === state.binding, 409);
    const chunkHash = req.headers["x-release-sha256"];
    requireRelease(typeof chunkHash === "string" && digestPattern.test(chunkHash), 400, 2120);
    state.inProgress = true;
    try {
      const { received, file } = await objects.receive({ req }, id, config, state.object, chunkHash);
      state.until = Date.now() + ticketLifetime;
      if (!file) return { received };
      try {
        requireRelease(file.sha256 === state.sha256 && file.size === state.size, 400, 2120);
        if (state.artifact) await validateMobileArtifact(objects, id, state.artifact);
        requireRelease(objects.currentBinding().id === state.binding, 409);
        const data = { ...file, ...(state.package ? { package: state.package } : {}), ...(state.artifact ? { artifact: state.artifact } : {}) };
        const now = Date.now();
        database.prepare("INSERT INTO release_requests(id,actor,kind,status,data,created_at,updated_at) VALUES(?,?,'upload','pending',?,?,?)")
          .run(id, actor.id, store.seal(id + ":request", data), now, now);
        return { received, complete: true };
      } catch (error) {
        objects.discard(id);
        throw error;
      } finally { tickets.delete(id); }
    } finally { state.inProgress = false; }
  }

  function response(res, status, data, nonce) {
    const body = Buffer.from(JSON.stringify(data));
    res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Content-Length": body.length,
      "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
      ...(nonce ? { "X-Release-Proof": verifier.proof(nonce, status, body) } : {}) });
    res.end(body);
  }

  async function handle(req, res) {
    let nonce;
    try {
      if (req.method === "GET" && req.url === "/release-files/health") return response(res, 200, { ok: true });
      if (req.url === processorUploadPath) {
        requireRelease(req.headers.origin === origin, 403);
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        if (req.method === "OPTIONS") {
          res.writeHead(204, { "Access-Control-Allow-Methods": "POST", "Access-Control-Max-Age": "600",
            "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Release-Upload, X-Release-Offset, X-Release-SHA256" });
          return res.end();
        }
        requireRelease(req.method === "POST", 405);
        return response(res, 200, { ok: true, data: await receive(req) });
      }
      requireRelease(req.url === processorControlPath && req.method === "POST", 404);
      const request = await verifier.verify(req);
      nonce = request.nonce;
      return response(res, 200, { ok: true, data: await control(request.operation, request.input) }, nonce);
    } catch (error) {
      const status = error instanceof ReleaseError ? error.status : 500;
      if (status === 500) console.error("[Release Processor] Request failed");
      if (!res.headersSent && !res.destroyed) response(res, status,
        { ok: false, code: error instanceof ReleaseError ? error.code : "RP-500" }, nonce);
    }
  }

  const maintenance = setInterval(() => {
    const now = Date.now();
    for (const [id, state] of tickets) {
      if (state.until <= now && !state.inProgress) {
        tickets.delete(id);
        objects.discard(id);
      }
    }
    objects.prune();
    database.prepare("DELETE FROM release_requests WHERE status NOT IN ('pending','uploading') AND updated_at<?")
      .run(now - resultLifetime);
    database.prepare("DELETE FROM release_audit WHERE at<?").run(now - resultLifetime);
  }, 10_000).unref();

  return { handle, async close() {
    clearInterval(maintenance);
    await objects.close();
    database.close();
  } };
}
