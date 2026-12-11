import { randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { pipeline } from "node:stream/promises";
import { base32Encode, buildOtpAuthUri, sendReleaseEmail, verifyGeetestV4, verifyTotpCode } from "../core.mjs";
import { openReleaseAuth } from "./auth.mjs";
import { openReleaseStore, readReleaseKey, releaseEmail, ReleaseError, requireRelease } from "./data.mjs";
import { expectMobileArtifact, mobileArtifactContentType, mobileArtifactKind, mobileArtifactPath, validateMobileArtifact } from "./mobile-artifacts.mjs";
import { checkFileSize, openReleaseObjects, releaseChunkLimit } from "./objects.mjs";
import { digestPattern } from "./processor-protocol.mjs";
import { openRemoteReleaseObjects } from "./remote-objects.mjs";
import { openReleaseVersions, releaseKinds, validateReleaseChange } from "./versions.mjs";
import { openDownloadPage } from "./download-page.mjs";
import { openWindowsUpdates } from "./windows-updates.mjs";

const base = "/release";
const authApi = base + "/api/auth/";
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const minute = 60_000;
const jsonMax = 256 * 1024;
const mediaTypes = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8", png: "image/png" };
const geetest = "https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com";
const policy = [`default-src 'none'`, `script-src 'self' ${geetest}`, `connect-src 'self' ${geetest}`,
  `img-src 'self' data: blob: ${geetest}`, `style-src 'self' 'unsafe-inline' ${geetest}`, `font-src 'self' ${geetest}`,
  `frame-src ${geetest}`, `form-action 'self'`, `frame-ancestors 'none'`, `base-uri 'none'`, `object-src 'none'`].join("; ");

export function isReleasePath(target) {
  const path = target?.split("?", 1)[0];
  return path === base || path?.startsWith(base + "/");
}

function assets(path, files, protectedAsset = false) {
  return files.map(([name, resource]) => [base + name, {
    body: readFileSync(new URL(path + resource, import.meta.url)),
    type: mediaTypes[resource.split(".").at(-1)], protected: protectedAsset
  }]);
}

export function secureHeaders(res, uploadOrigin) {
  res.setHeader("Cache-Control", "private, no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", uploadOrigin
    ? policy.replace("connect-src 'self'", "connect-src 'self' " + uploadOrigin)
    : policy);
}

export function json(res, status, body) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(body));
}

function redirect(res, location) {
  res.writeHead(303, { Location: location });
  res.end();
}

export async function readJson(req, maxBytes = jsonMax) {
  requireRelease(/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers["content-type"] ?? "") &&
    !req.headers["content-encoding"], 415);
  const rawSize = req.headers["content-length"];
  requireRelease(typeof rawSize === "string" && /^[1-9]\d{0,5}$/.test(rawSize), 411);
  const size = Number(rawSize);
  requireRelease(size <= maxBytes, 413);
  const bytes = Buffer.alloc(size);
  let length = 0;
  for await (const chunk of req) {
    requireRelease(length + chunk.length <= size, 400);
    chunk.copy(bytes, length);
    length += chunk.length;
  }
  let input;
  try { input = JSON.parse(bytes.toString("utf8")); } catch { throw new ReleaseError(400); }
  finally { bytes.fill(0); }
  requireRelease(length === size && input && typeof input === "object" && !Array.isArray(input));
  return input;
}

function requestId(value) {
  requireRelease(typeof value === "string" && uuid.test(value));
  return value;
}

function cursor(value) {
  if (!value) return Number.MAX_SAFE_INTEGER;
  requireRelease(/^\d{1,16}$/.test(value) && Number.isSafeInteger(Number(value)) && Number(value) > 0);
  return Number(value);
}

export function openReleasePortal(db, env, { origin, secure, peerIp, host,
  masterKey = readReleaseKey(env), clientFactory, processorFetch,
  helpers = { base32Encode, buildOtpAuthUri, sendReleaseEmail, verifyGeetestV4, verifyTotpCode } } = {}) {
  const publicOrigin = new URL(origin);
  if (publicOrigin.protocol !== "https:" || publicOrigin.origin !== origin) throw new Error("Invalid release origin");
  const files = new Map([
    ...assets("./ui/", [["/", "index.html"], ["/login.js", "login.js"], ["/common.js", "common.js"]]),
    ...assets("../portal-ui/", [["/logo.png", "logo.png"], ["/base.css", "base.css"], ["/auth.css", "auth.css"]]),
    ...assets("./ui/", [["/workspace", "workspace.html"], ["/workspace.js", "workspace.js"], ["/workspace.css", "workspace.css"],
      ["/forms.js", "forms.js"], ["/publishing.js", "publishing.js"], ["/storage.js", "storage.js"]], true)
  ]);
  const store = openReleaseStore(db, masterKey);
  const auth = openReleaseAuth(store, env, helpers);
  const releases = openReleaseVersions(store, env);
  const windows = openWindowsUpdates(store, env);
  const downloadPage = openDownloadPage(env, windows);
  const objects = env.OSMIUM_RELEASE_PROCESSOR_ORIGIN
    ? openRemoteReleaseObjects(store, env, windows, processorFetch)
    : openReleaseObjects(store, env, origin, { clientFactory });
  const tickets = new Map();
  let closing = false;
  let mailJob;
  let downloadPageFailed = false;

  function syncDownloadPage() {
    try {
      downloadPage?.(env.RELEASE_UPDATES.manifests);
      downloadPageFailed = false;
    } catch {
      if (!downloadPageFailed) console.error("[Release] Failed to refresh public downloads");
      downloadPageFailed = true;
    }
  }

  syncDownloadPage();

  store.transaction(() => {
    if (objects.remote) {
      db.prepare("UPDATE release_requests SET status='queued',updated_at=? WHERE kind='upload' AND status='uploading'")
        .run(Date.now());
      return;
    }
    const interrupted = db.prepare(`UPDATE release_requests SET status=CASE status WHEN 'uploading' THEN 'interrupted' ELSE 'expired' END,
      updated_at=? WHERE kind='upload' AND status IN ('pending','queued','uploading') RETURNING id,actor,status`).all(Date.now());
    for (const row of interrupted) store.audit("upload." + row.status, row.actor, 410, { id: row.id });
  });

  function ready(ctx) {
    ctx.auth = auth.current(ctx.req);
    return auth.requireStage(ctx, "ready");
  }

  function admin(ctx) {
    const account = ready(ctx);
    requireRelease(account.role === "admin" && account.totp, 403);
    return account;
  }

  function publicationCaptchaPaused(ctx) {
    const file = env.OSMIUM_RELEASE_CAPTCHA_PAUSE_FILE;
    const account = ctx.auth?.account;
    if (!file || ctx.auth?.session.stage !== "ready" || account?.role !== "admin" || !account.totp) return false;
    try {
      const { adminId, expiresAt } = JSON.parse(readFileSync(file, "utf8"));
      const remaining = expiresAt - Date.now();
      return adminId === account.id && Number.isSafeInteger(expiresAt) && remaining > 0 && remaining <= 30 * minute;
    } catch {
      return false;
    }
  }

  async function verifyPublication(ctx, proof, kind) {
    if (!publicationCaptchaPaused(ctx)) return await auth.human(proof, ctx);
    store.audit("publication.captcha.paused", ctx.auth.account.id, 200, { kind });
  }

  function notify(row) {
    if (auth.onlineAdmin()) return;
    const recipients = db.prepare("SELECT id FROM release_users WHERE role='admin' AND disabled=0 LIMIT 20").all();
    for (const account of recipients) db.prepare("INSERT INTO release_mail(id,request_id,recipient,next_at,status) VALUES(?,?,?,?,'pending')")
      .run(randomUUID(), row.id, account.id, Date.now());
  }

  async function sendNotices() {
    const due = db.prepare(`SELECT * FROM release_mail WHERE status='pending' AND next_at<=? ORDER BY next_at LIMIT 4`).all(Date.now());
    for (const item of due) {
      if (closing) return;
      const recipient = store.user(item.recipient);
      const row = store.request(item.request_id);
      if (!recipient || recipient.disabled || row?.status !== "pending" || auth.onlineAdmin()) {
        db.prepare("UPDATE release_mail SET status='skipped' WHERE id=?").run(item.id);
        continue;
      }
      try {
        await helpers.sendReleaseEmail(env, store.publicUser(recipient).email, { url: origin + base + "/?next=approvals" });
        db.prepare("UPDATE release_mail SET status='sent' WHERE id=?").run(item.id);
        store.audit("approval.email.sent", item.recipient, 200, { id: item.request_id });
      } catch {
        db.prepare("UPDATE release_mail SET status=?,attempts=attempts+1,next_at=? WHERE id=?")
          .run(item.attempts >= 2 ? "failed" : "pending", Date.now() + (item.attempts + 1) * minute, item.id);
        store.audit("approval.email.failed", item.recipient, 503, { id: item.request_id });
      }
    }
  }

  function wakeMail() {
    mailJob ??= sendNotices().catch(() => console.error("[Release] Failed to process approval notifications"))
      .finally(() => { mailJob = null; });
  }

  function apply(row, reviewer) {
    const author = store.user(row.actor);
    requireRelease(author?.active && !author.disabled, 403);
    if (row.kind === "upload") {
      objects.ensureUpload(row, false);
      requireRelease(store.changeStatus(row.id, "pending", "queued", reviewer), 409);
    } else {
      const result = releases.apply(row.kind, row.data);
      requireRelease(store.changeStatus(row.id, "pending", "applied", reviewer, result), 409);
    }
  }

  function advanceUploads() {
    const queued = db.prepare("SELECT * FROM release_requests WHERE status='queued' ORDER BY updated_at LIMIT 2").all();
    for (const record of queued) {
      const row = store.publicRequest(record);
      try {
        if (row.data.package && (windows.busy(row.data.package.arch) || objects.busy?.(row.data.package.arch))) continue;
        objects.ensureUpload(row);
        if (!row.reviewer) requireRelease(!row.data.package && !row.data.artifact &&
          objects.permission(store.user(row.actor), row.data.object, true).auto, 403);
        requireRelease(store.changeStatus(row.id, "queued", "uploading"), 409);
        objects.startUpload(row, row.data.package ? windows.processPackage : undefined, mobileArtifactContentType(row.data.artifact));
      } catch (error) {
        if (error instanceof ReleaseError && error.status === 429) break;
        if (!store.changeStatus(row.id, "queued", "failed", null, { code: error.code ?? "RP-500" })) {
          store.changeStatus(row.id, "uploading", "failed", null, { code: "RP-500" });
        }
        objects.discard(row.id);
        store.audit("upload.failed", row.actor, error.status ?? 500, { id: row.id });
      }
    }
  }

  function afterChange(kind) {
    if (kind === "upload") advanceUploads();
    else {
      releases.refresh();
      if (kind === "version") syncDownloadPage();
      if (kind === "announcement") env.BROADCAST_ANNOUNCEMENTS?.();
    }
    wakeMail();
  }

  function describe(record, includeData = true) {
    const row = store.publicRequest(record);
    const { phase, size } = objects.progressPhase(row.id);
    if (!includeData) return { id: row.id, status: row.status, result: row.result,
      progress: objects.progress(row.id), phase, size: size ?? (row.kind === "upload" ? row.data.size : undefined) };
    const author = store.user(row.actor);
    return { ...row, author: author ? store.publicUser(author).email : "", progress: objects.progress(row.id) };
  }

  function createRequest(ctx, account, id, kind, data, automatic) {
    const reviewer = account.role === "admin" ? account.id : null;
    store.transaction(() => {
      const count = db.prepare("SELECT count(*) AS count FROM release_requests WHERE actor=? AND status='pending'")
        .get(account.id).count;
      requireRelease(automatic || count < 100, 429);
      const now = Date.now();
      db.prepare(`INSERT INTO release_requests(id,actor,kind,status,data,created_at,updated_at) VALUES(?,?,?,'pending',?,?,?)`)
        .run(id, account.id, kind, store.seal(id + ":request", data), now, now);
      const row = { id, actor: account.id, kind, data };
      if (automatic) apply(row, reviewer);
      else notify(row);
      store.audit("request.create", account.id, 201, { ...ctx.details, id, kind, automatic });
    });
    afterChange(kind);
    return describe(store.request(id));
  }

  function ticketFor(ctx, input) {
    const account = ready(ctx);
    const id = requestId(input);
    const item = tickets.get(id);
    requireRelease(item && item.owner === account.id && item.session === ctx.auth.key && item.until > Date.now(), 410, 2008);
    return { item, account, id };
  }

  const endpoints = new Map();
  function add(method, path, authority, run, { status = 200, audit = true, body = method === "POST" } = {}) {
    endpoints.set(method + " " + base + "/api/" + path, { authority, run, status, audit, body, event: path });
  }

  add("GET", "auth/state", null, ctx => auth.view(ctx.auth), { audit: false });
  add("POST", "auth/email", null, auth.issueCode, { status: 202 });
  add("POST", "auth/login", null, auth.login);
  add("POST", "auth/password", null, auth.setPassword);
  add("POST", "auth/totp/start", null, auth.startTwoFactor);
  add("POST", "auth/totp/verify", null, (ctx, input) => auth.verifyTwoFactor(ctx, input, "login"));
  add("POST", "auth/totp/enable", null, (ctx, input) => auth.verifyTwoFactor(ctx, input, "enroll"));
  add("POST", "auth/totp/disable", null, (ctx, input) => auth.verifyTwoFactor(ctx, input, "disable"));
  add("POST", "auth/logout", null, auth.logout);
  add("POST", "presence", ready, ctx => { ctx.auth.session.presence = Date.now(); return {}; }, { audit: false });
  add("GET", "publishing/captcha", ready, ctx => ({ required: !publicationCaptchaPaused(ctx) }), { audit: false });

  add("GET", "workspace", ready, async ctx => {
    await objects.sync?.();
    const account = ready(ctx);
    return { ...auth.view(ctx.auth), ...releases.snapshot(),
      announcements: env.ANNOUNCEMENTS.listAll(), r2: account.role === "admin" ? objects.bindingView() : null,
      grants: objects.grants(account), storage: objects.usage(), uploadOrigin: objects.origin,
      windowsUpdates: windows.available && Boolean(objects.bindingView()), mobileArtifacts: Boolean(objects.bindingView()),
      policy: store.getSetting("policy", []), platforms: ["windows", "android", "macos"] };
  });

  add("GET", "requests", ready, (ctx, _, account) => {
    const query = ctx.url.searchParams;
    const before = cursor(query.get("before"));
    const onlyPending = query.get("pending") === "1";
    const rows = db.prepare(`SELECT rowid AS seq,* FROM release_requests WHERE rowid<? AND (? OR actor=?)
      AND (?=0 OR status='pending') ORDER BY rowid DESC LIMIT 20`).all(before, Number(account.role === "admin"), account.id, Number(onlyPending));
    return { items: rows.map(row => describe(row)), next: rows.length === 20 ? rows.at(-1).seq : null };
  });
  add("GET", "requests/progress", ready, async (ctx, _, account) => {
    const row = store.request(requestId(ctx.url.searchParams.get("id")));
    requireRelease(row && (row.actor === account.id || account.role === "admin"), 404);
    const record = row.kind === "upload" && objects.observe ? await objects.observe(row) : row;
    ready(ctx);
    return describe(record, false);
  }, { audit: false });

  add("GET", "r2/artifact", ready, (ctx, _, account) => {
    const record = store.request(requestId(ctx.url.searchParams.get("id")));
    requireRelease(record?.kind === "upload" && record.status === "applied" &&
      (record.actor === account.id || account.role === "admin"), 404);
    const { data } = store.publicRequest(record);
    requireRelease(data.artifact && objects.bindingView() && data.binding === objects.currentBinding().id, 404);
    objects.permission(account, data.object);
    return { ...data.artifact, urls: objects.links(data.object) };
  }, { audit: false });

  add("POST", "requests", ready, async (ctx, input) => {
    const kind = input.kind;
    requireRelease(releaseKinds.includes(kind));
    const data = validateReleaseChange(kind, input);
    if (kind === "version" || kind === "announcement") await verifyPublication(ctx, input.captcha, kind);
    else await auth.human(input.captcha, ctx);
    const account = ready(ctx);
    auth.limit("request-account", account.id, 20, 60 * minute);
    return createRequest(ctx, account, randomUUID(), kind, data,
      account.role === "admin" || store.getSetting("policy", []).value.includes(kind));
  }, { status: 201 });

  add("POST", "requests/review", admin, (ctx, input, account) => {
    const id = requestId(input.id);
    requireRelease(input.decision === "approve" || input.decision === "reject");
    const record = store.request(id);
    requireRelease(record?.status === "pending", 409, 2001);
    const row = store.publicRequest(record);
    store.transaction(() => {
      if (input.decision === "approve") apply(row, account.id);
      else requireRelease(store.changeStatus(id, "pending", "rejected", account.id), 409);
      store.audit("request." + input.decision, account.id, 200, { ...ctx.details, id, kind: row.kind });
    });
    if (input.decision === "reject" && row.kind === "upload") objects.discard(id);
    afterChange(row.kind);
    return describe(store.request(id));
  });

  add("GET", "accounts", admin, ctx => {
    const rows = db.prepare("SELECT rowid AS seq,* FROM release_users WHERE rowid<? ORDER BY rowid DESC LIMIT 50")
      .all(cursor(ctx.url.searchParams.get("before")));
    return { items: rows.map(row => ({ ...store.publicUser(row), grants: objects.grants(row) })),
      next: rows.length === 50 ? rows.at(-1).seq : null };
  });
  add("POST", "accounts", admin, async (ctx, input) => {
    const email = releaseEmail(input.email);
    requireRelease(input.password === undefined || typeof input.password === "string");
    const prepared = await store.prepareAccount(email, "collaborator", input.password);
    const account = admin(ctx);
    return store.transaction(() => {
      const row = store.insertAccount(prepared);
      requireRelease(row, 409);
      store.audit("account.created", account.id, 201, { ...ctx.details, id: row.id, email });
      return store.publicUser(row);
    });
  }, { status: 201 });
  add("POST", "accounts/status", admin, (ctx, input, account) => {
    const id = requestId(input.id);
    requireRelease(typeof input.disabled === "boolean");
    store.transaction(() => {
      requireRelease(db.prepare("UPDATE release_users SET disabled=?,revision=revision+1 WHERE id=? AND role='collaborator'")
        .run(Number(input.disabled), id).changes, 404);
      store.audit("account.status", account.id, 200, { ...ctx.details, id, disabled: input.disabled });
    });
    return store.publicUser(store.user(id));
  });
  add("POST", "approval-policy", admin, (ctx, input, account) => {
    const { kinds, revision } = input;
    requireRelease(Array.isArray(kinds) && kinds.length <= releaseKinds.length && kinds.every(kind => releaseKinds.includes(kind)) &&
      Number.isSafeInteger(revision) && revision >= 0);
    return store.transaction(() => {
      requireRelease(store.getSetting("policy", []).revision === revision, 409, 2001);
      const value = [...new Set(kinds)];
      const next = store.setSetting("policy", value, revision);
      store.audit("approval.policy", account.id, 200, { ...ctx.details, value, revision: next });
      return { value, revision: next };
    });
  });
  add("POST", "r2/binding", admin, async (ctx, input, account) => {
    auth.limit("r2-bind", account.id, 8, minute);
    const result = await objects.bind(input, () => admin(ctx));
    store.audit("r2.binding", account.id, 200, { ...ctx.details, bucket: result.bucket, bases: result.bases });
    return result;
  });
  add("POST", "r2/grants", admin, (ctx, input, account) => store.transaction(() => {
    const id = requestId(input.id);
    const result = objects.saveGrant(id, input);
    store.audit("r2.grant", account.id, 200, { ...ctx.details, id, ...result });
    return result;
  }));
  function previewGeneric(account, key) {
    requireRelease(!mobileArtifactKind(key), 400, 2111);
    return objects.preview(account, key);
  }

  add("GET", "r2/preview", ready, (ctx, _, account) => previewGeneric(account, ctx.url.searchParams.get("key")));
  add("GET", "r2/objects", ready, (ctx, _, account) => {
    const prefix = ctx.url.searchParams.get("prefix");
    ctx.details.prefix = prefix?.slice(0, 512) ?? "";
    return objects.list(account, prefix, ctx.url.searchParams.get("cursor"));
  });
  add("GET", "r2/download", ready, async (ctx, _, account) => {
    auth.limit("r2-download", account.id, 30, minute);
    const key = ctx.url.searchParams.get("key");
    if (objects.remote) {
      objects.previewDownload(account, key);
      ctx.details.key = key;
      return redirect(ctx.res, objects.links(key)[0]);
    }
    const result = await objects.get(account, key);
    try {
      ready(ctx);
      objects.permission(store.user(account.id), key);
      ctx.details.key = key;
      const headers = { "Content-Type": "application/octet-stream",
        "Content-Disposition": `attachment; filename*=UTF-8''${encodeURIComponent(result.filename).replace(/[!'()*]/g, c => "%" + c.charCodeAt(0).toString(16))}` };
      if (Number.isSafeInteger(result.size) && result.size >= 0) headers["Content-Length"] = result.size;
      ctx.res.writeHead(200, headers);
      await pipeline(result.stream, ctx.res);
    } finally { result.stream.destroy?.(); }
  });
  add("GET", "audit", admin, ctx => {
    const rows = store.getAudit(cursor(ctx.url.searchParams.get("before")));
    return { items: rows, next: rows.length === 50 ? rows.at(-1).seq : null };
  });

  add("POST", "upload/start", ready, async (ctx, input) => {
    checkFileSize(input.size);
    if (objects.remote) requireRelease(typeof input.sha256 === "string" && digestPattern.test(input.sha256), 400, 2120);
    await verifyPublication(ctx, input.captcha, "upload");
    await objects.sync?.();
    const account = ready(ctx);
    auth.limit("upload-account", account.id, 20, 60 * minute);
    requireRelease(tickets.size < 16 && [...tickets.values()].filter(item => item.owner === account.id).length < 3, 429);
    const config = objects.currentBinding();
    const id = randomUUID();
    requireRelease(input.package === undefined || input.artifact === undefined, 400, 2111);
    const target = input.package === undefined ? null : windows.expectPackage(input.package ?? {});
    const artifact = input.artifact === undefined ? null : expectMobileArtifact(input.artifact);
    let preview;
    if (target || artifact) {
      const object = target ? windows.packagePath(target, id) : mobileArtifactPath(artifact, id);
      objects.permission(account, object, true);
      await objects.ensureUpdateDirectory();
      requireRelease(objects.currentBinding().id === config.id, 409, 2001);
      objects.permission(ready(ctx), object, true);
      requireRelease(tickets.size < 16 && [...tickets.values()].filter(item => item.owner === account.id).length < 3, 429);
      preview = { object, urls: objects.links(object), approval: true };
    } else preview = previewGeneric(account, input.key);
    ctx.details.id = id;
    ctx.details.key = preview.object;
    ctx.details.bytes = input.size;
    const item = { owner: account.id, session: ctx.auth.key, binding: config.id, key: preview.object,
      size: input.size, sha256: input.sha256, package: target, artifact, until: Date.now() + (objects.remote ? 60 : 5) * minute };
    tickets.set(id, item);
    try {
      const transport = await objects.begin(ctx, id, input.size, {
        binding: config.id, object: preview.object, sha256: input.sha256, package: target, artifact
      });
      requireRelease(ready(ctx).id === item.owner && objects.currentBinding().id === config.id, 409, 2001);
      objects.permission(store.user(item.owner), item.key, true);
      return { id, chunkSize: releaseChunkLimit, ...preview, ...transport };
    } catch (error) {
      tickets.delete(id);
      objects.discard(id);
      throw error;
    }
  }, { status: 201 });

  function recordUpload(ctx, id, item, file) {
    const author = ready(ctx);
    requireRelease(objects.currentBinding().id === item.binding, 409, 2001);
    const grant = objects.permission(author, item.key, true);
    const data = { ...file, ...(item.package ? { package: item.package } : {}),
      ...(item.artifact ? { artifact: item.artifact } : {}) };
    Object.assign(ctx.details, { id, key: item.key, bytes: file.size });
    return createRequest(ctx, author, id, "upload", data, !item.package && !item.artifact && grant.auto);
  }

  add("POST", "upload/chunk", ready, async ctx => {
    requireRelease(!objects.remote, 404);
    const { item, account, id } = ticketFor(ctx, ctx.req.headers["x-release-upload"]);
    const config = objects.currentBinding();
    requireRelease(config.id === item.binding, 409, 2001);
    objects.permission(account, item.key, true);
    ctx.details.id = id;
    const result = await objects.receive(ctx, id, config, item.key);
    item.until = Date.now() + 5 * minute;
    if (!result.file) return result;
    tickets.delete(id);
    try {
      if (item.artifact) await validateMobileArtifact(objects, id, item.artifact);
      return { received: result.received, request: recordUpload(ctx, id, item, result.file) };
    } catch (error) {
      objects.discard(id);
      throw error;
    }
  }, { body: false, audit: false });

  add("POST", "upload/finish", ready, async (ctx, input, account) => {
    requireRelease(objects.remote, 404);
    const id = requestId(input.id);
    const existing = store.request(id);
    if (existing?.kind === "upload" && existing.actor === account.id) return describe(existing);
    const { item } = ticketFor(ctx, id);
    requireRelease(!item.finishing, 409);
    item.finishing = true;
    try {
      const file = await objects.completed(id, { binding: item.binding, object: item.key, size: item.size, sha256: item.sha256 });
      const result = recordUpload(ctx, id, item, file);
      tickets.delete(id);
      return result;
    } finally { item.finishing = false; }
  });

  add("POST", "upload/cancel", ready, (ctx, input) => {
    const { id, item } = ticketFor(ctx, input.id);
    requireRelease(!objects.receiving(id) && !item.finishing, 409);
    ctx.details.id = id;
    tickets.delete(id);
    objects.discard(id);
    return {};
  });

  async function handle(req, res) {
    const ctx = { req, res, ip: String(peerIp(req) || "").slice(0, 64),
      userAgent: String(req.headers["user-agent"] || "").slice(0, 500), auth: null, actor: null };
    ctx.details = { ip: ctx.ip, userAgent: ctx.userAgent, method: req.method, origin: String(req.headers.origin || "").slice(0, 255) };
    let route;
    secureHeaders(res, objects.origin);
    try {
      requireRelease(!closing && secure(req) && String(host(req) || "").toLowerCase() === publicOrigin.host, 403);
      requireRelease(typeof req.url === "string" && req.url.length <= 4096, 400);
      ctx.url = new URL(req.url, origin);
      const path = req.url.split("?", 1)[0];
      requireRelease(path === ctx.url.pathname && isReleasePath(path), 404);
      if (req.method === "GET" || req.method === "HEAD") {
        if (path === base) return redirect(res, base + "/");
        const asset = files.get(path);
        if (asset) {
          if (asset.protected && auth.current(req)?.session.stage !== "ready") {
            if (path === base + "/workspace") return redirect(res, base + "/");
            throw new ReleaseError(401);
          }
          res.writeHead(200, { "Content-Type": asset.type, "Content-Length": asset.body.length });
          return res.end(req.method === "HEAD" ? undefined : asset.body);
        }
      }
      route = endpoints.get(req.method + " " + path);
      requireRelease(route, 404);
      if (req.method === "POST") requireRelease(req.headers.origin === origin, 403);
      if (!path.startsWith(authApi)) requireRelease(!req.headers["sec-fetch-site"] || ["same-origin", "none"].includes(req.headers["sec-fetch-site"]), 403);
      auth.limit("http", ctx.ip, 2400, minute);
      ctx.auth = auth.current(req);
      ctx.actor = ctx.auth?.account.id;
      const account = route.authority?.(ctx);
      const input = route.body ? await readJson(req) : undefined;
      if (route.body && route.authority) route.authority(ctx);
      const result = await route.run(ctx, input, account);
      if (route.audit) store.audit(route.event, ctx.actor, route.status, ctx.details);
      if (!res.headersSent) json(res, route.status, { ok: true, data: result });
    } catch (error) {
      const status = error instanceof ReleaseError ? error.status : 500;
      const code = error instanceof ReleaseError ? error.code : "RP-500";
      if (route) {
        try { store.audit(route.event, ctx.actor, status, { ...ctx.details, code }); }
        catch { console.error("[Release] Failed to record request"); }
      }
      if (status === 500) console.error("[Release] Request failed", route?.event ?? "request");
      if (!res.headersSent && !res.destroyed) json(res, status, { ok: false, code });
      else if (!res.writableEnded) res.destroy();
    }
  }

  const maintenance = setInterval(() => {
    syncDownloadPage();
    try {
      const now = Date.now();
      for (const [id, ticket] of tickets) {
        if (ticket.until > now || ticket.finishing || objects.receiving(id)) continue;
        tickets.delete(id);
        objects.discard(id);
        store.audit("upload.ticket.expired", ticket.owner, 410, { id });
      }
      auth.prune();
      objects.prune();
      advanceUploads();
      wakeMail();
    } catch { console.error("[Release] Failed to maintain portal state"); }
  }, 5000).unref();

  return { handle, serveWindowsUpdate: (req, res) => windows.response(req, res, secure), async close() {
    closing = true;
    clearInterval(maintenance);
    await objects.close();
  } };
}
