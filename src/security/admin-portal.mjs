import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import https from "node:https";
import { createContributorAccount } from "./contributor-accounts.mjs";

const lifetimeMs = 30 * 60 * 1000;
const sessionMaxAgeMs = 12 * 3_600_000;
const sessionIdleMs = 2 * 3_600_000;
const generate = () => randomBytes(32).toString("hex");
const hash = value => createHash("sha256").update(value).digest();
const valid = value => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const matches = (value, expected) => Boolean(expected && valid(value) && timingSafeEqual(hash(value), expected));
const loginFiles = new Map([
  ["/", ["text/html; charset=utf-8", "index.html"]],
  ["/login.js", ["text/javascript; charset=utf-8", "login.js"]]
].map(([url, [type, filename]]) => [url, [type, readFileSync(new URL(`./admin/${filename}`, import.meta.url))]]));
const workspaceFiles = new Map([
  ["/workspace", ["text/html; charset=utf-8", "workspace.html"]],
  ["/workspace.js", ["text/javascript; charset=utf-8", "workspace.js"]]
].map(([url, [type, filename]]) => [url, [type, readFileSync(new URL(`./admin/${filename}`, import.meta.url))]]));
const adminStyles = readFileSync(new URL("./admin/workspace.css", import.meta.url));

async function jsonBody(req) {
  if (!/^application\/json(?:\s*;|$)/i.test(req.headers["content-type"] || "")) throw new Error();
  const cl = req.headers["content-length"];
  if (cl !== undefined) {
    const declared = Number(cl);
    if (!Number.isFinite(declared) || declared < 0 || declared > 32768) throw new Error();
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 32768) throw new Error();
    chunks.push(chunk);
  }
  const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!body || Array.isArray(body) || typeof body !== "object") throw new Error();
  return body;
}

export function openAdminPortal(relay, env, styles, { clock = Date.now, log = console.info } = {}) {
  const css = "text/css; charset=utf-8";
  const loginAssets = new Map([...loginFiles, ["/base.css", [css, styles.base]],
    ["/auth.css", [css, styles.auth]], ["/logo.png", ["image/png", styles.logo]]]);
  const workspaceAssets = new Map([...workspaceFiles,
    ["/workspace.css", [css, Buffer.concat([styles.workspace, adminStyles])]]]);
  const host = env.ADMIN_HOST?.trim() || "127.0.0.1";
  const port = Number(env.ADMIN_PORT || "49384");
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("Invalid admin port");
  const { ADMIN_TLS_CERT, ADMIN_TLS_KEY } = env;
  if (Boolean(ADMIN_TLS_CERT) !== Boolean(ADMIN_TLS_KEY)) throw new Error("Admin TLS configuration is incomplete");
  const tls = ADMIN_TLS_CERT ? {
    cert: readFileSync(ADMIN_TLS_CERT), key: readFileSync(ADMIN_TLS_KEY), minVersion: "TLSv1.2"
  } : null;
  const loopback = host === "127.0.0.1" || host === "::1";
  if (!loopback && !tls) throw new Error("Admin listener requires TLS outside loopback");
  let origin = env.ADMIN_ORIGIN ? new URL(env.ADMIN_ORIGIN) : null;
  if (origin && (origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash ||
    (origin.protocol !== "https:" && !(loopback && origin.protocol === "http:" &&
      ["127.0.0.1", "[::1]", "localhost"].includes(origin.hostname))))) throw new Error("Invalid admin origin");
  if (!loopback && !origin) throw new Error("Admin origin is required");

  let displayed = generate();
  const configDirectory = mkdtempSync(join(process.env.RUNTIME_DIRECTORY || tmpdir(), "osmium-admin-"));
  const configKeyFile = join(configDirectory, "config-key");
  let configHash;
  try {
    const configKey = generate();
    writeFileSync(configKeyFile, configKey + "\n", { mode: 0o600, flag: "wx" });
    configHash = hash(configKey);
  } catch (error) {
    try { rmdirSync(configDirectory); } catch {}
    throw error;
  }
  function removeConfigKey() {
    try { unlinkSync(configKeyFile); } catch {}
    try { rmdirSync(configDirectory); } catch {}
  }
  process.once("exit", removeConfigKey);
  let bootstrapHash = hash(displayed);
  const deadline = clock() + lifetimeMs;
  let processHash = null;
  let session = null;
  let loginWindow = { until: 0, count: 0 };
  let configWindow = { until: 0, count: 0 };
  let actionWindows = new Map();
  let creating = false;

  function allowWindow(key, limit, now) {
    let win = actionWindows.get(key);
    if (!win || now >= win.until) {
      win = { until: now + 60_000, count: 0 };
      actionWindows.set(key, win);
    }
    return ++win.count <= limit;
  }

  function sessionFor(req, now) {
    const token = req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
    if (!session || !matches(token, session.hash)) return null;
    if (session.needsRotation && now >= deadline) {
      session = null;
      return null;
    }
    if (now >= session.expiresAt || now - session.lastActiveAt >= sessionIdleMs) {
      session = null;
      return null;
    }
    session.lastActiveAt = now;
    return session;
  }

  async function handle(req, res) {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
    res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
    if (tls) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' blob:; style-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'");
    const send = (status, data) => res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" }).end(JSON.stringify(data));
    const fail = status => send(status, { code: `AP-${status}` });
    if (req.headers.host !== origin?.host) return fail(403);
    const path = req.url;
    if (typeof path !== "string" || path.length > 2048) return fail(400);
    const now = clock();
    const actor = sessionFor(req, now);
    if (req.method === "GET") {
      const asset = loginAssets.get(path);
      if (asset) return res.writeHead(200, { "Content-Type": asset[0] }).end(asset[1]);
      if (path === "/api/session") return actor ? send(200, { needsRotation: actor.needsRotation }) : fail(401);
      const workspace = workspaceAssets.get(path);
      if (workspace) return actor ? res.writeHead(200, { "Content-Type": workspace[0] }).end(workspace[1]) : fail(401);
      if (path === "/api/bandwidth") {
        if (!actor) return fail(401);
        return actor.needsRotation ? fail(403) : send(200, relay.bandwidthSettings());
      }
      if (path === "/api/config") {
        if (!actor) return fail(401);
        if (actor.needsRotation) return fail(403);
        if (!env.RUNTIME_SETTINGS) return fail(503);
        return send(200, { fields: env.RUNTIME_SETTINGS.snapshot() });
      }
      if (path === "/api/announcements") {
        if (!actor) return fail(401);
        if (actor.needsRotation) return fail(403);
        if (!env.ANNOUNCEMENTS) return fail(503);
        return send(200, { announcements: env.ANNOUNCEMENTS.listAll() });
      }
      return fail(404);
    }
    if (req.method !== "POST" || req.headers.origin !== origin.origin) return fail(403);
    if (path === "/api/login") {
      if (now >= loginWindow.until) loginWindow = { until: now + 60_000, count: 0 };
      if (++loginWindow.count > 30) return fail(429);
      let input;
      try { input = await jsonBody(req); } catch { return fail(400); }
      const checkedAt = clock();
      if (checkedAt >= deadline) bootstrapHash = null;
      const needsRotation = matches(input.token, bootstrapHash);
      if (!needsRotation && !matches(input.token, processHash)) return fail(401);
      if (needsRotation) bootstrapHash = null;
      const sessionToken = generate();
      session = { hash: hash(sessionToken), needsRotation, expiresAt: checkedAt + sessionMaxAgeMs, lastActiveAt: checkedAt };
      return send(200, { session: sessionToken });
    }
    if (!actor) return fail(401);
    let input;
    try { input = await jsonBody(req); } catch { return fail(400); }
    if (sessionFor(req, clock()) !== actor) return fail(401);
    if (path === "/api/rotate") {
      if (!allowWindow("rotate", 10, now)) return fail(429);
      const token = generate();
      processHash = hash(token);
      actor.needsRotation = false;
      return send(200, { token });
    }
    if (path === "/api/logout") {
      session = null;
      return send(200, { ok: true });
    }
    if (actor.needsRotation) return fail(403);
    if (path === "/api/config") {
      if (!env.RUNTIME_SETTINGS) return fail(503);
      if (now >= configWindow.until) configWindow = { until: now + 60_000, count: 0 };
      if (++configWindow.count > 16) return fail(429);
      if (!matches(input.verificationKey, configHash)) return fail(403);
      const status = env.RUNTIME_SETTINGS.update(input.values);
      return status === 200 ? send(200, { ok: true }) : fail(status);
    }
    if (path === "/api/bandwidth") {
      if (!allowWindow("bandwidth", 30, now)) return fail(429);
      const status = relay.setBandwidthLimit(input.id, input.uploadLimitMbps, input.downloadLimitMbps);
      return status === 200 ? send(status, { ok: true }) : fail(status);
    }
    if (path === "/api/announcements") {
      if (!env.ANNOUNCEMENTS) return fail(503);
      if (!allowWindow("announcements", 20, now)) return fail(429);
      const action = typeof input.action === "string" ? input.action.trim() : "create";
      if (action === "create") {
        const resCreate = env.ANNOUNCEMENTS.create(input);
        if (resCreate.status !== 201) return fail(resCreate.status);
        const pushed = Number(env.BROADCAST_ANNOUNCEMENTS?.() ?? 0);
        return send(201, { ok: true, announcement: resCreate.announcement, pushed });
      }
      if (action === "toggle") {
        const resToggle = env.ANNOUNCEMENTS.setEnabled(input.id, input.enabled === true);
        if (resToggle.status !== 200) return fail(resToggle.status);
        const pushed = resToggle.announcement?.enabled ? Number(env.BROADCAST_ANNOUNCEMENTS?.() ?? 0) : 0;
        return send(200, { ok: true, announcement: resToggle.announcement, pushed });
      }
      if (action === "delete") {
        const resDel = env.ANNOUNCEMENTS.remove(input.id);
        return resDel.status === 200 ? send(200, { ok: true }) : fail(resDel.status);
      }
      return fail(400);
    }
    if (path !== "/api/contributors") return fail(404);
    if (!allowWindow("contributors", 20, now)) return fail(429);
    if (creating) return fail(429);
    creating = true;
    try {
      const { status, account } = await createContributorAccount(relay.db, input);
      if (!account) return fail(status);
      relay.audit(account.id, "account_created_by_admin");
      return send(status, { email: account.email });
    } finally {
      creating = false;
    }
  }

  const handler = (req, res) => {
    handle(req, res).catch(() => {
      console.error("[OsmiumAdmin] Request failed");
      if (!res.headersSent) res.writeHead(500, { "Content-Type": "application/json; charset=utf-8" });
      res.end('{"code":"AP-500"}');
    });
  };
  const server = tls ? https.createServer(tls, handler) : http.createServer(handler);
  server.headersTimeout = 5_000;
  server.requestTimeout = 10_000;
  server.keepAliveTimeout = 15_000;
  server.maxHeadersCount = 64;
  server.maxConnections = 64;
  server.once("listening", () => {
    origin ??= new URL(`${tls ? "https" : "http"}://${host === "::1" ? "[::1]" : host}:${server.address().port}`);
    log(`[OsmiumAdmin] configuration key file: ${configKeyFile}\n[OsmiumAdmin] ${origin.origin} — startup token: ${displayed}`);
    displayed = null;
  });
  server.once("close", () => {
    displayed = null;
    configHash = null;
    process.off("exit", removeConfigKey);
    removeConfigKey();
    bootstrapHash = processHash = session = null;
  });
  return { server, host, port };
}
