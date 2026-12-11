import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { isIP } from "node:net";
import { base32Encode, buildOtpAuthUri, sendReleaseEmail, verifyGeetestV4, verifyTotpCode } from "../core.mjs";
import { openReleaseAuth } from "../release/auth.mjs";
import { openReleaseStore, readReleaseKey, ReleaseError, requireRelease } from "../release/data.mjs";
import { json, readJson, secureHeaders } from "../release/portal.mjs";
import { LayoutExchangeError, readListingCursor, readListingId } from "./store.mjs";

const media = { html: "text/html; charset=utf-8", js: "text/javascript; charset=utf-8",
  css: "text/css; charset=utf-8", png: "image/png" };
const base = "/review/";

export function openLayoutReview(db, env, exchange, {
  masterKey = readReleaseKey(env),
  secure = req => req.headers["x-forwarded-proto"] === "https",
  peerIp,
  helpers = { base32Encode, buildOtpAuthUri, sendReleaseEmail, verifyGeetestV4, verifyTotpCode }
} = {}) {
  const origin = new URL(env.OSMIUM_LAYOUT_REVIEW_ORIGIN);
  if (origin.protocol !== "https:" || origin.origin !== env.OSMIUM_LAYOUT_REVIEW_ORIGIN) {
    throw new Error("Invalid layout review origin");
  }
  const store = openReleaseStore(db, masterKey);
  const auth = openReleaseAuth(store, env, helpers, {
    cookieName: "__Secure-OsmiumLayoutReview", cookiePath: base, auditPrefix: "layout-review."
  });
  db.exec(`CREATE TABLE IF NOT EXISTS layout_review_permissions (
    user_id TEXT PRIMARY KEY REFERENCES release_users(id) ON DELETE CASCADE
  ) WITHOUT ROWID`);
  const permission = db.prepare("SELECT 1 FROM layout_review_permissions WHERE user_id=?");
  const workFiles = new Map();
  function asset(path, file, protectedAsset = false, transform = null) {
    const content = readFileSync(new URL(file, import.meta.url));
    workFiles.set(base + path, {
      body: transform ? Buffer.from(transform(content.toString("utf8"))) : content,
      type: media[file.split(".").at(-1)], protected: protectedAsset
    });
  }
  asset("", "../release/ui/index.html", false,
    html => html.replaceAll("/release/", base).replaceAll("版本发布", "审核平台"));
  asset("common.js", "../release/ui/common.js");
  asset("login.js", "../release/ui/login.js");
  asset("logo.png", "../portal-ui/logo.png");
  asset("base.css", "../portal-ui/base.css");
  asset("auth.css", "../portal-ui/auth.css");
  asset("workspace", "./ui/workspace.html", true);
  asset("workspace.js", "./ui/workspace.js", true);
  asset("workspace.css", "./ui/workspace.css", true);

  const routes = new Map();
  function add(method, route, access, run, audit = method === "POST") {
    routes.set(method + " " + base + "api/" + route, { route, access, run, audit });
  }

  function ready(ctx) {
    return auth.requireStage(ctx, "ready");
  }

  function canReview(account) {
    return account.role === "admin" || Boolean(permission.get(account.id));
  }

  function admin(ctx) {
    const account = ready(ctx);
    requireRelease(account.role === "admin", 403);
    return account;
  }

  function reviewAccess(ctx) {
    const account = ready(ctx);
    requireRelease(canReview(account), 403);
    return account;
  }

  add("GET", "auth/state", null, ctx => auth.view(ctx.auth));
  add("POST", "auth/email", null, auth.issueCode);
  add("POST", "auth/login", null, auth.login);
  add("POST", "auth/password", null, auth.setPassword);
  add("POST", "auth/totp/start", null, auth.startTwoFactor);
  add("POST", "auth/totp/verify", null, (ctx, input) => auth.verifyTwoFactor(ctx, input, "login"));
  add("POST", "auth/totp/enable", null, (ctx, input) => auth.verifyTwoFactor(ctx, input, "enroll"));
  add("POST", "auth/logout", null, auth.logout);
  add("GET", "workspace", ready, (ctx, _, account) => ({ ...auth.view(ctx.auth), canReview: canReview(account) }));
  add("GET", "queue", ready, ctx => {
    const before = readListingCursor(ctx.url.searchParams.get("cursor"));
    const filter = ctx.url.searchParams.get("status");
    requireRelease(filter === null || ["unreviewed", "published", "rejected"].includes(filter));
    return exchange.page("review", null, before, Date.now(), filter);
  });
  add("GET", "item", ready, ctx =>
    exchange.detail("review", null, readListingId(ctx.url.searchParams.get("id")), Date.now()));
  add("POST", "decision", reviewAccess, (ctx, input, account) => store.transaction(() => {
    const id = readListingId(input.id);
    Object.assign(ctx.details, { id, status: input.status, revision: input.revision });
    const decision = exchange.review(id, input.revision, input.status);
    store.audit("layout-review.decision", account.id, 200, ctx.details);
    return decision;
  }), false);
  add("GET", "collaborators", admin, ctx => {
    const before = readListingCursor(ctx.url.searchParams.get("cursor"));
    const rows = db.prepare(`SELECT rowid AS seq,* FROM release_users
      WHERE role='collaborator' AND rowid<? ORDER BY rowid DESC LIMIT 26`).all(before);
    const selected = rows.slice(0, 25);
    return { items: selected.map(row => ({ ...store.publicUser(row), canReview: canReview(row) })),
      next: rows.length > 25 ? String(selected.at(-1).seq) : null };
  });
  add("POST", "permission", admin, (ctx, input, account) => store.transaction(() => {
    const id = readListingId(input.id);
    requireRelease(typeof input.allowed === "boolean");
    const target = store.user(id);
    requireRelease(target?.role === "collaborator" && (!input.allowed || !target.disabled), 404);
    Object.assign(ctx.details, { target: id, allowed: input.allowed });
    if (input.allowed) db.prepare("INSERT OR IGNORE INTO layout_review_permissions VALUES(?)").run(id);
    else db.prepare("DELETE FROM layout_review_permissions WHERE user_id=?").run(id);
    store.audit("layout-review.permission", account.id, 200, ctx.details);
    return { allowed: input.allowed };
  }), false);

  async function handle(req, res) {
    secureHeaders(res);
    res.setHeader("Strict-Transport-Security", "max-age=31536000");
    const forwarded = req.headers["x-real-ip"];
    const ip = peerIp ? peerIp(req) :
      typeof forwarded === "string" && isIP(forwarded) ? forwarded : req.socket.remoteAddress;
    const ctx = { req, res, ip, userAgent: String(req.headers["user-agent"] ?? "").slice(0, 500),
      details: { ip, userAgent: String(req.headers["user-agent"] ?? "").slice(0, 500) } };
    let route;
    let audited = false;
    try {
      requireRelease(req.socket.remoteAddress === "127.0.0.1" && secure(req) &&
        req.headers.host?.toLowerCase() === origin.host, 403);
      requireRelease(req.url?.length <= 1024 && /^\/(?!\/)/.test(req.url), 400);
      ctx.url = new URL(req.url, origin);
      const path = req.url.split("?", 1)[0];
      requireRelease(ctx.url.pathname === path, 400);
      const read = req.method === "GET" || req.method === "HEAD";
      const file = read && workFiles.get(path);
      if (read && (path === "/" || path === "/review" ||
          (path === base + "workspace" && auth.current(req)?.session.stage !== "ready"))) {
        res.writeHead(303, { Location: base });
        return res.end();
      }
      if (file) {
        if (file.protected) requireRelease(auth.current(req)?.session.stage === "ready", 401);
        res.writeHead(200, { "Content-Type": file.type, "Content-Length": file.body.length });
        return res.end(req.method === "HEAD" ? undefined : file.body);
      }
      route = routes.get(req.method + " " + path);
      requireRelease(route, 404);
      if (!read) requireRelease(req.headers.origin === origin.origin, 403);
      requireRelease(!req.headers["sec-fetch-site"] || ["same-origin", "none"].includes(req.headers["sec-fetch-site"]), 403);
      auth.limit("layout-review-http", ip, 300, 60_000);
      audited = !read;
      ctx.auth = auth.current(req);
      ctx.actor = ctx.auth?.account.id;
      route.access?.(ctx);
      const input = read ? undefined : await readJson(req, 8192);
      if (!read) ctx.auth = auth.current(req);
      const account = route.access?.(ctx);
      const result = await route.run(ctx, input, account);
      if (route.audit) store.audit("layout-review." + route.route, ctx.actor, 200, ctx.details);
      json(res, 200, { ok: true, data: result });
    } catch (error) {
      const status = error instanceof ReleaseError || error instanceof LayoutExchangeError ? error.status : 500;
      const code = error instanceof ReleaseError ? error.code : "RP-" + status;
      if (audited && route) {
        try { store.audit("layout-review." + route.route, ctx.actor, status, { ...ctx.details, code }); }
        catch { console.error("[LayoutReview] Failed to record request"); }
      }
      if (status === 500) console.error("[LayoutReview] Request failed", route?.route ?? "request");
      if (!res.headersSent && !res.destroyed) json(res, status, { ok: false, code });
      else if (!res.writableEnded) res.destroy();
    }
  }

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000, maxHeaderSize: 16_384 }, handle);
  const prune = setInterval(auth.prune, 60_000).unref();
  return { server, close() { clearInterval(prune); server.close(); } };
}
