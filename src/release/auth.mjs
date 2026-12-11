import { randomBytes, randomInt, timingSafeEqual } from "node:crypto";
import { ReleaseError, releaseEmail, releasePassword, requireRelease } from "./data.mjs";

const authLifetime = 10 * 60 * 1000;
const sessionLifetime = 8 * 60 * 60 * 1000;
const idleLifetime = 30 * 60 * 1000;
const lifetime = 90 * 1000;
const dummySalt = randomBytes(16).toString("hex");

const equal = (left, right) => typeof left === "string" && typeof right === "string" &&
  left.length === right.length && timingSafeEqual(Buffer.from(left), Buffer.from(right));
const token = () => randomBytes(32).toString("base64url");

export function openReleaseAuth(store, env, helpers, {
  cookieName = "__Secure-OsmiumRelease", cookiePath = "/release/", auditPrefix = ""
} = {}) {
  const sessions = new Map();
  const challenges = new Map();
  const rates = new Map();
  let passwordChecks = 0;

  function prune() {
    const now = Date.now();
    for (const [key, item] of rates) if (item.until <= now) rates.delete(key);
    for (const [key, item] of challenges) if (item.expires <= now) challenges.delete(key);
    for (const [key, item] of sessions) {
      if (item.expires <= now || now - item.lastSeen > idleLifetime) sessions.delete(key);
    }
  }

  function limit(label, key, max, interval) {
    const now = Date.now();
    const id = label + ":" + key;
    let window = rates.get(id);
    if (!window || window.until <= now) {
      if (rates.size >= 20000) prune();
      requireRelease(rates.size < 20000, 429);
      window = { count: 0, until: now + interval };
      rates.set(id, window);
    }
    requireRelease(window.count < max, 429);
    window.count++;
  }

  function cookie(res, value, duration) {
    res.setHeader("Set-Cookie", `${cookieName}=${value}; Path=${cookiePath}; Max-Age=${Math.floor(duration / 1000)}; Secure; HttpOnly; SameSite=Strict`);
  }

  function current(req) {
    const raw = (req.headers.cookie || "").split(";").map(part => part.trim())
      .filter(part => part.startsWith(cookieName + "="));
    if (raw.length !== 1) return null;
    const value = raw[0].slice(cookieName.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(value)) return null;
    const key = store.hash(cookieName + ":session", value);
    const session = sessions.get(key);
    if (!session) return null;
    const account = store.user(session.user);
    if (!account || account.disabled || account.revision !== session.revision ||
        session.expires <= Date.now() || Date.now() - session.lastSeen > idleLifetime) {
      sessions.delete(key);
      return null;
    }
    session.lastSeen = Date.now();
    return { key, session, account };
  }

  function install(ctx, account, stage, method) {
    const newLogin = ctx.auth?.session.stage !== "ready";
    if (ctx.auth) sessions.delete(ctx.auth.key);
    if (sessions.size >= 1000) prune();
    requireRelease(sessions.size < 1000, 429);
    const value = token();
    const duration = stage === "ready" ? sessionLifetime : authLifetime;
    const now = Date.now();
    const key = store.hash(cookieName + ":session", value);
    const session = { user: account.id, revision: account.revision, stage, method,
      expires: now + duration, lastSeen: now, presence: stage === "ready" ? now : 0,
      originIp: ctx.ip, userAgent: ctx.userAgent, failures: 0 };
    sessions.set(key, session);
    cookie(ctx.res, value, duration);
    ctx.auth = { key, session, account };
    if (newLogin && stage === "ready") store.audit(auditPrefix + "auth.login", account.id, 200, { ...ctx.details, method,
      twoFactor: Boolean(account.totp), session: key.slice(0, 12) });
    return view(ctx.auth);
  }

  function view(auth) {
    if (!auth) return { stage: "anonymous", captchaId: env.GEETEST_CAPTCHA_ID || "" };
    return {
      stage: auth.session.stage,
      captchaId: env.GEETEST_CAPTCHA_ID || "",
      initialPassword: auth.session.stage === "password" && Boolean(auth.account.password),
      account: store.publicUser(auth.account)
    };
  }

  function requireStage(ctx, ...stages) {
    requireRelease(ctx.auth && stages.includes(ctx.auth.session.stage), 401);
    const { session, account } = ctx.auth;
    if (session.stage !== "ready") {
      requireRelease(ctx.ip === session.originIp && ctx.userAgent === session.userAgent, 401);
    }
    return account;
  }

  async function human(proof, ctx) {
    const lot = typeof proof?.lot_number === "string" ? proof.lot_number.trim() : "";
    requireRelease(lot && lot.length <= 128 && !Array.isArray(proof), 403, 3004);
    const id = store.hash("captcha", lot);
    const now = Date.now();
    requireRelease(!store.db.prepare("SELECT 1 FROM release_captcha WHERE token=? AND expires>?").get(id, now), 403, 3004);
    limit("captcha-ip", ctx.ip, 60, 15 * 60 * 1000);
    try {
      await helpers.verifyGeetestV4(env.GEETEST_CAPTCHA_ID, env.GEETEST_CAPTCHA_KEY, proof);
    } catch (error) {
      const status = error.status ?? error.statusCode;
      throw new ReleaseError(status === 503 || status === 502 ? 503 : 403, 3004);
    }
    store.db.prepare("DELETE FROM release_captcha WHERE expires<=?").run(now);
    requireRelease(store.db.prepare(`INSERT INTO release_captcha(token,expires) VALUES(?,?)
      ON CONFLICT(token) DO NOTHING`).run(id, now + 11 * 60 * 1000).changes, 403, 3004);
  }

  async function matchesPassword(account, password) {
    requireRelease(typeof password === "string" && password.length >= 12 && password.length <= 128, 401);
    requireRelease(passwordChecks < 4, 429);
    const saved = account?.password ? store.open(account.id + ":password", account.password) : "";
    passwordChecks++;
    try {
      const derived = await store.passwordHash(password, saved.split(":")[0] || dummySalt);
      return equal(derived, saved);
    } finally {
      passwordChecks--;
    }
  }

  function approvedLogin(ctx, account, method) {
    ctx.actor = account.id;
    const currentAccount = store.user(account.id);
    requireRelease(currentAccount && !currentAccount.disabled && currentAccount.revision === account.revision, 401);
    const stage = !currentAccount.active ? "password" :
      currentAccount.totp ? "totp" : currentAccount.role === "admin" ? "enroll" : "ready";
    requireRelease(method === "email" || stage === "totp" || stage === "ready", 401);
    return install(ctx, currentAccount, stage, method);
  }

  async function issueCode(ctx, input) {
    const email = releaseEmail(input.email);
    ctx.details.email = email;
    const key = store.hash("email", email);
    limit("email-ip", ctx.ip, 12, 15 * 60 * 1000);
    await human(input.captcha, ctx);
    limit("email-burst", key, 1, 60 * 1000);
    limit("email-account", key, 4, 30 * 60 * 1000);
    if (challenges.size >= 1000) prune();
    requireRelease(challenges.size < 1000, 429);
    const id = token();
    const account = store.byEmail(email);
    if (!account || account.disabled) return { challenge: id };
    ctx.actor = account.id;
    const code = String(randomInt(0, 1000000)).padStart(6, "0");
    const challenge = { email, user: account.id, revision: account.revision, ip: ctx.ip, ua: ctx.userAgent,
      hash: store.hash("otp:" + id, code), expires: Date.now() + authLifetime, attempts: 0 };
    challenges.set(id, challenge);
    try {
      await helpers.sendReleaseEmail(env, email, { code });
      store.audit(auditPrefix + "auth.email.sent", account.id, 200, ctx.details);
    } catch {
      challenges.delete(id);
      store.audit(auditPrefix + "auth.email.send-failed", account.id, 503, ctx.details);
    }
    return { challenge: id };
  }

  async function login(ctx, input) {
    const email = releaseEmail(input.email);
    ctx.details.email = email;
    const method = input.method;
    requireRelease(method === "password" || method === "email");
    ctx.details.method = method;
    limit("login-ip", ctx.ip, 25, 15 * 60 * 1000);
    await human(input.captcha, ctx);
    limit("login-account", store.hash("email", email), 12, 15 * 60 * 1000);
    const account = store.byEmail(email);
    if (account) ctx.actor = account.id;
    if (method === "email") {
      const challenge = typeof input.challenge === "string" && challenges.get(input.challenge);
      requireRelease(challenge && challenge.expires > Date.now() && challenge.email === email &&
        challenge.ip === ctx.ip && challenge.ua === ctx.userAgent && /^\d{6}$/.test(input.code ?? ""), 401);
      challenge.attempts++;
      const valid = equal(challenge.hash, store.hash("otp:" + input.challenge, input.code));
      if (valid || challenge.attempts >= 5) challenges.delete(input.challenge);
      requireRelease(valid && account && account.id === challenge.user && account.revision === challenge.revision, 401);
    } else {
      const valid = await matchesPassword(account?.active && !account.disabled ? account : null, input.password);
      requireRelease(valid, 401);
    }
    return approvedLogin(ctx, account, method);
  }

  async function setPassword(ctx, input) {
    const account = requireStage(ctx, "password");
    const email = store.publicUser(account).email;
    if (account.password) {
      limit("activation-password", account.id, 8, authLifetime);
      requireRelease(await matchesPassword(account, input.initialPassword), 401);
    }
    const password = await store.passwordHash(releasePassword(input.password, email));
    requireRelease(store.db.prepare(`UPDATE release_users SET active=1,password=?,revision=revision+1
      WHERE id=? AND active=0 AND disabled=0 AND revision=?`)
      .run(store.seal(account.id + ":password", password), account.id, account.revision).changes, 409);
    return install(ctx, store.user(account.id), account.role === "admin" ? "enroll" : "ready", "email");
  }

  function startTwoFactor(ctx) {
    const account = requireStage(ctx, "enroll", "ready");
    requireRelease(!account.totp, 409);
    const session = ctx.auth.session;
    session.enrollSecret ??= helpers.base32Encode(randomBytes(20));
    return { secret: session.enrollSecret, uri: helpers.buildOtpAuthUri(store.publicUser(account).email, session.enrollSecret) };
  }

  async function verifyTwoFactor(ctx, input, change) {
    const account = requireStage(ctx, ...(change === "enroll" ? ["enroll", "ready"] : [change === "disable" ? "ready" : "totp"]));
    if (change === "disable") requireRelease(account.role === "collaborator", 403);
    const { session, key } = ctx.auth;
    const enrolling = change === "enroll";
    const secret = enrolling ? session.enrollSecret : account.totp && store.open(account.id + ":totp", account.totp);
    requireRelease(secret && (enrolling ? !account.totp : Boolean(account.totp)), 409);
    limit("totp-account", account.id, 12, authLifetime);
    session.failures++;
    if (session.failures >= 5) {
      sessions.delete(key);
      cookie(ctx.res, "", 0);
    }
    const verified = await helpers.verifyTotpCode(secret, input.code, Date.now(), account.totp_step);
    requireRelease(verified.ok, 401, 3006);
    const verifiedStep = verified.matchedStep;
    const saved = enrolling ? store.seal(account.id + ":totp", secret) : change === "disable" ? null : account.totp;
    const stateChanged = change !== "login";
    requireRelease(store.db.prepare(`UPDATE release_users SET totp=?,totp_step=?,revision=revision+?
      WHERE id=? AND disabled=0 AND revision=? AND totp_step < ?`)
      .run(saved, saved ? verifiedStep : 0, Number(stateChanged), account.id, account.revision, verifiedStep).changes, 401);
    return install(ctx, store.user(account.id), "ready", session.method);
  }

  function onlineAdmin() {
    const threshold = Date.now() - lifetime;
    return [...sessions.values()].some(session => {
      if (session.stage !== "ready" || session.presence <= threshold) return false;
      const account = store.user(session.user);
      return account?.role === "admin" && !account.disabled && account.revision === session.revision;
    });
  }

  function logout(ctx) {
    if (ctx.auth) sessions.delete(ctx.auth.key);
    cookie(ctx.res, "", 0);
    return {};
  }

  return { current, view, requireStage, human, limit, issueCode, login, setPassword, startTwoFactor,
    verifyTwoFactor, onlineAdmin, logout, prune };
}
