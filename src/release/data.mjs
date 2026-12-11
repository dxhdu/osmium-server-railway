import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { contributorCredentials, hashContributorPassword } from "../security/contributor-accounts.mjs";
import { passwordMatchesAccount } from "../security/password-policy.mjs";

export class ReleaseError extends Error {
  constructor(status, code = status) {
    super("Release request failed");
    this.status = status;
    this.code = "RP-" + code;
  }
}

export function requireRelease(condition, status = 400, code = status) {
  if (!condition) throw new ReleaseError(status, code);
}

export function releaseEmail(value) {
  const { email, validEmail } = contributorCredentials({ email: value });
  requireRelease(validEmail);
  return email;
}

export function releasePassword(value, email) {
  const { password } = contributorCredentials({ password: value });
  requireRelease(password && !passwordMatchesAccount(password, email), 400, 1015);
  return password;
}

export function openReleaseStore(db, masterKey, { initializeSchema = true } = {}) {
  if (masterKey.length !== 32) throw new Error("Invalid release portal key");
  const encryption = Buffer.from(hkdfSync("sha256", masterKey, "", "osmium-release-encryption", 32));
  const identity = Buffer.from(hkdfSync("sha256", masterKey, "", "osmium-release-identity", 32));
  const hash = (purpose, value) => createHmac("sha256", identity).update(purpose + "\0" + value).digest("hex");

  function seal(context, value) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", encryption, nonce);
    cipher.setAAD(Buffer.from(context));
    const body = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
    return Buffer.concat([nonce, cipher.getAuthTag(), body]).toString("base64url");
  }

  function open(context, encoded) {
    const bytes = Buffer.from(encoded, "base64url");
    const cipher = createDecipheriv("aes-256-gcm", encryption, bytes.subarray(0, 12));
    cipher.setAAD(Buffer.from(context));
    cipher.setAuthTag(bytes.subarray(12, 28));
    return JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)), cipher.final()]).toString("utf8"));
  }

  if (initializeSchema) db.exec(`
    CREATE TABLE IF NOT EXISTS release_users (
      id TEXT PRIMARY KEY, email_hash TEXT UNIQUE NOT NULL, email TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','collaborator')), password TEXT, totp TEXT,
      totp_step INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 0,
      disabled INTEGER NOT NULL DEFAULT 0, revision INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS release_settings (
      name TEXT PRIMARY KEY, value TEXT NOT NULL, revision INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS release_grants (
      user_id TEXT NOT NULL, binding TEXT NOT NULL, prefix TEXT NOT NULL,
      mode TEXT NOT NULL CHECK (mode IN ('read','write')), auto_approve INTEGER NOT NULL,
      PRIMARY KEY (user_id, binding, prefix)
    );
    CREATE TABLE IF NOT EXISTS release_requests (
      id TEXT PRIMARY KEY, actor TEXT NOT NULL, kind TEXT NOT NULL, status TEXT NOT NULL,
      data TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, reviewer TEXT, result TEXT
    );
    CREATE INDEX IF NOT EXISTS release_requests_actor ON release_requests(actor, created_at DESC);
    CREATE INDEX IF NOT EXISTS release_requests_status ON release_requests(status, created_at DESC);
    CREATE TABLE IF NOT EXISTS release_audit (
      seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, event TEXT NOT NULL, actor TEXT, status INTEGER NOT NULL, data TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS release_mail (
      id TEXT PRIMARY KEY, request_id TEXT NOT NULL, recipient TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
      next_at INTEGER NOT NULL, status TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS release_mail_due ON release_mail(status, next_at);
    CREATE TABLE IF NOT EXISTS release_captcha (
      token TEXT PRIMARY KEY, expires INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS release_captcha_expiry ON release_captcha(expires);
  `);

  function transaction(work) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const result = work();
      db.exec("COMMIT");
      return result;
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }

  function audit(event, actor, status, details = {}) {
    db.prepare("INSERT INTO release_audit(at,event,actor,status,data) VALUES(?,?,?,?,?)")
      .run(Date.now(), event, actor ?? null, status, seal("audit", details));
  }

  function getAudit(before, count = 50) {
    return db.prepare("SELECT * FROM release_audit WHERE seq < ? ORDER BY seq DESC LIMIT ?")
      .all(before, count).map(({ data, ...record }) => ({ ...record, details: open("audit", data) }));
  }

  function publicUser({ id, email, role, active, disabled, totp, created_at }) {
    return { id, email: open(id + ":email", email), role, active: Boolean(active),
      disabled: Boolean(disabled), twoFactor: Boolean(totp), createdAt: created_at };
  }

  const user = id => db.prepare("SELECT * FROM release_users WHERE id = ?").get(id);
  const byEmail = email => db.prepare("SELECT * FROM release_users WHERE email_hash = ?").get(hash("email", email));

  async function passwordHash(password, salt) {
    return hashContributorPassword(hash("password", password), salt);
  }

  async function prepareAccount(email, role, password) {
    const id = randomUUID();
    return { id, email, role, password: password ? await passwordHash(releasePassword(password, email)) : null };
  }

  function insertAccount({ id, email, role, password }) {
    const result = db.prepare(`INSERT INTO release_users(id,email_hash,email,role,password,created_at)
      VALUES(?,?,?,?,?,?) ON CONFLICT(email_hash) DO NOTHING`)
      .run(id, hash("email", email), seal(id + ":email", email), role,
        password ? seal(id + ":password", password) : null, Date.now());
    return result.changes ? user(id) : null;
  }

  function getSetting(name, fallback) {
    const row = db.prepare("SELECT * FROM release_settings WHERE name = ?").get(name);
    return row ? { value: open("settings:" + name, row.value), revision: row.revision } : { value: fallback, revision: 0 };
  }

  function setSetting(name, value, revision) {
    const next = revision + 1;
    const result = db.prepare(`INSERT INTO release_settings(name,value,revision) VALUES(?,?,?)
      ON CONFLICT(name) DO UPDATE SET value=excluded.value,revision=excluded.revision
      WHERE release_settings.revision=?`).run(name, seal("settings:" + name, value), next, revision);
    requireRelease(result.changes, 409, 2001);
    return next;
  }

  function grants(account, binding) {
    return db.prepare("SELECT prefix,mode,auto_approve AS auto FROM release_grants WHERE user_id=? AND binding=? ORDER BY prefix")
      .all(account, binding);
  }

  function request(id) {
    return db.prepare("SELECT * FROM release_requests WHERE id=?").get(id);
  }

  function publicRequest(row) {
    const { data, result, ...record } = row;
    return { ...record, data: open(row.id + ":request", data),
      result: result ? open(row.id + ":result", result) : null };
  }

  function changeStatus(id, from, status, reviewer = null, result = null) {
    return db.prepare(`UPDATE release_requests SET status=?,updated_at=?,reviewer=COALESCE(?,reviewer),result=?
      WHERE id=? AND status=?`).run(status, Date.now(), reviewer, result ? seal(id + ":result", result) : null, id, from).changes;
  }

  return { db, seal, open, hash, transaction, audit, getAudit, user, byEmail, publicUser, passwordHash,
    prepareAccount, insertAccount, getSetting, setSetting, grants, request, publicRequest, changeStatus };
}

export function readReleaseKey(env) {
  const file = env.OSMIUM_RELEASE_KEY_FILE;
  if (!file) throw new Error("Release portal key file is required");
  const key = readFileSync(file);
  if (key.length !== 32) throw new Error("Invalid release portal key file");
  return key;
}
