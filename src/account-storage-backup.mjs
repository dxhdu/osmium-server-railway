import { constants, createCipheriv, createHash, createPublicKey, publicEncrypt, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream, readFileSync } from "node:fs";
import { appendFile, mkdtemp, rmdir, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";
import { STORAGE_BACKUP_BYTES } from "./storage-protocol.mjs";

const coreTables = ["users", "user_devices", "user_login_keys", "user_oauth_identities", "user_blacklist",
  "device_registry", "device_id_claims", "user_locks", "device_blacklist"];
const backupMetaKey = "core_backup_day";
const backupTimeKey = "core_backup_at";
const backupIntervalMs = 24 * 60 * 60_000;

function* snapshot(db, appSecret) {
  const schema = db.prepare("SELECT sql FROM sqlite_schema WHERE type='table' AND name=?");
  yield JSON.stringify({ version: 1, created_at: new Date().toISOString(), app_secret: appSecret }) + "\n";
  for (const table of coreTables) {
    const sql = schema.get(table)?.sql;
    if (!sql) throw new Error("Missing core backup table");
    yield JSON.stringify({ table, schema: sql }) + "\n";
    const owner = table === "device_registry" || table === "device_id_claims" ? " WHERE owner_user_id<>''" : "";
    for (const row of db.prepare(`SELECT * FROM ${table}${owner}`).iterate()) {
      yield JSON.stringify({ row }) + "\n";
    }
  }
}

async function encryptSnapshot(dbPath, filename, recipient, appSecret, signal) {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  const contentKey = randomBytes(32);
  try {
    db.exec("PRAGMA query_only=ON; PRAGMA busy_timeout=5000; BEGIN");
    const iv = randomBytes(12);
    const bodyKey = publicEncrypt({ key: recipient, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" }, contentKey);
    const header = Buffer.from("OSB1\r\n" + JSON.stringify({
      cipher: "aes-256-gcm",
      wrap: "rsa-oaep-sha256",
      gzip: true,
      iv: iv.toString("base64url"),
      key: bodyKey.toString("base64url")
    }) + "\n");
    const cipher = createCipheriv("aes-256-gcm", contentKey, iv);
    cipher.setAAD(header);
    await writeFile(filename, header, { flag: "wx", mode: 0o600 });
    await pipeline(Readable.from(snapshot(db, appSecret)), createGzip({ level: 4 }), cipher,
      createWriteStream(filename, { flags: "a" }), { signal });
    await appendFile(filename, cipher.getAuthTag());
    db.exec("COMMIT");
  } finally {
    contentKey.fill(0);
    db.close();
  }
}

export function startAccountBackups(storage, dbPath, env) {
  const recipientFile = env.ACCOUNT_STORAGE_BACKUP_PUBLIC_KEY?.trim();
  if (!recipientFile || !storage.pool) return null;
  if (dbPath === ":memory:") throw new Error("Core account backups require a database file");
  const pem = readFileSync(recipientFile, "utf8");
  if (!pem.startsWith("-----BEGIN PUBLIC KEY-----")) throw new Error("A backup public key is required");
  const recipient = createPublicKey(pem);
  if (recipient.asymmetricKeyType !== "rsa" || recipient.asymmetricKeyDetails.modulusLength < 3072) {
    throw new Error("Invalid backup recipient key");
  }
  const cancellation = new AbortController();
  let running = null;

  async function backup(day) {
    const directory = await mkdtemp(path.join(tmpdir(), "osmium-core-backup-"));
    const filename = path.join(directory, "core.enc");
    try {
      await encryptSnapshot(dbPath, filename, recipient, env.APP_SECRET.trim(), cancellation.signal);
      const length = (await stat(filename)).size;
      if (length < 1 || length > STORAGE_BACKUP_BYTES) throw new Error("Encrypted snapshot exceeds the storage limit");
      const hash = createHash("sha256");
      for await (const chunk of createReadStream(filename, { signal: cancellation.signal })) hash.update(chunk);
      const digest = hash.digest("hex");
      const response = await storage.pool.send(`/v1/backups/${day}`, "PUT",
        () => createReadStream(filename, { highWaterMark: 1024 * 1024, signal: cancellation.signal }),
        length, digest, 12 * 60_000, cancellation.signal);
      if (response.bytes !== length || response.sha256 !== digest) throw new Error("Invalid encrypted backup receipt");
      storage.setMeta.run(backupMetaKey, day);
      storage.setMeta.run(backupTimeKey, String(Date.now()));
      console.log("Encrypted core account backup saved", day, length);
    } finally {
      await unlink(filename).catch(() => {});
      await rmdir(directory).catch(() => {});
    }
  }

  function run() {
    if (running || cancellation.signal.aborted) return;
    const now = Date.now();
    const day = new Date(now).toISOString().slice(0, 10);
    const lastAt = Number(storage.meta.get(backupTimeKey)?.v || 0);
    if (lastAt && now - lastAt < backupIntervalMs) return;
    if (!lastAt && storage.meta.get(backupMetaKey)?.v === day) {
      storage.setMeta.run(backupTimeKey, String(now));
      return;
    }
    running = backup(day).catch(error => {
      if (!cancellation.signal.aborted) console.warn("[AccountStorage] Core backup failed", error.name);
    }).finally(() => { running = null; });
  }

  const initial = setTimeout(run, 6000);
  const retry = setInterval(run, 15 * 60_000);
  initial.unref();
  retry.unref();
  return {
    async close() {
      clearTimeout(initial);
      clearInterval(retry);
      cancellation.abort();
      await running;
    }
  };
}
