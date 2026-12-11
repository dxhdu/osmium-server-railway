import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, randomUUID } from "node:crypto";
import {
  HISTORY_RETENTION_MS, STORAGE_BATCH_BYTES, STORAGE_HOT_LIMIT,
  STORAGE_LIMITS, STORAGE_PAGE_LIMIT, storageCursor
} from "./storage-protocol.mjs";
import { isHistoryKind, sqliteTransaction, StorageRecords, validArchiveRow } from "./storage-records.mjs";
import { encodeTouchLayouts } from "./touch-layouts.mjs";

const legacyTables = ["login_history", "remote_history", "account_touch_layouts", "shell_credentials", "quick_launch_apps"];
const maxPendingBytes = 256 * 1024 * 1024;

export function openAccountStorage(db, env, pool = null) {
  const secret = env.APP_SECRET?.trim() ?? "";
  if (pool && secret.length < 32) throw new Error("Account storage requires APP_SECRET");
  if (pool) db.exec("PRAGMA synchronous=FULL");
  return new AccountStorage(db, secret, pool);
}

class AccountStorage {
  constructor(db, secret, pool) {
    this.db = db;
    this.pool = pool;
    this.key = Buffer.from(hkdfSync("sha256", secret, "Osmium Account Storage", "account-record-v1", 32));
    this.records = new StorageRecords(db);
    this.retryAt = 0;
    this.failures = 0;
    this.inflight = null;
    this.closed = false;
    db.exec(`CREATE TABLE IF NOT EXISTS account_storage_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS account_storage_ids (
        uid TEXT NOT NULL, kind TEXT NOT NULL, id TEXT NOT NULL, PRIMARY KEY (uid,kind,id)
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS account_storage_layout_versions (
        uid TEXT PRIMARY KEY, revision INTEGER NOT NULL
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS account_storage_read_grants (
        uid TEXT NOT NULL, device TEXT NOT NULL, expires INTEGER NOT NULL, remaining INTEGER NOT NULL,
        PRIMARY KEY (uid,device)
      ) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS account_storage_outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT, uid TEXT NOT NULL, job TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS account_storage_pending_user ON account_storage_outbox(uid,seq);
      CREATE TABLE IF NOT EXISTS account_storage_queue_size (id INTEGER PRIMARY KEY, bytes INTEGER NOT NULL);
      INSERT OR IGNORE INTO account_storage_queue_size VALUES (1,0);
      CREATE TRIGGER IF NOT EXISTS account_storage_queue_add AFTER INSERT ON account_storage_outbox BEGIN
        UPDATE account_storage_queue_size SET bytes=bytes+length(new.job) WHERE id=1;
      END;
      CREATE TRIGGER IF NOT EXISTS account_storage_queue_remove AFTER DELETE ON account_storage_outbox BEGIN
        UPDATE account_storage_queue_size SET bytes=bytes-length(old.job) WHERE id=1;
      END;
      CREATE TRIGGER IF NOT EXISTS account_storage_user_deleted AFTER DELETE ON users BEGIN
        DELETE FROM account_archive_records WHERE uid=old.id;
        DELETE FROM account_storage_ids WHERE uid=old.id;
        DELETE FROM account_storage_layout_versions WHERE uid=old.id;
        DELETE FROM account_storage_read_grants WHERE uid=old.id;
        DELETE FROM account_storage_outbox WHERE uid=old.id;
        INSERT INTO account_storage_outbox(uid,job)
          SELECT old.id,json_object('op','erase','uid',old.id)
          WHERE EXISTS (SELECT 1 FROM account_storage_meta WHERE k='externalized');
      END`);
    this.meta = db.prepare("SELECT v FROM account_storage_meta WHERE k=?");
    this.setMeta = db.prepare("INSERT INTO account_storage_meta VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v");
    this.revisionQuery = db.prepare("SELECT revision FROM account_storage_layout_versions WHERE uid=?");
    this.saveRevision = db.prepare("INSERT INTO account_storage_layout_versions VALUES (?,?) ON CONFLICT(uid) DO UPDATE SET revision=excluded.revision");
    this.hasUser = db.prepare("SELECT 1 FROM users WHERE id=?");
    this.hasId = db.prepare("SELECT 1 FROM account_storage_ids WHERE uid=? AND kind=? AND id=?");
    this.addId = db.prepare("INSERT OR IGNORE INTO account_storage_ids VALUES (?,?,?)");
    this.removeId = db.prepare("DELETE FROM account_storage_ids WHERE uid=? AND kind=? AND id=?");
    this.ids = db.prepare("SELECT id FROM account_storage_ids WHERE uid=? AND kind=?");
    this.countIds = db.prepare("SELECT count(*) AS total FROM account_storage_ids WHERE uid=? AND kind=?");
    this.hasPending = db.prepare("SELECT 1 FROM account_storage_outbox WHERE uid=? LIMIT 1");
    this.queueBytes = db.prepare("SELECT bytes FROM account_storage_queue_size WHERE id=1");
    this.enqueue = db.prepare("INSERT INTO account_storage_outbox(uid,job) VALUES (?,?)");
    this.pending = db.prepare("SELECT seq,job FROM account_storage_outbox ORDER BY seq LIMIT 256");
    this.acknowledge = db.prepare("DELETE FROM account_storage_outbox WHERE seq<=?");
    this.grantRead = db.prepare(`INSERT INTO account_storage_read_grants VALUES (?,?,?,?)
      ON CONFLICT(uid,device) DO UPDATE SET expires=excluded.expires,remaining=excluded.remaining`);
    this.useRead = db.prepare(`UPDATE account_storage_read_grants SET remaining=remaining-1
      WHERE uid=? AND device=? AND expires>? AND remaining>0`);
    this.expireReads = db.prepare("DELETE FROM account_storage_read_grants WHERE expires<=?");
    this.migrate();
    this.stream = this.meta.get("stream").v;
    this.timer = setInterval(() => void this.flush(), 1000);
    this.timer.unref();
    this.retention = setInterval(() => {
      this.records.expireHistory();
      this.expireReads.run(Date.now());
    }, 60_000);
    this.retention.unref();
  }

  migrate() {
    const db = this.db;
    if (!this.pool && this.meta.get("externalized")) throw new Error("Account storage origin is required for this database");
    sqliteTransaction(db, () => {
      if (!this.meta.get("stream")) this.setMeta.run("stream", randomUUID());
      if (!this.meta.get("legacy_imported")) {
        for (const row of db.prepare("SELECT * FROM login_history WHERE created_at>=?").iterate(Date.now() - HISTORY_RETENTION_MS)) {
          this.records.write(this.seal("login", row.user_id, row.id, row.created_at, row));
        }
        for (const row of db.prepare("SELECT * FROM remote_history WHERE started_at>=?").iterate(Date.now() - HISTORY_RETENTION_MS)) {
          this.records.write(this.seal("remote", row.user_id, row.id, row.started_at, row, row.session_id, row.ended_at, row.duration_sec));
        }
        for (const row of db.prepare("SELECT * FROM account_touch_layouts").iterate()) {
          this.saveRevision.run(row.user_id, row.revision);
          let at = Date.now();
          for (const preset of JSON.parse(row.presets_json)) {
            this.records.write(this.seal("layout", row.user_id, preset.id, at--, preset));
            this.addId.run(row.user_id, "layout", preset.id);
          }
        }
        for (const row of db.prepare("SELECT * FROM shell_credentials").iterate()) {
          this.records.write(this.seal("shell", row.user_id, row.device_id, 0, {
            device_id: row.device_id, envelope: Buffer.from(row.envelope).toString("base64")
          }));
          this.addId.run(row.user_id, "shell", row.device_id);
        }
        for (const row of db.prepare("SELECT * FROM quick_launch_apps").iterate()) {
          this.records.write(this.seal("quick", row.user_id, row.id, row.created_at, row), row.updated_at);
          this.addId.run(row.user_id, "quick", row.id);
        }
        this.setMeta.run("legacy_imported", "1");
      }
      if (this.pool && !this.meta.get("externalized")) {
        for (const row of db.prepare("SELECT kind,uid,id,at,ref,ended,seconds,payload FROM account_archive_records").iterate()) {
          this.queue(row.uid, { op: "put", row }, true);
        }
        this.setMeta.run("externalized", "1");
        const newest = db.prepare("SELECT max(seq) AS seq FROM account_storage_outbox").get().seq ?? 0;
        if (newest > 0) this.setMeta.run("retain_initial_archive", "1");
        this.setMeta.run("legacy_cleanup_seq", String(newest));
      } else if (!this.pool && !this.meta.get("legacy_cleared")) {
        this.clearLegacy();
      }
    });
    this.retainInitialArchive = Boolean(this.meta.get("retain_initial_archive"));
    this.finishMigration();
  }

  clearLegacy() {
    for (const table of legacyTables) this.db.exec(`DELETE FROM ${table}`);
    this.setMeta.run("legacy_cleared", "1");
  }

  finishMigration() {
    const cutoff = this.meta.get("legacy_cleanup_seq");
    if (!cutoff) return;
    const clearLegacy = !this.meta.get("legacy_cleared");
    if (!clearLegacy && !this.retainInitialArchive) return;
    if (this.db.prepare("SELECT 1 FROM account_storage_outbox WHERE seq<=? LIMIT 1").get(Number(cutoff.v))) return;
    sqliteTransaction(this.db, () => {
      if (this.retainInitialArchive) {
        const owners = this.db.prepare("SELECT kind,uid FROM account_archive_counts WHERE total>?").all(STORAGE_HOT_LIMIT);
        for (const { kind, uid } of owners) this.records.trimCache(kind, uid, STORAGE_HOT_LIMIT);
        this.db.prepare("DELETE FROM account_storage_meta WHERE k='retain_initial_archive'").run();
      }
      if (clearLegacy) this.clearLegacy();
    });
    this.retainInitialArchive = false;
  }

  seal(kind, uid, id, at, value, ref = "", ended = 0, seconds = 0) {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    cipher.setAAD(Buffer.from(JSON.stringify([kind, uid, id, at, ref])));
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value)), cipher.final()]);
    const payload = Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString("base64url");
    const row = { kind, uid, id, at, ref, ended, seconds, payload };
    if (!validArchiveRow(row)) throw new Error("Invalid account archive record");
    return row;
  }

  decode(row, kind, uid) {
    if (!validArchiveRow(row) || row.kind !== kind || row.uid !== uid) throw new Error("Invalid storage record");
    const packed = Buffer.from(row.payload, "base64url");
    const cipher = createDecipheriv("aes-256-gcm", this.key, packed.subarray(0, 12));
    cipher.setAAD(Buffer.from(JSON.stringify([row.kind, row.uid, row.id, row.at, row.ref])));
    cipher.setAuthTag(packed.subarray(12, 28));
    const value = JSON.parse(Buffer.concat([cipher.update(packed.subarray(28)), cipher.final()]).toString("utf8"));
    if (kind === "remote") {
      value.ended_at = row.ended;
      value.duration_sec = row.seconds;
    }
    return value;
  }

  queue(uid, job, migration = false) {
    if (!this.pool) return;
    const body = JSON.stringify(job);
    if (!migration && (this.queueBytes.get().bytes + body.length) > maxPendingBytes) {
      throw Object.assign(new Error("Storage queue full"), { status: 503 });
    }
    this.enqueue.run(uid, body);
  }

  write(row) {
    this.queue(row.uid, { op: "put", row });
    this.records.write(row);
    if (this.pool && !this.retainInitialArchive) this.records.trimCache(row.kind, row.uid, STORAGE_HOT_LIMIT);
    else if (isHistoryKind(row.kind)) this.records.trimHistory(row.kind, row.uid);
  }

  appendHistory(entries) {
    sqliteTransaction(this.db, () => {
      for (const { kind, uid, id, at, value, ref } of entries) {
        if (this.hasUser.get(uid)) this.write(this.seal(kind, uid, id, at, value, ref));
      }
    });
    void this.flush();
  }

  finishHistory(ref, ended, seconds) {
    const job = { op: "finish", ref, ended, seconds };
    sqliteTransaction(this.db, () => {
      this.queue("", job);
      this.records.apply(job);
    });
    void this.flush();
  }

  setItem(kind, uid, id, value, at = Date.now()) {
    const stored = sqliteTransaction(this.db, () => {
      if (!this.hasUser.get(uid)) return false;
      if (!this.hasId.get(uid, kind, id) && this.total(kind, uid) >= STORAGE_LIMITS[kind]) return false;
      this.addId.run(uid, kind, id);
      this.write(this.seal(kind, uid, id, at, value));
      return true;
    });
    if (stored) void this.flush();
    return stored;
  }

  dropItem(kind, uid, id) {
    if (!this.removeId.run(uid, kind, id).changes) return;
    this.queue(uid, { op: "remove", kind, uid, id });
    this.records.drop.run(kind, uid, id);
  }

  deleteItem(kind, uid, id) {
    sqliteTransaction(this.db, () => this.dropItem(kind, uid, id));
    void this.flush();
  }

  total(kind, uid) {
    return this.countIds.get(uid, kind).total;
  }

  revision(uid) {
    return this.revisionQuery.get(uid)?.revision ?? 0;
  }

  allowReads(uid, device, now) {
    this.grantRead.run(uid, device, now + 5 * 60_000, 12);
  }

  consumeReadGrant(uid, device, now) {
    return this.useRead.run(uid, device, now).changes > 0;
  }

  changeLayouts(uid, revision, upserts, removes, replace = false) {
    const result = sqliteTransaction(this.db, () => {
      if (!this.hasUser.get(uid) || this.revision(uid) !== revision) return { error: "conflict" };
      const replaceIds = new Set(upserts.map(item => item.id));
      if (replace) {
        if (this.total("layout", uid) > STORAGE_PAGE_LIMIT) return { error: "conflict" };
        removes = this.ids.all(uid, "layout").map(row => row.id).filter(id => !replaceIds.has(id));
      }
      for (const id of removes) this.dropItem("layout", uid, id);
      const additions = upserts.filter(item => !this.hasId.get(uid, "layout", item.id)).length;
      if (this.total("layout", uid) + additions > STORAGE_LIMITS.layout) {
        throw Object.assign(new Error("Layout capacity reached"), { storageLimit: true });
      }
      return this.writeLayouts(uid, revision, upserts);
    });
    if (!result.error) void this.flush();
    return result;
  }

  writeLayouts(uid, revision, presets) {
    const at = Date.now();
    for (const [index, preset] of presets.entries()) {
      this.addId.run(uid, "layout", preset.id);
      this.write(this.seal("layout", uid, preset.id, at - index, preset));
    }
    this.saveRevision.run(uid, revision + 1);
    return { revision: revision + 1, total: this.total("layout", uid) };
  }

  importLayout(uid, preset, accepted) {
    if (encodeTouchLayouts([preset]).error) throw Object.assign(new Error("Invalid layout"), { storageLimit: true });
    const result = sqliteTransaction(this.db, () => {
      if (!this.hasUser.get(uid)) throw Object.assign(new Error("Account unavailable"), { status: 401 });
      if (!this.hasId.get(uid, "layout", preset.id)) {
        if (this.total("layout", uid) >= STORAGE_LIMITS.layout) {
          throw Object.assign(new Error("Layout capacity reached"), { storageLimit: true });
        }
        this.writeLayouts(uid, this.revision(uid), [preset]);
      }
      accepted?.();
      return { id: preset.id };
    });
    void this.flush();
    return result;
  }

  async readLayouts(uid, page) {
    const before = this.revision(uid);
    let result = await this.read("layout", uid, page);
    const revision = this.revision(uid);
    if (before !== revision) result = this.readCache("layout", uid, page);
    return { ...result, revision, total: this.total("layout", uid) };
  }

  async maybeReady(uid) {
    if (!this.pool || this.closed) return false;
    if (this.hasPending.get(uid)) {
      if (this.retainInitialArchive) return false;
      await this.flush();
    }
    return !this.hasPending.get(uid) && Date.now() >= this.retryAt;
  }

  unpack(rows, kind, uid, limit, degraded) {
    if (!Array.isArray(rows) || rows.length > limit + 1) throw new Error("Invalid storage page");
    const selected = rows.slice(0, limit);
    const values = selected.map(row => this.decode(row, kind, uid));
    return { values, next: !degraded && rows.length > limit ? storageCursor(selected.at(-1)) : null, degraded };
  }

  readCache(kind, uid, page) {
    const degraded = Boolean(this.pool && !this.retainInitialArchive);
    const limit = degraded ? Math.min(page.limit, STORAGE_HOT_LIMIT) : page.limit;
    return this.unpack(this.records.read(kind, uid, limit + 1, page.before), kind, uid, limit, degraded);
  }

  async read(kind, uid, page) {
    if (await this.maybeReady(uid)) {
      try {
        const out = await this.pool.request("/v1/read", { kind, uid, limit: page.limit + 1, before: page.before });
        if (!this.hasPending.get(uid)) return this.unpack(out.rows, kind, uid, page.limit, false);
      } catch (error) {
        this.backoff(error);
      }
    }
    return this.readCache(kind, uid, page);
  }

  async getItem(kind, uid, id, touch = false) {
    if (!this.hasId.get(uid, kind, id)) return null;
    let row = this.records.get.get(kind, uid, id);
    if (!row && await this.maybeReady(uid)) {
      try {
        const out = await this.pool.request("/v1/read", { kind, uid, id });
        if (!this.hasPending.get(uid)) row = out.row;
      } catch (error) {
        this.backoff(error);
      }
    }
    if (!row || row.id !== id || !this.hasId.get(uid, kind, id)) return null;
    const value = this.decode(row, kind, uid);
    if (touch && this.pool) {
      sqliteTransaction(this.db, () => {
        this.records.write(row, Date.now());
        if (!this.retainInitialArchive) this.records.trimCache(kind, uid, STORAGE_HOT_LIMIT);
      });
    }
    return value;
  }

  backoff(error) {
    if (Date.now() < this.retryAt) return;
    this.failures = Math.min(this.failures + 1, 5);
    this.retryAt = Date.now() + 1000 * 2 ** this.failures;
    if (this.failures === 1) console.warn("[AccountStorage] Pool temporarily unavailable", error.name);
  }

  flush() {
    if (this.closed || !this.pool || Date.now() < this.retryAt) return Promise.resolve();
    if (this.inflight) return this.inflight;
    this.inflight = this.flushBatch().catch(error => this.backoff(error)).finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  async flushBatch() {
    for (let batch = 0; batch < 8 && !this.closed; batch += 1) {
      const jobs = [];
      let size = 128;
      for (const entry of this.pending.iterate()) {
        size += entry.job.length + 40;
        if (jobs.length > 0 && size > STORAGE_BATCH_BYTES) break;
        jobs.push({ ...JSON.parse(entry.job), seq: entry.seq });
      }
      if (!jobs.length) {
        this.finishMigration();
        return;
      }
      const expected = jobs.at(-1).seq;
      const result = await this.pool.request("/v1/sync", { stream: this.stream, jobs });
      if (!Number.isSafeInteger(result.applied) || result.applied !== expected) throw new Error("Invalid storage acknowledgement");
      this.acknowledge.run(expected);
      this.finishMigration();
      this.failures = 0;
      this.retryAt = 0;
    }
  }

  async close() {
    this.closed = true;
    clearInterval(this.timer);
    clearInterval(this.retention);
    await this.inflight;
    this.key.fill(0);
  }
}
