import { HISTORY_RETENTION_MS, STORAGE_LIMITS, validStorageId } from "./storage-protocol.mjs";

const maxPayload = { login: 8192, remote: 8192, layout: 24000, shell: 32000, quick: 190000 };

export const validArchiveKind = kind => typeof kind === "string" && Object.hasOwn(STORAGE_LIMITS, kind);
export const isHistoryKind = kind => kind === "login" || kind === "remote";

export function validArchiveRow(row) {
  return row && validArchiveKind(row.kind) && validStorageId(row.uid) &&
    validStorageId(row.id) && Number.isSafeInteger(row.at) && row.at >= 0 &&
    typeof row.ref === "string" && (row.ref === "" || validStorageId(row.ref)) &&
    Number.isSafeInteger(row.ended) && row.ended >= 0 &&
    Number.isSafeInteger(row.seconds) && row.seconds >= 0 &&
    typeof row.payload === "string" && row.payload.length <= maxPayload[row.kind] &&
    /^[A-Za-z0-9_-]+$/.test(row.payload);
}

export function validArchiveJob(job) {
  if (!job || !Number.isSafeInteger(job.seq) || job.seq < 1) return false;
  switch (job.op) {
    case "put":
      return validArchiveRow(job.row);
    case "remove":
      return validArchiveKind(job.kind) && validStorageId(job.uid) && validStorageId(job.id);
    case "erase":
      return validStorageId(job.uid);
    case "finish":
      return validStorageId(job.ref) && Number.isSafeInteger(job.ended) && job.ended > 0 &&
        Number.isSafeInteger(job.seconds) && job.seconds >= 0;
    default:
      return false;
  }
}

export function sqliteTransaction(db, run) {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = run();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    db.exec("ROLLBACK");
    throw error;
  }
}

export class StorageRecords {
  constructor(db) {
    this.db = db;
    db.exec(`CREATE TABLE IF NOT EXISTS account_archive_records (
      kind TEXT NOT NULL, uid TEXT NOT NULL, id TEXT NOT NULL, at INTEGER NOT NULL,
      ref TEXT NOT NULL, ended INTEGER NOT NULL, seconds INTEGER NOT NULL,
      payload TEXT NOT NULL, touched INTEGER NOT NULL,
      PRIMARY KEY (kind,uid,id)
    ) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS account_archive_counts (
      kind TEXT NOT NULL, uid TEXT NOT NULL, total INTEGER NOT NULL,
      PRIMARY KEY (kind,uid)
    ) WITHOUT ROWID;
    CREATE TRIGGER IF NOT EXISTS archive_count_insert AFTER INSERT ON account_archive_records BEGIN
      INSERT INTO account_archive_counts VALUES(new.kind,new.uid,1)
      ON CONFLICT(kind,uid) DO UPDATE SET total=total+1;
    END;
    CREATE TRIGGER IF NOT EXISTS archive_count_delete AFTER DELETE ON account_archive_records BEGIN
      UPDATE account_archive_counts SET total=total-1 WHERE kind=old.kind AND uid=old.uid;
      DELETE FROM account_archive_counts WHERE kind=old.kind AND uid=old.uid AND total=0;
    END;
    CREATE INDEX IF NOT EXISTS archive_range ON account_archive_records(kind,uid,at DESC,id DESC);
    CREATE INDEX IF NOT EXISTS archive_recent ON account_archive_records(kind,uid,touched DESC,id DESC);
    CREATE INDEX IF NOT EXISTS archive_expiration ON account_archive_records(kind,at);
    CREATE INDEX IF NOT EXISTS archive_ref ON account_archive_records(ref) WHERE kind='remote';
    CREATE INDEX IF NOT EXISTS archive_owner ON account_archive_records(uid)`);
    this.insert = db.prepare(`INSERT INTO account_archive_records VALUES (?,?,?,?,?,?,?,?,?)
      ON CONFLICT(kind,uid,id) DO UPDATE SET at=excluded.at,ref=excluded.ref,
        ended=max(ended,excluded.ended), seconds=CASE WHEN ended>excluded.ended THEN seconds ELSE excluded.seconds END,
        payload=excluded.payload,touched=max(touched,excluded.touched)`);
    this.drop = db.prepare("DELETE FROM account_archive_records WHERE kind=? AND uid=? AND id=?");
    this.erase = db.prepare("DELETE FROM account_archive_records WHERE uid=?");
    this.end = db.prepare("UPDATE account_archive_records SET ended=?,seconds=? WHERE kind='remote' AND ref=? AND ended=0");
    this.expire = db.prepare(`DELETE FROM account_archive_records WHERE kind=? AND (uid,id) IN (
      SELECT uid,id FROM account_archive_records WHERE kind=? AND at<? ORDER BY at LIMIT 10000)`);
    this.count = db.prepare("SELECT total FROM account_archive_counts WHERE kind=? AND uid=?");
    this.dropOld = db.prepare(`DELETE FROM account_archive_records WHERE kind=? AND uid=? AND id IN
      (SELECT id FROM account_archive_records WHERE kind=? AND uid=? ORDER BY at,id LIMIT ?)`);
    this.dropCold = db.prepare(`DELETE FROM account_archive_records WHERE kind=? AND uid=? AND id IN
      (SELECT id FROM account_archive_records WHERE kind=? AND uid=? ORDER BY touched DESC,id DESC LIMIT -1 OFFSET ?)`);
    this.page = db.prepare(`SELECT kind,uid,id,at,ref,ended,seconds,payload FROM account_archive_records
      WHERE kind=? AND uid=? AND at>=? AND (at,id)<(?,?) ORDER BY at DESC,id DESC LIMIT ?`);
    this.get = db.prepare(`SELECT kind,uid,id,at,ref,ended,seconds,payload FROM account_archive_records
      WHERE kind=? AND uid=? AND id=?`);
  }

  write(row, touched = row.at) {
    this.insert.run(row.kind, row.uid, row.id, row.at, row.ref, row.ended, row.seconds, row.payload, touched);
  }

  apply(job) {
    switch (job.op) {
      case "put": this.write(job.row); break;
      case "remove": this.drop.run(job.kind, job.uid, job.id); break;
      case "erase": this.erase.run(job.uid); break;
      case "finish": this.end.run(job.ended, job.seconds, job.ref); break;
    }
  }

  trimHistory(kind, uid) {
    const extra = (this.count.get(kind, uid)?.total || 0) - STORAGE_LIMITS[kind];
    if (extra > 0) this.dropOld.run(kind, uid, kind, uid, extra);
  }

  trimCache(kind, uid, limit) {
    this.dropCold.run(kind, uid, kind, uid, limit);
  }

  expireHistory(now = Date.now()) {
    const cutoff = now - HISTORY_RETENTION_MS;
    for (const kind of ["login", "remote"]) this.expire.run(kind, kind, cutoff);
  }

  read(kind, uid, limit, before = null, now = Date.now()) {
    const cutoff = isHistoryKind(kind) ? now - HISTORY_RETENTION_MS : 0;
    return this.page.all(kind, uid, cutoff, ...(before || [Number.MAX_SAFE_INTEGER, ""]), limit);
  }
}
