import { createHash, randomBytes } from "node:crypto";
import { mkdirSync, readFileSync, statfsSync } from "node:fs";
import { open, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { LINK_CHUNK_BYTES } from "./storage-channel.mjs";
import { startStorageAgent } from "./storage-link.mjs";
import {
  STORAGE_BACKUP_BYTES, STORAGE_BATCH_BYTES, STORAGE_LIMITS, STORAGE_PAGE_LIMIT, storageKey, validStorageId
} from "./storage-protocol.mjs";
import { isHistoryKind, sqliteTransaction, StorageRecords, validArchiveJob, validArchiveKind } from "./storage-records.mjs";

const keyPath = process.env.STORAGE_POOL_KEY_FILE;
const key = storageKey(keyPath ? readFileSync(keyPath, "utf8").trim() : process.env.STORAGE_POOL_KEY);
const root = path.resolve(process.env.STORAGE_POOL_DIR || "./storage-data");
const backupRoot = path.join(root, "backups");
mkdirSync(backupRoot, { recursive: true, mode: 0o700 });
const db = new DatabaseSync(path.join(root, "records.sqlite"));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;
  PRAGMA cache_size=-65536; PRAGMA temp_store=MEMORY;
  CREATE TABLE IF NOT EXISTS pool_streams (id TEXT PRIMARY KEY, applied INTEGER NOT NULL) WITHOUT ROWID`);
const records = new StorageRecords(db);
const loadSequence = db.prepare("SELECT applied FROM pool_streams WHERE id=?");
const saveSequence = db.prepare("INSERT INTO pool_streams VALUES (?,?) ON CONFLICT(id) DO UPDATE SET applied=excluded.applied");
const minimumFree = Number(process.env.STORAGE_POOL_MIN_FREE_BYTES || 20 * 1024 ** 3);
if (!Number.isSafeInteger(minimumFree) || minimumFree < 0) throw new Error("Invalid storage reserve");

function requestError(status) {
  return Object.assign(new Error("Invalid storage operation"), { status });
}

function checkSpace(bytes) {
  const disk = statfsSync(root);
  if (disk.bavail * disk.bsize - bytes < minimumFree) throw requestError(507);
}

function applyUpdates(payload) {
  const stream = payload?.stream;
  const jobs = payload?.jobs;
  if (!validStorageId(stream) || !Array.isArray(jobs) || jobs.length < 1 || jobs.length > 256 ||
      jobs.some((job, index) => !validArchiveJob(job) || index > 0 && jobs[index - 1].seq >= job.seq)) {
    throw requestError(400);
  }
  checkSpace(STORAGE_BATCH_BYTES);
  return sqliteTransaction(db, () => {
    let applied = loadSequence.get(stream)?.applied ?? 0;
    const histories = new Map();
    for (const job of jobs) {
      if (job.seq <= applied) continue;
      records.apply(job);
      applied = job.seq;
      if (job.op !== "put") continue;
      const { kind, uid } = job.row;
      if (isHistoryKind(kind)) {
        histories.set(`${kind}:${uid}`, [kind, uid]);
      } else if ((records.count.get(kind, uid)?.total ?? 0) > STORAGE_LIMITS[kind]) {
        throw requestError(409);
      }
    }
    for (const [kind, uid] of histories.values()) records.trimHistory(kind, uid);
    saveSequence.run(stream, applied);
    return { applied };
  });
}

function readRecords(payload) {
  const { kind, uid, id, limit, before } = payload || {};
  if (!validArchiveKind(kind) || !validStorageId(uid)) throw requestError(400);
  if (id !== undefined) {
    if (!validStorageId(id) || isHistoryKind(kind)) throw requestError(400);
    return { row: records.get.get(kind, uid, id) ?? null };
  }
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > STORAGE_PAGE_LIMIT + 1 ||
      before !== null && (!Array.isArray(before) || before.length !== 2 ||
        !Number.isSafeInteger(before[0]) || before[0] < 0 || !validStorageId(before[1]))) {
    throw requestError(400);
  }
  return { rows: records.read(kind, uid, limit, before) };
}

class BackupReceiver {
  state = null;

  async begin(payload) {
    const { upload, day, length, digest } = payload || {};
    if (this.state) throw requestError(409);
    if (!validStorageId(upload) || typeof day !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
        !Number.isSafeInteger(length) || length < 32 || length > STORAGE_BACKUP_BYTES ||
        typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) throw requestError(400);
    checkSpace(length);
    const dest = path.join(backupRoot, `${day}.osmium.enc`);
    const temp = path.join(backupRoot, `.upload-${randomBytes(16).toString("hex")}`);
    const file = await open(temp, "wx+", 0o600);
    this.state = { upload, length, digest, dest, temp, file, bytes: 0, hash: createHash("sha256") };
    return {};
  }

  async append(payload) {
    const { upload, offset, data } = payload || {};
    const state = this.state;
    if (!state || upload !== state.upload || offset !== state.bytes || typeof data !== "string" ||
        data.length > Math.ceil(LINK_CHUNK_BYTES / 3) * 4) throw requestError(400);
    const part = Buffer.from(data, "base64");
    if (part.length < 1 || part.length > LINK_CHUNK_BYTES || part.toString("base64") !== data ||
        state.bytes + part.length > state.length) throw requestError(400);
    let written = 0;
    while (written < part.length) {
      const { bytesWritten } = await state.file.write(part, written, part.length - written, state.bytes + written);
      if (!bytesWritten) throw requestError(507);
      written += bytesWritten;
    }
    state.hash.update(part);
    state.bytes += part.length;
    return { bytes: state.bytes };
  }

  async finish(payload) {
    const state = this.state;
    if (!state || payload?.upload !== state.upload) throw requestError(400);
    try {
      if (state.bytes !== state.length || state.hash.digest("hex") !== state.digest) throw requestError(400);
      const header = Buffer.alloc(6);
      await state.file.read(header, 0, header.length, 0);
      if (!header.equals(Buffer.from("OSB1\r\n"))) throw requestError(400);
      await state.file.sync();
      await state.file.close();
      await rename(state.temp, state.dest);
      this.state = null;
      const directory = await open(backupRoot, "r");
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
      return { bytes: state.bytes, sha256: state.digest };
    } finally {
      await this.cancel(state.upload);
    }
  }

  async cancel(upload = this.state?.upload) {
    const state = this.state;
    if (state && upload === state.upload) {
      this.state = null;
      await state.file.close().catch(() => {});
      await unlink(state.temp).catch(() => {});
    }
    return {};
  }
}

const backups = new BackupReceiver();
const agent = startStorageAgent(process.env.STORAGE_POOL_LINK_URL, key, {
  disconnect: () => backups.cancel(),
  call(action, payload) {
    switch (action) {
      case "sync": return applyUpdates(payload);
      case "read": return readRecords(payload);
      case "backup-open": return backups.begin(payload);
      case "backup-append": return backups.append(payload);
      case "backup-finish": return backups.finish(payload);
      case "backup-cancel": return backups.cancel(payload?.upload);
      default: throw requestError(404);
    }
  }
});

const maintenance = setInterval(() => {
  try {
    records.expireHistory();
  } catch (error) {
    console.error("[StoragePool] Retention pass failed", error.code || error.name);
  }
}, 60_000);
maintenance.unref();

let stopping = false;
for (const signal of ["SIGTERM", "SIGINT"]) {
  process.once(signal, async () => {
    if (stopping) return;
    stopping = true;
    clearInterval(maintenance);
    await agent.close();
    db.close();
    key.fill(0);
    process.exit(0);
  });
}
