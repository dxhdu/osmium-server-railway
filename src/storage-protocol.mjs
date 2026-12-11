export const HISTORY_RETENTION_MS = 365 * 24 * 60 * 60 * 1000;
export const STORAGE_LIMITS = Object.freeze({ login: 100000, remote: 100000, layout: 10000, shell: 100, quick: 100 });
export const STORAGE_PAGE_LIMIT = 100;
export const STORAGE_LAYOUT_PAGE_LIMIT = 30;
export const STORAGE_HOT_LIMIT = 10;
export const STORAGE_JSON_BYTES = 20 * 1024 * 1024;
export const STORAGE_BATCH_BYTES = 2 * 1024 * 1024;
export const STORAGE_BACKUP_BYTES = 4 * 1024 ** 3;

const keyPattern = /^[A-Za-z0-9_-]{43}$/;
const identifierPattern = /^[A-Za-z0-9:_-]{1,128}$/;

export function storageKey(raw) {
  if (!keyPattern.test(raw || "")) throw new Error("Invalid storage pool key");
  const key = Buffer.from(raw, "base64url");
  if (key.length !== 32 || key.toString("base64url") !== raw) throw new Error("Invalid storage pool key");
  return key;
}

export const validStorageId = value => typeof value === "string" && identifierPattern.test(value);

export function readStoragePage(params, maximum, fallback = maximum) {
  const requested = params.get("limit");
  const limit = requested === null ? fallback : Number(requested);
  if (!Number.isSafeInteger(limit) || limit < 1) return null;
  const cursor = params.get("cursor");
  if (cursor === null) return { limit: Math.min(limit, maximum), before: null };
  if (cursor.length > 256 || !/^[A-Za-z0-9_-]+$/.test(cursor)) return null;
  try {
    const before = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8"));
    if (!Array.isArray(before) || before.length !== 2 ||
        !Number.isSafeInteger(before[0]) || before[0] < 0 || !validStorageId(before[1])) return null;
    return { limit: Math.min(limit, maximum), before };
  } catch {
    return null;
  }
}

export function storageCursor(row) {
  return Buffer.from(JSON.stringify([row.at, row.id])).toString("base64url");
}
