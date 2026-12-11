import { randomUUID } from "node:crypto";

const MAX_TITLE_LEN = 120;
const MAX_CONTENT_LEN = 8000;
const MAX_CLOSE_DELAY_SEC = 60;
const MAX_LIST_ROWS = 50;
const MAX_ACTIVE_ROWS = 20;

function formatRow(row) {
  if (!row) return null;
  const important = Boolean(row.important);
  const rawDelay = Number.parseInt(String(row.close_delay_sec ?? 0), 10);
  const closeDelaySec = important
    ? Math.min(MAX_CLOSE_DELAY_SEC, Math.max(1, Number.isFinite(rawDelay) ? rawDelay : 5))
    : 0;
  return {
    id: String(row.id),
    title: String(row.title),
    content: String(row.content),
    important,
    closeDelaySec,
    enabled: Boolean(row.enabled),
    createdAt: Number(row.created_at) || 0,
    updatedAt: Number(row.updated_at) || 0
  };
}

export function createAnnouncementStore(db) {
  function ensureTable() {
    if (!db) return;
    db.exec(`CREATE TABLE IF NOT EXISTS announcements (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      content TEXT NOT NULL,
      important INTEGER NOT NULL DEFAULT 0,
      close_delay_sec INTEGER NOT NULL DEFAULT 0,
      enabled INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    )`);
  }

  ensureTable();

  function listActive() {
    if (!db) return [];
    const rows = db.prepare(
      `SELECT id, title, content, important, close_delay_sec, enabled, created_at, updated_at
       FROM announcements
       WHERE enabled = 1
       ORDER BY important DESC, created_at DESC
       LIMIT ?`
    ).all(MAX_ACTIVE_ROWS);
    return rows.map(formatRow).filter(Boolean);
  }

  function listAll() {
    if (!db) return [];
    const rows = db.prepare(
      `SELECT id, title, content, important, close_delay_sec, enabled, created_at, updated_at
       FROM announcements
       ORDER BY created_at DESC
       LIMIT ?`
    ).all(MAX_LIST_ROWS);
    return rows.map(formatRow).filter(Boolean);
  }

  function create(input) {
    if (!db || !input || typeof input !== "object") return { status: 400 };
    const title = typeof input.title === "string" ? input.title.trim() : "";
    const content = typeof input.content === "string" ? input.content.trim() : "";
    if (!title || title.length > MAX_TITLE_LEN || !content || content.length > MAX_CONTENT_LEN) {
      return { status: 400 };
    }
    const important = input.important === true;
    let closeDelaySec = 0;
    if (important) {
      const parsed = Number(input.closeDelaySec ?? 5);
      if (!Number.isFinite(parsed) || parsed < 1 || parsed > MAX_CLOSE_DELAY_SEC) {
        return { status: 400 };
      }
      closeDelaySec = Math.floor(parsed);
    }
    const now = Date.now();
    const id = randomUUID();
    db.prepare(
      `INSERT INTO announcements (id, title, content, important, close_delay_sec, enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, 1, ?, ?)`
    ).run(id, title, content, important ? 1 : 0, closeDelaySec, now, now);
    const created = formatRow(
      db.prepare(
        `SELECT id, title, content, important, close_delay_sec, enabled, created_at, updated_at
         FROM announcements WHERE id = ?`
      ).get(id)
    );
    return { status: 201, announcement: created };
  }

  function setEnabled(id, enabled) {
    if (!db || typeof id !== "string" || !id.trim()) return { status: 400 };
    const now = Date.now();
    const res = db.prepare(
      `UPDATE announcements SET enabled = ?, updated_at = ? WHERE id = ?`
    ).run(enabled ? 1 : 0, now, id.trim());
    if (!res || Number(res.changes ?? 0) === 0) return { status: 404 };
    const updated = formatRow(
      db.prepare(
        `SELECT id, title, content, important, close_delay_sec, enabled, created_at, updated_at
         FROM announcements WHERE id = ?`
      ).get(id.trim())
    );
    return { status: 200, announcement: updated };
  }

  function remove(id) {
    if (!db || typeof id !== "string" || !id.trim()) return { status: 400 };
    const res = db.prepare(`DELETE FROM announcements WHERE id = ?`).run(id.trim());
    if (!res || Number(res.changes ?? 0) === 0) return { status: 404 };
    return { status: 200 };
  }

  return {
    listActive,
    listAll,
    create,
    setEnabled,
    remove
  };
}
