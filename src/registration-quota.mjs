export const REGISTRATION_LIMIT_MESSAGE = "今日注册用户已达上限";

export function monitorRegistrationQuota(source, { db, fetchStatus = fetch, intervalMs = 30_000 } = {}) {
  if (!source?.trim()) return null;
  const url = new URL(source.trim());
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.hash) {
    throw new Error("Invalid SMTP_REGISTRATION_QUOTA_URL");
  }
  db?.exec(`CREATE TABLE IF NOT EXISTS registration_quota_status (
    id INTEGER PRIMARY KEY CHECK (id = 1), source TEXT NOT NULL, exhausted INTEGER NOT NULL
  )`);
  const saved = db?.prepare("SELECT exhausted FROM registration_quota_status WHERE id = 1 AND source = ?").get(url.href);
  const save = db?.prepare(`INSERT INTO registration_quota_status VALUES (1, ?, ?)
    ON CONFLICT(id) DO UPDATE SET source = excluded.source, exhausted = excluded.exhausted`);
  let exhausted = saved?.exhausted === 1;
  let pending;
  const refresh = () => pending ??= (async () => {
    try {
      const response = await fetchStatus(url, { headers: { Accept: "application/json" }, cache: "no-store",
        redirect: "error", signal: AbortSignal.timeout(4_000) });
      if (!response.ok) return;
      const status = await response.json();
      if (!Number.isSafeInteger(status?.todayRemaining) || status.todayRemaining < 0) return;
      const next = status.todayRemaining === 0;
      if (next !== exhausted) save?.run(url.href, Number(next));
      exhausted = next;
    } catch {
      
    }
  })().finally(() => { pending = undefined; });
  const timer = setInterval(refresh, intervalMs).unref();
  return { get exhausted() { return exhausted; }, refresh, close() { clearInterval(timer); } };
}
