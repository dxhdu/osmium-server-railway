import { isIP } from "node:net";

const identifier = /^[a-z0-9][a-z0-9-]{0,39}$/;
const mailAddress = /^[^\s<>@\x00-\x1f]+@[a-z0-9.-]+\.[a-z]{2,}$/i;
const dnsName = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function readSmtpUpstreams(raw) {
  if (!raw?.trim()) return [];
  const items = JSON.parse(raw);
  if (!Array.isArray(items) || items.length > 12) throw new Error("Invalid SMTP_UPSTREAMS_JSON");
  const ids = new Set();
  const hosts = new Set();
  return items.map(entry => {
    const { id, host, port = 465, transport = "tls", user, pass, from, dailyLimit, minuteLimit, monthlyLimit } = entry ?? {};
    const loopbackRelay = transport === "plain" && host === "127.0.0.1";
    if (typeof id !== "string" || !identifier.test(id) || ids.has(id) || typeof host !== "string" ||
        !loopbackRelay && (!dnsName.test(host) || isIP(host)) || hosts.has(host.toLowerCase()) ||
        !Number.isInteger(port) || port < 1 || port > 65535 ||
        (transport !== "tls" && transport !== "plain") ||
        typeof user !== "string" || !user || user.length > 512 || /[\r\n\0]/.test(user) ||
        typeof pass !== "string" || !pass || pass.length > 1024 || /[\r\n\0]/.test(pass) ||
        typeof from !== "string" || !mailAddress.test(from) ||
        !Number.isSafeInteger(dailyLimit) || dailyLimit < 1 ||
        !Number.isSafeInteger(minuteLimit) || minuteLimit < 1 || minuteLimit > dailyLimit ||
        monthlyLimit !== undefined && (!Number.isSafeInteger(monthlyLimit) || monthlyLimit < dailyLimit)) {
      throw new Error("Invalid SMTP_UPSTREAMS_JSON");
    }
    ids.add(id);
    hosts.add(host.toLowerCase());
    return { id, host: host.toLowerCase(), port, transport, user, pass, from, dailyLimit, minuteLimit, monthlyLimit };
  });
}

export function createSmtpUpstreamRouter(db, upstreams, clock = Date.now) {
  if (!upstreams.length) return null;
  db.exec(`CREATE TABLE IF NOT EXISTS smtp_upstream_usage (
    id TEXT NOT NULL, day TEXT NOT NULL, used INT NOT NULL,
    minute INT NOT NULL, minute_used INT NOT NULL,
    PRIMARY KEY(id, day)
  )`);
  const reserve = db.prepare(`INSERT INTO smtp_upstream_usage
    SELECT ?, ?, 1, ?, 1 WHERE
      (SELECT COALESCE(SUM(used), 0) FROM smtp_upstream_usage WHERE id = ? AND day BETWEEN ? AND ?) < ?
    ON CONFLICT(id, day) DO UPDATE SET used = used + 1,
      minute_used = CASE WHEN minute = excluded.minute THEN minute_used + 1 ELSE 1 END,
      minute = excluded.minute
    WHERE used < ? AND (minute <> excluded.minute OR minute_used < ?)`);
  const removeHistory = db.prepare("DELETE FROM smtp_upstream_usage WHERE day < ?");
  let cursor = 0;
  let lastCleanup = "";

  return async (fromName, message, send) => {
    const first = cursor++ % upstreams.length;
    const now = clock();
    const day = new Date(now).toISOString().slice(0, 10);
    const monthStart = `${day.slice(0, 7)}-01`;
    const minute = Math.floor(now / 60_000);
    if (day !== lastCleanup) {
      removeHistory.run(new Date(now - 31 * 86_400_000).toISOString().slice(0, 10));
      lastCleanup = day;
    }
    let lastFailure;
    for (let offset = 0; offset < upstreams.length; offset++) {
      const upstream = upstreams[(first + offset) % upstreams.length];
      const claimed = reserve.run(upstream.id, day, minute, upstream.id, monthStart, day,
        upstream.monthlyLimit ?? Number.MAX_SAFE_INTEGER, upstream.dailyLimit, upstream.minuteLimit);
      if (!claimed.changes) continue;
      try {
        await send({ ...upstream, fromName }, message);
        return true;
      } catch (error) {
        if (!error.smtpRetryable) throw error;
        lastFailure = error;
      }
    }
    if (lastFailure) throw lastFailure;
    return false;
  };
}
