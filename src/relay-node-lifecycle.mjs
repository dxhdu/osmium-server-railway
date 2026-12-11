const offlineExpiryMs = 3 * 86_400_000;
const noticeDelayMs = 45_000;
const noticeUptimeMs = 3_600_000;
const checkpointMs = 5_000;

export function chinaDate(now = Date.now()) {
  return new Date(now + 8 * 3_600_000).toISOString().slice(0, 10);
}

export class RelayNodeLifecycle {
  constructor(db, clock) {
    this.db = db;
    this.clock = clock;
    this.startedAt = clock();
    db.exec(`CREATE TABLE IF NOT EXISTS community_relay_region_numbers (
      region TEXT NOT NULL, node TEXT NOT NULL, ordinal INTEGER NOT NULL,
      PRIMARY KEY(region, node), UNIQUE(region, ordinal)
    );
    CREATE TABLE IF NOT EXISTS community_relay_notice_budget (
      owner TEXT NOT NULL, day TEXT NOT NULL, attempts INTEGER NOT NULL,
      PRIMARY KEY(owner, day)
    );
    CREATE INDEX IF NOT EXISTS community_relay_last_seen ON community_nodes(last_seen_at)
      WHERE first_online_at IS NOT NULL AND paused=0;
    CREATE INDEX IF NOT EXISTS community_relay_pending_notice ON community_nodes(offline_since)
      WHERE offline_notice=1;`);

    // Existing untracked nodes get a full recovery window. Only completed historical intervals
    // with both audit events contribute to the initial cumulative uptime.
    db.prepare(`WITH history AS (
      SELECT node, at, kind, lag(kind) OVER per_node AS previous_kind, lag(at) OVER per_node AS previous_at
      FROM contributor_audit WHERE kind IN ('online','offline')
      WINDOW per_node AS (PARTITION BY node ORDER BY seq)
    ), lifetime AS (
      SELECT node, sum(at - previous_at) AS duration FROM history
      WHERE kind='offline' AND previous_kind='online' AND at>previous_at GROUP BY node
    ) UPDATE community_nodes SET last_seen_at=?,
      total_online_ms=COALESCE((SELECT duration FROM lifetime WHERE node=community_nodes.id),0)
      WHERE first_online_at IS NOT NULL AND last_seen_at IS NULL`).run(this.startedAt);

    this.record = db.prepare(`UPDATE community_nodes SET total_online_ms=total_online_ms+?, last_seen_at=?,
      offline_since=NULL, offline_notice=0 WHERE id=?`);
    this.recordOffline = db.prepare(`UPDATE community_nodes SET total_online_ms=total_online_ms+?, last_seen_at=?,
      offline_since=?, offline_notice=CASE WHEN ? AND paused=0 AND total_online_ms+?>? THEN 1 ELSE 0 END
      WHERE id=?`);
    this.findNumber = db.prepare("SELECT ordinal FROM community_relay_region_numbers WHERE region=? AND node=?");
    this.assignNumber = db.prepare(`INSERT INTO community_relay_region_numbers(region,node,ordinal)
      SELECT ?,?,COALESCE(max(ordinal),0)+1 FROM community_relay_region_numbers WHERE region=?
      ON CONFLICT(region,node) DO NOTHING RETURNING ordinal`);
    this.regionNumbers = new Map();
  }

  regionNumber(id, location) {
    const key = location.normalize("NFKC").trim().toLowerCase();
    const cached = this.regionNumbers.get(id);
    if (cached?.key === key) return cached.number;
    const number = this.findNumber.get(key, id)?.ordinal ??
      this.assignNumber.get(key, id, key)?.ordinal ?? this.findNumber.get(key, id).ordinal;
    this.regionNumbers.set(id, { key, number });
    return number;
  }

  heartbeat(state, now) {
    state.unsavedOnlineMs ??= 0;
    if (state.online) state.unsavedOnlineMs += Math.max(0, now - state.last);
    if (!state.online || now - state.lifetimeCheckpoint >= checkpointMs) this.checkpoint(state, now);
  }

  checkpoint(state, at) {
    this.record.run(state.unsavedOnlineMs ?? 0, at, state.node.id);
    state.unsavedOnlineMs = 0;
    state.lifetimeCheckpoint = at;
  }

  disconnected(state, now, notify) {
    const pending = state.unsavedOnlineMs ?? 0;
    this.recordOffline.run(pending, state.last, now, Number(notify), pending, noticeUptimeMs, state.node.id);
    state.unsavedOnlineMs = 0;
  }

  prune(relay, now) {
    if (now - this.startedAt < noticeDelayMs) return;
    for (const row of this.db.prepare(`SELECT id, owner FROM community_nodes
      WHERE first_online_at IS NOT NULL AND paused=0 AND last_seen_at<=?
        AND COALESCE(offline_since,last_seen_at)<=?`).all(now - offlineExpiryMs, now - offlineExpiryMs)) {
      const state = relay.nodes.get(row.id);
      if (state && relay.connected(state, now)) continue;
      relay.remove(row.owner, row.id, "node_offline_expired", now - offlineExpiryMs);
    }
  }

  notices(relay, now) {
    if (!relay.sendOfflineNotice || relay.stopping || this.sending || now - this.startedAt < noticeDelayMs ||
        now < (this.nextNoticeCheck ?? 0)) return;
    this.nextNoticeCheck = now + checkpointMs;
    this.sending = true;
    void this.sendNotices(relay, now).catch(() => console.error("[community-relay] Offline notice processing failed"))
      .finally(() => { this.sending = false; });
  }

  async sendNotices(relay, now) {
    const pending = this.db.prepare(`SELECT n.id,n.owner,n.name,n.offline_since,a.email FROM community_nodes n
      JOIN contributor_accounts a ON a.id=n.owner WHERE n.offline_notice=1 AND n.paused=0 AND n.offline_since<=?
      ORDER BY n.offline_since,n.id LIMIT 50`).all(now - noticeDelayMs);
    const markHandled = this.db.prepare(`UPDATE community_nodes SET offline_notice=0
      WHERE id=? AND offline_since=? AND offline_notice=1 AND paused=0`);
    const claim = this.db.prepare(`INSERT INTO community_relay_notice_budget(owner,day,attempts) VALUES(?,?,1)
      ON CONFLICT(owner,day) DO UPDATE SET attempts=attempts+1 WHERE attempts<5`);
    for (const node of pending) {
      if (relay.stopping) return;
      const at = this.clock();
      const day = chinaDate(at);
      const otherAvailable = [...relay.nodes.values()].some(state => state.node.id !== node.id &&
        relay.available(state, at) && state.bandwidthApplied &&
        (relay.routingHealth.get(state.node.id)?.status(at) ?? "available") === "available");
      if (!markHandled.run(node.id, node.offline_since).changes || !otherAvailable ||
          !claim.run(node.owner, day).changes) continue;
      try { await relay.sendOfflineNotice(node.email, node.name, node.offline_since); }
      catch { console.warn("[community-relay] Offline notice delivery failed"); }
    }
    this.db.prepare("DELETE FROM community_relay_notice_budget WHERE day<?").run(chinaDate(now));
  }
}
