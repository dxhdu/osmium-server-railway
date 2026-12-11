import { WebSocket } from "ws";

const sampleInterval = 5_000;
const historyWindow = 15 * 60_000;

export function observeRelayNode(relay, row, state, now) {
  const connected = Boolean(state && relay.connected(state, now));
  const connecting = Boolean(relay.pendingNodes.get(row.id)?.readyState === WebSocket.OPEN ||
    (state?.lastSeq === -1 && state.ws.readyState === WebSocket.OPEN));
  const connection = connected ? "online" : connecting ? "connecting" : row.first_online_at ? "offline" : "pending";
  const routing = relay.routingHealth?.get(row.id)?.status(now) ?? "available";
  const ready = connected && relay.available(state, now) && state.bandwidthApplied !== false;
  const available = ready && routing === "available";
  const health = row.paused ? "paused" : ready ? routing : connected ? "unavailable" : "offline";
  const metrics = connected ? state.metrics : {};
  const { activeUsers = 0, inBps = 0, outBps = 0 } = metrics;
  const forwarding = !connected ? null : inBps || outBps ? "traffic" : activeUsers ? "idle" : "empty";
  return { connection, available, health, forwarding, activeUsers, inBps, outBps,
    pingMs: metrics.pingMs > 0 ? metrics.pingMs : null };
}

export function sampleRelayNodes(relay, now) {
  if (now >= relay.lastObservationAt && now - relay.lastObservationAt < sampleInterval) return;
  relay.lastObservationAt = now;
  for (const state of relay.nodes.values()) {
    const { connection, health, inBps, outBps, pingMs } = observeRelayNode(relay, state.node, state, now);
    const history = state.observation.samples;
    while (history.length && (history[0].at < now - historyWindow || history.at(-1).at > now)) history.shift();
    if (connection !== "online" && history.at(-1)?.connection === connection && history.at(-1).health === health) continue;
    if (connection !== "online" && !history.length) continue;
    history.push({ at: now, connection, health, inBps, outBps, pingMs,
      onlineSince: connection === "online" ? state.observation.onlineSince : null });
  }
}

export function relayNodeHistory(relay, owner, id) {
  if (!relay.db.prepare("SELECT 1 FROM community_nodes WHERE id=? AND owner=?").get(id, owner)) return null;
  const now = relay.clock();
  const samples = relay.nodes.get(id)?.observation.samples ?? [];
  return { now, windowMs: historyWindow, intervalMs: sampleInterval,
    samples: samples.filter(sample => sample.at >= now - historyWindow && sample.at <= now) };
}
