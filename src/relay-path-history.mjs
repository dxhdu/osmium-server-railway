import { createHmac } from "node:crypto";
import { relayNetwork } from "./relay-routing-health.mjs";

const lifetime = 5 * 60_000;
const maxEntries = 4096;
const maxSamples = 12;
export const relayLatencyToleranceMs = 15;

export class RelayPathHistory {
  #entries = new Map();

  constructor(secret) {
    this.secret = secret;
  }

  endpoint(state) {
    const { id, hostname, ip, user_port } = state.node;
    return JSON.stringify([id, hostname, ip, user_port]);
  }

  #identity(value) {
    return createHmac("sha256", this.secret).update(value).digest("base64url");
  }

  #key(state, scope, value) {
    return JSON.stringify([this.endpoint(state), scope, this.#identity(value)]);
  }

  #save(key, sample, now) {
    const current = this.#entries.get(key)?.filter(entry => now - entry.at <= lifetime && entry.identity !== sample.identity) ?? [];
    this.#entries.delete(key);
    this.#entries.set(key, [...current.slice(1 - maxSamples), sample]);
    if (this.#entries.size > maxEntries) this.#entries.delete(this.#entries.keys().next().value);
  }

  observe(state, ip, geo, account, values, now) {
    if (!ip || !account || !Array.isArray(values) || values.length !== 2 ||
        values.some(value => !Number.isInteger(value) || value < 0 || value > 2500)) return;
    const identity = this.#identity(account);
    const sample = { identity, values, at: now };
    this.#save(this.#key(state, "ip", ip), sample, now);
    const network = relayNetwork(geo);
    if (network) this.#save(this.#key(state, "network", network), sample, now);
  }

  estimate(state, ip, geo, now) {
    const read = key => (this.#entries.get(key) ?? []).filter(sample => now - sample.at <= lifetime);
    const network = relayNetwork(geo);
    const exact = ip ? read(this.#key(state, "ip", ip)) : [];
    const fromNetwork = exact.length === 0 && network;
    const samples = fromNetwork ? read(this.#key(state, "network", network)) : exact;
    if (samples.length < (fromNetwork ? 2 : 1)) return null;
    const values = samples.flatMap(sample => sample.values).sort((a, b) => a - b);
    const usable = values.filter(value => value > 0);
    const counts = { received: usable.length, attempts: values.length };
    if (!usable.length) return fromNetwork ? null : { median: 1500, tail: 2500, failed: true, ...counts };
    const median = usable[Math.floor((usable.length - 1) / 2)];
    return { median, tail: usable.length < values.length ? Math.max(500, 2 * median)
      : usable[Math.ceil(usable.length * .9) - 1], failed: false, fromNetwork: Boolean(fromNetwork), ...counts };
  }
}

export function compareRelayPaths(a, b, fastest = Math.min(a.total, b.total)) {
  if (a.failed !== b.failed) return a.failed - b.failed;
  const gap = a.total - b.total;
  if (a.total > fastest + relayLatencyToleranceMs || b.total > fastest + relayLatencyToleranceMs) return gap;
  return a.tail - b.tail || b.remaining - a.remaining || gap;
}
