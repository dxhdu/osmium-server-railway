import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { domainToASCII } from "node:url";

export function relayHostname(value) {
  if (typeof value !== "string") return null;
  const input = value.trim();
  if (!input || input.length > 253 || /[\s:/\\?#%@\[\]]/.test(input)) return null;
  const host = domainToASCII(input).toLowerCase().replace(/\.$/, "");
  const labels = host.split(".");
  if (host.length > 253 || isIP(host) || labels.length < 2 ||
      !labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) ||
      !/[a-z]/.test(labels.at(-1)) || /\.(?:localhost|local|internal|test|invalid)$/.test(host)) return null;
  return host;
}

export function relayResolver(isPublicIPv4, resolver = new Resolver({ timeout: 1200, tries: 2 })) {
  const pending = new Map();
  async function lookup(hostname) {
    if (process.env.OSMIUM_RAILWAY_RELAY === "1" && process.env.OSMIUM_RELAY_DNS_OVERRIDE_IP?.trim()) {
      const override = process.env.OSMIUM_RELAY_DNS_OVERRIDE_IP.trim();
      return isPublicIPv4(override) ? { ip: override, ttl: 60 } : null;
    }
    const [records, ipv6] = await Promise.all([
      resolver.resolve4(hostname + ".", { ttl: true }),
      resolver.resolve6(hostname + ".").catch(error => {
        if (error.code === "ENODATA" || error.code === "ENOTFOUND") return [];
        throw error;
      })
    ]);
    const addresses = new Set(records.map(record => record.address));
    const [ip] = addresses;
    if (process.env.OSMIUM_RAILWAY_RELAY === "1") {
      const override = process.env.OSMIUM_RELAY_DNS_OVERRIDE_IP?.trim();
      if (override) return isPublicIPv4(override) ? { ip: override, ttl: 60 } : null;
      const publicIp = records.map(record => record.address).find(address => isPublicIPv4(address));
      return publicIp ? { ip: publicIp, ttl: Math.min(...records.map(record => record.ttl)) } : null;
    }
    if (addresses.size !== 1 || ipv6.length || !isPublicIPv4(ip)) return null;
    return { ip, ttl: Math.min(...records.map(record => record.ttl)) };
  }
  return hostname => {
    if (!pending.has(hostname)) {
      const request = lookup(hostname).catch(() => null).finally(() => pending.delete(hostname));
      pending.set(hostname, request);
    }
    return pending.get(hostname);
  };
}
