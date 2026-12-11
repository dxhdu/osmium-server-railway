import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

function validIp(raw, ipv4) {
  if (typeof raw !== "string") return "";
  const candidate = ipv4(raw.trim());
  return isIP(candidate) ? candidate : "";
}

export function createProxyTrust(env, ipv4) {
  const useHelper = String(env.OSMIUM_CDN_ORIGIN_AUTH ?? "false").trim().toLowerCase() === "true";
  const helper = useHelper ? (env.OSMIUM_CDN_ORIGIN_HELPER ?? "") : "";
  if (useHelper && (!/^[!-~]{16,256}$/.test(helper) || helper.includes(","))) {
    throw new Error("Invalid OSMIUM_CDN_ORIGIN_HELPER");
  }
  const expected = Buffer.from(helper, "ascii");
  const localForwarding = String(env.TRUST_PROXY || "true").trim().toLowerCase() === "true";
  const peerIp = req => ipv4(req.socket.remoteAddress);

  function isRelayCdnIngress(req) {
    const supplied = req.headers["x-helper"];
    if (!expected.length || typeof supplied !== "string" || supplied.length !== expected.length ||
        !/^[!-~]+$/.test(supplied)) return false;
    return timingSafeEqual(expected, Buffer.from(supplied, "ascii"));
  }

  function localProxyIp(req) {
    const source = peerIp(req);
    if (!localForwarding || (source !== "127.0.0.1" && source !== "::1")) return "";
    return validIp(req.headers["x-osmium-peer-ip"], ipv4);
  }

  function verifiedIp(req) {
    if (isRelayCdnIngress(req)) {
      const client = validIp(req.headers["x-real-ip"], ipv4) || validIp(req.headers["x-forwarded-for"], ipv4);
      if (client) return client;
    }
    return localProxyIp(req) || peerIp(req);
  }

  function forwardsRequest(req) {
    return isRelayCdnIngress(req) || Boolean(localProxyIp(req));
  }

  return {
    verifiedIp,
    forwardsRequest,
    isRelayCdnIngress,
    secureRelayTraffic(req) {
      return Boolean(req.socket.encrypted) || (forwardsRequest(req) && req.headers["x-forwarded-proto"] === "https");
    }
  };
}
