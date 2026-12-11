import { RelayAttemptFeedback } from "./relay-attempt-feedback.mjs";
import { observeRelayNode } from "./relay-observation.mjs";
import { createRelaySecurity } from "./security/relay-security.mjs";
import { RelayAccountLimits, relayLeaseMs } from "./relay-account-limits.mjs";
import { RelayRoutingHealth, relayNetwork } from "./relay-routing-health.mjs";
import { RelayPathHistory, compareRelayPaths, relayLatencyToleranceMs } from "./relay-path-history.mjs";
import { RelayNodeLifecycle, chinaDate } from "./relay-node-lifecycle.mjs";
import { relayHostname, relayResolver } from "./relay-dns.mjs";
import { createHash, createHmac, createPublicKey, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { openSync, closeSync, readSync, fstatSync } from "node:fs";
import https from "node:https";
import { isIP } from "node:net";
import maxmind from "maxmind";
import { WebSocket, WebSocketServer } from "ws";

const roles = ["client", "host"];
const mainlandChina = "CN";
const queueLifetimeMs = 120_000;
const queueLimit = 1000;
const relayPrepareTimeoutMs = 1_800;
const requestedBandwidth = { video: 9_000_000, audio: 250_000 };
const maxRelayUpdateMessageBytes = 90 * 1024;
const validBandwidth = value => Number.isSafeInteger(value) && value >= 1 && value <= 100_000;

function loadRelayUpdate(path) {
  if (!path) return null;
  try {
    const file = openSync(path, "r");
    let payload;
    try {
      const info = fstatSync(file);
      if (!info.isFile() || info.size > maxRelayUpdateMessageBytes) throw new Error("Invalid update file");
      const buffer = Buffer.alloc(maxRelayUpdateMessageBytes + 1);
      let length = 0;
      while (length < buffer.length) {
        const read = readSync(file, buffer, length, buffer.length - length, null);
        if (!read) break;
        length += read;
      }
      if (length > maxRelayUpdateMessageBytes) throw new Error("Invalid update size");
      payload = JSON.parse(buffer.toString("utf8", 0, length));
    } finally {
      closeSync(file);
    }
    const { type, revision, bytes, sha256, source, signature } = payload;
    if (type !== "relay_update" || !Number.isSafeInteger(revision) || revision < 1 ||
        !Number.isSafeInteger(bytes) || bytes < 1 || bytes > 64 * 1024 ||
        typeof sha256 !== "string" || !/^[a-f0-9]{64}$/.test(sha256) ||
        typeof source !== "string" || source.length !== Math.ceil(bytes / 3) * 4 ||
        typeof signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(signature)) throw new Error("Invalid update format");
    const body = Buffer.from(source, "base64");
    if (body.length !== bytes || body.toString("base64") !== source ||
        createHash("sha256").update(body).digest("hex") !== sha256) throw new Error("Invalid update digest");
    return { type, revision, bytes, sha256, source, signature };
  } catch {
    console.error("[community-relay] Release unavailable");
    return null;
  }
}
const nodeDefinition = `(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL REFERENCES contributor_accounts(id), name TEXT NOT NULL,
  name_key TEXT NOT NULL UNIQUE, ip TEXT NOT NULL, management_port INTEGER NOT NULL,
  user_port INTEGER NOT NULL, credential TEXT NOT NULL, pending TEXT, rotated INTEGER NOT NULL,
  bandwidth_limit_mbps INTEGER NOT NULL DEFAULT 8,
  created_at INTEGER NOT NULL DEFAULT 0, first_online_at INTEGER,
  hostname TEXT, ddns INTEGER NOT NULL DEFAULT 0 CHECK(ddns IN (0,1)),
  paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1)),
  upload_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(upload_limit_mbps BETWEEN 1 AND 100000),
  download_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(download_limit_mbps BETWEEN 1 AND 100000),
  origin_key TEXT, pending_origin_key TEXT,
  last_seen_at INTEGER, total_online_ms INTEGER NOT NULL DEFAULT 0,
  offline_since INTEGER, offline_notice INTEGER NOT NULL DEFAULT 0,
  endpoint_verified INTEGER NOT NULL DEFAULT 0 CHECK(endpoint_verified IN (0,1))
)`;

export const ipv4 = value => String(value ?? "").replace(/^::ffff:/i, "");

export { chinaDate };

export function openCommunitySchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS contributor_accounts (
      id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_otps (
      email TEXT PRIMARY KEY, code TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_password_reset_otps (
      owner TEXT PRIMARY KEY NOT NULL REFERENCES contributor_accounts(id) ON DELETE CASCADE,
      nonce TEXT NOT NULL, code TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS contributor_node_otps (
      owner TEXT PRIMARY KEY, code TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS contributor_sessions (
      token TEXT PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS community_nodes ${nodeDefinition};
    CREATE TABLE IF NOT EXISTS contributor_audit (
      seq INTEGER PRIMARY KEY, owner TEXT NOT NULL, at INTEGER NOT NULL, kind TEXT NOT NULL, node TEXT
    );
    CREATE INDEX IF NOT EXISTS contributor_audit_owner ON contributor_audit(owner, kind, seq);
    CREATE TABLE IF NOT EXISTS community_daily (
      node TEXT NOT NULL, day TEXT NOT NULL, region TEXT NOT NULL, isp TEXT NOT NULL,
      succeeded INTEGER NOT NULL DEFAULT 0, failed INTEGER NOT NULL DEFAULT 0,
      upstream INTEGER NOT NULL DEFAULT 0, downstream INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(node,day,region,isp)
    );
  `);
  const nodeColumns = new Set(db.prepare("PRAGMA table_info(community_nodes)").all().map(column => column.name));
  if (!nodeColumns.has("bandwidth_limit_mbps")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN bandwidth_limit_mbps INTEGER NOT NULL DEFAULT 0");
  }
  if (!nodeColumns.has("created_at")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0");
  }
  if (!nodeColumns.has("first_online_at")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN first_online_at INTEGER");
  }
  if (!nodeColumns.has("hostname")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN hostname TEXT");
  }
  if (!nodeColumns.has("ddns")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN ddns INTEGER NOT NULL DEFAULT 0 CHECK(ddns IN (0,1))");
  }
  if (!nodeColumns.has("paused")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN paused INTEGER NOT NULL DEFAULT 0 CHECK(paused IN (0,1))");
  }
  if (!nodeColumns.has("upload_limit_mbps")) {
    db.exec(`SAVEPOINT migrate_node_bandwidth;
      ALTER TABLE community_nodes ADD COLUMN upload_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(upload_limit_mbps BETWEEN 1 AND 100000);
      ALTER TABLE community_nodes ADD COLUMN download_limit_mbps INTEGER NOT NULL DEFAULT 8 CHECK(download_limit_mbps BETWEEN 1 AND 100000);
      UPDATE community_nodes SET bandwidth_limit_mbps = CASE WHEN bandwidth_limit_mbps BETWEEN 1 AND 100000 THEN bandwidth_limit_mbps ELSE 8 END;
      UPDATE community_nodes SET upload_limit_mbps=bandwidth_limit_mbps, download_limit_mbps=bandwidth_limit_mbps;
      RELEASE migrate_node_bandwidth;`);
  }
  if (!nodeColumns.has("origin_key")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN origin_key TEXT");
  }
  if (!nodeColumns.has("pending_origin_key")) {
    db.exec("ALTER TABLE community_nodes ADD COLUMN pending_origin_key TEXT");
  }
  for (const [name, definition] of Object.entries({ last_seen_at: "INTEGER", total_online_ms: "INTEGER NOT NULL DEFAULT 0",
    offline_since: "INTEGER", offline_notice: "INTEGER NOT NULL DEFAULT 0" })) {
    if (!nodeColumns.has(name)) db.exec(`ALTER TABLE community_nodes ADD COLUMN ${name} ${definition}`);
  }
  const legacyUnique = db.prepare(`SELECT 1 FROM pragma_index_list('community_nodes') AS indexes WHERE origin='u'
    AND (SELECT group_concat(name, ',') FROM pragma_index_info(indexes.name))='ip,user_port'`).get();
  if (legacyUnique) {
    const fields = `id,owner,name,name_key,ip,management_port,user_port,credential,pending,rotated,
      bandwidth_limit_mbps,created_at,first_online_at,hostname,ddns,paused,upload_limit_mbps,
      download_limit_mbps,origin_key,pending_origin_key,last_seen_at,total_online_ms,offline_since,offline_notice`;
    db.exec("SAVEPOINT relay_endpoint_claims");
    try {
      db.exec(`CREATE TABLE community_nodes_migrated ${nodeDefinition};
        INSERT INTO community_nodes_migrated(${fields}) SELECT ${fields} FROM community_nodes;
        UPDATE community_nodes_migrated SET first_online_at=0 WHERE created_at=0 AND first_online_at IS NULL;
        UPDATE community_nodes_migrated SET endpoint_verified=1 WHERE first_online_at IS NOT NULL;
        DROP TABLE community_nodes;
        ALTER TABLE community_nodes_migrated RENAME TO community_nodes;
        RELEASE relay_endpoint_claims;`);
    } catch (error) {
      db.exec("ROLLBACK TO relay_endpoint_claims; RELEASE relay_endpoint_claims");
      throw error;
    }
  }
  if (!legacyUnique && !nodeColumns.has("endpoint_verified")) {
    db.exec("SAVEPOINT relay_endpoint_verified");
    try {
      db.exec(`ALTER TABLE community_nodes ADD COLUMN endpoint_verified INTEGER NOT NULL DEFAULT 0 CHECK(endpoint_verified IN (0,1));
        UPDATE community_nodes SET endpoint_verified=1 WHERE first_online_at IS NOT NULL;
        RELEASE relay_endpoint_verified;`);
    } catch (error) {
      db.exec("ROLLBACK TO relay_endpoint_verified; RELEASE relay_endpoint_verified");
      throw error;
    }
  }
  db.exec(`DROP INDEX IF EXISTS community_nodes_host_port;
    DROP INDEX IF EXISTS community_nodes_verified_ip_port;
    DROP INDEX IF EXISTS community_nodes_verified_host_port;
    CREATE UNIQUE INDEX IF NOT EXISTS community_nodes_claimed_ip_port ON community_nodes(ip,user_port)
      WHERE endpoint_verified=1;
    CREATE UNIQUE INDEX IF NOT EXISTS community_nodes_claimed_host_port ON community_nodes(hostname,user_port)
      WHERE hostname IS NOT NULL AND endpoint_verified=1;`);
}

function distance(a, b) {
  if ([a.lat, a.lon, b.lat, b.lon].every(Number.isFinite)) {
    const rad = Math.PI / 180;
    const h = Math.sin((a.lat - b.lat) * rad / 2) ** 2 +
      Math.cos(a.lat * rad) * Math.cos(b.lat * rad) * Math.sin((a.lon - b.lon) * rad / 2) ** 2;
    return 12_742 * Math.asin(Math.min(1, Math.sqrt(h)));
  }
  if (!a.country || !b.country) return null;
  if (a.country !== b.country) return 15_000;
  return a.region && a.region === b.region ? 0 : 2_000;
}

function carrier(name) {
  if (/chinanet|china telecom|cn telecom|电信/i.test(name)) return "中国电信";
  if (/cmnet|china mobile|chinamobile|移动/i.test(name)) return "中国移动";
  if (/china unicom|chinaunicom|unicom|联通/i.test(name)) return "中国联通";
  return name;
}

const comparableRegion = name => name?.replace(/(?:省|市|(?:壮族|回族|维吾尔)?自治区)$/, "");

function sameMainlandProvince(a, b) {
  if (a.country !== mainlandChina || b.country !== mainlandChina) return false;
  if (a.regionCode && b.regionCode) return a.regionCode === b.regionCode;
  const region = comparableRegion(a.region);
  return Boolean(region && region !== mainlandChina && region === comparableRegion(b.region));
}

function sameMainlandCity(a, b) {
  if (a.country !== mainlandChina || b.country !== mainlandChina) return false;
  if (a.cityId && b.cityId) return a.cityId === b.cityId;
  const city = comparableRegion(a.city);
  return Boolean(city && city === comparableRegion(b.city) && sameMainlandProvince(a, b));
}

function networkMapGroups(data, owner) {
  const groups = new Map();
  for (const { row, geo, available } of data) {
    if (row.owner === owner) continue;
    const { country = "", region = "", city = "" } = geo;
    const key = JSON.stringify([country, region, city]);
    let group = groups.get(key);
    if (!group) {
      group = { location: { country, region, city, latitude: null, longitude: null }, total: 0, available: 0 };
      groups.set(key, group);
    }
    if (group.location.latitude === null && Number.isFinite(geo.lat) && Number.isFinite(geo.lon)) {
      group.location.latitude = Math.round(geo.lat);
      group.location.longitude = Math.round(geo.lon);
    }
    group.total++;
    group.available += Number(available);
  }
  return [...groups.values()];
}

function isSafeProbeHost(rawHostname) {
  const host = String(rawHostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return false;
  }
  const mapped = ipv4(host);
  const family = isIP(mapped);
  if (family === 4) {
    const [a, b, c] = mapped.split(".").map(Number);
    return a > 0 && a < 224 && a !== 10 && a !== 127 &&
      !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && [0, 168].includes(b)) &&
      !(a === 192 && b === 88 && c === 99) && !(a === 198 && [18, 19].includes(b)) &&
      !(a === 198 && b === 51 && c === 100) && !(a === 203 && b === 0 && c === 113);
  }
  if (family === 6) {
    if (mapped === "::" || mapped === "::1") return false;
    if (/^(?:fc|fd|fe[89ab]|ff)/i.test(mapped)) return false;
    return true;
  }
  return true;
}

export class CommunityRelay {
  constructor(db, { city, asn, probe, probes = [], controlOriginFile, cdnControlOrigin, maskKey = secret(), clock = Date.now,
    routingPilot = 0,
    resolveHostname = relayResolver(isPublicIPv4), resolveControlEdges } = {}) {
    this.db = db;
    this.city = city;
    this.asn = asn;
    this.clock = clock;
    this.probe = probe ?? checkReachability;
    this.resolveHostname = resolveHostname;
    this.probes = probes;
    this.controlOriginFile = controlOriginFile;
    this.cdnControlOrigin = cdnControlOrigin;
    if (cdnControlOrigin) {
      const resolver = new Resolver({ timeout: 1200, tries: 2 });
      this.resolveControlEdges = resolveControlEdges ?? (() => resolver.resolve4(cdnControlOrigin.hostname + ".", { ttl: true }));
    }
    this.maskKey = maskKey;
    this.nodes = new Map();
    this.routingHealth = new Map();
    this.pathHistory = new RelayPathHistory(maskKey);
    this.pathProbes = new Map();
    this.routingPilot = routingPilot;
    this.routingDecisions = { compared: 0, different: 0, applied: 0 };
    this.nextRoutingLog = this.clock() + 300_000;
    this.pendingNodes = new Map();
    this.routes = new Map();
    this.inFlight = new Map();
    this.waiting = new Map();
    this.accountLimits = new RelayAccountLimits();
    this.quotaFenceUntil = 0;
    this.stopping = false;
    this.wss = new WebSocketServer({ noServer: true, maxPayload: 32 * 1024, perMessageDeflate: false });
    openCommunitySchema(db);
    this.attemptFeedback = new RelayAttemptFeedback(db);
    this.lifecycle = new RelayNodeLifecycle(db, clock);
  }

  static async open(db, env) {
    const [city, asn] = await Promise.all([
      env.RELAY_GEO_CITY_DB && maxmind.open(env.RELAY_GEO_CITY_DB),
      env.RELAY_GEO_ASN_DB && maxmind.open(env.RELAY_GEO_ASN_DB)
    ]);
    const probes = JSON.parse(env.RELAY_SPEED_PROBES || "[]");
    if (!Array.isArray(probes) || probes.length > 16 || probes.some(item => {
      const url = new URL(item.url);
      return url.protocol !== "https:" || url.username || url.password ||
        !isSafeProbeHost(url.hostname) ||
        url.hostname === new URL(env.PUBLIC_ORIGIN || "https://osmium.fufu.skin").hostname ||
        typeof item.region !== "string" || !item.region || typeof item.isp !== "string" || !item.isp;
    })) throw new Error("Invalid RELAY_SPEED_PROBES configuration");
    if (probes.length && (!city || !asn)) throw new Error("Community relay requires both City and ASN GeoIP databases");
    const useCdn = String(env.OSMIUM_CDN_ORIGIN_AUTH ?? "false").trim().toLowerCase() === "true";
    const cdnOriginValue = useCdn ? env.RELAY_CDN_CONTROL_ORIGIN?.trim() : "";
    const cdnControlOrigin = cdnOriginValue ? new URL(cdnOriginValue) : undefined;
    if (cdnControlOrigin && (cdnControlOrigin.protocol !== "https:" || cdnControlOrigin.username ||
        cdnControlOrigin.password || cdnControlOrigin.pathname !== "/" || cdnControlOrigin.search ||
        cdnControlOrigin.hash || relayHostname(cdnControlOrigin.hostname) !== cdnControlOrigin.hostname ||
        !env.OSMIUM_CDN_ORIGIN_HELPER?.trim())) {
      throw new Error("Invalid CDN relay ingress configuration");
    }
    const relay = new CommunityRelay(db, { city, asn, probes, cdnControlOrigin, controlOriginFile: env.RELAY_CONTROL_ORIGIN_FILE?.trim(),
      maskKey: env.APP_SECRET?.length >= 32 ? env.APP_SECRET : secret(),
      routingPilot: Math.max(0, Math.min(100, Number.parseInt(env.RELAY_ROUTING_PILOT_PERCENT, 10) || 0)) });
    relay.updateRelease = loadRelayUpdate(env.RELAY_UPDATE_FILE?.trim());
    relay.nextUpdateOfferAt = 0;
    relay.quotaFenceUntil = relay.clock() + relayLeaseMs;
    relay.timer = setInterval(() => {
      try {
        relay.tick();
        const now = relay.clock();
        if (now >= relay.nextRoutingLog) {
          relay.nextRoutingLog = now + 300_000;
          if (relay.routingDecisions.compared) {
            console.info("[community-relay] Path selection", relay.routingDecisions);
            relay.routingDecisions = { compared: 0, different: 0, applied: 0 };
          }
        }
      } catch { console.error("[community-relay] Maintenance failed"); }
    }, 500).unref();
    return relay;
  }

  geo(ip) {
    if (!isIP(ipv4(ip))) return {};
    const city = this.city?.get(ipv4(ip));
    const asn = this.asn?.get(ipv4(ip));
    const division = city?.subdivisions?.[0];
    const names = division?.names;
    return {
      country: city?.country?.iso_code ?? "",
      region: names?.["zh-CN"] ?? names?.en ?? city?.country?.iso_code ?? "",
      regionCode: division?.iso_code ?? "",
      city: city?.city?.names?.["zh-CN"] ?? city?.city?.names?.en ?? "",
      cityId: city?.city?.geoname_id,
      accuracyKm: city?.location?.accuracy_radius,
      asn: asn?.autonomous_system_number,
      isp: carrier(asn?.autonomous_system_organization ?? ""),
      lat: city?.location?.latitude, lon: city?.location?.longitude
    };
  }

  audit(owner, kind, node = null) {
    this.db.prepare("INSERT INTO contributor_audit(owner,at,kind,node) VALUES(?,?,?,?)")
      .run(owner, this.clock(), kind, node);
    this.db.prepare(`DELETE FROM contributor_audit WHERE owner=? AND kind=? AND seq <
      COALESCE((SELECT seq FROM contributor_audit WHERE owner=? AND kind=? ORDER BY seq DESC LIMIT 1 OFFSET 999),0)`)
      .run(owner, kind, owner, kind);
  }

  remove(owner, id, kind = "node_removed", cutoff) {
    const result = cutoff === undefined
      ? this.db.prepare("DELETE FROM community_nodes WHERE owner=? AND id=?").run(owner, id)
      : this.db.prepare(`DELETE FROM community_nodes WHERE owner=? AND id=? AND first_online_at IS NOT NULL
          AND paused=0 AND COALESCE(offline_since,last_seen_at)<=?`).run(owner, id, cutoff);
    if (!result.changes) return false;
    this.pendingNodes.get(id)?.terminate();
    this.routingHealth.delete(id);
    this.lifecycle.regionNumbers.delete(id);
    const state = this.nodes.get(id);
    if (state) {
      this.offline(state);
      state.ws.terminate();
      this.nodes.delete(id);
    }
    this.audit(owner, kind, id);
    this.drainQueue();
    return true;
  }

  send(state, message) {
    if (state.ws.readyState !== WebSocket.OPEN || state.ws.bufferedAmount > 128 * 1024) return false;
    try {
      state.ws.send(JSON.stringify(message));
      return true;
    } catch {
      return false;
    }
  }

  offerUpdate(state, floor, now) {
    const release = this.updateRelease;
    if (!release || !Number.isSafeInteger(floor) || floor < 1 || floor >= release.revision ||
        state.updateOffered || now < this.nextUpdateOfferAt || !state.bandwidthApplied ||
        state.ws.bufferedAmount !== 0) return;
    if (this.send(state, release)) {
      state.updateOffered = true;
      this.nextUpdateOfferAt = now + 15_000;
    }
  }

  record(node, geo, succeeded, failed, input = 0, output = 0) {
    if (!(succeeded || failed || input || output)) return;
    this.db.prepare(`INSERT INTO community_daily VALUES(?,?,?,?,?,?,?,?)
      ON CONFLICT DO UPDATE SET succeeded=succeeded+excluded.succeeded, failed=failed+excluded.failed,
      upstream=upstream+excluded.upstream, downstream=downstream+excluded.downstream`)
      .run(node, chinaDate(this.clock()), geo.traffic ? "" : geo.region || "未知",
        geo.traffic ? "" : geo.isp || "未知", succeeded, failed, input, output);
  }

  recordAttemptFailure(state, route, stage) {
    this.record(state.node.id, route.clientGeo, 0, 1);
    this.attemptFeedback.record(chinaDate(this.clock()), state.node.id, stage);
  }

  score(state, clientGeo, hostGeo) {
    const endpoints = [clientGeo, hostGeo].filter(geo => geo.country || Number.isFinite(geo.lat));
    if (!endpoints.length) return 0;
    const distances = endpoints.map(geo => distance(geo, state.geo) ?? Infinity);
    return (distances.reduce((sum, value) => sum + value, 0) / distances.length + Math.max(...distances)) / 2;
  }

  networkScore(state, clientGeo, hostGeo) {
    return [clientGeo, hostGeo].reduce((sum, geo) => {
      const regional = state.speed.filter(result => geo.region && comparableRegion(result.region) === comparableRegion(geo.region));
      const carrierMatches = regional.filter(result => geo.isp && carrier(result.isp) === geo.isp);
      const paths = carrierMatches.length ? carrierMatches : regional.length ? regional : state.speed;
      const latency = Math.min(1000, ...paths.map(result => result.latencyMs));
      return sum + latency - (geo.isp && state.geo.isp === geo.isp ? 30 : 0);
    }, 0);
  }

  inRoutingPilot(route) {
    return createHmac("sha256", this.maskKey).update(route.sid).digest().readUInt32BE(0) % 100 < this.routingPilot;
  }

  relayPathLegs(state, route, now) {
    return roles.map(role => this.pathHistory.estimate(state, route[`${role}Ip`], route[`${role}Geo`], now));
  }

  orderByObservedPaths(candidates, route, now, observations) {
    if (candidates.length < 2 || route.preferredNode) return candidates;
    const scores = candidates.map(state => {
      const legs = observations?.get(state) ?? this.relayPathLegs(state, route, now);
      const estimated = roles.map((role, index) => {
        if (legs[index]) return legs[index];
        const kilometers = distance(route[`${role}Geo`], state.geo);
        const median = Number.isFinite(kilometers) ? Math.min(1000, 30 + kilometers * .02) : 180;
        return { median, tail: median * 1.6 };
      });
      return { state, sampled: legs.filter(Boolean).length, failed: Number(legs.some(leg => leg?.failed)),
        total: estimated.reduce((sum, leg) => sum + Math.max(1, leg.median), 0),
        tail: Math.max(...estimated.map(leg => leg.tail)), remaining: this.nodeHeadroom(state) };
    });
    if (!scores.some(score => score.sampled > 0) || scores.every(score => score.failed)) return candidates;
    const fastest = Math.min(...scores.filter(score => !score.failed).map(score => score.total));
    const ranked = scores.sort((a, b) => compareRelayPaths(a, b, fastest)).map(entry => entry.state);
    this.routingDecisions.compared++;
    if (ranked[0] !== candidates[0]) this.routingDecisions.different++;
    if (!route.webController && !this.inRoutingPilot(route)) return candidates;
    if (ranked[0] !== candidates[0]) this.routingDecisions.applied++;
    return ranked;
  }

  selectRelay(route, available, budgets, deadline, now) {
    const { clientGeo, hostGeo } = route;
    if (clientGeo.country !== mainlandChina && hostGeo.country !== mainlandChina) {
      return { state: this.orderByObservedPaths(available, route, now).find(node => budgets.has(node)) };
    }
    const mainland = [];
    const overseas = [];
    for (const state of budgets.keys()) {
      if (state.geo.country === mainlandChina) mainland.push(state);
      else overseas.push(state);
    }
    if (!mainland.length || (overseas.length && performance.now() + relayPrepareTimeoutMs >= deadline)) {
      const [state] = this.orderByObservedPaths(overseas, route, now);
      return { state, reason: mainland.length ? "mainland-prepare-deadline" : "mainland-ineligible" };
    }
    if (!sameMainlandProvince(clientGeo, hostGeo) && !sameMainlandCity(clientGeo, hostGeo)) {
      const [state] = this.orderByObservedPaths(mainland, route, now);
      return { state, reason: "no-shared-province" };
    }
    return this.selectLocalRelay(mainland, route, deadline, Number(overseas.length > 0), now);
  }

  selectLocalRelay(mainland, route, deadline, fallbackSlots, now) {
    const peers = [route.clientGeo, route.hostGeo];
    const observations = new Map(mainland.map(state => [state, this.relayPathLegs(state, route, now)]));
    const ranked = this.orderByObservedPaths(mainland, route, now, observations);
    const profiles = ranked.map(state => {
      const city = peers.some(geo => sameMainlandCity(geo, state.geo));
      const province = city || peers.some(geo => sameMainlandProvince(geo, state.geo));
      const legs = observations.get(state);
      const failed = legs.some(leg => leg?.failed) || this.attemptFeedback.penalty(state, route, now) > 0;
      const measured = legs.every(leg => leg?.received >= 2 && leg.received === leg.attempts);
      const total = measured ? legs.reduce((sum, leg) => sum + leg.median, 0) : Infinity;
      const tail = measured ? Math.max(...legs.map(leg => leg.tail)) : Infinity;
      return { state, city, province, failed, measured, total, tail };
    });
    const healthy = profiles.filter(path => !path.failed);
    const candidates = healthy.length ? healthy : profiles;
    const cities = candidates.filter(path => path.city);
    const province = candidates.filter(path => path.province);
    const outside = candidates.filter(path => !path.province);
    const local = province[0] ?? profiles.find(path => path.province);
    if (!province.length) {
      return { state: outside[0].state, local: local?.state,
        reason: local ? "province-path-failures" : "province-ineligible" };
    }
    const remaining = deadline - performance.now();
    if (outside.length && remaining <= relayPrepareTimeoutMs * (fallbackSlots + 1)) {
      return { state: outside[0].state, local: local.state, reason: "province-prepare-deadline" };
    }
    if (cities.length) {
      const otherCity = province.find(path => !path.city);
      const laterSlots = fallbackSlots + Number(outside.length > 0) + 1;
      if (otherCity && remaining <= relayPrepareTimeoutMs * laterSlots) {
        return { state: otherCity.state, local: cities[0].state, reason: "city-prepare-deadline" };
      }
      return { state: cities[0].state, reason: "local-city" };
    }
    if (outside.length && province.every(path => path.measured)) {
      const localTotal = Math.min(...province.map(path => path.total));
      const localTail = Math.min(...province.map(path => path.tail));
      const better = outside.find(path => path.measured &&
        path.total + relayLatencyToleranceMs < localTotal && path.tail <= localTail);
      if (better) return { state: better.state, local: local.state, reason: "faster-measured-path" };
    }
    const failedCity = profiles.find(path => path.city);
    return { state: local.state, local: failedCity?.state, reason: failedCity ? "city-path-failures" : "local-province" };
  }

  regionalSelection(route, selection, available, budgets, saturatedConnections, now) {
    const peers = [route.clientGeo, route.hostGeo];
    const { state, reason } = selection;
    const localCity = node => peers.some(geo => sameMainlandCity(geo, node.geo));
    const localProvince = node => localCity(node) || peers.some(geo => sameMainlandProvince(geo, node.geo));
    const crossProvince = peers.some(geo => geo.country === mainlandChina &&
      !sameMainlandProvince(geo, state.geo) && !sameMainlandCity(geo, state.geo));
    const crossCity = peers.some(geo => geo.country === mainlandChina && (geo.city || geo.cityId)) && !localCity(state);
    if (!crossProvince && !crossCity) return null;

    const location = geo => ({ country: geo.country || null,
      province: (geo.region !== geo.country && geo.region) || geo.regionCode || null, city: geo.city || null });
    const describe = node => {
      const [client, host] = this.relayPathLegs(node, route, now);
      return { node: this.displayNodeId(node.node.id), ...location(node.geo), client, host };
    };
    const availableSet = new Set(available);
    const count = nodes => ({
      known: nodes.length,
      available: nodes.filter(node => this.available(node, now)).length,
      tried: nodes.filter(node => route.tried.get(node.node.id) === node.ws).length,
      budgetRejected: nodes.filter(node => availableSet.has(node) && !budgets.has(node)).length,
      reservationRejected: nodes.filter(node => saturatedConnections.has(node.ws)).length,
      eligible: nodes.filter(node => budgets.has(node)).length
    });
    const nodes = [...this.nodes.values()];
    return { at: new Date(now).toISOString(), channel: route.channel, reason,
      controller: location(route.clientGeo), host: location(route.hostGeo), selected: describe(state),
      cityCandidates: count(nodes.filter(localCity)), provinceCandidates: count(nodes.filter(localProvince)),
      local: selection.local ? describe(selection.local) : null };
  }

  startPathProbe(deviceId, ip, web = false) {
    const now = this.clock();
    const prior = this.pathProbes.get(deviceId);
    if (!ip || prior?.ip === ip && now - prior.at < 30_000) return null;
    const geo = this.geo(ip);
    const preferMainland = geo.country === mainlandChina;
    const nodes = [...this.nodes.values()].filter(state => this.available(state, now) &&
      (!web || state.browserRelay && state.browserProbe));
    if (!nodes.length) return null;
    const ranked = nodes.map(state => ({ state, estimate: this.pathHistory.estimate(state, ip, geo, now),
      city: Number(sameMainlandCity(geo, state.geo)), province: Number(sameMainlandProvince(geo, state.geo)),
      distance: this.score(state, geo, {}) })).sort((a, b) => Number(a.estimate?.failed ?? false) -
        Number(b.estimate?.failed ?? false) || b.city - a.city || b.province - a.province ||
        (preferMainland ? Number(b.state.geo.country === mainlandChina) - Number(a.state.geo.country === mainlandChina) : 0) ||
        Number(!a.estimate) - Number(!b.estimate) ||
        (a.estimate?.median ?? 180) - (b.estimate?.median ?? 180) || a.distance - b.distance);
    const candidates = ranked.slice(0, 2).map(entry => entry.state);
    if (ranked.length > 2) {
      const rest = ranked.slice(2);
      const index = createHmac("sha256", this.maskKey).update(`${deviceId}:${Math.floor(now / 45_000)}`)
        .digest().readUInt32BE(0) % rest.length;
      candidates.push(rest[index].state);
    }
    const entries = candidates.map(state => ({
      state, endpoint: this.pathHistory.endpoint(state),
      url: `${web ? "wss" : "https"}://${state.node.hostname ?? state.node.ip}:${state.node.user_port}/relay`,
      address: state.node.ip
    }));
    const id = randomUUID();
    this.pathProbes.delete(deviceId);
    this.pathProbes.set(deviceId, { id, ip, geo, at: now, entries, received: false });
    if (this.pathProbes.size > 4096) this.pathProbes.delete(this.pathProbes.keys().next().value);
    return { type: "relay_path_probe", probeId: id, candidates: entries.map(({ url, address }) => ({ url, address })) };
  }

  reportPathProbe(deviceId, id, results, ip, identity) {
    const probe = this.pathProbes.get(deviceId);
    const now = this.clock();
    if (!probe || probe.id !== id || probe.received || now - probe.at >= 10_000 ||
        ip !== probe.ip || !Array.isArray(results) || results.length !== probe.entries.length) return;
    probe.received = true;
    for (const [index, entry] of probe.entries.entries()) {
      const state = this.nodes.get(entry.state.node.id);
      if (state === entry.state && this.pathHistory.endpoint(state) === entry.endpoint) {
        this.pathHistory.observe(state, ip, probe.geo, identity, results[index], now);
      }
    }
  }

  healthFor(state) {
    const id = state.node.id;
    if (!this.routingHealth.has(id)) this.routingHealth.set(id, new RelayRoutingHealth());
    return this.routingHealth.get(id);
  }

  networkHealth(global, network) {
    if (!network) return null;
    global.networks ??= new Map();
    if (!global.networks.has(network) && global.networks.size < 128) {
      global.networks.set(network, new RelayRoutingHealth());
    }
    return global.networks.get(network) ?? null;
  }

  *routingHealthStates() {
    for (const global of this.routingHealth.values()) {
      yield global;
      if (global.networks) yield* global.networks.values();
    }
  }

  routeHealth(state, route) {
    const global = this.healthFor(state);
    if (global.probeSlots) return global;
    return [route.clientGeo, route.hostGeo].map(geo => global.networks?.get(relayNetwork(geo)))
      .find(health => health?.probeSlots) ?? global;
  }

  acceptsRoute(state, route, now = this.clock()) {
    if (!this.available(state, now) || (route.webController && !state.browserRelay)) return false;
    const health = this.routeHealth(state, route);
    if (!health.probeSlots) return true;
    if (now < health.holdUntil || !route.measureQuality) return false;
    if (route.channel === "audio") {
      const video = this.routes.get(`${route.sid}:video`);
      return video?.node === state && video.probeHealth === health && video.probeIncident === health.incident;
    }
    const cohort = new Set();
    for (const id of state.sessions) {
      const peer = this.routes.get(id);
      if (peer?.probeHealth === health && peer.probeIncident === health.incident) cohort.add(peer.user);
    }
    return !cohort.has(route.user) && cohort.size + state.reservations.size < health.probeSlots;
  }

  onlineRoutes(state) {
    return [...state.sessions].map(id => this.routes.get(id)).filter(route => route?.status === "active");
  }

  retryClientRoute(route, role) {
    const now = this.clock(), state = route.node, global = this.healthFor(state);
    const online = this.available(state, now);
    const recentRetry = route.retryNode?.id === state.node.id && now - route.retryNode.at < 30_000;
    let retry = false;
    if (online && route.status === "offered" && route.probeHealth?.probeSlots &&
        route.probeHealth.incident === route.probeIncident) route.probeHealth.restrict(now);
    if (online && route.status === "active") {
      const active = this.onlineRoutes(state);
      const network = relayNetwork(role === "host" ? route.hostGeo : route.clientGeo);
      let health = this.routeHealth(state, route);
      let incident = global.disconnect(route, role, active, now, true);
      if (incident) health = global;
      else if (network && !global.probeSlots) {
        const scoped = this.networkHealth(global, network);
        if (scoped) {
          health = scoped;
          incident = scoped.disconnect(route, role,
            active.filter(peer => [peer.clientGeo, peer.hostGeo].some(geo => relayNetwork(geo) === network)), now);
        }
      }
      if (incident) {
        const affected = new Set([...health.failures.values()].filter(event => now - event.at <= 8000).map(event => event.user));
        for (const id of state.sessions) {
          const other = this.routes.get(id);
          if (other && other !== route && affected.has(other.user)) this.moveForQuality(other);
        }
      } else if (route.probeIncident && route.probeHealth === health && route.probeIncident === health.incident) {
        health.restrict(now);
      } else {
        retry = this.routeHealth(state, route).status(now) === "available" && !recentRetry;
      }
    }
    if (retry) route.retryNode = { id: state.node.id, at: now };
    this.fail(route, true, retry);
  }

  moveForQuality(route) {
    const now = this.clock();
    if (!route.node || route.status !== "active" || !route.canStage || route.parent ||
        this.routes.has(`${route.id}:standby`) || now < (route.nextMoveAt ?? 0)) return;
    route.nextMoveAt = now + 30_000;
    const replacement = { ...route, id: `${route.id}:standby`, parent: route, status: "assigning",
      tried: new Map([[route.node.node.id, route.node.ws]]), pendingId: null, node: null, grant: null,
      notifyQueue: null, nextMoveAt: null, preferredNode: null };
    if (!this.candidates(replacement).some(state => this.budget(replacement, state))) return;
    this.accountLimits.hold(replacement.accounts, replacement.sid, 1);
    this.routes.set(replacement.id, replacement);
    void this.assign(replacement);
  }

  routeForGrant(sid, channel, routeId) {
    const id = `${sid}:${channel}`;
    const active = this.routes.get(id);
    if (active?.routeId === routeId) return active;
    const staged = this.routes.get(`${id}:standby`);
    return staged?.routeId === routeId ? staged : null;
  }

  cancelStaged(route) {
    this.inFlight.get(route.pendingId)?.finish(false);
    this.drop(route);
    this.releaseRoute(route);
  }

  activateStaged(route) {
    const parent = route.parent;
    if (!parent || this.routes.get(parent.id) !== parent || parent.status !== "active") {
      this.cancelStaged(route);
      return false;
    }
    this.drop(parent);
    this.releaseRoute(parent);
    this.routes.delete(route.id);
    route.node.sessions.delete(route.id);
    route.id = parent.id;
    route.parent = null;
    route.nextMoveAt = this.clock() + 60_000;
    route.node.sessions.add(route.id);
    this.routes.set(route.id, route);
    if (route.channel === "video") route.notifyQuota?.(route.routeId, this.videoKbps(route.grant));
    return true;
  }

  inspectRoutingHealth(state, now) {
    const global = this.routingHealth.get(state.node.id);
    if (!global || !this.available(state, now)) return;
    const active = this.onlineRoutes(state);
    const examine = (health, cohort) => {
      for (const route of cohort) {
        if (route.probeHealth === health && route.probeIncident === health.incident && now - route.activeAt >= 60_000 &&
            (!route.lossSamples?.length || now - route.lossSamples.at(-1).at >= 8000)) route.probeIncident = null;
      }
      const probes = cohort.filter(route => route.probeHealth === health && route.probeIncident === health.incident);
      return health.evaluate(cohort, probes, now, health === global).routes ?? [];
    };
    const affected = new Set(examine(global, active).map(route => route.sid));
    for (const [network, health] of global.networks ?? []) {
      const cohort = active.filter(route => relayNetwork(route.clientGeo) === network ||
        route.probeHealth === health);
      for (const route of examine(health, cohort)) affected.add(route.sid);
      if (!cohort.length && !health.probeSlots && !health.failures.size && !health.reports.size) global.networks.delete(network);
    }
    for (const id of state.sessions) {
      const route = this.routes.get(id);
      if (route && affected.has(route.sid)) this.moveForQuality(route);
    }
  }

  canWait(route) {
    const now = this.clock();
    return [...this.nodes.values()].some(state => this.available(state, now) &&
      (!route.webController || state.browserRelay) && route.tried.get(state.node.id) !== state.ws);
  }

  bandwidthSettings() {
    this.pruneUnconnectedNodes(this.clock());
    return {
      queueCount: new Set(Array.from(this.waiting.values(), route => route.sid)).size,
      nodes: this.db.prepare(`SELECT id, name, upload_limit_mbps AS uploadLimitMbps,
        download_limit_mbps AS downloadLimitMbps FROM community_nodes ORDER BY name_key`).all()
        .map(node => {
          const state = this.nodes.get(node.id);
          const online = !!state && this.connected(state, this.clock());
          return { ...node, online, applied: online && state.bandwidthApplied,
            outBps: online ? state.metrics.outBps ?? 0 : 0 };
        })
    };
  }

  setBandwidthLimit(id, uploadLimitMbps, downloadLimitMbps, owner = null) {
    if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) ||
        !validBandwidth(uploadLimitMbps) || !validBandwidth(downloadLimitMbps)) return 400;
    const node = this.db.prepare("SELECT owner, upload_limit_mbps, download_limit_mbps FROM community_nodes WHERE id=?").get(id);
    if (!node || owner !== null && node.owner !== owner) return 404;
    if (node.upload_limit_mbps === uploadLimitMbps && node.download_limit_mbps === downloadLimitMbps) return 200;
    const limitMbps = Math.min(uploadLimitMbps, downloadLimitMbps);
    this.db.prepare(`UPDATE community_nodes SET bandwidth_limit_mbps=?, upload_limit_mbps=?,
      download_limit_mbps=? WHERE id=?`).run(limitMbps, uploadLimitMbps, downloadLimitMbps, id);
    this.audit(node.owner, "bandwidth_limit_changed", id);
    this.applyBandwidthLimit(id, uploadLimitMbps, downloadLimitMbps);
    return 200;
  }

  applyBandwidthLimit(id, uploadLimitMbps, downloadLimitMbps) {
    const state = this.nodes.get(id);
    if (state) {
      Object.assign(state.node, { bandwidth_limit_mbps: Math.min(uploadLimitMbps, downloadLimitMbps),
        upload_limit_mbps: uploadLimitMbps, download_limit_mbps: downloadLimitMbps });
      if (state.ws.readyState === WebSocket.OPEN) {
        state.bandwidthApplied = false;
        state.bandwidthSentAt = this.clock();
        if (!this.send(state, { type: "bandwidth_limit", ...this.bandwidthLimits(state.node) })) state.ws.terminate();
      }
    }
    this.drainQueue();
  }

  setPaused(owner, id, paused) {
    if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) || typeof paused !== "boolean") return 400;
    const node = this.db.prepare("SELECT paused FROM community_nodes WHERE id=? AND owner=?").get(id, owner);
    if (!node) return 404;
    if (Boolean(node.paused) === paused) return 200;
    this.db.prepare("UPDATE community_nodes SET paused=?, offline_notice=0 WHERE id=?").run(Number(paused), id);
    const state = this.nodes.get(id);
    if (state) {
      state.node.paused = Number(paused);
      if (paused) {
        for (const pending of this.inFlight.values()) if (pending.ws === state.ws) pending.finish(false);
        for (const routeId of state.sessions) {
          const route = this.routes.get(routeId);
          if (route) this.fail(route, false);
        }
      }
    }
    this.audit(owner, paused ? "node_paused" : "node_resumed", id);
    this.drainQueue();
    return 200;
  }

  nodeCapacities(state) {
    const measured = state.speed.reduce((max, probe) => Math.max(max, probe.mbps), 0) * 1_000_000;
    const usable = measured || requestedBandwidth.video;
    const bandwidth = limit => Math.min(limit * 1_000_000 || Infinity, usable);
    return {
      ingress: bandwidth(state.node.download_limit_mbps ?? state.node.bandwidth_limit_mbps),
      egress: bandwidth(state.node.upload_limit_mbps ?? state.node.bandwidth_limit_mbps)
    };
  }

  nodeCapacity(state) {
    const { ingress, egress } = this.nodeCapacities(state);
    return Math.min(ingress, egress);
  }

  nodeHeadroom(state, excludedGrant) {
    const { ingress, egress } = this.nodeCapacities(state);
    let live = 0, held = 0;
    for (const grant of this.accountLimits.grantsForNode(state.node.id)) {
      if (grant === excludedGrant) continue;
      if (grant.retired || grant.ws !== state.ws || state.reservations.has(grant.id)) held += grant.bps;
      else live += grant.bps;
    }
    return Math.max(0, Math.min(ingress - Math.max(live, state.metrics.inBps ?? 0),
      egress - Math.max(live, state.metrics.outBps ?? 0)) - held);
  }

  admission(state, channel, hardBps, excludedGrant) {
    return state.bandwidthApplied && hardBps >= 8_000 && hardBps <= this.nodeHeadroom(state, excludedGrant);
  }

  budget(route, state, releasableBps = 0) {
    if (this.clock() < this.quotaFenceUntil || !this.canReserveRoute(state) || !state.bandwidthApplied) return 0;
    const capacity = this.nodeCapacity(state);
    const authorized = this.accountLimits.budget(route, capacity, releasableBps);
    const base = Math.min(requestedBandwidth[route.channel], authorized);
    const remaining = this.nodeHeadroom(state);
    if (!base || remaining < base) return 0;
    return Math.floor(Math.min(authorized, remaining));
  }

  quotaHeartbeat(state, seq) {
    const grants = [...state.quotaGrants].filter(grant => !grant.retired && grant.ws === state.ws);
    const { ingress, egress } = this.nodeCapacities(state);
    const capacity = Math.min(ingress, egress);
    const committed = grants.reduce((sum, grant) => sum + grant.hardBps, 0);
    const utilization = Math.max((state.metrics.inBps || 0) / ingress, (state.metrics.outBps || 0) / egress);
    state.quotaHeadroomSamples = utilization <= .72 && state.bandwidthApplied
      ? Math.min(3, (state.quotaHeadroomSamples ?? 0) + 1) : 0;
    const hasHeadroom = state.quotaHeadroomSamples >= 2;
    const pressure = state.quotaPressure ?? 1;
    state.quotaPressure = utilization >= .96 ? Math.max(.65, pressure * .94) :
      utilization <= .80 ? Math.min(1, pressure + (hasHeadroom ? .12 : .04)) : pressure;
    const factor = Math.min(1, capacity / Math.max(1, committed)) * state.quotaPressure;
    const held = [...this.accountLimits.grantsForNode(state.node.id)]
      .filter(grant => grant.retired || grant.ws !== state.ws)
      .reduce((sum, grant) => sum + grant.bps, 0);
    let spare = Math.max(0, capacity - held - grants.reduce((sum, grant) => sum + grant.bps, 0));
    const quotas = grants.map(grant => {
      const target = Math.max(8_000, Math.floor(grant.hardBps * factor));
      const growth = hasHeadroom ? 1.32 : utilization <= .80 ? 1.12 : 1;
      const bps = Math.floor(Math.min(grant.hardBps, target, grant.bps * growth, grant.bps + spare));
      spare += grant.bps - bps;
      return { grant, bps };
    });
    if (!this.send(state, { type: "heartbeat_ack", seq, quotas: quotas.map(({ grant, bps }) => [grant.id, bps]) })) return;
    for (const { grant, bps } of quotas) {
      grant.until = state.last + relayLeaseMs;
      const priorKbps = this.videoKbps(grant);
      grant.bps = bps;
      const currentKbps = this.videoKbps(grant);
      if (grant.route.grant === grant && currentKbps !== priorKbps) grant.route.notifyQuota?.(grant.id, currentKbps);
    }
  }

  videoKbps(grant) {
    return grant.route.channel === "video" ? Math.max(1, Math.floor(grant.bps * .88 / 1000)) : 0;
  }

  releaseRoute(route) {
    if (this.routes.delete(route.id)) this.accountLimits.hold(route.accounts, route.sid, -1);
  }

  request({ sid, channel, clientIp, hostIp, user, hostUser, webController = false, measureQuality = false,
    deliver, notifyQueue, notifyQuota, notifyDiagnosis, notifyCommit, canStage = false }) {
    const id = `${sid}:${channel}`;
    const existing = this.routes.get(id);
    if (existing) {
      existing.deliver = deliver;
      existing.notifyQuota = notifyQuota;
      existing.notifyDiagnosis = notifyDiagnosis;
      existing.notifyCommit = notifyCommit;
      if (clientIp && clientIp !== existing.clientIp) {
        existing.clientIp = clientIp;
        existing.clientGeo = this.geo(clientIp);
      }
      if (hostIp && hostIp !== existing.hostIp) {
        existing.hostIp = hostIp;
        existing.hostGeo = this.geo(hostIp);
      }
      if (notifyQueue) existing.notifyQueue = notifyQueue;
      if (existing.status === "offered") deliver(existing);
      if (existing.status === "queued" && notifyQueue) notifyQueue(existing.queueStatus);
      return;
    }
    const accounts = [...new Set([user, hostUser].filter(Boolean))];
    if (!user || !this.accountLimits.canOpen(accounts, sid)) return deliver(null, "account_limit");
    const route = { id, sid, channel, user, accounts, webController, measureQuality, canStage,
      clientIp, hostIp, clientGeo: this.geo(clientIp), hostGeo: this.geo(hostIp),
      deliver, notifyQueue, notifyQuota, notifyDiagnosis, notifyCommit, tried: new Map() };
    this.accountLimits.hold(accounts, sid, 1);
    this.routes.set(id, route);
    if (notifyQueue && this.waiting.size && this.candidates(route).length) {
      this.enqueue(route);
      this.drainQueue();
    } else {
      this.assign(route);
    }
  }

  enqueue(route) {
    route.status = "queued";
    route.queueDeadline ??= this.clock() + queueLifetimeMs;
    if (this.waiting.size >= queueLimit || route.queueDeadline <= this.clock()) return this.finishUnavailable(route);
    this.waiting.set(route.id, route);
    this.notifyQueue();
  }

  notifyQueue() {
    const sessions = [...new Set(Array.from(this.waiting.values(), route => route.sid))];
    const positions = new Map(sessions.map((sid, index) => [sid, index + 1]));
    for (const route of this.waiting.values()) {
      const position = positions.get(route.sid);
      const total = sessions.length;
      if (position === route.queueStatus?.position && total === route.queueStatus.total) continue;
      route.queueStatus = { position, total };
      route.notifyQueue(route.queueStatus);
    }
  }

  drainQueue() {
    for (const route of this.waiting.values()) {
      const candidates = this.candidates(route);
      if (route.queueDeadline <= this.clock() || !this.canWait(route)) {
        this.finishUnavailable(route);
      } else if (candidates.some(node => this.budget(route, node))) {
        this.waiting.delete(route.id);
        void this.assign(route);
      }
    }
    this.notifyQueue();
  }

  finishUnavailable(route) {
    if (route.parent) {
      this.cancelStaged(route);
      return;
    }
    this.waiting.delete(route.id);
    if (!route.tried.size) this.record("", route.clientGeo, 0, 1);
    this.drop(route);
    this.releaseRoute(route);
    route.deliver(null);
  }

  pending(sid) {
    return ["video", "audio"].some(channel =>
      ["assigning", "queued", "offered"].includes(this.routes.get(`${sid}:${channel}`)?.status));
  }

  async assign(route) {
    route.status = "assigning";
    const deadline = performance.now() + 9000;
    const saturatedConnections = new Set();
    try {
      while (this.routes.get(route.id) === route && performance.now() < deadline) {
        const available = this.candidates(route).filter(state => !saturatedConnections.has(state.ws));
        const budgets = new Map();
        for (const state of available) {
          const hardBps = this.budget(route, state);
          if (hardBps > 0) budgets.set(state, hardBps);
        }
        if (!budgets.size) break;

        const now = this.clock();
        const selection = this.selectRelay(route, available, budgets, deadline, now);
        const { state } = selection;
        const regional = this.regionalSelection(route, selection, available, budgets, saturatedConnections, now);
        const hardBps = budgets.get(state);
        const connection = state.ws;
        route.tried.set(state.node.id, connection);
        const { routeId, expires, tokens, relayCredentials } = this.reserveCredentials(state, route);
        state.reservations.add(routeId);
        route.pendingId = routeId;
        const grant = this.accountLimits.reserve(route, state, routeId, hardBps, this.clock());
        let proofs;
        try {
          proofs = await new Promise(resolve => {
            const finish = success => {
              clearTimeout(timer);
              this.inFlight.delete(routeId);
              resolve(success);
            };
            const timer = setTimeout(() => finish(false), relayPrepareTimeoutMs);
            this.inFlight.set(routeId, { ws: connection, finish });
            if (this.send(state, { type: "prepare", routeId, key: `${route.sid}:${route.channel}`, sid: route.sid, channel: route.channel,
              expires, hardBps, quotaSeq: state.lastSeq, webController: route.webController, ...relayCredentials })) {
              grant.until = state.last + relayLeaseMs;
            } else finish(false);
          });
        } finally {
          state.reservations.delete(routeId);
          route.pendingId = null;
        }
        const currentConnection = state.ws === connection && this.available(state, this.clock());
        const saturated = proofs && currentConnection &&
          (!this.acceptsRoute(state, route) || !this.canReserveRoute(state) || !this.admission(state, route.channel, grant.bps, grant));
        if (!proofs || saturated || !currentConnection || this.routes.get(route.id) !== route) {
          this.accountLimits.retire(grant);
          if (state.ws === connection) this.send(state, { type: "revoke", routeId });
          if (!proofs && currentConnection && this.routes.get(route.id) === route) this.recordAttemptFailure(state, route, "prepare");
          if (saturated) {
            route.tried.delete(state.node.id);
            saturatedConnections.add(connection);
          }
          continue;
        }
        const path = `wss://${state.node.hostname ?? state.node.ip}:${state.node.user_port}/${route.channel === "audio" ? "relay-audio" : "relay"}`;
        const health = this.routeHealth(state, route);
        Object.assign(route, { routeId, path, expires, tokens, proofs, node: state, grant,
          probeHealth: health, probeIncident: health.probeSlots && route.channel === "video" ? health.incident : null,
          lossSamples: null, highLossSince: null, activeAt: null, queueDeadline: null,
          authorized: new Set(), authReplies: new Map(), preparedPeers: new Set(), committed: false,
          ready: new Set(), status: "offered" });
        state.sessions.add(route.id);
        if (regional) console.info("[community-relay] Regional selection", JSON.stringify(regional));
        route.deliver(route);
        return;
      }
    } catch {
      console.error("[community-relay] Route allocation failed");
      if (this.routes.get(route.id) === route) this.finishUnavailable(route);
      return;
    }
    if (this.routes.get(route.id) !== route) return;
    if (route.notifyQueue && this.canWait(route)) {
      this.enqueue(route);
    } else {
      this.finishUnavailable(route);
    }
  }

  drop(route) {
    if (!route.node) return;
    for (const respond of route.authReplies.values()) respond(false);
    route.authReplies.clear();
    route.node.sessions.delete(route.id);
    this.accountLimits.retire(route.grant);
    this.send(route.node, { type: "revoke", routeId: route.routeId });
    route.node = null;
    route.tokens = null;
    route.proofs = null;
    route.grant = null;
  }

  fail(route, countFailure = true, retry = false) {
    if (!["offered", "active"].includes(route.status)) return;
    if (countFailure) this.recordAttemptFailure(route.node, route, route.status === "active" ? "interrupted" : "connect");
    if (route.parent) {
      this.cancelStaged(route);
      return;
    }
    const staged = this.routes.get(`${route.id}:standby`);
    if (staged) this.cancelStaged(staged);
    if (retry) {
      route.preferredNode = route.node.node.id;
      route.tried.delete(route.preferredNode);
    } else {
      route.preferredNode = null;
      route.tried.set(route.node.node.id, route.grant.ws);
    }
    const grant = route.grant;
    const timeToRelease = Math.max(0, Math.min(900, grant.until - this.clock()));
    this.drop(route);
    route.status = "assigning";
    let timer;
    const assign = () => {
      clearTimeout(timer);
      grant.onReleased = null;
      if (this.routes.get(route.id) === route) this.assign(route);
    };
    if (timeToRelease > 0) {
      timer = setTimeout(assign, timeToRelease).unref();
      grant.onReleased = assign;
    } else {
      this.assign(route);
    }
  }

  close(sid) {
    for (const channel of ["video", "audio"]) {
      const id = `${sid}:${channel}`, route = this.routes.get(id);
      const staged = this.routes.get(`${id}:standby`);
      if (staged) this.cancelStaged(staged);
      if (!route) continue;
      this.releaseRoute(route);
      this.waiting.delete(id);
      this.inFlight.get(route.pendingId)?.finish(false);
      this.drop(route);
    }
    this.drainQueue();
  }

  rejectPending() {
    for (const route of this.routes.values()) {
      if (route.status === "active") continue;
      this.inFlight.get(route.pendingId)?.finish(false);
      this.finishUnavailable(route);
    }
  }

  snapshot(owner) {
    const now = this.clock(), day = chinaDate(now);
    this.pruneUnconnectedNodes(now);
    const summarize = (row, state) => {
      const { dailyUsers = 0, monthlyUsers = 0, relayRevision = null } = state?.metrics ?? {};
      const rates = state?.speed?.map(result => result.mbps).sort((a, b) => a - b) ?? [];
      const typicalMbps = rates[Math.floor((rates.length - 1) / 2)] ?? 0;
      const tier = !typicalMbps ? null : typicalMbps >= 200 ? "high" : typicalMbps >= 50 ? "standard" : "entry";
      return { ...observeRelayNode(this, row, state, now), dailyUsers, monthlyUsers, relayRevision, tier };
    };
    const rows = this.db.prepare(`SELECT id,owner,name,ip,hostname,ddns,paused,management_port,user_port,
      upload_limit_mbps,download_limit_mbps,created_at,first_online_at FROM community_nodes`).all();
    const data = rows.map(row => {
      const state = this.nodes.get(row.id);
      return { row, state, geo: state?.geo ?? this.geo(row.ip), ...summarize(row, state) };
    });
    const totals = data.reduce((acc, node) => {
      acc[node.available ? "available" : "unavailable"]++;
      if (node.connection === "online") acc.online++;
      acc.inBps += node.inBps;
      acc.outBps += node.outBps;
      return acc;
    }, { available: 0, unavailable: 0, online: 0, inBps: 0, outBps: 0 });
    totals.activeUsers = new Set([...this.routes.values()].filter(route => route.status === "active").map(route => route.user)).size;
    const channelTotals = `COALESCE(sum(succeeded) FILTER (WHERE node<>''),0) AS succeeded,
      COALESCE(sum(failed) FILTER (WHERE node<>''),0) AS failed,
      COALESCE(sum(failed) FILTER (WHERE node=''),0) AS unassigned`;
    const dayTotals = this.db.prepare(`SELECT COALESCE(sum(upstream),0) AS ingress,
      COALESCE(sum(downstream),0) AS egress, ${channelTotals} FROM community_daily WHERE day=?`).get(day);
    const by = field => this.db.prepare(`SELECT ${field} AS name, ${channelTotals}
      FROM community_daily WHERE day=? AND ${field}<>'' GROUP BY ${field} ORDER BY name`).all(day);
    const publicNodes = data.map(({ row, geo, available, health, connection, forwarding, relayRevision, tier, activeUsers, inBps, outBps }) =>
      ({ name: row.name, label: row.name, region: geo.region || "未知",
        isp: geo.isp || "未知", available, health, connection, forwarding, relayRevision, tier, activeUsers, inBps, outBps }));
    let nodes, mapGroups;
    if (owner) {
      const daily = new Map(this.db.prepare(`SELECT d.node, sum(d.succeeded) AS succeeded, sum(d.failed) AS failed,
        sum(d.upstream) AS ingress, sum(d.downstream) AS egress FROM community_daily d
        INNER JOIN community_nodes n ON n.id=d.node WHERE d.day=? AND n.owner=? GROUP BY d.node`)
        .all(day, owner).map(row => [row.node, row]));
      nodes = data.filter(entry => entry.row.owner === owner).map(({ row, state, geo, ...metrics }) => ({
        id: row.id, name: row.name, ip: row.ip, managementPort: row.management_port, userPort: row.user_port,
        hostname: row.hostname, ddns: Boolean(row.ddns), paused: Boolean(row.paused),
        uploadLimitMbps: row.upload_limit_mbps, downloadLimitMbps: row.download_limit_mbps,
        cpuPercent: metrics.connection === "online" ? state.metrics.cpuPercent ?? null : null,
        memoryPercent: metrics.connection === "online" ? state.metrics.memoryPercent ?? null : null,
        heartbeatAt: state?.observation.heartbeatAt ?? null,
        onlineSince: metrics.connection === "online" ? state.observation.onlineSince : null,
        createdAt: row.created_at || 0,
        firstOnlineAt: row.first_online_at || null,
        unconnectedExpiresAt: row.created_at > 0 && !row.first_online_at ? row.created_at + UNCONNECTED_NODE_TTL : null,
        location: this.nodeLocation(geo),
        speed: state?.speed ?? [], ...metrics, today: daily.get(row.id) ?? { succeeded: 0, failed: 0, ingress: 0, egress: 0 }
      }));
      mapGroups = networkMapGroups(data, owner);
    }
    const geoAttribution = [this.city, this.asn].some(db => /^db-?ip\b/i.test(db?.metadata?.databaseType ?? "")) ? "db-ip" : null;
    return { at: now, totals: { ...totals, ...dayTotals, attemptFailures: this.attemptFeedback.totals(day) }, regions: by("region"), networks: by("isp"), publicNodes, nodes, mapGroups, geoAttribution };
  }

  nodeLocation(geo) {
    return { country: geo.country || "", region: geo.region || "", city: geo.city || "",
      latitude: Number.isFinite(geo.lat) ? geo.lat : null, longitude: Number.isFinite(geo.lon) ? geo.lon : null,
      accuracyKm: Number.isFinite(geo.accuracyKm) ? geo.accuracyKm : null };
  }

  clientNodeInfo(state) {
    const { country, isp } = state.geo;
    let { region, city } = state.geo;
    const samePlace = region && city && region.toLowerCase() === city.toLowerCase();
    const base = samePlace ? region : [region, city].filter(Boolean).join(" · ");
    const ordinal = this.lifecycle.regionNumber(state.node.id, base || country || "未知");
    if (ordinal > 1) {
      if (city && !samePlace) city = `${city} ${ordinal}`;
      else {
        region = `${region || country || "未知"} ${ordinal}`;
        if (samePlace) city = region;
      }
    }
    return { label: this.displayNodeId(state.node.id), address: state.node.ip, country, region, city, isp, ordinal };
  }

  shutdown() {
    this.stopping = true;
    clearInterval(this.timer);
    for (const state of this.nodes.values()) {
      if (state.online) this.lifecycle.checkpoint(state, state.last);
    }
    for (const ws of this.wss.clients) ws.terminate();
    this.wss.close();
  }
}

const { helpers, methods } = createRelaySecurity({
  WebSocket,
  chinaDate,
  createHash,
  createHmac,
  createPublicKey,
  https,
  ipv4,
  isIP,
  randomBytes,
  randomUUID,
  relayHostname,
  roles,
  validBandwidth,
  timingSafeEqual
});
const {
  UNCONNECTED_NODE_TTL,
  checkReachability,
  digest,
  isPublicIPv4,
  secret,
  validRelayPublicKey
} = helpers;
Object.defineProperties(CommunityRelay.prototype, Object.fromEntries(
  Object.entries(methods).map(([name, value]) => [name, { value, configurable: true, writable: true }])
));
export { UNCONNECTED_NODE_TTL, secret, digest, validRelayPublicKey, isPublicIPv4 };
