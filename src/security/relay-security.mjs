import { sampleRelayNodes } from "../relay-observation.mjs";
import { createCipheriv, createDecipheriv } from "node:crypto";
import { readFileSync } from "node:fs";
import { relayNetwork } from "../relay-routing-health.mjs";

export function createRelaySecurity(dependencies) {
  const {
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
    timingSafeEqual,
    validBandwidth
  } = dependencies;

  const HEARTBEAT_TIMEOUT = 10_000;

  const ROTATION_INTERVAL = 30 * 86_400_000;

  const ROUTE_TIMEOUT = 22_000;

  const UNCONNECTED_NODE_TTL = 24 * 3_600_000;

  const secret = () => randomBytes(32).toString("hex");

  const digest = value => createHash("sha256").update(value).digest("hex");

  const relaySocketPath = "/internal/community-relay";
  const railwayRelay = process.env.OSMIUM_RAILWAY_RELAY === "1";

  function validRelayPublicKey(value) {
    if (typeof value !== "string" || value.length > 128 || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return false;
    try {
      const key = createPublicKey({ key: Buffer.from(value, "base64"), format: "der", type: "spki" });
      return key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails.namedCurve === "prime256v1" &&
        key.export({ format: "der", type: "spki" }).toString("base64") === value;
    } catch { return false; }
  }

  function isPublicIPv4(ip) {
    if (isIP(ip) !== 4) return false;
    const [a, b, c] = ip.split(".").map(Number);
    return a > 0 && a < 224 && a !== 10 && a !== 127 &&
      !(a === 100 && b >= 64 && b <= 127) && !(a === 169 && b === 254) &&
      !(a === 172 && b >= 16 && b <= 31) && !(a === 192 && (b === 168 || b === 0 && [0, 2].includes(c))) &&
      !(a === 192 && b === 88 && c === 99) && !(a === 198 && [18, 19].includes(b)) &&
      !(a === 198 && b === 51 && c === 100) && !(a === 203 && b === 0 && c === 113);
  }

  function equals(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    if (!/^[a-f0-9]{64}$/i.test(a) || !/^[a-f0-9]{64}$/i.test(b)) return false;
    const bufA = Buffer.from(a, "hex");
    const bufB = Buffer.from(b, "hex");
    return bufA.byteLength === 32 && bufB.byteLength === 32 && timingSafeEqual(bufA, bufB);
  }

  function nodeSettings({ name, ip, ddns = false, managementPort, userPort, uploadLimitMbps, downloadLimitMbps }) {
    name = typeof name === "string" ? name.normalize("NFC").trim() : "";
    ip = typeof ip === "string" ? ip.trim() : "";
    const hostname = isPublicIPv4(ip) ? null : relayHostname(ip);
    if (!name || [...name].length > 48 || /[\p{Cc}\p{Bidi_Control}]/u.test(name) ||
        (!hostname && !isPublicIPv4(ip)) || typeof ddns !== "boolean" || (ddns && !hostname) ||
        !validBandwidth(uploadLimitMbps) || !validBandwidth(downloadLimitMbps) ||
        ![managementPort, userPort].every(port => Number.isInteger(port) && port > 0 && port <= 65535) ||
        managementPort === userPort) return null;
    return { name, name_key: name.normalize("NFKC").toLowerCase(), ip, hostname, ddns: Number(ddns),
      management_port: managementPort, user_port: userPort,
      upload_limit_mbps: uploadLimitMbps, download_limit_mbps: downloadLimitMbps };
  }

  function sameEndpoint(before, after) {
    return before.hostname === after.hostname && before.ddns === after.ddns &&
      before.management_port === after.management_port && before.user_port === after.user_port &&
      (before.ddns || before.ip === after.ip);
  }

  function originWrappingKey(maskKey, id, credential) {
    return createHmac("sha256", maskKey).update(JSON.stringify(["osmium-relay-wrap-v2", id, credential])).digest();
  }

  function sealOriginKey(maskKey, id, password) {
    const secret = createHmac("sha256", Buffer.from(password, "hex")).update("osmium-relay-origin-key-v2").digest();
    try {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", originWrappingKey(maskKey, id, digest(password)), iv);
      const encrypted = Buffer.concat([cipher.update(secret), cipher.final()]);
      return Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString("base64");
    } finally {
      secret.fill(0);
    }
  }

  function unsealOriginKey(maskKey, id, credential, encoded) {
    if (!credential || typeof encoded !== "string") return null;
    try {
      const sealed = Buffer.from(encoded, "base64");
      if (sealed.length !== 60) return null;
      const decipher = createDecipheriv("aes-256-gcm", originWrappingKey(maskKey, id, credential), sealed.subarray(0, 12));
      decipher.setAuthTag(sealed.subarray(12, 28));
      return Buffer.concat([decipher.update(sealed.subarray(28)), decipher.final()]);
    } catch {
      return null;
    }
  }

  async function checkReachability(node, nonce, proof) {
    if (!isPublicIPv4(node.ip)) return false;
    return new Promise(resolve => {
      let settled = false;
      const done = value => {
        if (settled) return;
        settled = true;
        resolve(value);
      };
      const req = https.get({
        hostname: node.ip, port: node.user_port, path: `/community-probe/${nonce}`,
        servername: node.hostname ?? undefined, agent: false, minVersion: "TLSv1.2",
        headers: { Connection: "close", ...(node.hostname && { Host: `${node.hostname}:${node.user_port}` }) },
        signal: AbortSignal.timeout(4_000)
      }, res => {
        const actual = res.headers["x-osmium-proof"];
        const ok = res.statusCode === 204 && typeof actual === "string" && /^[a-f0-9]{64}$/.test(actual) && equals(actual, proof);
        res.destroy();
        req.destroy();
        done(ok);
      });
      req.on("error", () => done(false));
    });
  }

  const upgradeRate = new Map();
  function allowUpgradeAttempt(ip, now) {
    const key = ip || "unknown";
    if (upgradeRate.size > 4096 && !upgradeRate.has(key)) {
      for (const [k, w] of upgradeRate) if (w.until <= now) upgradeRate.delete(k);
      if (upgradeRate.size > 4096) {
        const drop = Math.max(1, Math.floor(upgradeRate.size / 4));
        let removed = 0;
        for (const k of upgradeRate.keys()) {
          upgradeRate.delete(k);
          if (++removed >= drop) break;
        }
      }
    }
    let win = upgradeRate.get(key);
    if (!win || win.until <= now) {
      win = { until: now + 60_000, count: 0 };
      upgradeRate.set(key, win);
    }
    return ++win.count <= 20;
  }

  const methods = {
    async controlRoute(id, nonce, now) {
      const direct = this.controlOriginFile ? JSON.parse(readFileSync(this.controlOriginFile, "utf8")) : null;
      if (this.cdnControlOrigin) {
        const records = await this.resolveControlEdges();
        const edges = records.filter(({ address }) => isPublicIPv4(address) && address !== direct?.address);
        if (!edges.length) return null;
        const index = Number.parseInt(digest(id + nonce).slice(0, 8), 16) % edges.length;
        const { address, ttl } = edges[index];
        return { address, port: Number(this.cdnControlOrigin.port || 443), ca: "",
          endpoint: this.cdnControlOrigin.origin, expiresAt: now + Math.max(15, Math.min(300, ttl || 15)) * 1000 };
      }
      const { address, port = 443, ca = "" } = direct ?? {};
      if (!isPublicIPv4(address) || !Number.isInteger(port) || port < 1 || port > 65535 ||
          typeof ca !== "string" || ca.length > 12_000) return null;
      return { address, port, ca, expiresAt: now + 86_400_000 };
    },

    async serveControlOrigin(req, res, sourceIp) {
      const respond = (status, data) => {
        res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "private, no-store" });
        res.end(data === undefined ? undefined : JSON.stringify(data));
      };
      if (req.method !== "POST") return respond(405);
      if (req.headers["transfer-encoding"] ||
          (req.headers["content-length"] && req.headers["content-length"] !== "0")) return respond(400);
      const now = this.clock();
      const ip = ipv4(sourceIp);
      if (!isIP(ip)) return respond(403);
      if (!allowUpgradeAttempt(`origin:${ip}`, now)) return respond(429);
      const id = req.headers["x-osmium-node-id"];
      const stamp = req.headers["x-osmium-origin-time"];
      const nonce = req.headers["x-osmium-origin-nonce"];
      const proof = req.headers["x-osmium-origin-proof"];
      if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) ||
          typeof stamp !== "string" || !/^\d{13}$/.test(stamp) || Math.abs(now - Number(stamp)) > 60_000 ||
          typeof nonce !== "string" || !/^[a-f0-9]{32}$/.test(nonce) || typeof proof !== "string") return respond(403);
      const version = req.headers["x-osmium-origin-version"] ?? "1";
      if (!["1", "2"].includes(version)) return respond(403);
      const node = this.db.prepare("SELECT credential,pending,origin_key,pending_origin_key FROM community_nodes WHERE id=?").get(id);
      if (!node) return respond(403);
      if (version === "1" && node.origin_key) return respond(403);
      const context = JSON.stringify([`osmium-relay-origin-v${version}`, id, stamp, nonce]);
      const keyFor = (key, purpose) => createHmac("sha256", key).update(purpose).update("\0")
        .update(context).digest();
      const keys = version === "2"
        ? [unsealOriginKey(this.maskKey, id, node.credential, node.origin_key),
          unsealOriginKey(this.maskKey, id, node.pending, node.pending_origin_key)]
        : [node.credential, node.pending].filter(Boolean).map(key => Buffer.from(key, "hex"));
      const credential = keys.find(key =>
        key && equals(proof, keyFor(key, "request").toString("hex")));
      try {
        if (!credential) return respond(403);
        const route = await this.controlRoute(id, nonce, now);
        if (!route) return respond(503);
        const iv = randomBytes(12);
        const cipher = createCipheriv("aes-256-gcm", keyFor(credential, "response"), iv);
        const payload = JSON.stringify(route);
        const sealed = Buffer.concat([cipher.update(payload), cipher.final()]);
        return respond(200, { iv: iv.toString("base64"), data: sealed.toString("base64"),
          tag: cipher.getAuthTag().toString("base64") });
      } catch {
        return respond(503);
      } finally {
        for (const key of keys) key?.fill(0);
      }
    },

    canReserveRoute(state) {
      return this.available(state, this.clock()) && state.sessions.size + state.reservations.size < 500;
    },

    reserveCredentials(state, route) {
      const now = this.clock();
      const routeId = randomUUID();
      const tokens = Object.fromEntries(roles.map(role => [role, secret()]));
      const period = chinaDate(now);
      const pseudonym = window => createHmac("sha256", this.maskKey)
        .update(JSON.stringify([state.node.id, window, route.user])).digest("hex");
      return {
        routeId, tokens, expires: now + ROUTE_TIMEOUT,
        relayCredentials: {
          tokens: Object.fromEntries(roles.map(role => [role, digest(tokens[role])])),
          dayUser: pseudonym(period), monthUser: pseudonym(period.slice(0, 7)), activeUser: pseudonym("active")
        }
      };
    },

    displayNodeId(id) {
      return createHmac("sha256", this.maskKey).update(id).digest("hex").slice(0, 10);
    },

    pruneUnconnectedNodes(now = this.clock()) {
      const cutoff = now - UNCONNECTED_NODE_TTL;
      const expired = this.db.prepare(
        "SELECT id, owner FROM community_nodes WHERE created_at > 0 AND first_online_at IS NULL AND created_at <= ?"
      ).all(cutoff);
      let removed = 0;
      for (const row of expired) {
        const state = this.nodes.get(row.id);
        if (state && (state.online || state.verified)) {
          state.node.first_online_at = now;
          this.db.prepare("UPDATE community_nodes SET first_online_at=? WHERE id=? AND first_online_at IS NULL").run(now, row.id);
          continue;
        }
        const del = this.db.prepare("DELETE FROM community_nodes WHERE id=? AND first_online_at IS NULL").run(row.id);
        if (!del.changes) continue;
        this.routingHealth.delete(row.id);
        if (state) {
          this.offline(state);
          state.ws.terminate();
          this.nodes.delete(row.id);
        }
        this.audit(row.owner, "node_expired", row.id);
        removed++;
      }
      return removed;
    },

    async create(owner, input) {
      const now = this.clock();
      this.pruneUnconnectedNodes(now);
      const settings = nodeSettings(input);
      if (!settings) return null;
      const { name, name_key, hostname, ddns, management_port: managementPort, user_port: userPort,
        upload_limit_mbps: uploadLimitMbps, download_limit_mbps: downloadLimitMbps } = settings;
      let { ip } = settings;
      if (hostname) {
        const record = await this.resolveHostname(hostname);
        if (!isPublicIPv4(record?.ip)) return null;
        ip = record.ip;
      }
      if (this.db.prepare("SELECT count(*) AS total FROM community_nodes WHERE owner=?").get(owner).total >= 20) return null;
      const id = randomUUID(), password = secret();
      const inserted = this.db.prepare(`INSERT INTO community_nodes
        (id, owner, name, name_key, ip, management_port, user_port, credential, rotated, created_at,
          hostname, ddns, bandwidth_limit_mbps, upload_limit_mbps, download_limit_mbps, origin_key)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT DO NOTHING`).run(id, owner, name, name_key, ip,
          managementPort, userPort, digest(password), now, now, hostname, ddns,
          Math.min(uploadLimitMbps, downloadLimitMbps), uploadLimitMbps, downloadLimitMbps,
          sealOriginKey(this.maskKey, id, password));
      if (!inserted.changes) return null;
      this.audit(owner, "node_created", id);
      return { id, name, ...(hostname ? { hostname, ddns: Boolean(ddns) } : { ip }), managementPort, userPort,
        password, ...(this.cdnControlOrigin && { controlEndpoint: this.cdnControlOrigin.origin }) };
    },

    async edit(owner, input) {
      const id = input.id;
      const settings = nodeSettings(input);
      if (typeof id !== "string" || !/^[a-f0-9-]{36}$/.test(id) || !settings) return { status: 400 };
      const read = this.db.prepare("SELECT * FROM community_nodes WHERE id=? AND owner=?");
      let current = read.get(id, owner);
      if (!current) return { status: 404 };
      if (settings.hostname && (settings.hostname !== current.hostname || settings.ddns !== current.ddns)) {
        const record = await this.resolveHostname(settings.hostname);
        if (!isPublicIPv4(record?.ip)) return { status: 400 };
        const latest = read.get(id, owner);
        if (!latest) return { status: 404 };
        if (!sameEndpoint(current, latest)) return { status: 409 };
        settings.ip = record.ip;
        current = latest;
      } else if (settings.hostname) {
        settings.ip = current.ip;
      }
      const endpointChanged = !sameEndpoint(current, settings);
      const { name, name_key, ip, hostname, ddns, management_port, user_port,
        upload_limit_mbps, download_limit_mbps } = settings;
      const bandwidthChanged = upload_limit_mbps !== current.upload_limit_mbps || download_limit_mbps !== current.download_limit_mbps;
      if (!endpointChanged && !bandwidthChanged && name === current.name) return { status: 200, endpointChanged };
      if (endpointChanged && this.db.prepare(`SELECT 1 FROM community_nodes WHERE id<>? AND endpoint_verified=1
        AND user_port=? AND (ip=? OR hostname=?)`).get(id, user_port, ip, hostname)) return { status: 409 };
      const result = this.db.prepare(`UPDATE OR IGNORE community_nodes SET name=?, name_key=?, ip=?, hostname=?, ddns=?,
        management_port=?, user_port=?, upload_limit_mbps=?, download_limit_mbps=?, bandwidth_limit_mbps=?,
        endpoint_verified=? WHERE id=? AND owner=?`).run(name, name_key, ip, hostname, ddns, management_port, user_port,
        upload_limit_mbps, download_limit_mbps, Math.min(upload_limit_mbps, download_limit_mbps),
        endpointChanged ? 0 : current.endpoint_verified, id, owner);
      if (!result.changes) return { status: 409 };
      this.audit(owner, "node_settings_changed", id);
      const state = this.nodes.get(id);
      if (endpointChanged) {
        this.pendingNodes.get(id)?.terminate();
        this.pendingNodes.delete(id);
        if (state) {
          this.offline(state, false, false);
          for (const pending of this.inFlight.values()) if (pending.ws === state.ws) pending.finish(false);
          state.ws.terminate();
          this.nodes.delete(id);
        }
        this.routingHealth.delete(id);
        this.lifecycle.regionNumbers.delete(id);
        this.drainQueue();
      } else {
        if (state) Object.assign(state.node, { name, name_key });
        if (bandwidthChanged) this.applyBandwidthLimit(id, upload_limit_mbps, download_limit_mbps);
      }
      return { status: 200, endpointChanged,
        configuration: endpointChanged ? { name, ip: hostname ? null : ip, hostname, ddns: Boolean(ddns),
          managementPort: management_port, userPort: user_port } : undefined };
    },

    async handleUpgrade(req, socket, head, sourceIp, viaCdn = false) {
      if (req.url !== relaySocketPath) return false;
      socket.on("error", () => {});
      const reject = (status = "403 Forbidden") => socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
      if (this.cdnControlOrigin && !viaCdn) {
        reject();
        return true;
      }
      const now = this.clock();
      if (!allowUpgradeAttempt(ipv4(sourceIp), now)) {
        reject("429 Too Many Requests");
        return true;
      }
      this.pruneUnconnectedNodes(now);
      const id = req.headers["x-osmium-node-id"];
      const password = req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/)?.[1];
      const bandwidthVersion = req.headers["x-osmium-bandwidth-limit"];
      const quotaSupported = req.headers["x-osmium-account-quota"] === "1";
      const browserRelay = req.headers["x-osmium-browser-relay"] === "1";
      const browserProof = req.headers["x-osmium-browser-proof"] === "1";
      const browserProbe = req.headers["x-osmium-browser-probe"] === "1";
      const readNode = this.db.prepare("SELECT * FROM community_nodes WHERE id=?");
      let node = typeof id === "string" && id.length === 36 && password && readNode.get(id);
      const ip = ipv4(sourceIp);
      if ((!railwayRelay && !this.probes.length) || !quotaSupported || !node || !["1", "2"].includes(bandwidthVersion) || !isPublicIPv4(ip) ||
          (node.hostname
            ? bandwidthVersion !== "2" || req.headers["x-osmium-node-host"] !== node.hostname || (!node.ddns && ip !== node.ip)
            : ip !== node.ip || req.headers["x-osmium-node-ip"] !== node.ip) ||
          req.headers["x-osmium-management-port"] !== String(node.management_port) ||
          req.headers["x-osmium-user-port"] !== String(node.user_port)) {
        reject();
        return true;
      }
      const presented = digest(password);
      const authentic = row => row && (equals(presented, row.credential) || equals(presented, row.pending));
      if (!authentic(node)) {
        reject();
        return true;
      }
      let dnsRecord;
      if (node.hostname) {
        dnsRecord = await this.resolveHostname(node.hostname);
        const latest = readNode.get(id);
        if (socket.destroyed) return true;
        if ((!railwayRelay && dnsRecord?.ip !== ip) || !dnsRecord || !authentic(latest) || !sameEndpoint(node, latest) || this.stopping) {
          reject();
          return true;
        }
        node = latest;
      }
      const previous = this.nodes.get(id);
      if (this.pendingNodes.has(id) ||
          previous?.ws.readyState === WebSocket.OPEN && (!node.ddns || previous.node.ip === ip)) {
        reject();
        return true;
      }
      const originKey = req.headers["x-osmium-origin-version"] === "2" ? sealOriginKey(this.maskKey, id, password) : null;
      node.ip = railwayRelay && dnsRecord ? dnsRecord.ip : ip;
      this.wss.handleUpgrade(req, socket, head,
        ws => this.register(node, ws, previous, bandwidthVersion, browserRelay, presented, dnsRecord, originKey, browserProof, browserProbe));
      return true;
    },

    bandwidthLimits(node) {
      return { limitMbps: node.bandwidth_limit_mbps,
        uploadLimitMbps: node.upload_limit_mbps, downloadLimitMbps: node.download_limit_mbps };
    },

    acknowledgeBandwidth(state, msg) {
      const node = state.node;
      const applied = state.bandwidthVersion === "2"
        ? msg.uploadLimitMbps === node.upload_limit_mbps && msg.downloadLimitMbps === node.download_limit_mbps
        : msg.limitMbps === node.bandwidth_limit_mbps;
      if (applied) {
        state.bandwidthApplied = true;
        state.bandwidthSentAt = null;
      }
      return applied;
    },

    scheduleDnsCheck(state, record) {
      const ceiling = state.node.ddns ? 60 : 300;
      const seconds = record ? Math.max(1, Math.min(ceiling, record.ttl || 1)) : 5 + Math.random() * 5;
      const now = this.clock();
      state.dnsValidUntil = now + seconds * 1000;
      state.dnsCheckAt = now + seconds * (record ? 800 : 1000);
    },

    refreshDns(state) {
      const { ws, node } = state;
      state.dnsCheckAt = Infinity;
      void this.resolveHostname(node.hostname).then(record => {
        if (state.ws !== ws || ws.readyState !== WebSocket.OPEN) return;
        state.dnsMatches = record?.ip === node.ip;
        this.scheduleDnsCheck(state, record);
        this.drainQueue();
      }).catch(() => {
        if (state.ws !== ws) return;
        state.dnsMatches = false;
        this.scheduleDnsCheck(state, null);
      });
    },

    register(node, ws, previous, bandwidthVersion, browserRelay, presented, dnsRecord, originKey, browserProof, browserProbe) {
      const now = this.clock();
      const state = {
        node, ws, last: now, verified: false, speedReady: false, speed: [], online: false,
        sessions: new Set(), reservations: new Set(),
        quotaGrants: new Set(), metrics: {},
        geo: this.geo(node.ip), lastTraffic: previous?.lastTraffic,
        observation: { samples: previous?.observation.samples ?? [],
          heartbeatAt: previous?.observation.heartbeatAt ?? null, onlineSince: null },
        rotation: node.pending ? previous?.rotation : null, lastSeq: -1,
        browserRelay, browserProof, browserProbe, bandwidthVersion, bandwidthApplied: false, bandwidthSentAt: null, dnsMatches: true
      };
      if (node.hostname) this.scheduleDnsCheck(state, dnsRecord);
      this.pendingNodes.set(node.id, ws);
      const nonce = secret(), proof = secret();
      const deadline = setTimeout(() => { if (!state.verified && state.ws === ws) ws.terminate(); }, 15_000).unref();
      ws.on("error", () => {});
      ws.on("close", () => {
        clearTimeout(deadline);
        if (this.pendingNodes.get(node.id) === ws) this.pendingNodes.delete(node.id);
        for (const pending of this.inFlight.values()) if (pending.ws === ws) pending.finish(false);
        if (!this.stopping && this.nodes.get(node.id) === state && state.online) {
          try { this.offline(state); } catch { console.error("[community-relay] Node disconnect handling failed"); }
        }
      });
      let verifying = false;
      let msgWindowUntil = 0;
      let msgWindowCount = 0;
      ws.on("message", (data, binary) => {
        if (binary || state.ws !== ws) return;
        const msgNow = this.clock();
        if (msgNow >= msgWindowUntil) {
          msgWindowUntil = msgNow + 10_000;
          msgWindowCount = 0;
        }
        if (++msgWindowCount > 240) {
          ws.close(1008, "Control rate exceeded");
          return;
        }
        let msg;
        try { msg = JSON.parse(data.toString()); } catch { return; }
        if (!msg || typeof msg !== "object") return;
        if (msg.type === "listening" && !verifying) {
          verifying = true;
          void this.probe(node, nonce, proof).then(async ok => {
            if (ok && node.hostname && this.clock() >= state.dnsValidUntil) {
              const latest = await this.resolveHostname(node.hostname);
              ok = latest?.ip === node.ip;
              if (ok) this.scheduleDnsCheck(state, latest);
            }
            if (state.ws !== ws || ws.readyState !== WebSocket.OPEN) return;
            if (!ok || this.stopping || this.pendingNodes.get(node.id) !== ws) return ws.close(1008, "Endpoint verification failed");
            const current = this.db.prepare("SELECT * FROM community_nodes WHERE id=?").get(node.id);
            const rotating = current && equals(presented, current.pending);
            if (!current || !sameEndpoint(node, current) ||
                !rotating && !equals(presented, current.credential)) return ws.close(1008, "Endpoint verification failed");
            const verifiedAt = this.clock();
            const confirmed = this.db.prepare(`UPDATE OR IGNORE community_nodes SET ip=?, endpoint_verified=1, first_online_at=COALESCE(first_online_at,?),
              last_seen_at=COALESCE(last_seen_at,?) WHERE id=? RETURNING *`).get(node.ip, verifiedAt, verifiedAt, node.id);
            if (!confirmed) return ws.close(1008, "Endpoint verification failed");
            if (rotating) {
              confirmed.credential = presented;
              confirmed.rotated = this.clock();
              confirmed.pending = null;
              confirmed.origin_key = originKey || confirmed.pending_origin_key;
              confirmed.pending_origin_key = null;
              this.db.prepare(`UPDATE community_nodes SET credential=?,pending=NULL,rotated=?,origin_key=?,pending_origin_key=NULL WHERE id=?`)
                .run(presented, confirmed.rotated, confirmed.origin_key, node.id);
              this.audit(confirmed.owner, "credential_rotated", node.id);
              state.rotation = null;
            } else if (originKey && !confirmed.origin_key) {
              this.db.prepare("UPDATE community_nodes SET origin_key=? WHERE id=?").run(originKey, node.id);
              confirmed.origin_key = originKey;
              if (state.rotation?.password && confirmed.pending && !confirmed.pending_origin_key) {
                const pendingKey = sealOriginKey(this.maskKey, node.id, state.rotation.password);
                this.db.prepare("UPDATE community_nodes SET pending_origin_key=? WHERE id=?").run(pendingKey, node.id);
                confirmed.pending_origin_key = pendingKey;
              }
            }
            const old = this.nodes.get(node.id);
            if (old) {
              this.offline(old, false);
              old.ws.terminate();
            }
            this.pendingNodes.delete(node.id);
            this.nodes.set(node.id, state);
            state.node = confirmed;
            clearTimeout(deadline);
            state.verified = true;
            state.bandwidthSentAt ??= this.clock();
            if (node.upload_limit_mbps !== confirmed.upload_limit_mbps || node.download_limit_mbps !== confirmed.download_limit_mbps) {
              this.send(state, { type: "bandwidth_limit", ...this.bandwidthLimits(confirmed) });
            }
            this.send(state, { type: "verified" });
            this.send(state, { type: "sync_routes", routes: [...state.sessions].map(id => this.routes.get(id)?.routeId).filter(Boolean) });
          }).catch(() => ws.terminate());
          return;
        }
        if (!state.verified) return;
        try { this.message(state, msg); } catch { console.error("[community-relay] Node update failed"); }
      });
      this.send(state, { type: "registered", nonce, proof, probes: this.probes,
        managementPort: node.management_port, userPort: node.user_port, publicIp: node.ip, ...this.bandwidthLimits(node) });
    },

    message(state, msg) {
      const now = this.clock();
      if (msg.type === "heartbeat" && Number.isSafeInteger(msg.seq) && msg.seq > state.lastSeq &&
          (now - state.last >= 400 || state.lastSeq < 0)) {
        if (state.online && now - state.last >= HEARTBEAT_TIMEOUT) this.offline(state);
        this.lifecycle.heartbeat(state, now);
        state.last = now;
        state.lastSeq = msg.seq;
        state.observation.heartbeatAt = now;
        if (!state.online) {
          state.observation.onlineSince = now;
          state.online = true;
          if (!state.node.first_online_at) {
            state.node.first_online_at = now;
            this.db.prepare("UPDATE community_nodes SET first_online_at=? WHERE id=? AND first_online_at IS NULL").run(now, state.node.id);
          }
          this.audit(state.node.owner, "online", state.node.id);
        }
        const metrics = {};
        for (const key of ["pingMs", "inBps", "outBps", "activeUsers", "dailyUsers", "monthlyUsers", "inBytes", "outBytes"]) {
          metrics[key] = Number.isSafeInteger(msg[key]) && msg[key] >= 0 ? msg[key] : 0;
        }
        for (const key of ["cpuPercent", "memoryPercent"]) {
          if (Number.isFinite(msg[key]) && msg[key] >= 0 && msg[key] <= 100) metrics[key] = msg[key];
        }
        const bootId = typeof msg.bootId === "string" && /^[a-f0-9-]{36}$/.test(msg.bootId) ? msg.bootId : "";
        if (state.lastTraffic?.bootId === bootId) {
          this.record(state.node.id, { region: "", isp: "", traffic: true }, 0, 0,
            Math.min(25_000_000_000, Math.max(0, metrics.inBytes - state.lastTraffic.inBytes)),
            Math.min(25_000_000_000, Math.max(0, metrics.outBytes - state.lastTraffic.outBytes)));
        }
        if (Number.isSafeInteger(msg.relayRevision) && msg.relayRevision > 0) metrics.relayRevision = msg.relayRevision;
        state.lastTraffic = { ...metrics, bootId };
        state.metrics = metrics;
        if (!this.acknowledgeBandwidth(state, msg)) {
          state.bandwidthApplied = false;
          state.bandwidthSentAt ??= now;
        }
        this.quotaHeartbeat(state, msg.seq);
        this.offerUpdate(state, msg.updateFloor, now);
      } else if (msg.type === "quota_revoked") {
        const grant = this.accountLimits.grants.get(msg.routeId);
        if (grant?.retired && grant.ws === state.ws) {
          this.accountLimits.release(grant);
          this.drainQueue();
        }
      } else if (msg.type === "bandwidth_applied" && this.acknowledgeBandwidth(state, msg)) {
        this.drainQueue();
      } else if (msg.type === "speed" && !state.speedReady && Array.isArray(msg.results)) {
        state.speed = msg.results.slice(0, 16).filter(result => result &&
          this.probes.some(probe => probe.region === result.region && probe.isp === result.isp) &&
          Number.isFinite(result.latencyMs) && result.latencyMs > 0 &&
          result.latencyMs <= 15_000 && Number.isFinite(result.mbps) && result.mbps > 0 && result.mbps <= 100_000)
          .map(({ region, isp, latencyMs, mbps }) => ({ region: region.slice(0, 60), isp: isp.slice(0, 100), latencyMs, mbps }));
        state.speedReady = state.speed.length > 0;
      } else if (msg.type === "prepared") {
        const pending = this.inFlight.get(msg.routeId);
        if (pending?.ws === state.ws) {
          const valid = msg.ok === true && roles.every(role =>
            typeof msg.proofs?.[role] === "string" && /^[a-f0-9]{64}$/.test(msg.proofs[role])) &&
            msg.proofs.client !== msg.proofs.host;
          pending.finish(valid ? msg.proofs : null);
        }
      } else if (msg.type === "routes_present" && Array.isArray(msg.routes)) {
        const present = new Set(msg.routes.slice(0, 5000));
        for (const id of state.sessions) {
          const route = this.routes.get(id);
          if (route && !present.has(route.routeId)) this.fail(route);
        }
      } else if (msg.type === "rotated" && state.rotation &&
          msg.rotationId === state.rotation.id && msg.ok === true) {
        const credential = state.rotation.hash;
        this.db.prepare(`UPDATE community_nodes SET credential=?,pending=NULL,rotated=?,
          origin_key=pending_origin_key,pending_origin_key=NULL WHERE id=? AND pending=?`)
          .run(credential, now, state.node.id, credential);
        Object.assign(state.node, { credential, pending: null, rotated: now,
          origin_key: state.node.pending_origin_key, pending_origin_key: null });
        state.rotation = null;
        this.audit(state.node.owner, "credential_rotated", state.node.id);
      }
    },

    offline(state, notify = true, countFailure = true) {
      if (state.online) {
        this.lifecycle.disconnected(state, this.clock(), notify);
        this.audit(state.node.owner, "offline", state.node.id);
      }
      state.online = false;
      for (const id of state.sessions) {
        const route = this.routes.get(id);
        if (route) this.fail(route, countFailure);
      }
    },

    connected(state, now) {
      return state.online && state.verified &&
        now - state.last < HEARTBEAT_TIMEOUT && state.ws.readyState === WebSocket.OPEN;
    },

    available(state, now) {
      return !state.node.paused && state.dnsMatches &&
        (!state.node.hostname || now < state.dnsValidUntil) && this.connected(state, now);
    },

    tick() {
      const now = this.clock();
      this.accountLimits.collect(now);
      if (this.lastUnconnectedPrune === undefined || Math.abs(now - this.lastUnconnectedPrune) >= 10_000) {
        this.lastUnconnectedPrune = now;
        this.pruneUnconnectedNodes(now);
      }
      for (const state of this.nodes.values()) {
        if (state.node.hostname && this.connected(state, now) && now >= state.dnsCheckAt) this.refreshDns(state);
        if (state.bandwidthSentAt !== null && now - state.bandwidthSentAt >= 4000 &&
            state.ws.readyState === WebSocket.OPEN) {
          this.offline(state);
          state.ws.terminate();
        }
        if (state.online && now - state.last >= HEARTBEAT_TIMEOUT) {
          this.offline(state);
          state.ws.terminate();
        }
        this.inspectRoutingHealth(state, now);
        if (this.connected(state, now) && now - state.node.rotated >= ROTATION_INTERVAL &&
            (!state.rotation || now - state.rotation.at > 60_000)) {
          if (!state.rotation) {
            const password = secret(), hash = digest(password);
            const pendingOriginKey = state.node.origin_key ? sealOriginKey(this.maskKey, state.node.id, password) : null;
            this.db.prepare("UPDATE community_nodes SET pending=?,pending_origin_key=? WHERE id=?")
              .run(hash, pendingOriginKey, state.node.id);
            state.node.pending = hash;
            state.node.pending_origin_key = pendingOriginKey;
            state.rotation = { id: randomUUID(), at: now, hash, password };
          }
          state.rotation.at = now;
          this.send(state, { type: "rotate", rotationId: state.rotation.id, password: state.rotation.password, id: state.node.id,
            ip: state.node.ip, managementPort: state.node.management_port });
        }
      }
      for (const route of this.routes.values()) {
        if (route.status === "offered" && now >= route.expires) this.fail(route);
      }
      if (this.lastUnconnectedPrune === now) this.lifecycle.prune(this, now);
      this.lifecycle.notices(this, now);
      sampleRelayNodes(this, now);
      this.drainQueue();
    },

    candidates(route) {
      const now = this.clock();
      const candidates = [...this.nodes.values()].filter(state => this.acceptsRoute(state, route, now) &&
        route.tried.get(state.node.id) !== state.ws)
        .map(state => ({ state, id: state.node.id,
          penalty: this.attemptFeedback.penalty(state, route, now),
          distance: this.score(state, route.clientGeo, route.hostGeo),
          network: this.networkScore(state, route.clientGeo, route.hostGeo) }))
        .sort((a, b) => Number(b.id === route.preferredNode) - Number(a.id === route.preferredNode) ||
          a.penalty - b.penalty || a.distance - b.distance || a.network - b.network || a.id.localeCompare(b.id))
        .map(entry => entry.state);
      return candidates;
    },

    verifyProof(sid, channel, routeId, role, proof, reply) {
      const route = this.routeForGrant(sid, channel, routeId);
      if (!route || route.routeId !== routeId || route.status !== "offered" ||
          !roles.includes(role) || route.expires <= this.clock() ||
          typeof proof !== "string" || !/^[a-f0-9]{64}$/.test(proof) ||
          !equals(digest(proof), route.proofs[role])) return reply(false);
      if (route.authorized.size === roles.length) return reply(true);
      route.authReplies.set(role, reply);
      route.authorized.add(role);
      if (route.authorized.size < roles.length) return;
      if (!this.send(route.node, { type: "authorize", routeId })) {
        this.fail(route);
        return;
      }
      for (const respond of route.authReplies.values()) respond(true);
      route.authReplies.clear();
    },

    report(sid, channel, routeId, role, status, detail) {
      const now = this.clock();
      if (status === "diagnosis") {
        for (const health of this.routingHealthStates()) health.diagnose(routeId, sid, channel, role, detail, now);
        return;
      }
      const route = this.routeForGrant(sid, channel, routeId);
      if (!route || route.routeId !== routeId || !["offered", "active"].includes(route.status)) {
        if (status === "failed") {
          for (const health of this.routingHealthStates()) health.repeatDiagnosis(routeId, sid, channel, role, now);
        }
        return;
      }
      if (status === "failed") {
        if (route.status === "offered") this.attemptFeedback.observe(route.node, route, false, this.clock());
        this.retryClientRoute(route, role);
      } else if (status === "prepared" && route.parent && route.status === "offered" &&
          route.authorized.size === roles.length && !route.committed) {
        route.preparedPeers.add(role);
        if (route.preparedPeers.size === roles.length) {
          route.committed = true;
          route.notifyCommit?.(route.routeId);
        }
      } else if (status === "quality" && route.status === "active" && channel === "video" &&
          role === "client" && route.measureQuality) {
        const health = this.healthFor(route.node);
        this.networkHealth(health, relayNetwork(route.clientGeo));
        health.sample(route, detail, now);
      } else if (status === "ready" && route.status === "offered" && route.authorized.size === roles.length &&
          (!route.parent || route.committed)) {
        route.ready.add(role);
        if (route.ready.size === 2) {
          if (route.parent && !this.activateStaged(route)) return;
          route.status = "active";
          route.activeAt = now;
          route.preferredNode = null;
          this.attemptFeedback.observe(route.node, route, true, this.clock());
          this.record(route.node.node.id, route.clientGeo, 1, 0);
          route.tried.clear();
        }
      }
    }
  };
  return { helpers: { HEARTBEAT_TIMEOUT, UNCONNECTED_NODE_TTL, checkReachability, digest, isPublicIPv4, secret, validRelayPublicKey }, methods };
}
