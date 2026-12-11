import { randomUUID } from "node:crypto";
import {
  acceptLinkOffer, createLinkOffer, createUpgradeProof, LINK_CHUNK_BYTES, LINK_FRAME_BYTES,
  LINK_HANDSHAKE_TIMEOUT, STORAGE_LINK_PATH, STORAGE_LINK_PROTOCOL, verifyUpgradeProof
} from "./storage-channel.mjs";
import { storageKey } from "./storage-protocol.mjs";

const maxPending = 16;
const heartbeatMs = 15_000;
const deadAfterMs = 50_000;

function sendFrame(slot, value) {
  if (slot.ws.readyState !== 1 || slot.ws.bufferedAmount > LINK_FRAME_BYTES) {
    throw new Error("Storage connection unavailable");
  }
  slot.ws.send(slot.channel.pack(value));
}

function rejectUpgrade(socket, status, reason) {
  socket.end(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  return true;
}

export class MainStorageLink {
  constructor(WebSocketServer, rawKey, db) {
    this.key = storageKey(rawKey);
    this.socket = null;
    this.pending = new Map();
    db.exec(`CREATE TABLE IF NOT EXISTS account_storage_link_nonces (
      nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL
    ) WITHOUT ROWID`);
    this.expireNonce = db.prepare("DELETE FROM account_storage_link_nonces WHERE expires<=?");
    this.reserveNonce = db.prepare("INSERT OR IGNORE INTO account_storage_link_nonces VALUES (?,?)");
    this.server = new WebSocketServer({
      noServer: true,
      maxPayload: LINK_FRAME_BYTES,
      perMessageDeflate: false,
      handleProtocols: protocols => protocols.has(STORAGE_LINK_PROTOCOL) ? STORAGE_LINK_PROTOCOL : false
    });
    this.timer = setInterval(() => this.heartbeat(), heartbeatMs);
    this.timer.unref();
  }

  heartbeat() {
    const slot = this.socket;
    if (!slot?.ready) return;
    if (performance.now() - slot.lastSeen > deadAfterMs) {
      slot.ws.terminate();
      return;
    }
    try {
      sendFrame(slot, { type: "heartbeat" });
    } catch {
      slot.ws.terminate();
    }
  }

  accept(req, socket, head) {
    if (req.url !== STORAGE_LINK_PATH) return false;
    const raw = req.headers["sec-websocket-protocol"];
    if (typeof raw !== "string") return false;
    const protocols = raw.split(",").map(value => value.trim());
    if (!protocols.includes(STORAGE_LINK_PROTOCOL)) return false;
    const client = protocols.length === 2 ? verifyUpgradeProof(this.key, protocols) : null;
    if (!client) return rejectUpgrade(socket, 401, "Unauthorized");
    if (this.socket) return rejectUpgrade(socket, 409, "Conflict");
    const now = Date.now();
    this.expireNonce.run(now);
    if (!this.reserveNonce.run(client.nonce, now + 100_000).changes) return rejectUpgrade(socket, 401, "Unauthorized");
    this.server.handleUpgrade(req, socket, head, ws => this.bind(ws, client));
    return true;
  }

  bind(ws, client) {
    let setup;
    try {
      setup = createLinkOffer(this.key, client);
    } catch {
      ws.on("error", () => {});
      ws.terminate();
      return;
    }
    const { offer, channel } = setup;
    const slot = { ws, channel, ready: false, lastSeen: performance.now() };
    this.socket = slot;
    const deadline = setTimeout(() => ws.terminate(), LINK_HANDSHAKE_TIMEOUT);
    deadline.unref();
    ws.once("close", () => {
      clearTimeout(deadline);
      channel.close();
      if (this.socket !== slot) return;
      this.socket = null;
      for (const request of this.pending.values()) request.finish(new Error("Storage connection closed"));
      if (slot.ready) console.warn("[AccountStorage] Storage link disconnected");
    });
    ws.on("error", () => ws.terminate());
    ws.on("message", (bytes, binary) => {
      try {
        if (!binary) throw new Error("A storage frame must be binary");
        const message = channel.unpack(bytes);
        slot.lastSeen = performance.now();
        if (!slot.ready) {
          if (message.type !== "ready") throw new Error("Storage acknowledgement required");
          clearTimeout(deadline);
          slot.ready = true;
          console.log("[AccountStorage] Storage link connected");
          return;
        }
        if (message.type === "heartbeat") return;
        if (message.type !== "reply" || typeof message.id !== "string" || typeof message.ok !== "boolean") {
          throw new Error("Invalid storage reply");
        }
        const request = this.pending.get(message.id);
        if (request) {
          request.finish(message.ok ? null : new Error(`Storage request rejected (${Number(message.code) || 500})`),
            message.data);
        }
      } catch {
        ws.terminate();
      }
    });
    ws.send(JSON.stringify(offer));
  }

  call(action, data, timeout = 3500, signal = null) {
    const slot = this.socket;
    if (!slot?.ready || this.pending.size >= maxPending || signal?.aborted) {
      return Promise.reject(new Error("Storage connection unavailable"));
    }
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const finish = (error, result) => {
        if (!this.pending.delete(id)) return;
        clearTimeout(timer);
        signal?.removeEventListener("abort", cancelled);
        if (error) reject(error);
        else resolve(result);
      };
      const cancelled = () => finish(new Error("Storage operation cancelled"));
      const timer = setTimeout(() => finish(new Error("Storage request timed out")), timeout);
      timer.unref();
      this.pending.set(id, { finish });
      signal?.addEventListener("abort", cancelled, { once: true });
      try {
        if (signal?.aborted) return cancelled();
        sendFrame(slot, { type: "call", id, action, data });
      } catch (error) {
        finish(error);
        slot.ws.terminate();
      }
    });
  }

  request(target, payload) {
    if (target === "/v1/sync") return this.call("sync", payload);
    if (target === "/v1/read") return this.call("read", payload);
    throw new Error("Invalid storage operation");
  }

  async send(target, method, body, length, digest, timeout, cancellation = null) {
    const day = /^\/v1\/backups\/(\d{4}-\d{2}-\d{2})$/.exec(target)?.[1];
    if (!day || method !== "PUT" || typeof body !== "function") throw new Error("Invalid backup request");
    const deadline = AbortSignal.timeout(timeout);
    const signal = cancellation ? AbortSignal.any([deadline, cancellation]) : deadline;
    const upload = randomUUID();
    try {
      await this.call("backup-open", { upload, day, length, digest }, 5000, signal);
      let offset = 0;
      for await (const chunk of body()) {
        for (let start = 0; start < chunk.length; start += LINK_CHUNK_BYTES) {
          const part = chunk.subarray(start, start + LINK_CHUNK_BYTES);
          const result = await this.call("backup-append", { upload, offset, data: part.toString("base64") }, 8000, signal);
          offset += part.length;
          if (result.bytes !== offset) throw new Error("Invalid backup chunk acknowledgement");
        }
      }
      return await this.call("backup-finish", { upload }, 10_000, signal);
    } catch (error) {
      if (this.socket?.ready) await this.call("backup-cancel", { upload }, 1500).catch(() => {});
      throw error;
    }
  }

  close() {
    clearInterval(this.timer);
    this.socket?.ws.terminate();
    this.server.close();
    this.key.fill(0);
  }
}

export function startStorageAgent(rawUrl, key, handlers) {
  const url = new URL(rawUrl);
  if (url.protocol !== "wss:" || url.pathname !== STORAGE_LINK_PATH || url.username ||
      url.password || url.search || url.hash) throw new Error("Invalid storage link destination");
  let active;
  let retry;
  let failures = 0;
  let stopped = false;

  function connect() {
    if (stopped) return;
    let exchange = createUpgradeProof(key);
    const ws = new WebSocket(url, [STORAGE_LINK_PROTOCOL, exchange.protocol]);
    ws.binaryType = "arraybuffer";
    const slot = { ws, channel: null, lastSeen: performance.now(), pending: 0 };
    active = slot;
    let finished = false;
    let work = Promise.resolve();
    const handshake = setTimeout(() => fail(), LINK_HANDSHAKE_TIMEOUT);
    const watchdog = setInterval(() => {
      if (performance.now() - slot.lastSeen > deadAfterMs) fail();
    }, heartbeatMs);

    function fail() {
      try { ws.close(); } catch {}
      finish();
    }

    function finish() {
      if (finished) return;
      finished = true;
      clearTimeout(handshake);
      clearInterval(watchdog);
      exchange = null;
      slot.channel?.close();
      active = null;
      const wasConnected = Boolean(slot.channel);
      const delay = Math.min(30_000, 1000 * 2 ** Math.min(failures++, 5)) + Math.floor(Math.random() * 500);
      work = work.catch(() => {}).then(() => handlers.disconnect());
      if (wasConnected) console.warn("[StoragePool] Storage link disconnected");
      if (!stopped) retry = setTimeout(() => void work.finally(connect), delay);
    }

    ws.addEventListener("open", () => {
      if (ws.protocol !== STORAGE_LINK_PROTOCOL) fail();
    });
    ws.addEventListener("close", finish);
    ws.addEventListener("error", fail);
    ws.addEventListener("message", event => {
      if (finished) return;
      try {
        if (!slot.channel) {
          slot.channel = acceptLinkOffer(key, exchange, event.data);
          exchange = null;
          clearTimeout(handshake);
          sendFrame(slot, { type: "ready" });
          slot.lastSeen = performance.now();
          failures = 0;
          console.log("[StoragePool] Storage link connected");
          return;
        }
        if (!(event.data instanceof ArrayBuffer)) throw new Error("Invalid storage frame");
        const message = slot.channel.unpack(event.data);
        slot.lastSeen = performance.now();
        if (message.type === "heartbeat") {
          sendFrame(slot, { type: "heartbeat" });
          return;
        }
        if (message.type !== "call" || typeof message.id !== "string" || message.id.length !== 36 ||
            typeof message.action !== "string" || slot.pending >= maxPending) {
          throw new Error("Invalid storage call");
        }
        slot.pending += 1;
        work = work.then(async () => {
          if (finished) return;
          let response;
          try {
            const data = await handlers.call(message.action, message.data);
            response = { type: "reply", id: message.id, ok: true, data };
          } catch (error) {
            const status = error.status || 500;
            if (status >= 500 && status !== 507) console.error("[StoragePool] Operation failed", error.code || error.name);
            response = { type: "reply", id: message.id, ok: false, code: status };
          }
          if (!finished) sendFrame(slot, response);
        }).catch(fail).finally(() => { slot.pending -= 1; });
      } catch {
        fail();
      }
    });
    slot.stop = fail;
    slot.done = () => work;
  }

  connect();
  return {
    async close() {
      stopped = true;
      clearTimeout(retry);
      const slot = active;
      slot?.stop();
      await slot?.done();
    }
  };
}
