import {
  createCipheriv, createDecipheriv, createHmac, createPublicKey, diffieHellman,
  generateKeyPairSync, hkdfSync, randomBytes, timingSafeEqual
} from "node:crypto";
import { STORAGE_JSON_BYTES } from "./storage-protocol.mjs";

export const STORAGE_LINK_PROTOCOL = "osmium-storage-v2";
export const STORAGE_LINK_PATH = "/ws";
export const LINK_FRAME_BYTES = STORAGE_JSON_BYTES + 1024;
export const LINK_KEY_INTERVAL_MS = 5 * 60_000;
export const LINK_HANDSHAKE_TIMEOUT = 8000;
export const LINK_CHUNK_BYTES = 1024 * 1024;
const linkProofTtl = 45_000;
const proofPattern = /^proof\.(\d{13})\.([a-f0-9]{32})\.([A-Za-z0-9_-]{59})\.([a-f0-9]{64})$/;
const publicKeyPattern = /^[A-Za-z0-9_-]{59}$/;
const maximumEpochBytes = 16 * 1024 ** 3;

const derive = (key, salt, info) => Buffer.from(hkdfSync("sha256", key, salt, info, 32));
const hmac = (key, text) => createHmac("sha256", key).update(text).digest();
const encodePublicKey = key => key.export({ type: "spki", format: "der" }).toString("base64url");

function decodePublicKey(value) {
  if (typeof value !== "string" || !publicKeyPattern.test(value)) throw new Error("Invalid storage peer key");
  const key = createPublicKey({ key: Buffer.from(value, "base64url"), type: "spki", format: "der" });
  if (key.asymmetricKeyType !== "x25519" || encodePublicKey(key) !== value) {
    throw new Error("Invalid storage peer key");
  }
  return key;
}

export function createUpgradeProof(key) {
  const time = Date.now();
  const nonce = randomBytes(16).toString("hex");
  const keys = generateKeyPairSync("x25519");
  const publicKey = encodePublicKey(keys.publicKey);
  const digest = hmac(key, `${STORAGE_LINK_PROTOCOL}:${time}:${nonce}:${publicKey}`);
  return { nonce, publicKey, privateKey: keys.privateKey,
    protocol: `proof.${time}.${nonce}.${publicKey}.${digest.toString("hex")}` };
}

export function verifyUpgradeProof(key, protocols) {
  const proof = proofPattern.exec(protocols.find(value => value.startsWith("proof.")) || "");
  if (!proof || Math.abs(Date.now() - Number(proof[1])) > linkProofTtl) return null;
  const expected = hmac(key, `${STORAGE_LINK_PROTOCOL}:${proof[1]}:${proof[2]}:${proof[3]}`);
  if (!timingSafeEqual(expected, Buffer.from(proof[4], "hex"))) return null;
  try {
    return { nonce: proof[2], publicKey: proof[3], decodedKey: decodePublicKey(proof[3]) };
  } catch {
    return null;
  }
}

function offerKey(key, privateKey, publicKey, transcript) {
  const shared = diffieHellman({ privateKey, publicKey });
  const salt = hmac(key, transcript);
  try {
    if (shared.every(value => value === 0)) throw new Error("Invalid storage shared secret");
    return derive(shared, salt, "osmium-storage-offer-v2");
  } finally {
    shared.fill(0);
    salt.fill(0);
  }
}

function authenticatedTranscript(client, id, nonce, publicKey) {
  return Buffer.from(JSON.stringify([STORAGE_LINK_PROTOCOL, client.nonce, client.publicKey, id, nonce, publicKey]));
}

export function createLinkOffer(key, client) {
  const id = randomBytes(16).toString("hex");
  const nonce = randomBytes(16).toString("hex");
  const keys = generateKeyPairSync("x25519");
  const publicKey = encodePublicKey(keys.publicKey);
  const transcript = authenticatedTranscript(client, id, nonce, publicKey);
  const wrappingKey = offerKey(key, keys.privateKey, client.decodedKey, transcript);
  const master = randomBytes(32);
  const iv = randomBytes(12);
  try {
    const cipher = createCipheriv("aes-256-gcm", wrappingKey, iv);
    cipher.setAAD(transcript);
    const encrypted = Buffer.concat([cipher.update(master), cipher.final()]);
    const wrapped = Buffer.concat([iv, cipher.getAuthTag(), encrypted]).toString("base64url");
    return { offer: { id, nonce, publicKey, wrapped }, channel: new StorageChannel(master, id, true) };
  } catch (error) {
    master.fill(0);
    throw error;
  } finally {
    wrappingKey.fill(0);
  }
}

export function acceptLinkOffer(key, client, raw) {
  if (typeof raw !== "string" || raw.length > 500) throw new Error("Invalid storage offer");
  const { id, nonce, publicKey, wrapped } = JSON.parse(raw);
  if (typeof id !== "string" || !/^[a-f0-9]{32}$/.test(id) ||
      typeof nonce !== "string" || !/^[a-f0-9]{32}$/.test(nonce) ||
      typeof wrapped !== "string" || !/^[A-Za-z0-9_-]{80}$/.test(wrapped)) throw new Error("Invalid storage offer");
  const transcript = authenticatedTranscript(client, id, nonce, publicKey);
  const wrappingKey = offerKey(key, client.privateKey, decodePublicKey(publicKey), transcript);
  try {
    const packed = Buffer.from(wrapped, "base64url");
    const cipher = createDecipheriv("aes-256-gcm", wrappingKey, packed.subarray(0, 12));
    cipher.setAAD(transcript);
    cipher.setAuthTag(packed.subarray(12, 28));
    const master = Buffer.concat([cipher.update(packed.subarray(28)), cipher.final()]);
    return new StorageChannel(master, id, false);
  } finally {
    wrappingKey.fill(0);
  }
}

class StorageChannel {
  constructor(master, id, main) {
    this.chain = master;
    this.keyEpoch = -1;
    this.id = Buffer.from(id, "hex");
    this.started = performance.now();
    this.sendRole = main ? "storage" : "main";
    this.receiveRole = main ? "main" : "storage";
    this.sent = 0n;
    this.received = 0n;
    this.keys = new Map();
  }

  epoch() {
    return Math.floor((performance.now() - this.started) / LINK_KEY_INTERVAL_MS);
  }

  key(role, epoch) {
    while (this.keyEpoch < epoch) {
      this.keyEpoch += 1;
      if (this.keyEpoch > 0) {
        const next = derive(this.chain, this.id, `osmium-storage-ratchet:${this.keyEpoch}`);
        this.chain.fill(0);
        this.chain = next;
      }
      this.keys.set(this.keyEpoch, {
        storage: { key: derive(this.chain, this.id, `osmium-storage-to-node:${this.keyEpoch}`), bytes: 0 },
        main: { key: derive(this.chain, this.id, `osmium-storage-to-main:${this.keyEpoch}`), bytes: 0 }
      });
    }
    const expiry = this.epoch() - 1;
    for (const [entry, previous] of this.keys) {
      if (entry < expiry) {
        previous.storage.key.fill(0);
        previous.main.key.fill(0);
        this.keys.delete(entry);
      }
    }
    const slot = this.keys.get(epoch)?.[role];
    if (!slot) throw new Error("Storage traffic key expired");
    return slot;
  }

  pack(message) {
    const payload = Buffer.from(JSON.stringify(message));
    if (payload.length > LINK_FRAME_BYTES - 28) throw new Error("Storage message too large");
    const epoch = this.epoch();
    const header = Buffer.alloc(12);
    header.writeUInt32BE(epoch, 0);
    header.writeBigUInt64BE(this.sent + 1n, 4);
    const slot = this.key(this.sendRole, epoch);
    if (slot.bytes + payload.length > maximumEpochBytes) throw new Error("Storage traffic key usage exceeded");
    const cipher = createCipheriv("aes-256-gcm", slot.key, header);
    cipher.setAAD(Buffer.concat([this.id, header]));
    const encrypted = Buffer.concat([cipher.update(payload), cipher.final()]);
    this.sent += 1n;
    slot.bytes += payload.length;
    return Buffer.concat([header, cipher.getAuthTag(), encrypted]);
  }

  unpack(data) {
    const frame = Buffer.isBuffer(data) ? data : Buffer.from(data);
    if (frame.length <= 28 || frame.length > LINK_FRAME_BYTES) throw new Error("Invalid storage frame");
    const header = frame.subarray(0, 12);
    const epoch = header.readUInt32BE(0);
    const seq = header.readBigUInt64BE(4);
    if (Math.abs(this.epoch() - epoch) > 1 || seq !== this.received + 1n) {
      throw new Error("Invalid storage frame sequence");
    }
    const slot = this.key(this.receiveRole, epoch);
    if (slot.bytes + frame.length - 28 > maximumEpochBytes) throw new Error("Storage traffic key usage exceeded");
    const cipher = createDecipheriv("aes-256-gcm", slot.key, header);
    cipher.setAAD(Buffer.concat([this.id, header]));
    cipher.setAuthTag(frame.subarray(12, 28));
    const body = Buffer.concat([cipher.update(frame.subarray(28)), cipher.final()]);
    const value = JSON.parse(body.toString("utf8"));
    this.received = seq;
    slot.bytes += body.length;
    return value;
  }

  close() {
    this.chain.fill(0);
    for (const entry of this.keys.values()) {
      entry.storage.key.fill(0);
      entry.main.key.fill(0);
    }
    this.keys.clear();
  }
}
