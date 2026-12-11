import { createHmac, hkdfSync, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { ReleaseError, requireRelease } from "./data.mjs";
import { sha256 } from "./windows-format.mjs";

export const processorControlPath = "/release-files/control";
export const processorUploadPath = "/release-files/upload";
export const digestPattern = /^[a-f0-9]{64}$/;
export const uploadIdPattern = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const clockWindow = 30_000;
const bodyLimit = 256 * 1024;

export function processorOrigin(raw) {
  const url = new URL(raw);
  if (url.protocol !== "https:" || url.origin !== raw || url.username || url.password) throw new Error("Invalid release processor origin");
  return raw;
}

export function processorKey(filename) {
  const key = readFileSync(filename);
  if (key.length !== 32) throw new Error("Invalid release processor key");
  return key;
}

export function secretEquals(left, right) {
  return typeof left === "string" && typeof right === "string" &&
    Buffer.byteLength(left) === Buffer.byteLength(right) && timingSafeEqual(Buffer.from(left), Buffer.from(right));
}

async function readBounded(stream) {
  const chunks = [];
  let size = 0;
  for await (const chunk of stream) {
    size += chunk.length;
    requireRelease(size <= bodyLimit, 413);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, size);
}

function signatures(secret) {
  const derive = purpose => hkdfSync("sha256", secret, "", "osmium-release-processor-v1/" + purpose, 32);
  const requestKey = derive("request");
  const responseKey = derive("response");
  const sign = (key, parts) => createHmac("sha256", key).update(parts.join("\n")).digest("hex");
  return {
    request: (time, nonce, bytes) => sign(requestKey, ["POST", processorControlPath, time, nonce, sha256(bytes)]),
    response: (nonce, status, bytes) => sign(responseKey, [nonce, status, sha256(bytes)])
  };
}

export function openProcessorClient(origin, secret, signal, send = fetch) {
  const auth = signatures(secret);
  const url = processorOrigin(origin) + processorControlPath;
  return async (operation, input = {}, timeout = 20_000) => {
    const nonce = randomUUID();
    const time = Date.now().toString();
    const bytes = Buffer.from(JSON.stringify({ operation, input }));
    requireRelease(bytes.length <= bodyLimit, 413);
    let response;
    let body;
    try {
      response = await send(url, {
        method: "POST", body: bytes, redirect: "error",
        headers: { "Content-Type": "application/json", Authorization: "Osmium " + [time, nonce, auth.request(time, nonce, bytes)].join(".") },
        signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)])
      });
      body = await readBounded(response.body);
    } catch {
      throw new ReleaseError(502, 2121);
    }
    requireRelease(secretEquals(response.headers.get("x-release-proof"), auth.response(nonce, response.status, body)), 502, 2121);
    let decoded;
    try { decoded = JSON.parse(body); } catch { throw new ReleaseError(502, 2121); }
    if (!response.ok || decoded?.ok !== true) {
      const code = /^RP-(\d{3,4})$/.exec(decoded?.code)?.[1];
      throw new ReleaseError(response.ok ? 502 : response.status, code ?? 2121);
    }
    return decoded.data;
  };
}

export function openProcessorVerifier(secret) {
  const auth = signatures(secret);
  const seen = new Map();
  return {
    async verify(req) {
      const authHeader = typeof req.headers.authorization === "string" ? req.headers.authorization : "";
      const parsed = /^Osmium (\d{13})\.([a-f0-9-]{36})\.([a-f0-9]{64})$/.exec(authHeader);
      const now = Date.now();
      requireRelease(parsed && uploadIdPattern.test(parsed[2]) && Math.abs(now - Number(parsed[1])) <= clockWindow, 403);
      const [, time, nonce, signature] = parsed;
      const length = req.headers["content-length"];
      requireRelease(req.headers["content-type"] === "application/json" && !req.headers["content-encoding"] &&
        /^\d{1,6}$/.test(length ?? "") && Number(length) > 0 && Number(length) <= bodyLimit, 400);
      const bytes = await readBounded(req);
      const verifiedAt = Date.now();
      requireRelease(bytes.length === Number(length) && req.complete && Math.abs(verifiedAt - Number(time)) <= clockWindow &&
        secretEquals(signature, auth.request(time, nonce, bytes)), 403);
      for (const [id, expires] of seen) {
        if (expires > verifiedAt) break;
        seen.delete(id);
      }
      requireRelease(!seen.has(nonce) && seen.size < 4096, 403);
      seen.set(nonce, verifiedAt + 2 * clockWindow);
      let command;
      try { command = JSON.parse(bytes); } catch { throw new ReleaseError(400); }
      requireRelease(command?.input && typeof command.input === "object" && !Array.isArray(command.input), 400);
      return { nonce, operation: command.operation, input: command.input };
    },
    proof: auth.response
  };
}

