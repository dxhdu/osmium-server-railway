import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { parentPort, workerData } from "node:worker_threads";
import { brotliCompressSync, constants } from "node:zlib";
import yauzl from "yauzl";
import { requireRelease } from "./data.mjs";
import {
  sha256, windowsBlockMask, windowsBlockMaximum, windowsBlockMinimum, windowsEntry,
  windowsExpandedMaximum, windowsGear, windowsInventory, windowsMaxFiles, windowsPackageMetadata
} from "./windows-format.mjs";

const { archive, workspace, version, arch } = workerData;
const zipOptions = { lazyEntries: true, autoClose: false, validateEntrySizes: true, strictFileNames: true };
const signatures = new Map([["Osmium.exe", arch === "x64" ? 0x8664 : 0xaa64],
  ["OsmiumEngine.dll", arch === "x64" ? 0x8664 : 0xaa64]]);
const required = ["Osmium.exe", "Osmium.dll", "Osmium.Core.dll", "OsmiumEngine.dll",
  "Osmium.runtimeconfig.json", "Osmium.deps.json", windowsInventory];

function openZip() {
  return new Promise((resolve, reject) => yauzl.open(archive, zipOptions, (error, zip) => error ? reject(error) : resolve(zip)));
}

function next(zip) {
  return new Promise((resolve, reject) => {
    function clear() {
      zip.off("entry", entry);
      zip.off("end", end);
      zip.off("error", fail);
    }
    function entry(value) { clear(); resolve(value); }
    function end() { clear(); resolve(null); }
    function fail(error) { clear(); reject(error); }
    zip.once("entry", entry);
    zip.once("end", end);
    zip.once("error", fail);
    zip.readEntry();
  });
}

function openEntry(zip, metadata) {
  return new Promise((resolve, reject) => zip.openReadStream(metadata, (error, stream) => error ? reject(error) : resolve(stream)));
}

function verifyPe(first, machine) {
  requireRelease(first.length >= 64 && first.readUInt16LE(0) === 0x5a4d, 400, 2103);
  const offset = first.readUInt32LE(60);
  requireRelease(offset >= 64 && offset + 6 <= first.length && first.readUInt32LE(offset) === 0x4550 &&
    first.readUInt16LE(offset + 4) === machine, 400, 2103);
}

async function addBlock(bytes, table) {
  const hash = sha256(bytes);
  const existing = table.get(hash);
  if (existing) return existing;
  const compressed = brotliCompressSync(bytes, { params: { [constants.BROTLI_PARAM_QUALITY]: 4 } });
  const body = compressed.length < bytes.length ? compressed : bytes;
  const storedSha256 = sha256(body);
  const value = { sha256: hash, size: bytes.length, storedSha256, storedSize: body.length,
    codec: body === compressed ? "br" : "raw" };
  await writeFile(join(workspace, storedSha256), body, { flag: "w", mode: 0o600 });
  table.set(hash, value);
  return value;
}

async function packFile(stream, path, expected, table) {
  const hash = createHash("sha256");
  const blocks = [];
  let size = 0;
  let length = 0;
  let rolling = 0;
  const bytes = Buffer.allocUnsafe(Math.min(expected, windowsBlockMaximum));
  const header = signatures.has(path) ? Buffer.alloc(Math.min(expected, 65536)) : null;
  for await (const chunk of stream) {
    if (header && size < header.length) chunk.copy(header, size, 0, Math.min(chunk.length, header.length - size));
    size += chunk.length;
    requireRelease(size <= expected, 400, 2102);
    hash.update(chunk);
    for (const value of chunk) {
      bytes[length++] = value;
      rolling = ((rolling << 1) + windowsGear[value]) >>> 0;
      if (length === windowsBlockMaximum || (length >= windowsBlockMinimum && (rolling & windowsBlockMask) === 0)) {
        blocks.push(await addBlock(bytes.subarray(0, length), table));
        length = 0;
        rolling = 0;
      }
    }
  }
  requireRelease(size === expected, 400, 2102);
  if (length) blocks.push(await addBlock(bytes.subarray(0, length), table));
  if (header) verifyPe(header, signatures.get(path));
  return { path, size, sha256: hash.digest("hex"), blocks };
}

async function readSmall(zip, entry, limit) {
  requireRelease(entry.uncompressedSize <= limit, 400, 2101);
  const chunks = [];
  for await (const chunk of await openEntry(zip, entry)) chunks.push(chunk);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

async function extract() {
  const zip = await openZip();
  const files = [];
  const entries = new Map();
  const blocks = new Map();
  let total = 0;
  let metadata;
  let inventory;
  try {
    requireRelease(zip.entryCount <= windowsMaxFiles + 500, 400, 2102);
    for (let entry = await next(zip); entry; entry = await next(zip)) {
      const directory = entry.fileName.endsWith("/");
      const path = windowsEntry(directory ? entry.fileName.slice(0, -1) : entry.fileName);
      const key = path.toLowerCase();
      const mode = (entry.externalFileAttributes >>> 16) & 0o170000;
      requireRelease(!entries.has(key) && (mode === 0 || mode === (directory ? 0o040000 : 0o100000)) &&
        !(entry.generalPurposeBitFlag & 1), 400, 2102);
      entries.set(key, { path, directory });
      if (directory) continue;
      total += entry.uncompressedSize;
      requireRelease(total <= windowsExpandedMaximum && files.length < windowsMaxFiles, 400, 2102);
      if (path === windowsPackageMetadata) {
        metadata = await readSmall(zip, entry, 16 * 1024);
        continue;
      }
      if (key.startsWith("updater/")) {
        for await (const chunk of await openEntry(zip, entry)) void chunk;
        continue;
      }
      if (path === windowsInventory) inventory = await readSmall(zip, entry, 512 * 1024);
      files.push(await packFile(await openEntry(zip, entry), path, entry.uncompressedSize, blocks));
    }
    for (const { path } of entries.values()) {
      const parts = path.split("/");
      for (let count = 1; count < parts.length; count++) {
        const prefix = parts.slice(0, count).join("/");
        const parent = entries.get(prefix.toLowerCase());
        requireRelease(!parent || (parent.directory && parent.path === prefix), 400, 2102);
      }
    }
    const names = new Set(files.map(file => file.path));
    requireRelease(required.every(path => names.has(path)) && entries.has("updater/osmium.updater.exe"), 400, 2102);
    requireRelease(metadata?.format === 1 && metadata.product === "Osmium" && metadata.version === version &&
      metadata.arch === arch && typeof metadata.build === "string" && /^[a-z0-9-]{1,64}$/i.test(metadata.build), 400, 2101);
    requireRelease(Array.isArray(inventory) && new Set(inventory).size === files.length - 1 &&
      inventory.length === files.length - 1 && inventory.every(path => path !== windowsInventory && names.has(path)), 400, 2102);
    return { files: files.sort((a, b) => a.path.localeCompare(b.path, "en")), blocks: [...blocks.values()], build: metadata.build };
  } finally { zip.close(); }
}

try { parentPort.postMessage({ data: await extract() }); }
catch (error) { parentPort.postMessage({ code: /^RP-21\d\d$/.test(error?.code) ? error.code : "RP-2102" }); }
