import { createHash } from "node:crypto";
import { requireRelease } from "./data.mjs";

export const windowsUpdatePrefix = "osmium-updates/";
export const windowsArchitectures = ["x64", "arm64"];
export const windowsPackageMetadata = "osmium-update.json";
export const windowsInventory = "osmium-update-files.json";
export const windowsBlockMinimum = 64 * 1024;
export const windowsBlockMaximum = 1024 * 1024;
export const windowsExpandedMaximum = 1024 * 1024 * 1024;
export const windowsManifestMaximum = 3 * 1024 * 1024;
export const windowsMaxFiles = 2500;
export const windowsBlockMask = 0x3ffff;

const reserved = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;
const component = /^[a-z0-9_][a-z0-9 ._()+@-]{0,127}$/i;
const versionRegex = /^(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){3}$/;

export function windowsPackageVersion(value) {
  requireRelease(typeof value === "string" && versionRegex.test(value), 400, 2101);
  return value;
}

export function compareWindowsVersions(left, right) {
  const first = left.split(".").map(Number);
  const second = right.split(".").map(Number);
  for (let index = 0; index < 4; index++) {
    const difference = first[index] - second[index];
    if (difference) return difference;
  }
  return 0;
}

export function windowsEntry(path) {
  requireRelease(typeof path === "string" && path.length > 0 && path.length <= 240, 400, 2102);
  const parts = path.split("/");
  requireRelease(parts.every(part => component.test(part) && !reserved.test(part) && !/[ .]$/.test(part)), 400, 2102);
  const root = parts[0].toLowerCase();
  requireRelease(!["osmiumdata", "portable.dat", ".osmium-update"].includes(root) && !/^unins\d/i.test(root), 400, 2102);
  return path;
}

export function windowsBlockName(hash) {
  return `${windowsUpdatePrefix}v1/blocks/${hash.slice(0, 2)}/${hash}`;
}

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export const windowsGear = Uint32Array.from({ length: 256 }, (_, index) =>
  createHash("sha256").update(Buffer.from([index])).digest().readUInt32LE(0));
