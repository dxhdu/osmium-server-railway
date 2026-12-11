import { requireRelease } from "./data.mjs";
import { objectPath } from "./objects.mjs";
import { releaseVersion } from "./versions.mjs";
import { windowsUpdatePrefix } from "./windows-format.mjs";

const formats = new Map([
  ["apk", { platform: "android", contentType: "application/vnd.android.package-archive", validate: validateApk }],
  ["dmg", { platform: "macos", contentType: "application/x-apple-diskimage", validate: validateDmg }],
  ["pkg", { platform: "macos", contentType: "application/octet-stream", validate: validatePkg }]
]);
const manifest = Buffer.from("AndroidManifest.xml");
const dex = Buffer.from("classes.dex");
const zipEndLength = 22;
const zipEndSearch = zipEndLength + 65535;
const directoryLimit = 8 * 1024 * 1024;

export function mobileArtifactKind(name) {
  return typeof name === "string" ? /\.(apk|dmg|pkg)$/i.exec(name)?.[1].toLowerCase() : undefined;
}

export function expectMobileArtifact(input) {
  const name = objectPath(input?.name);
  const kind = mobileArtifactKind(name);
  const format = formats.get(kind);
  requireRelease(!name.includes("/") && format && format.platform === input.platform, 400, 2111);
  return { platform: format.platform, kind, name, version: releaseVersion(input.version) };
}

export function mobileArtifactPath(artifact, id) {
  return `${windowsUpdatePrefix}${artifact.platform}/${artifact.version}/${id}/${artifact.name}`;
}

export function mobileArtifactContentType(artifact) {
  return formats.get(artifact?.kind)?.contentType;
}

export async function validateMobileArtifact(objects, id, artifact) {
  const tailLength = artifact.kind === "apk" ? directoryLimit + zipEndSearch : artifact.kind === "dmg" ? 512 : 0;
  await objects.inspect(id, tailLength, (head, tail, size) => {
    requireRelease(formats.get(artifact.kind).validate(head, tail, size), 400, 2111);
  });
}

function validateApk(head, tail, size) {
  if (head.length < 4 || head.readUInt32LE() !== 0x04034b50) return false;
  const floor = Math.max(0, tail.length - zipEndSearch);
  for (let end = tail.length - zipEndLength; end >= floor; end--) {
    if (tail.readUInt32LE(end) !== 0x06054b50 || end + zipEndLength + tail.readUInt16LE(end + 20) !== tail.length) continue;
    const entries = tail.readUInt16LE(end + 10);
    const length = tail.readUInt32LE(end + 12);
    const start = tail.readUInt32LE(end + 16);
    if (tail.readUInt32LE(end + 4) !== 0 || tail.readUInt16LE(end + 8) !== entries ||
        entries < 2 || entries === 65535 || length > directoryLimit || start < 30 || end - length < 0 ||
        start + length !== size - tail.length + end) return false;
    return validateApkDirectory(tail.subarray(end - length, end), entries, start);
  }
  return false;
}

function validateApkDirectory(directory, entries, dataLimit) {
  let offset = 0;
  let hasManifest = false;
  let hasDex = false;
  for (let entry = 0; entry < entries; entry++) {
    if (offset + 46 > directory.length || directory.readUInt32LE(offset) !== 0x02014b50) return false;
    const nameLength = directory.readUInt16LE(offset + 28);
    const nameStart = offset + 46;
    const next = nameStart + nameLength + directory.readUInt16LE(offset + 30) + directory.readUInt16LE(offset + 32);
    if (next > directory.length || directory.readUInt16LE(offset + 34) !== 0) return false;
    const name = directory.subarray(nameStart, nameStart + nameLength);
    if (name.equals(manifest) || name.equals(dex)) {
      const dataOffset = directory.readUInt32LE(offset + 42);
      const compressed = directory.readUInt32LE(offset + 20);
      const method = directory.readUInt16LE(offset + 10);
      if (directory.readUInt16LE(offset + 8) & 1 || ![0, 8].includes(method) ||
          compressed === 0 || directory.readUInt32LE(offset + 24) === 0 ||
          dataOffset + 30 + nameLength + compressed > dataLimit) return false;
      if (name.equals(manifest)) {
        if (hasManifest) return false;
        hasManifest = true;
      } else {
        if (hasDex) return false;
        hasDex = true;
      }
    }
    offset = next;
  }
  return offset === directory.length && hasManifest && hasDex;
}

function validateDmg(_head, tail, size) {
  if (tail.length !== 512 || tail.toString("ascii", 0, 4) !== "koly" ||
      tail.readUInt32BE(4) !== 4 || tail.readUInt32BE(8) !== 512) return false;
  const usable = BigInt(size - tail.length);
  const dataLength = tail.readBigUInt64BE(32);
  const xmlLength = tail.readBigUInt64BE(224);
  return dataLength > 0n && tail.readBigUInt64BE(24) + dataLength <= usable &&
    xmlLength > 0n && tail.readBigUInt64BE(216) + xmlLength <= usable;
}

function validatePkg(head, _tail, size) {
  if (head.length < 28 || head.toString("ascii", 0, 4) !== "xar!" || head.readUInt16BE(6) !== 1) return false;
  const header = head.readUInt16BE(4);
  const compressed = head.readBigUInt64BE(8);
  return header >= 28 && compressed > 0n && BigInt(header) + compressed < BigInt(size) && head.readBigUInt64BE(16) > 0n;
}
