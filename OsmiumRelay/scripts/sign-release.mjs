import { execFileSync } from "node:child_process";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { maxReleaseBytes, releaseMetadata, verifyRelease } from "../src/relay-release.mjs";

const [version, keyFile, output] = process.argv.slice(2);
const revision = Number(version);
if (!Number.isSafeInteger(revision) || revision < 1 || !keyFile || !output) {
  throw new Error("Usage: node scripts/sign-release.mjs <revision> <private-key-file> <output>");
}

const entry = new URL("../src/node.mjs", import.meta.url);
const source = readFileSync(entry);
if (source.length > maxReleaseBytes) throw new Error("Release exceeds maximum size");
execFileSync(process.execPath, ["--check", "--input-type=module"], { input: source, stdio: ["pipe", "inherit", "inherit"] });
const release = { type: "relay_update", revision, bytes: source.length,
  sha256: createHash("sha256").update(source).digest("hex"), source: source.toString("base64") };
release.signature = sign(null, Buffer.from(releaseMetadata(release)), createPrivateKey(readFileSync(keyFile))).toString("base64");
if (!verifyRelease(release)) throw new Error("Signing key does not match the pinned release key");
writeFileSync(output, JSON.stringify(release) + "\n", { flag: "wx", mode: 0o600 });
