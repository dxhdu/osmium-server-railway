import { createHash, createPublicKey, verify } from "node:crypto";

const publicKey = createPublicKey({
  key: Buffer.from("MCowBQYDK2VwAyEAAiXVFiqZs1QwLqoPwY41CS2QeeVwaYBGuYRBtu+w870=", "base64"),
  type: "spki",
  format: "der"
});

export const maxReleaseBytes = 64 * 1024;

export function releaseMetadata({ revision, bytes, sha256 }) {
  return JSON.stringify(["osmium-community-relay-release-v1", revision, bytes, sha256]);
}

export function verifyRelease(message) {
  if (!message || message.type !== "relay_update") return null;
  const { revision, bytes, sha256, signature, source } = message;
  if (!Number.isSafeInteger(revision) || revision <= 0 ||
      !Number.isSafeInteger(bytes) || bytes < 1 || bytes > maxReleaseBytes ||
      typeof sha256 !== "string" || !/^[a-f0-9]{64}$/.test(sha256) ||
      typeof signature !== "string" || !/^[A-Za-z0-9+/]{86}==$/.test(signature) ||
      typeof source !== "string" || source.length !== Math.ceil(bytes / 3) * 4) return null;
  const release = { type: "relay_update", revision, bytes, sha256, signature, source };
  const payload = Buffer.from(source, "base64");
  if (payload.length !== bytes || payload.toString("base64") !== source ||
      createHash("sha256").update(payload).digest("hex") !== sha256 ||
      !verify(null, Buffer.from(releaseMetadata(release)), publicKey, Buffer.from(signature, "base64"))) return null;
  return release;
}
