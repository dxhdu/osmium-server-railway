// First-boot seeding for the Railway single-service deployment.
// Runs before the main server starts (no concurrent SQLite writers):
//  1. Resolves the public hostname and writes control-origin.json so the
//     relay can pin the Railway edge IP while keeping SNI = hostname.
//  2. Creates a contributor account + relay node (hostname = public
//     hostname, userPort = public port, ddns = true) if none exists yet,
//     and stores node.json (mode 0600) in the data volume for reuse.
import { createHmac } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { openSqliteDatabase } from "../src/db-sqlite.mjs";
import { initSqliteSchema } from "../src/sqlite-schema.mjs";
import { CommunityRelay, openCommunitySchema } from "../src/community-relay.mjs";
import { createContributorAccount } from "../src/security/contributor-accounts.mjs";

const publicOrigin = (process.env.PUBLIC_ORIGIN || "").replace(/\/+$/, "");
if (!publicOrigin) throw new Error("PUBLIC_ORIGIN is required");
const origin = new URL(publicOrigin);
const hostname = origin.hostname.toLowerCase();
const publicPort = Number(origin.port || 443);
const dataDir = process.env.DATA_DIR || dirname(process.env.SQLITE_DB_PATH || "/app/data/osmium.db");
const relayDir = join(dataDir, "relay");
const nodeFile = join(relayDir, "node.json");
const controlOriginFile = process.env.RELAY_CONTROL_ORIGIN_FILE || join(dataDir, "control-origin.json");
const managementPort = Number(process.env.RELAY_MANAGEMENT_PORT || 49385);
const bandwidth = Number(process.env.RELAY_BANDWIDTH_MBPS || 100);

async function resolveEdgeIp() {
  const override = process.env.OSMIUM_RELAY_DNS_OVERRIDE_IP?.trim();
  if (override) return override;
  const resolver = new Resolver({ timeout: 3000, tries: 2 });
  let lastError;
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      const records = await resolver.resolve4(hostname + ".");
      if (records.length) return records[0];
    } catch (error) { lastError = error; }
    await new Promise(resolve => setTimeout(resolve, 2000));
  }
  throw new Error(`Cannot resolve ${hostname}: ${lastError?.code || "no A record"}`);
}

mkdirSync(relayDir, { recursive: true, mode: 0o700 });

const edgeIp = await resolveEdgeIp();
writeFileSync(controlOriginFile,
  JSON.stringify({ address: edgeIp, port: publicPort, ca: "" }) + "\n", { mode: 0o600 });
console.log(`[seed] control-origin -> ${edgeIp}:${publicPort} (SNI ${hostname})`);

const { db } = await openSqliteDatabase(process.env);
try {
  initSqliteSchema(db);
  openCommunitySchema(db);

  let existing = null;
  if (existsSync(nodeFile)) {
    try { existing = JSON.parse(readFileSync(nodeFile, "utf8")); } catch { existing = null; }
  }
  if (existing?.id && existing.hostname === hostname && existing.userPort === publicPort &&
      db.prepare("SELECT id FROM community_nodes WHERE id=?").get(existing.id)) {
    console.log("[seed] reusing existing relay node");
  } else {
    const email = `relay@${hostname}`;
    let account = db.prepare("SELECT id FROM contributor_accounts WHERE email=?").get(email);
    if (!account) {
      const password = createHmac("sha256", process.env.APP_SECRET || "osmium-railway")
        .update("contributor:" + hostname).digest("hex");
      const created = await createContributorAccount(db, { email, password });
      if (!created.account) throw new Error("contributor account provisioning failed");
      account = created.account;
    }
    const relay = new CommunityRelay(db, {
      maskKey: process.env.APP_SECRET?.length >= 32 ? process.env.APP_SECRET : undefined
    });
    const node = await relay.create(account.id, {
      name: "railway-relay", ip: hostname, ddns: true,
      managementPort, userPort: publicPort,
      uploadLimitMbps: bandwidth, downloadLimitMbps: bandwidth
    });
    if (!node) throw new Error("relay node creation failed (hostname DNS not public?)");
    writeFileSync(nodeFile, JSON.stringify(node, null, 2) + "\n", { mode: 0o600 });
    console.log("[seed] created relay node for", hostname);
  }
} finally {
  db.close();
}
