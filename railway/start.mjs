// Supervisor for the Railway single-service deployment:
// seed -> main server + proxy -> relay (after main /health responds).
// If any child exits, the rest are stopped and the container exits so
// Railway restarts the whole unit.
import { spawn } from "node:child_process";
import { dirname, join } from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const env = { ...process.env };
env.OSMIUM_RAILWAY_RELAY = "1";
if (!env.PUBLIC_ORIGIN && env.RAILWAY_PUBLIC_DOMAIN) {
  env.PUBLIC_ORIGIN = `https://${env.RAILWAY_PUBLIC_DOMAIN}`;
}
if (!env.PUBLIC_ORIGIN) {
  console.error("[start] PUBLIC_ORIGIN (or RAILWAY_PUBLIC_DOMAIN) is required");
  process.exit(1);
}
env.PUBLIC_ORIGIN = env.PUBLIC_ORIGIN.replace(/\/+$/, "");
env.CONTRIBUTOR_ORIGIN ||= env.PUBLIC_ORIGIN;
env.DATA_DIR ||= env.SQLITE_DB_PATH ? dirname(env.SQLITE_DB_PATH) : "/app/data";
env.SQLITE_DB_PATH ||= join(env.DATA_DIR, "osmium.db");
env.REDIS_ENABLED ||= "false";
env.MAIN_PORT ||= "18787";
env.RELAY_LISTEN_PORT ||= "49383";
env.RELAY_MANAGEMENT_PORT ||= "49385";
env.RELAY_CONTROL_ORIGIN_FILE ||= join(env.DATA_DIR, "control-origin.json");
env.RELAY_CONFIG_FILE ||= join(env.DATA_DIR, "relay", "node.json");
env.RELAY_DATA_DIR ||= join(env.DATA_DIR, "relay-data");
env.RELAY_MAIN_ORIGIN ||= env.PUBLIC_ORIGIN;
env.RELAY_AUTO_UPDATE ||= "false";

const children = new Map();
let stopping = false;
let seeding = true;

function run(name, args, extraEnv = {}) {
  const child = spawn(process.execPath, args, {
    cwd: root, env: { ...env, ...extraEnv }, stdio: ["ignore", "pipe", "pipe"]
  });
  children.set(name, child);
  for (const stream of [child.stdout, child.stderr]) {
    let buffer = "";
    stream.on("data", chunk => {
      buffer += chunk;
      const lines = buffer.split("\n");
      buffer = lines.pop();
      for (const line of lines) if (line) console.log(`[${name}] ${line}`);
    });
  }
  child.on("exit", (code, signal) => {
    children.delete(name);
    if (!stopping && !seeding) {
      console.error(`[start] ${name} exited (code=${code} signal=${signal}); stopping all`);
      shutdown(code || 1);
    }
  });
  return child;
}

function shutdown(code) {
  if (stopping) return;
  stopping = true;
  for (const child of children.values()) child.kill("SIGTERM");
  setTimeout(() => process.exit(code), 3000).unref();
  if (!children.size) process.exit(code);
}
process.on("SIGTERM", () => shutdown(0));
process.on("SIGINT", () => shutdown(0));

// 1. Seed node + control-origin before the main server opens the DB.
await new Promise((resolve, reject) => {
  const seed = run("seed", ["railway/seed.mjs"]);
  seed.on("exit", code => code === 0 ? resolve() : reject(new Error(`seed exited ${code}`)));
}).catch(error => { console.error("[start]", error.message); process.exit(1); });
children.delete("seed");
seeding = false;

// 2. Main server (loopback only) + single-port proxy.
run("main", ["src/server.mjs"], { HOST: "127.0.0.1", PORT: env.MAIN_PORT });
run("proxy", ["railway/proxy.mjs"]);

// 3. Relay once the main server answers /health.
const deadline = Date.now() + 60_000;
for (;;) {
  try {
    const res = await fetch(`http://127.0.0.1:${env.MAIN_PORT}/health`);
    if (res.ok) break;
  } catch {}
  if (Date.now() > deadline) { console.error("[start] main server did not become healthy"); shutdown(1); break; }
  await new Promise(resolve => setTimeout(resolve, 1000));
}
if (!stopping) {
  try { env.RELAY_EDGE_IP = JSON.parse(readFileSync(env.RELAY_CONTROL_ORIGIN_FILE, "utf8")).address; } catch {}
  run("relay", ["OsmiumRelay/src/node.mjs"]);
}
