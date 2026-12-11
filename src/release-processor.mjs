import "dotenv/config";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { openReleaseProcessor } from "./release/file-processor.mjs";
import { openReleaseStore, readReleaseKey } from "./release/data.mjs";
import { openReleaseObjects } from "./release/objects.mjs";
import { processorOrigin } from "./release/processor-protocol.mjs";
import { createRuntimeSettings } from "./runtime-settings.mjs";

const env = { ...process.env };
env.RUNTIME_SETTINGS = createRuntimeSettings(env);
if (process.argv[2] === "--configure-r2") {
  const db = new DatabaseSync(":memory:");
  const store = openReleaseStore(db, readReleaseKey(env));
  const objects = openReleaseObjects(store, env, processorOrigin(env.OSMIUM_RELEASE_CONTROLLER_ORIGIN));
  try {
    const config = JSON.parse(readFileSync(0, "utf8"));
    await objects.bind(config, () => {});
    console.log("Release processor R2 binding verified");
  } finally {
    await objects.close();
    db.close();
  }
} else {
  const port = Number(env.OSMIUM_RELEASE_PROCESSOR_PORT || 48788);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Invalid release processor port");
  const processor = await openReleaseProcessor(env);
  const server = createServer(processor.handle);
  server.requestTimeout = 90_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  server.listen(port, "127.0.0.1", () => console.log("Release processor ready"));
  const shutdown = () => {
    server.close();
    void processor.close().then(() => process.exit(0), () => process.exit(1));
  };
  process.once("SIGTERM", shutdown);
  process.once("SIGINT", shutdown);
}
