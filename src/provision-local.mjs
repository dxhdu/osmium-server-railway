import "dotenv/config";
import { openSqliteDatabase, SqliteD1Adapter } from "./db-sqlite.mjs";
import { initSqliteSchema } from "./sqlite-schema.mjs";
import { provisionAppAccount } from "./core.mjs";
import { openCommunitySchema } from "./community-relay.mjs";
import { createContributorAccount } from "./security/contributor-accounts.mjs";

async function main() {
  const kind = process.argv[2];
  if (!["app", "contributor"].includes(kind) || process.stdin.isTTY) {
    throw new Error("Use node src/provision-local.mjs app|contributor with JSON credentials on standard input");
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of process.stdin) {
    size += chunk.length;
    if (size > 4096) throw new Error("Account input is too large");
    chunks.push(chunk);
  }
  const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  const { db, dbPath, driver } = await openSqliteDatabase(process.env);
  try {
    if (kind === "app") {
      initSqliteSchema(db);
      const adapter = new SqliteD1Adapter(db, dbPath, driver);
      adapter._schemaReady = true;
      console.log(await provisionAppAccount({ ...process.env, DB: adapter }, input));
    } else {
      openCommunitySchema(db);
      const { account } = await createContributorAccount(db, input);
      if (!account) throw new Error("Account provisioning failed");
      console.log(account.id);
    }
  } finally {
    db.close();
  }
}

main().catch(() => {
  console.error("Local account provisioning failed. Check the input, configuration and existing account.");
  process.exitCode = 1;
});
