import "dotenv/config";
import { openSqliteDatabase } from "../db-sqlite.mjs";
import { openReleaseStore, readReleaseKey, releaseEmail } from "./data.mjs";

if (process.argv.length !== 3) throw new Error("Provide one administrator email address");
const email = releaseEmail(process.argv[2]);
const { db } = await openSqliteDatabase(process.env);
try {
  const store = openReleaseStore(db, readReleaseKey(process.env));
  const account = await store.prepareAccount(email, "admin");
  store.transaction(() => {
    const existing = store.byEmail(email);
    if (existing) {
      if (existing.role !== "admin") throw new Error("Address already belongs to a collaborator");
      console.log("Release administrator already provisioned");
      return;
    }
    store.insertAccount(account);
    store.audit("account.provisioned", account.id, 201, { source: "provision-admin" });
    console.log("Release administrator provisioned");
  });
} finally { db.close(); }
