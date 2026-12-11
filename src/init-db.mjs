import "dotenv/config";
import { openSqliteDatabase } from "./db-sqlite.mjs";
import { initSqliteSchema } from "./sqlite-schema.mjs";
import { createRedisClient } from "./hybrid-state-store.mjs";

async function main() {
    const { db, dbPath, driver } = await openSqliteDatabase(process.env);
    try {
        initSqliteSchema(db);
        const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all();
        console.log(`[OsmiumServer] SQLite initialized via ${driver}: ${dbPath} (${tables.length} tables ready).`);
    } finally {
        db.close();
    }

    const redis = createRedisClient(process.env);
    if (redis) {
        try {
            const pong = await redis.ping();
            console.log(`[OsmiumServer] Redis connected: ${pong}`);
        } finally {
            await redis.quit();
        }
    } else {
        console.log("[OsmiumServer] Redis disabled (REDIS_ENABLED=false); ephemeral cache stays in memory.");
    }
}

main().catch((err) => {
    console.error("[OsmiumServer] db:init failed:", err?.message || err);
    process.exit(1);
});
