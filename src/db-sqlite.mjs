import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { initSqliteSchema } from "./sqlite-schema.mjs";

const SRC_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = path.resolve(SRC_DIR, "..");

export function resolveSqliteDbPath(env) {
    const raw = typeof env?.SQLITE_DB_PATH === "string" && env.SQLITE_DB_PATH.trim()
        ? env.SQLITE_DB_PATH.trim()
        : "./data/osmium.db";
    if (raw === ":memory:") return ":memory:";
    return path.isAbsolute(raw) ? raw : path.resolve(PROJECT_ROOT, raw);
}





export async function openSqliteDatabase(env) {
    const dbPath = resolveSqliteDbPath(env);
    if (dbPath !== ":memory:") {
        fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
    }

    let db = null;
    let driver = "";

    try {
        const mod = await import("node:sqlite");
        if (typeof mod?.DatabaseSync === "function") {
            db = new mod.DatabaseSync(dbPath);
            driver = "node:sqlite";
        }
    } catch {
        
    }

    if (!db) {
        try {
            const mod = await import("better-sqlite3");
            const BetterSqlite3 = mod.default || mod;
            db = new BetterSqlite3(dbPath);
            driver = "better-sqlite3";
        } catch (err) {
            throw new Error(
                `No SQLite driver available. Use Node.js >= 22.5 (built-in node:sqlite) or install better-sqlite3. (${err?.message || err})`
            );
        }
    }

    
    if (dbPath !== ":memory:") {
        db.exec("PRAGMA journal_mode = WAL");
    }
    db.exec("PRAGMA synchronous = NORMAL");
    db.exec("PRAGMA foreign_keys = ON");
    db.exec("PRAGMA busy_timeout = 5000");
    db.exec("PRAGMA temp_store = MEMORY");
    db.exec("PRAGMA cache_size = -32000");

    return { db, dbPath, driver };
}

function normalizeParam(v) {
    if (v === undefined) return null;
    if (typeof v === "boolean") return v ? 1 : 0;
    return v;
}

function toPlainObject(row) {
    if (!row || typeof row !== "object") return row;
    return Object.assign({}, row);
}

class SqlitePreparedStatement {
    constructor(adapter, sql, params = []) {
        this._adapter = adapter;
        this._sql = String(sql || "").trim();
        this._params = params;
    }

    bind(...values) {
        return new SqlitePreparedStatement(this._adapter, this._sql, values.map(normalizeParam));
    }

    _getStmt() {
        return this._adapter._getCachedStmt(this._sql);
    }

    async first(colName) {
        const stmt = this._getStmt();
        const row = stmt.get(...this._params);
        if (!row) return null;
        const plain = toPlainObject(row);
        if (typeof colName === "string") {
            return Object.prototype.hasOwnProperty.call(plain, colName) ? plain[colName] : null;
        }
        return plain;
    }

    async all() {
        const stmt = this._getStmt();
        const rows = stmt.all(...this._params).map(toPlainObject);
        return {
            success: true,
            results: rows,
            meta: {
                rows_read: rows.length,
                rows_written: 0,
                changes: 0
            }
        };
    }

    async run() {
        const stmt = this._getStmt();
        const info = stmt.run(...this._params);
        const changes = Number(info?.changes || 0);
        return {
            success: true,
            results: [],
            meta: {
                rows_read: 0,
                rows_written: changes,
                changes,
                last_row_id: Number(info?.lastInsertRowid || 0)
            }
        };
    }
}

export class SqliteD1Adapter {
    constructor(db, dbPath = "", driver = "sqlite") {
        this.db = db;
        this.dbPath = dbPath;
        this.driver = driver;
        this._stmtCache = new Map();
        this._schemaReady = false;
    }

    _getCachedStmt(sql) {
        let stmt = this._stmtCache.get(sql);
        if (!stmt) {
            stmt = this.db.prepare(sql);
            if (this._stmtCache.size < 512) {
                this._stmtCache.set(sql, stmt);
            }
        }
        return stmt;
    }

    async ensureSchema() {
        if (this._schemaReady) return;
        initSqliteSchema(this.db);
        this._schemaReady = true;
    }

    prepare(sql) {
        return new SqlitePreparedStatement(this, sql, []);
    }

    async batch(statements) {
        if (!Array.isArray(statements) || statements.length === 0) return [];
        const out = [];
        this.db.exec("BEGIN IMMEDIATE");
        try {
            for (const s of statements) {
                const sql = s._sql;
                const stmt = this._getCachedStmt(sql);
                const isSelect = /^\s*(SELECT|PRAGMA|WITH)\b/i.test(sql);
                if (isSelect) {
                    const rows = stmt.all(...s._params).map(toPlainObject);
                    out.push({
                        success: true,
                        results: rows,
                        meta: { rows_read: rows.length, rows_written: 0, changes: 0 }
                    });
                } else {
                    const info = stmt.run(...s._params);
                    const changes = Number(info?.changes || 0);
                    out.push({
                        success: true,
                        results: [],
                        meta: {
                            rows_read: 0,
                            rows_written: changes,
                            changes,
                            last_row_id: Number(info?.lastInsertRowid || 0)
                        }
                    });
                }
            }
            this.db.exec("COMMIT");
            return out;
        } catch (err) {
            try { this.db.exec("ROLLBACK"); } catch {}
            throw err;
        }
    }

    async close() {
        this._stmtCache.clear();
        try {
            this.db.close();
        } catch {}
    }
}
