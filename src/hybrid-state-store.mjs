import Redis from "ioredis";






const TABLE_SPECS = Object.freeze({
    
    system_kv: {
        backend: "sqlite",
        pk: ["k"],
        cols: ["k", "v"],
        defaults: {}
    },
    user_locks: {
        backend: "sqlite",
        pk: ["user_id"],
        cols: ["user_id", "locked_at"],
        defaults: {}
    },
    device_blacklist: {
        backend: "sqlite",
        pk: ["host_device_id", "target_key"],
        cols: ["host_device_id", "target_key"],
        defaults: {}
    },
    user_seen_devices: {
        backend: "sqlite",
        pk: ["user_id", "device_id"],
        cols: [
            "user_id", "device_id", "raw_device_name", "custom_name", "os_version",
            "last_ip", "last_active_at", "allow_remote_power", "wol_macs_json",
            "wol_broadcasts_json", "wol_ready", "last_raw_ip", "allow_quick_launch"
        ],
        defaults: {
            custom_name: null,
            allow_remote_power: 0,
            wol_macs_json: "[]",
            wol_broadcasts_json: "[]",
            wol_ready: 0,
            last_raw_ip: "",
            allow_quick_launch: 0
        }
    },
    device_id_claims: {
        backend: "sqlite",
        pk: ["device_id"],
        cols: ["device_id", "secret_hmac", "owner_user_id", "updated_at"],
        defaults: { owner_user_id: "" }
    },

    
    d1_daily_usage: {
        backend: "redis",
        pk: ["utc_date"],
        cols: ["utc_date", "reads", "writes", "tripped"],
        defaults: { reads: 0, writes: 0, tripped: 0 },
        defaultTtlMs: 3 * 24 * 3600 * 1000
    },
    user_daily_quotas: {
        backend: "redis",
        pk: ["utc_date", "user_id"],
        cols: ["utc_date", "user_id", "ops"],
        defaults: { ops: 0 },
        defaultTtlMs: 2 * 24 * 3600 * 1000
    },
    ltoken_sessions: {
        backend: "redis",
        pk: ["user_id", "device_id"],
        cols: ["user_id", "device_id", "ltoken", "expires_at", "token_scope"],
        defaults: { token_scope: "client" },
        ttlCol: "expires_at",
        defaultTtlMs: 24 * 3600 * 1000
    },
    challenges: {
        backend: "redis",
        pk: ["id"],
        cols: ["id", "action", "payload_enc", "csrf_token", "secret_hash", "status", "expires_at"],
        defaults: {},
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    challenge_results: {
        backend: "redis",
        pk: ["challenge_id"],
        cols: ["challenge_id", "secret_hash", "status_code", "body_json", "expires_at", "ticket"],
        defaults: { ticket: "" },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    result_tickets: {
        backend: "redis",
        pk: ["ticket"],
        cols: ["ticket", "status_code", "body_json", "expires_at", "challenge_id"],
        defaults: { challenge_id: "" },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    otp_codes: {
        backend: "redis",
        pk: ["scope_key"],
        cols: ["scope_key", "code_hash", "attempts", "expires_at", "last_sent_at"],
        defaults: { attempts: 0 },
        ttlCol: "expires_at",
        defaultTtlMs: 15 * 60 * 1000
    },
    account_action_cooldowns: {
        backend: "redis",
        pk: ["scope_key"],
        cols: ["scope_key", "last_at"],
        defaults: {},
        defaultTtlMs: 24 * 3600 * 1000
    },
    controller_cooldowns: {
        backend: "redis",
        pk: ["device_id"],
        cols: ["device_id", "expires_at"],
        defaults: {},
        ttlCol: "expires_at",
        defaultTtlMs: 60 * 1000
    },
    active_sessions: {
        backend: "redis",
        pk: ["session_id"],
        cols: ["session_id", "payload_json"],
        defaults: {},
        defaultTtlMs: 12 * 3600 * 1000
    },
    pending_sessions: {
        backend: "redis",
        pk: ["session_id"],
        cols: ["session_id", "payload_json", "created_at"],
        defaults: {},
        defaultTtlMs: 5 * 60 * 1000
    },
    qr_login_sessions: {
        backend: "redis",
        pk: ["qr_id"],
        cols: [
            "qr_id", "pc_secret_hash", "nonce", "ts_sec", "exp_sec",
            "pc_device_id", "pc_device_name", "pc_os_version", "pc_ip", "pc_geo",
            "pc_device_secret_hmac", "status", "channel", "ext_nonce_hash",
            "mobile_user_id", "mobile_device_id", "mobile_username", "mobile_avatar_enc",
            "scan_token_hash", "scan_nonce", "confirm_token_hash", "confirm_unlock_at",
            "pc_token_payload_enc", "created_at", "expires_at", "updated_at"
        ],
        defaults: {
            pc_device_secret_hmac: "",
            channel: "",
            ext_nonce_hash: null,
            mobile_user_id: null,
            mobile_device_id: null,
            mobile_username: null,
            mobile_avatar_enc: null,
            scan_token_hash: null,
            scan_nonce: null,
            confirm_token_hash: null,
            confirm_unlock_at: 0,
            pc_token_payload_enc: null
        },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    oauth_login_sessions: {
        backend: "redis",
        pk: ["state"],
        cols: [
            "state", "provider", "platform", "intent", "bind_user_id",
            "poll_secret_hash", "device_id", "device_name", "os_version", "ip",
            "device_secret_hmac", "launch_token_hash", "browser_nonce_hash",
            "pkce_verifier", "web_finish_code_hash", "launched", "status",
            "result_enc", "error_code", "created_at", "expires_at"
        ],
        defaults: {
            intent: "login",
            bind_user_id: "",
            device_secret_hmac: "",
            launch_token_hash: "",
            browser_nonce_hash: "",
            pkce_verifier: "",
            web_finish_code_hash: "",
            launched: 0,
            result_enc: null,
            error_code: 0
        },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    totp_setup_sessions: {
        backend: "redis",
        pk: ["setup_token"],
        cols: ["setup_token", "user_id", "secret_enc", "attempts", "expires_at"],
        defaults: { attempts: 0 },
        ttlCol: "expires_at",
        defaultTtlMs: 15 * 60 * 1000
    },
    two_fa_login_sessions: {
        backend: "redis",
        pk: ["token"],
        cols: [
            "token", "user_id", "device_id", "device_name", "os_version", "ip",
            "failed_attempts", "captcha_required", "token_scope", "device_secret_hmac",
            "created_at", "expires_at"
        ],
        defaults: {
            failed_attempts: 0,
            captcha_required: 0,
            token_scope: "client",
            device_secret_hmac: ""
        },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    },
    recovery_lookup_sessions: {
        backend: "redis",
        pk: ["token"],
        cols: [
            "token", "user_id", "client_ip", "lookup_kind", "failed_attempts",
            "created_at", "expires_at"
        ],
        defaults: {
            user_id: "",
            lookup_kind: "primary",
            failed_attempts: 0
        },
        ttlCol: "expires_at",
        defaultTtlMs: 10 * 60 * 1000
    }
});

export function createRedisClient(env) {
    const enabled = String(env?.REDIS_ENABLED ?? "true").trim().toLowerCase() !== "false";
    if (!enabled) return null;
    const prefix = (env.REDIS_KEY_PREFIX || "osmium:").trim();
    const rawUrl = (env.REDIS_URL || "").trim();
    const commonOpts = {
        keyPrefix: prefix,
        maxRetriesPerRequest: 3,
        enableReadyCheck: true,
        lazyConnect: false,
        retryStrategy(times) {
            return Math.min(times * 200, 3000);
        }
    };
    if (rawUrl) {
        return new Redis(rawUrl, commonOpts);
    }
    const host = (env.REDIS_HOST || "127.0.0.1").trim();
    const port = Number.parseInt(env.REDIS_PORT || "6379", 10) || 6379;
    const db = Number.parseInt(env.REDIS_DB || "0", 10) || 0;
    const password = env.REDIS_PASSWORD ? String(env.REDIS_PASSWORD) : undefined;
    return new Redis({
        host,
        port,
        db,
        password,
        ...commonOpts
    });
}

function makePkKey(spec, row) {
    return spec.pk.map((col) => String(row[col] ?? "")).join("\u001f");
}

function makeCursor(rows, rowsRead = 0, rowsWritten = 0) {
    const arr = Array.isArray(rows) ? rows : [];
    return {
        rowsRead,
        rowsWritten,
        toArray() {
            return arr;
        },
        one() {
            if (arr.length === 0) throw new Error("Expected one row, got none");
            return arr[0];
        },
        [Symbol.iterator]() {
            return arr[Symbol.iterator]();
        }
    };
}

function splitTopLevel(str, delimiter = ",") {
    const parts = [];
    let depth = 0;
    let inQuote = false;
    let cur = "";
    const isWordDelim = /^[A-Z]+$/i.test(delimiter);
    for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (ch === "'") {
            if (inQuote && str[i + 1] === "'") {
                cur += "''";
                i++;
                continue;
            }
            inQuote = !inQuote;
            cur += ch;
            continue;
        }
        if (!inQuote) {
            if (ch === "(") depth++;
            else if (ch === ")") depth--;
            if (depth === 0) {
                if (!isWordDelim && str.startsWith(delimiter, i)) {
                    parts.push(cur.trim());
                    cur = "";
                    i += delimiter.length - 1;
                    continue;
                }
                if (isWordDelim) {
                    const slice = str.slice(i);
                    const rx = new RegExp(`^${delimiter}(?=[\\s(])`, "i");
                    const prevOk = i === 0 || /[\s)]/.test(str[i - 1]);
                    if (prevOk && rx.test(slice)) {
                        parts.push(cur.trim());
                        cur = "";
                        i += delimiter.length - 1;
                        continue;
                    }
                }
            }
        }
        cur += ch;
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
}

function stripOuterParens(expr) {
    let s = expr.trim();
    while (s.startsWith("(") && s.endsWith(")")) {
        let depth = 0;
        let inQuote = false;
        let closesAtEnd = true;
        for (let i = 0; i < s.length; i++) {
            const ch = s[i];
            if (ch === "'") {
                if (inQuote && s[i + 1] === "'") { i++; continue; }
                inQuote = !inQuote;
            } else if (!inQuote) {
                if (ch === "(") depth++;
                else if (ch === ")") {
                    depth--;
                    if (depth === 0 && i < s.length - 1) {
                        closesAtEnd = false;
                        break;
                    }
                }
            }
        }
        if (closesAtEnd) s = s.slice(1, -1).trim();
        else break;
    }
    return s;
}

function parseLiteralOrParam(token, ctx) {
    const t = token.trim();
    if (t === "?") return ctx.params[ctx.idx++];
    if (/^NULL$/i.test(t)) return null;
    if (t.startsWith("'") && t.endsWith("'")) {
        return t.slice(1, -1).replace(/''/g, "'");
    }
    if (/^-?\d+(?:\.\d+)?$/.test(t)) return Number(t);
    return undefined;
}

function sqlLikeMatch(value, pattern) {
    if (value === null || value === undefined || pattern === null || pattern === undefined) return false;
    const s = String(value).toLowerCase();
    const p = String(pattern).toLowerCase();
    let si = 0, pi = 0, starIdx = -1, matchIdx = 0;
    while (si < s.length) {
        if (pi < p.length && (p[pi] === "_" || p[pi] === s[si])) {
            si++;
            pi++;
        } else if (pi < p.length && p[pi] === "%") {
            starIdx = pi++;
            matchIdx = si;
        } else if (starIdx !== -1) {
            pi = starIdx + 1;
            si = ++matchIdx;
        } else {
            return false;
        }
    }
    while (pi < p.length && p[pi] === "%") pi++;
    return pi === p.length;
}

function compareSql(a, b) {
    if (a === b) return 0;
    if (a === null || a === undefined) return -1;
    if (b === null || b === undefined) return 1;
    if (typeof a === "number" && typeof b === "number") return a - b;
    const na = Number(a);
    const nb = Number(b);
    if (typeof a !== "boolean" && typeof b !== "boolean" && String(a).trim() !== "" && String(b).trim() !== "" && Number.isFinite(na) && Number.isFinite(nb) && (typeof a === "number" || typeof b === "number")) {
        return na - nb;
    }
    const sa = String(a);
    const sb = String(b);
    return sa < sb ? -1 : (sa > sb ? 1 : 0);
}

function compileWhere(whereStr, ctx, store) {
    if (!whereStr || !whereStr.trim()) return () => true;
    const expr = stripOuterParens(whereStr);

    const orParts = splitTopLevel(expr, "OR");
    if (orParts.length > 1) {
        const fns = orParts.map((p) => compileWhere(p, ctx, store));
        return (row) => fns.some((fn) => fn(row));
    }

    const andParts = splitTopLevel(expr, "AND");
    if (andParts.length > 1) {
        const fns = andParts.map((p) => compileWhere(p, ctx, store));
        return (row) => fns.every((fn) => fn(row));
    }

    let m = expr.match(/^([a-zA-Z0-9_]+)\s+(NOT\s+)?IN\s*\(\s*(SELECT\s+[\s\S]+)\s*\)$/i);
    if (m) {
        const col = m[1];
        const negated = Boolean(m[2]);
        const subSql = m[3];
        const subQCount = (subSql.match(/\?/g) || []).length;
        const subParams = ctx.params.slice(ctx.idx, ctx.idx + subQCount);
        ctx.idx += subQCount;
        const subRows = store.exec(subSql, ...subParams).toArray();
        const subKey = subRows.length > 0 ? Object.keys(subRows[0])[0] : col;
        const set = new Set(subRows.map((r) => String(r[subKey] ?? "")));
        return (row) => {
            const hit = set.has(String(row[col] ?? ""));
            return negated ? !hit : hit;
        };
    }

    m = expr.match(/^([a-zA-Z0-9_]+)\s+(NOT\s+)?IN\s*\(([\s\S]+)\)$/i);
    if (m) {
        const col = m[1];
        const negated = Boolean(m[2]);
        const vals = splitTopLevel(m[3], ",").map((tok) => parseLiteralOrParam(tok, ctx));
        return (row) => {
            const v = row[col];
            const hit = vals.some((item) => compareSql(v, item) === 0);
            return negated ? !hit : hit;
        };
    }

    m = expr.match(/^([a-zA-Z0-9_]+)\s+IS\s+(NOT\s+)?NULL$/i);
    if (m) {
        const col = m[1];
        const notNull = Boolean(m[2]);
        return (row) => (notNull ? row[col] !== null && row[col] !== undefined : row[col] === null || row[col] === undefined);
    }

    m = expr.match(/^([a-zA-Z0-9_]+)\s+LIKE\s+([\s\S]+)$/i);
    if (m) {
        const col = m[1];
        const pat = parseLiteralOrParam(m[2], ctx);
        return (row) => sqlLikeMatch(row[col], pat);
    }

    m = expr.match(/^([a-zA-Z0-9_]+)\s*(<=|>=|!=|<>|=|<|>)\s*([\s\S]+)$/);
    if (m) {
        const col = m[1];
        const op = m[2];
        const rhs = parseLiteralOrParam(m[3], ctx);
        return (row) => {
            const lhs = row[col];
            if (lhs === null || lhs === undefined || rhs === null || rhs === undefined) {
                return false;
            }
            const c = compareSql(lhs, rhs);
            if (op === "=") return c === 0;
            if (op === "!=" || op === "<>") return c !== 0;
            if (op === "<") return c < 0;
            if (op === "<=") return c <= 0;
            if (op === ">") return c > 0;
            if (op === ">=") return c >= 0;
            return false;
        };
    }

    throw new Error(`[HybridStateStore] Unsupported WHERE expression: ${expr}`);
}

function compileAssignments(setClause, ctx) {
    const items = splitTopLevel(setClause, ",");
    const compiled = [];
    for (const item of items) {
        const eqIdx = item.indexOf("=");
        if (eqIdx <= 0) throw new Error(`[HybridStateStore] Bad assignment: ${item}`);
        const targetCol = item.slice(0, eqIdx).trim();
        const rhsRaw = item.slice(eqIdx + 1).trim();

        let m = rhsRaw.match(
            /^CASE\s+WHEN\s+([a-zA-Z0-9_]+)\s*\+\s*(\d+)\s*>=\s*\?\s+THEN\s+(\d+)\s+ELSE\s+([a-zA-Z0-9_]+)\s+END$/i
        );
        if (m) {
            const lhsCol = m[1];
            const addNum = Number(m[2]);
            const threshold = Number(ctx.params[ctx.idx++]);
            const thenVal = Number(m[3]);
            const elseCol = m[4];
            compiled.push((prevRow, targetRow) => {
                targetRow[targetCol] = Number(prevRow[lhsCol] || 0) + addNum >= threshold ? thenVal : prevRow[elseCol];
            });
            continue;
        }

        m = rhsRaw.match(/^MAX\s*\(\s*([^,]+)\s*,\s*([^)]+)\s*\)$/i);
        if (m) {
            const evalArg = (argRaw) => {
                const a = argRaw.trim();
                const lit = parseLiteralOrParam(a, ctx);
                if (lit !== undefined) return () => Number(lit || 0);
                const ex = a.match(/^excluded\.([a-zA-Z0-9_]+)$/i);
                if (ex) return (_prevRow, excluded) => Number(excluded?.[ex[1]] || 0);
                const tblCol = a.includes(".") ? a.split(".").pop() : a;
                return (prevRow) => Number(prevRow[tblCol] || 0);
            };
            const fnA = evalArg(m[1]);
            const fnB = evalArg(m[2]);
            compiled.push((prevRow, targetRow, excluded) => {
                targetRow[targetCol] = Math.max(fnA(prevRow, excluded), fnB(prevRow, excluded));
            });
            continue;
        }

        m = rhsRaw.match(/^([a-zA-Z0-9_]+)\s*\+\s*(\?|\d+)$/);
        if (m) {
            const srcCol = m[1];
            const delta = m[2] === "?" ? Number(ctx.params[ctx.idx++] || 0) : Number(m[2]);
            compiled.push((prevRow, targetRow) => {
                targetRow[targetCol] = Number(prevRow[srcCol] || 0) + delta;
            });
            continue;
        }

        m = rhsRaw.match(/^excluded\.([a-zA-Z0-9_]+)$/i);
        if (m) {
            const exCol = m[1];
            compiled.push((_prevRow, targetRow, excluded) => {
                targetRow[targetCol] = excluded[exCol];
            });
            continue;
        }

        const val = parseLiteralOrParam(rhsRaw, ctx);
        if (val !== undefined) {
            compiled.push((_prevRow, targetRow) => {
                targetRow[targetCol] = val;
            });
            continue;
        }

        throw new Error(`[HybridStateStore] Unsupported SET expression: ${targetCol} = ${rhsRaw}`);
    }
    return compiled;
}






export class HybridStateStore {
    constructor(sqliteDb, redisClient) {
        this.sqliteDb = sqliteDb;
        this.redis = redisClient;
        this.tables = new Map();
        for (const name of Object.keys(TABLE_SPECS)) {
            this.tables.set(name, new Map());
        }
        this._stmtCache = new Map();
        this._pendingWrites = new Set();
        this._writeChains = new Map();
    }

    _getSqliteStmt(sql) {
        let stmt = this._stmtCache.get(sql);
        if (!stmt) {
            stmt = this.sqliteDb.prepare(sql);
            this._stmtCache.set(sql, stmt);
        }
        return stmt;
    }

    _enqueueRedis(key, fn) {
        const prev = this._writeChains.get(key) || Promise.resolve();
        const next = prev
            .then(fn)
            .catch((err) => {
                console.error(`[HybridStateStore] Redis write-through error (${key}):`, err?.message || err);
            });
        this._writeChains.set(key, next);
        this._pendingWrites.add(next);
        next.finally(() => {
            this._pendingWrites.delete(next);
            if (this._writeChains.get(key) === next) {
                this._writeChains.delete(key);
            }
        });
    }

    async flush() {
        while (this._pendingWrites.size > 0) {
            await Promise.allSettled(Array.from(this._pendingWrites));
        }
    }

    async hydrate() {
        const now = Date.now();
        
        if (this.sqliteDb) {
            for (const [tableName, spec] of Object.entries(TABLE_SPECS)) {
                if (spec.backend !== "sqlite") continue;
                const rows = this._getSqliteStmt(`SELECT ${spec.cols.join(", ")} FROM ${tableName}`).all();
                const tbl = this.tables.get(tableName);
                tbl.clear();
                for (const r of rows) {
                    const row = { ...spec.defaults, ...r };
                    tbl.set(makePkKey(spec, row), row);
                }
            }
        }

        
        if (this.redis) {
            for (const [tableName, spec] of Object.entries(TABLE_SPECS)) {
                if (spec.backend !== "redis") continue;
                const idxKey = `idx:${tableName}`;
                const pkKeys = await this.redis.smembers(idxKey);
                if (!pkKeys || pkKeys.length === 0) continue;

                const tbl = this.tables.get(tableName);
                const staleMembers = [];
                const BATCH = 500;
                for (let offset = 0; offset < pkKeys.length; offset += BATCH) {
                    const keySlice = pkKeys.slice(offset, offset + BATCH);
                    const dataKeys = keySlice.map((pk) => `st:${tableName}:${pk}`);
                    const rawVals = await this.redis.mget(...dataKeys);

                    for (let i = 0; i < keySlice.length; i++) {
                        const raw = rawVals[i];
                        if (!raw) {
                            staleMembers.push(keySlice[i]);
                            continue;
                        }
                        try {
                            const parsed = JSON.parse(raw);
                            if (spec.ttlCol && Number(parsed[spec.ttlCol] || 0) > 0 && Number(parsed[spec.ttlCol]) <= now) {
                                staleMembers.push(keySlice[i]);
                                continue;
                            }
                            tbl.set(keySlice[i], { ...spec.defaults, ...parsed });
                        } catch {
                            staleMembers.push(keySlice[i]);
                        }
                    }
                }

                for (let offset = 0; offset < staleMembers.length; offset += BATCH) {
                    try { await this.redis.srem(idxKey, ...staleMembers.slice(offset, offset + BATCH)); } catch {}
                }
            }
        }
    }

    _persistUpsert(tableName, pkKey, rowSnapshot) {
        const spec = TABLE_SPECS[tableName];
        if (!spec) return;
        const copy = { ...rowSnapshot };

        if (spec.backend === "sqlite" && this.sqliteDb) {
            const cols = spec.cols;
            const placeholders = cols.map(() => "?").join(", ");
            const nonPk = cols.filter((c) => !spec.pk.includes(c));
            const sql = nonPk.length > 0
                ? `INSERT INTO ${tableName} (${cols.join(", ")}) VALUES (${placeholders}) ON CONFLICT(${spec.pk.join(", ")}) DO UPDATE SET ${nonPk.map((c) => `${c} = excluded.${c}`).join(", ")}`
                : `INSERT OR IGNORE INTO ${tableName} (${cols.join(", ")}) VALUES (${placeholders})`;
            const vals = cols.map((c) => {
                const v = copy[c] === undefined ? (spec.defaults[c] ?? null) : copy[c];
                return typeof v === "boolean" ? (v ? 1 : 0) : v;
            });
            try {
                this._getSqliteStmt(sql).run(...vals);
            } catch (err) {
                console.error(`[HybridStateStore] SQLite upsert error (${tableName}):`, err?.message || err);
            }
            return;
        }

        if (spec.backend === "redis" && this.redis) {
            let ttlMs = spec.defaultTtlMs || 3600 * 1000;
            if (spec.ttlCol && Number(copy[spec.ttlCol] || 0) > 0) {
                ttlMs = Math.max(5000, Number(copy[spec.ttlCol]) - Date.now() + 5000);
            }
            const dataKey = `st:${tableName}:${pkKey}`;
            const idxKey = `idx:${tableName}`;
            const serialized = JSON.stringify(copy);
            this._enqueueRedis(`${tableName}:${pkKey}`, async () => {
                const pipe = this.redis.pipeline();
                pipe.set(dataKey, serialized, "PX", Math.floor(ttlMs));
                pipe.sadd(idxKey, pkKey);
                await pipe.exec();
            });
        }
    }

    _persistDelete(tableName, pkKey, rowSnapshot) {
        const spec = TABLE_SPECS[tableName];
        if (!spec) return;

        if (spec.backend === "sqlite" && this.sqliteDb) {
            const where = spec.pk.map((c) => `${c} = ?`).join(" AND ");
            const vals = spec.pk.map((c) => rowSnapshot[c]);
            try {
                this._getSqliteStmt(`DELETE FROM ${tableName} WHERE ${where}`).run(...vals);
            } catch (err) {
                console.error(`[HybridStateStore] SQLite delete error (${tableName}):`, err?.message || err);
            }
            return;
        }

        if (spec.backend === "redis" && this.redis) {
            const dataKey = `st:${tableName}:${pkKey}`;
            const idxKey = `idx:${tableName}`;
            this._enqueueRedis(`${tableName}:${pkKey}`, async () => {
                const pipe = this.redis.pipeline();
                pipe.del(dataKey);
                pipe.srem(idxKey, pkKey);
                await pipe.exec();
            });
        }
    }

    exec(rawSql, ...params) {
        const sql = String(rawSql || "").trim();
        if (!sql) return makeCursor([], 0, 0);

        if (/^(CREATE|ALTER|PRAGMA|DROP)\b/i.test(sql)) {
            return makeCursor([], 0, 0);
        }

        const ctx = { params, idx: 0 };

        
        let m = sql.match(
            /^SELECT\s+([\s\S]+?)\s+FROM\s+([a-zA-Z0-9_]+)(?:\s+WHERE\s+([\s\S]+?))?(?:\s+ORDER\s+BY\s+([a-zA-Z0-9_]+)\s*(ASC|DESC)?)?(?:\s+LIMIT\s+(\?|\d+))?\s*;?$/i
        );
        if (m) {
            const colsRaw = m[1].trim();
            const tableName = m[2];
            const whereClause = m[3] || "";
            const orderCol = m[4] || "";
            const orderDir = (m[5] || "ASC").toUpperCase();
            const limitRaw = m[6] || "";

            const tbl = this.tables.get(tableName);
            if (!tbl) throw new Error(`[HybridStateStore] Unknown table in SELECT: ${tableName}`);

            const pred = compileWhere(whereClause, ctx, this);
            const limit = limitRaw ? (limitRaw === "?" ? Number(ctx.params[ctx.idx++]) : Number(limitRaw)) : -1;

            let matched = [];
            for (const row of tbl.values()) {
                if (pred(row)) matched.push(row);
            }
            if (orderCol) {
                matched.sort((a, b) => {
                    const cmp = compareSql(a[orderCol], b[orderCol]);
                    return orderDir === "DESC" ? -cmp : cmp;
                });
            }
            if (limit >= 0 && matched.length > limit) {
                matched = matched.slice(0, limit);
            }

            const out = matched.map((row) => {
                if (colsRaw === "*") return { ...row };
                if (colsRaw === "1") return { "1": 1 };
                const obj = {};
                for (const colToken of splitTopLevel(colsRaw, ",")) {
                    const aliasMatch = colToken.match(/^(.+?)\s+AS\s+([a-zA-Z0-9_]+)$/i);
                    if (aliasMatch) {
                        const src = aliasMatch[1].trim();
                        obj[aliasMatch[2]] = src === "1" ? 1 : row[src];
                    } else {
                        obj[colToken] = row[colToken];
                    }
                }
                return obj;
            });
            return makeCursor(out, matched.length, 0);
        }

        
        m = sql.match(
            /^INSERT\s+(OR\s+IGNORE\s+)?INTO\s+([a-zA-Z0-9_]+)\s*\(([\s\S]+?)\)\s*VALUES\s*\(([\s\S]+?)\)(?:\s+ON\s+CONFLICT\s*\([^)]+\)\s+DO\s+UPDATE\s+SET\s+([\s\S]+))?\s*;?$/i
        );
        if (m) {
            const orIgnore = Boolean(m[1]);
            const tableName = m[2];
            const colNames = splitTopLevel(m[3], ",").map((c) => c.trim());
            const valTokens = splitTopLevel(m[4], ",");
            const upsertSetClause = m[5] || "";

            const spec = TABLE_SPECS[tableName];
            const tbl = this.tables.get(tableName);
            if (!spec || !tbl) throw new Error(`[HybridStateStore] Unknown table in INSERT: ${tableName}`);
            if (colNames.length !== valTokens.length) {
                throw new Error(`[HybridStateStore] Column/value mismatch in INSERT ${tableName}`);
            }

            const incoming = { ...spec.defaults };
            for (let i = 0; i < colNames.length; i++) {
                incoming[colNames[i]] = parseLiteralOrParam(valTokens[i], ctx);
            }

            const pkKey = makePkKey(spec, incoming);
            const existing = tbl.get(pkKey);
            const upsertFns = upsertSetClause ? compileAssignments(upsertSetClause, ctx) : null;

            if (existing) {
                if (orIgnore) return makeCursor([], 1, 0);
                if (upsertFns) {
                    const updated = { ...existing };
                    for (const fn of upsertFns) fn(existing, updated, incoming);
                    tbl.set(pkKey, updated);
                    this._persistUpsert(tableName, pkKey, updated);
                    return makeCursor([], 1, 1);
                }
                tbl.set(pkKey, incoming);
                this._persistUpsert(tableName, pkKey, incoming);
                return makeCursor([], 1, 1);
            }

            tbl.set(pkKey, incoming);
            this._persistUpsert(tableName, pkKey, incoming);
            return makeCursor([], 0, 1);
        }

        
        m = sql.match(/^UPDATE\s+([a-zA-Z0-9_]+)\s+SET\s+([\s\S]+?)(?:\s+WHERE\s+([\s\S]+))?\s*;?$/i);
        if (m) {
            const tableName = m[1];
            const setClause = m[2];
            const whereClause = m[3] || "";

            const spec = TABLE_SPECS[tableName];
            const tbl = this.tables.get(tableName);
            if (!spec || !tbl) throw new Error(`[HybridStateStore] Unknown table in UPDATE: ${tableName}`);

            const assignFns = compileAssignments(setClause, ctx);
            const pred = compileWhere(whereClause, ctx, this);

            let changes = 0;
            const entries = Array.from(tbl.entries());
            for (const [oldPkKey, row] of entries) {
                if (!pred(row)) continue;
                const updated = { ...row };
                for (const fn of assignFns) fn(row, updated, null);
                const newPkKey = makePkKey(spec, updated);
                if (newPkKey !== oldPkKey) {
                    tbl.delete(oldPkKey);
                    this._persistDelete(tableName, oldPkKey, row);
                }
                tbl.set(newPkKey, updated);
                this._persistUpsert(tableName, newPkKey, updated);
                changes++;
            }
            return makeCursor([], changes, changes);
        }

        
        m = sql.match(/^DELETE\s+FROM\s+([a-zA-Z0-9_]+)(?:\s+WHERE\s+([\s\S]+))?\s*;?$/i);
        if (m) {
            const tableName = m[1];
            const whereClause = m[2] || "";

            const tbl = this.tables.get(tableName);
            if (!tbl) throw new Error(`[HybridStateStore] Unknown table in DELETE: ${tableName}`);

            const pred = compileWhere(whereClause, ctx, this);
            let changes = 0;
            for (const [pkKey, row] of Array.from(tbl.entries())) {
                if (!pred(row)) continue;
                tbl.delete(pkKey);
                this._persistDelete(tableName, pkKey, row);
                changes++;
            }
            return makeCursor([], changes, changes);
        }

        throw new Error(`[HybridStateStore] Unsupported SQL statement: ${sql.slice(0, 140)}`);
    }
}
