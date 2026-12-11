



import { TOUCH_LAYOUT_LIMIT, TOUCH_LAYOUTS_MAX_BYTES } from "./touch-layouts.mjs";

export const SQLITE_SCHEMA_STATEMENTS = [
    `CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email_hmac TEXT NOT NULL UNIQUE,
        email_enc TEXT NOT NULL,
        recovery_email_hmac TEXT,
        recovery_email_enc TEXT,
        has_recovery_email INTEGER NOT NULL DEFAULT 0,
        recovery_email_changed_at INTEGER NOT NULL DEFAULT 0,
        username_enc TEXT NOT NULL,
        avatar_enc TEXT,
        password_enc TEXT NOT NULL,
        token_version INTEGER NOT NULL DEFAULT 1,
        locked INTEGER NOT NULL DEFAULT 0,
        locked_at INTEGER NOT NULL DEFAULT 0,
        has_email INTEGER NOT NULL DEFAULT 1,
        has_password INTEGER NOT NULL DEFAULT 1,
        totp_enabled INTEGER NOT NULL DEFAULT 0,
        totp_secret_enc TEXT,
        totp_last_step INTEGER NOT NULL DEFAULT 0,
        username_changed_at INTEGER NOT NULL DEFAULT 0,
        avatar_changed_at INTEGER NOT NULL DEFAULT 0,
        email_changed_at INTEGER NOT NULL DEFAULT 0,
        password_reset_at INTEGER NOT NULL DEFAULT 0,
        last_accessed_at INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS user_devices (
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name_enc TEXT NOT NULL,
        custom_name_enc TEXT,
        os_version TEXT NOT NULL DEFAULT 'Windows',
        last_ip_enc TEXT NOT NULL,
        stoken_hmac TEXT NOT NULL UNIQUE,
        stoken_expires_at INTEGER NOT NULL,
        token_scope TEXT NOT NULL DEFAULT 'client',
        created_at INTEGER NOT NULL,
        last_active_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, device_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS login_history (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        device_name_enc TEXT NOT NULL,
        os_version TEXT NOT NULL DEFAULT 'Windows',
        ip_enc TEXT NOT NULL,
        event_type TEXT NOT NULL DEFAULT 'login',
        created_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS user_blacklist (
        user_id TEXT NOT NULL,
        blocked_user_id TEXT NOT NULL,
        blocked_username_enc TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, blocked_user_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS remote_daily_usage (
        user_id TEXT NOT NULL,
        day_key TEXT NOT NULL,
        remote_count INTEGER NOT NULL DEFAULT 0,
        verified_batches INTEGER NOT NULL DEFAULT 0,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (user_id, day_key),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS user_oauth_identities (
        provider TEXT NOT NULL,
        provider_uid TEXT NOT NULL,
        user_id TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        PRIMARY KEY (provider, provider_uid),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS remote_history (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        role TEXT NOT NULL,
        local_device_id TEXT NOT NULL,
        local_device_name_enc TEXT NOT NULL,
        peer_device_id TEXT NOT NULL,
        peer_device_name_enc TEXT NOT NULL,
        peer_user_name_enc TEXT NOT NULL,
        same_account INTEGER NOT NULL DEFAULT 0,
        view_only INTEGER NOT NULL DEFAULT 0,
        started_at INTEGER NOT NULL,
        ended_at INTEGER NOT NULL DEFAULT 0,
        duration_sec INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS shell_credentials (
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_id TEXT NOT NULL,
        envelope BLOB NOT NULL CHECK(length(envelope) BETWEEN 46 AND 16384),
        PRIMARY KEY (user_id, device_id)
    ) WITHOUT ROWID`,

    `CREATE TABLE IF NOT EXISTS account_touch_layouts (
        user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL CHECK(revision > 0),
        presets_json TEXT NOT NULL CHECK(
            length(CAST(presets_json AS BLOB)) <= ${TOUCH_LAYOUTS_MAX_BYTES}
            AND json_valid(presets_json) AND json_type(presets_json) = 'array'
            AND json_array_length(presets_json) <= ${TOUCH_LAYOUT_LIMIT}
        )
    ) WITHOUT ROWID`,

    `CREATE TABLE IF NOT EXISTS quick_launch_apps (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        name_enc TEXT NOT NULL,
        exe_path_enc TEXT NOT NULL,
        icon_data_enc TEXT,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS user_login_keys (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        name_enc TEXT NOT NULL,
        key_hmac TEXT NOT NULL UNIQUE,
        key_prefix TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER NOT NULL DEFAULT 0,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )`,

    `CREATE TABLE IF NOT EXISTS device_registry (
        device_id TEXT PRIMARY KEY,
        secret_hmac TEXT NOT NULL,
        owner_user_id TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL
    )`,

    
    `CREATE TABLE IF NOT EXISTS system_kv (
        k TEXT PRIMARY KEY,
        v TEXT NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS user_locks (
        user_id TEXT PRIMARY KEY,
        locked_at INTEGER NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS device_blacklist (
        host_device_id TEXT NOT NULL,
        target_key TEXT NOT NULL,
        PRIMARY KEY (host_device_id, target_key)
    )`,

    `CREATE TABLE IF NOT EXISTS user_seen_devices (
        user_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        raw_device_name TEXT NOT NULL,
        custom_name TEXT,
        os_version TEXT NOT NULL,
        last_ip TEXT NOT NULL,
        last_active_at INTEGER NOT NULL,
        allow_remote_power INTEGER NOT NULL DEFAULT 0,
        wol_macs_json TEXT NOT NULL DEFAULT '[]',
        wol_broadcasts_json TEXT NOT NULL DEFAULT '[]',
        wol_ready INTEGER NOT NULL DEFAULT 0,
        last_raw_ip TEXT NOT NULL DEFAULT '',
        allow_quick_launch INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (user_id, device_id)
    )`,

    `CREATE TABLE IF NOT EXISTS device_id_claims (
        device_id TEXT PRIMARY KEY,
        secret_hmac TEXT NOT NULL,
        owner_user_id TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    )`,

    `CREATE TABLE IF NOT EXISTS announcements (
        id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        content TEXT NOT NULL,
        important INTEGER NOT NULL DEFAULT 0,
        close_delay_sec INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
    )`,

    
    "CREATE INDEX IF NOT EXISTS idx_users_email_hmac ON users(email_hmac)",
    "CREATE INDEX IF NOT EXISTS idx_user_devices_user ON user_devices(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_user_devices_device ON user_devices(device_id)",
    "CREATE INDEX IF NOT EXISTS idx_user_devices_stoken ON user_devices(stoken_hmac)",
    "CREATE INDEX IF NOT EXISTS idx_user_devices_expiry ON user_devices(user_id,stoken_expires_at)",
    "CREATE INDEX IF NOT EXISTS idx_login_history_user_time ON login_history(user_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_remote_history_user_time ON remote_history(user_id, started_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_remote_history_session ON remote_history(session_id)",
    "CREATE INDEX IF NOT EXISTS idx_quick_launch_apps_user ON quick_launch_apps(user_id, created_at ASC)",
    "CREATE INDEX IF NOT EXISTS idx_user_login_keys_user ON user_login_keys(user_id, created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_user_login_keys_hmac ON user_login_keys(key_hmac)",
    "CREATE INDEX IF NOT EXISTS idx_user_blacklist_user ON user_blacklist(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_remote_daily_usage_day ON remote_daily_usage(day_key)",
    "CREATE INDEX IF NOT EXISTS idx_user_oauth_user ON user_oauth_identities(user_id)",
    "CREATE INDEX IF NOT EXISTS idx_device_registry_owner ON device_registry(owner_user_id)",
    "CREATE INDEX IF NOT EXISTS idx_user_seen_devices_user ON user_seen_devices(user_id, last_active_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_device_id_claims_owner ON device_id_claims(owner_user_id)",
    "CREATE INDEX IF NOT EXISTS idx_announcements_active ON announcements(enabled, important DESC, created_at DESC)"
];

export function initSqliteSchema(db) {
    db.exec("BEGIN");
    try {
        for (const stmt of SQLITE_SCHEMA_STATEMENTS) {
            db.exec(stmt);
        }
        const cols = new Set(db.prepare("PRAGMA table_info(users)").all().map((r) => String(r.name)));
        if (!cols.has("recovery_email_hmac")) {
            db.exec("ALTER TABLE users ADD COLUMN recovery_email_hmac TEXT");
        }
        if (!cols.has("recovery_email_enc")) {
            db.exec("ALTER TABLE users ADD COLUMN recovery_email_enc TEXT");
        }
        if (!cols.has("has_recovery_email")) {
            db.exec("ALTER TABLE users ADD COLUMN has_recovery_email INTEGER NOT NULL DEFAULT 0");
        }
        if (!cols.has("recovery_email_changed_at")) {
            db.exec("ALTER TABLE users ADD COLUMN recovery_email_changed_at INTEGER NOT NULL DEFAULT 0");
        }
        db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_recovery_email_hmac ON users(recovery_email_hmac) WHERE recovery_email_hmac IS NOT NULL AND recovery_email_hmac != ''");
        db.exec("COMMIT");
    } catch (err) {
        try { db.exec("ROLLBACK"); } catch {}
        throw err;
    }
}
