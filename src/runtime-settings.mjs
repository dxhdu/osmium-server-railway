import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parse } from "dotenv";
import { readServicePolicy } from "./service-policy.mjs";

const fields = [
  ["OSMIUM_REGISTRATION_ENABLED", "开放注册", "boolean", "registration"],
  ["OSMIUM_CAPTCHA_ENABLED", "启用人机验证", "boolean", "captcha"],
  ["OSMIUM_EMAIL_VERIFICATION_ENABLED", "注册时验证邮箱", "boolean", "verifyEmail"],
  ["OSMIUM_EMAIL_CODES_ENABLED", "发送邮件验证码", "boolean", "sendEmailCodes"],
  ["OSMIUM_ACCOUNT_DELETION_ENABLED", "允许账户注销", "boolean", "deleteAccount"],
  ["OSMIUM_MAX_ONLINE_USERS", "最高在线人数（0 为不限）", "integer", "maxOnlineUsers"],
  ["OSMIUM_REGISTERED_CONTROLLER_ENABLED", "允许已登录用户主控", "boolean", "controllers"],
  ["OSMIUM_GUEST_CONTROLLER_ENABLED", "允许访客主控", "boolean", "guestControllers"],
  ["OSMIUM_REGISTERED_HOST_ENABLED", "允许已登录用户被控", "boolean", "hosts"],
  ["OSMIUM_GUEST_HOST_ENABLED", "允许访客被控", "boolean", "guestHosts"],
  ["OSMIUM_RELAY_ENABLED", "开放中转", "boolean", "relay"],
  ["OSMIUM_HOLE_PUNCH_ENABLED", "开放打洞直连", "boolean", "direct"],
  ["SMTP_HOST", "SMTP 主机", "text"],
  ["SMTP_PORT", "SMTP 端口", "port"],
  ["SMTP_USER", "SMTP 发件账号", "text"],
  ["SMTP_PASS", "SMTP 密码", "secret"],
  ["SMTP_FROM_NAME", "发件人名称", "text"],
  ["GEETEST_CAPTCHA_ID", "极验 ID", "text"],
  ["GEETEST_CAPTCHA_KEY", "极验密钥", "secret"],
  ["CONTRIBUTOR_TURNSTILE_SITE_KEY", "Turnstile 站点密钥", "text"],
  ["CONTRIBUTOR_TURNSTILE_SECRET_KEY", "Turnstile 私钥", "secret"]
];
const allowed = new Map(fields.map(([key, , kind]) => [key, kind]));
const releaseR2Key = "OSMIUM_RELEASE_R2_ENC";
const begin = "# BEGIN OSMIUM ADMIN SETTINGS";
const end = "# END OSMIUM ADMIN SETTINGS";
const managedBlock = /^# BEGIN OSMIUM ADMIN SETTINGS[ \t]*\r?\n([\s\S]*?)^# END OSMIUM ADMIN SETTINGS[ \t]*(?:\r?\n|$)/gm;

function readSettingsFile(filename) {
  try { return readFileSync(filename, "utf8"); }
  catch (error) {
    if (error.code === "ENOENT") return "";
    throw error;
  }
}

function extractManagedSettings(text) {
  const settings = new Map();
  const source = text.replace(managedBlock, (_, content) => {
    for (const [key, value] of Object.entries(parse(content))) {
      if (allowed.has(key) || key === releaseR2Key) settings.set(key, value);
    }
    return "";
  });
  return { source, settings };
}

function encode(value) {
  if (/^[A-Za-z0-9._@:/+-]*$/.test(value)) return value;
  const delimiter = ["'", '"', "`"].find(quote => !value.includes(quote));
  if (!delimiter || /[\r\n\u0000-\u001f]/.test(value)) throw new TypeError("Invalid setting");
  return delimiter + value + delimiter;
}

export function createRuntimeSettings(env, { file = env.DOTENV_CONFIG_PATH || ".env", changed = () => {} } = {}) {
  const filename = resolve(file);
  const initial = extractManagedSettings(readSettingsFile(filename)).settings;
  Object.assign(env, Object.fromEntries(initial));
  let policy = readServicePolicy(env);

  function snapshot() {
    return fields.map(([key, label, kind, policyKey]) => ({
      key, label, kind, ...(kind === "secret" ? { configured: Boolean(env[key]) } :
        { value: policyKey ? policy[policyKey] : env[key] || (kind === "port" ? "465" : "") })
    }));
  }

  function update(values) {
    if (!values || typeof values !== "object" || Array.isArray(values)) return 400;
    const entries = [];
    for (const [key, value] of Object.entries(values)) {
      const kind = allowed.get(key);
      if (!kind) return 400;
      if (kind === "boolean") {
        if (typeof value !== "boolean") return 400;
      } else if (kind === "integer" || kind === "port") {
        if (!Number.isSafeInteger(value) || value < (kind === "port" ? 1 : 0) ||
            value > (kind === "port" ? 65535 : 1_000_000)) return 400;
      } else if (typeof value !== "string" || value.length > 512 || /[\u0000-\u001f]/.test(value)) {
        return 400;
      }
      if (String(value) !== (env[key] ?? "")) entries.push([key, String(value)]);
    }
    return persist(entries);
  }

  function persist(entries) {
    if (!entries.length) return 200;
    const incoming = Object.fromEntries(entries);
    const { source, settings } = extractManagedSettings(readSettingsFile(filename));
    for (const [key, value] of entries) settings.set(key, value);
    let serialized;
    let next;
    try {
      serialized = [...settings].map(([key, value]) => `${key}=${encode(value)}`).join("\n");
      next = readServicePolicy({ ...env, ...incoming });
    } catch { return 400; }
    const updated = new Set(entries.map(([key]) => key));
    const definitions = /^[ \t]*(?:export[ \t]+)?([\w.-]+)[ \t]*(?:=[ \t]*|:[ \t]+)(?:'(?:\\'|[^'])*'[^\r\n]*|"(?:\\"|[^"])*"[^\r\n]*|`(?:\\`|[^`])*`[^\r\n]*|[^\r\n]*)/gm;
    const prefix = source.replace(definitions, (line, key) => updated.has(key) ? "" : line).trimEnd();
    const text = `${prefix}${prefix ? "\n\n" : ""}${begin}\n${serialized}\n${end}\n`;
    const saved = parse(text);
    if ([...settings].some(([key, value]) => saved[key] !== value)) return 400;
    const temporary = filename + "." + randomUUID() + ".tmp";
    try {
      writeFileSync(temporary, text, { mode: 0o600, flag: "wx" });
      renameSync(temporary, filename);
    } catch (error) {
      try { unlinkSync(temporary); } catch {}
      throw error;
    }
    const previous = policy;
    Object.assign(env, incoming);
    policy = next;
    if (entries.some(([key]) => allowed.has(key))) changed(previous, policy);
    return 200;
  }

  function writeReleaseR2(value) {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]{40,12000}$/.test(value)) return 400;
    return persist([[releaseR2Key, value]]);
  }

  return { get policy() { return policy; }, snapshot, update, writeReleaseR2 };
}
