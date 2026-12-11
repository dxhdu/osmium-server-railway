import { readServicePolicy } from "./service-policy.mjs";
import { minimumClientVersion, routeRelease } from "./release/versions.mjs";
import { createCoreSecurity } from "./security/core-security.mjs";
import { REGISTRATION_LIMIT_MESSAGE } from "./registration-quota.mjs";
import { encodeTouchLayouts, validTouchLayoutId, TOUCH_LAYOUTS_MAX_BYTES } from "./touch-layouts.mjs";
import { LayoutExchangeError, readLayoutSubmission, readListingCursor, readListingId, submissionBodyLimit } from "./layout-exchange/store.mjs";
import { readStoragePage, STORAGE_LAYOUT_PAGE_LIMIT, STORAGE_PAGE_LIMIT } from "./storage-protocol.mjs";
import { isIP } from "node:net";
var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

import {
  DurableObject,
  connect,
  WebSocketPair,
  WebSocketRequestResponsePair
} from "./cf-compat.mjs";
import { validRelayPublicKey } from "./community-relay.mjs";
var __defProp2 = Object.defineProperty;
var __name2 =   __name((target, value) => __defProp2(target, "name", {
  value,
  configurable: true
}), "__name");
function parseSemver(raw) {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^[vV]/, "");
  if (!trimmed) return null;
  const core = trimmed.split(/[+-]/)[0];
  const parts = core.split(".");
  if (parts.length < 1 || parts.length > 4) return null;
  const nums = [];
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    nums.push(Number.parseInt(p, 10));
  }
  const major = nums[0] ?? 0;
  const minor = nums[1] ?? 0;
  const patch = nums[2] ?? 0;
  const build = nums[3] ?? 0;
  return {
    major,
    minor,
    patch,
    build,
    normalized: `${major}.${minor}.${patch}.${build}`
  };
}
__name(parseSemver, "parseSemver");
__name2(parseSemver, "parseSemver");
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;
  const ab = a.build ?? 0;
  const bb = b.build ?? 0;
  if (ab !== bb) return ab < bb ? -1 : 1;
  return 0;
}
__name(compareSemver, "compareSemver");
__name2(compareSemver, "compareSemver");
function matchesWildcard(ver, token) {
  const clean = token.trim().replace(/^[vV]/, "");
  if (clean === "*" || clean.toLowerCase() === "x") return true;
  const parts = clean.split(".");
  if (!parts.some((p) => p === "*" || p.toLowerCase() === "x")) return null;
  if (parts.length >= 1 && parts[0] !== "*" && parts[0].toLowerCase() !== "x") {
    if (!/^\d+$/.test(parts[0])) return false;
    if (ver.major !== Number.parseInt(parts[0], 10)) return false;
  }
  if (parts.length >= 2 && parts[1] !== "*" && parts[1].toLowerCase() !== "x") {
    if (!/^\d+$/.test(parts[1])) return false;
    if (ver.minor !== Number.parseInt(parts[1], 10)) return false;
  }
  if (parts.length >= 3 && parts[2] !== "*" && parts[2].toLowerCase() !== "x") {
    if (!/^\d+$/.test(parts[2])) return false;
    if (ver.patch !== Number.parseInt(parts[2], 10)) return false;
  }
  if (parts.length >= 4 && parts[3] !== "*" && parts[3].toLowerCase() !== "x") {
    if (!/^\d+$/.test(parts[3])) return false;
    if ((ver.build ?? 0) !== Number.parseInt(parts[3], 10)) return false;
  }
  return true;
}
__name(matchesWildcard, "matchesWildcard");
__name2(matchesWildcard, "matchesWildcard");
function matchesSingleComparator(ver, rawToken) {
  const token = rawToken.trim();
  if (!token) return true;
  const wild = matchesWildcard(ver, token);
  if (wild !== null) return wild;
  if (token.startsWith(">=")) {
    const target = parseSemver(token.slice(2));
    return target !== null && compareSemver(ver, target) >= 0;
  }
  if (token.startsWith("<=")) {
    const target = parseSemver(token.slice(2));
    return target !== null && compareSemver(ver, target) <= 0;
  }
  if (token.startsWith("!=")) {
    const target = parseSemver(token.slice(2));
    return target !== null && compareSemver(ver, target) !== 0;
  }
  if (token.startsWith("==")) {
    const target = parseSemver(token.slice(2));
    return target !== null && compareSemver(ver, target) === 0;
  }
  if (token.startsWith(">")) {
    const target = parseSemver(token.slice(1));
    return target !== null && compareSemver(ver, target) > 0;
  }
  if (token.startsWith("<")) {
    const target = parseSemver(token.slice(1));
    return target !== null && compareSemver(ver, target) < 0;
  }
  if (token.startsWith("=")) {
    const target = parseSemver(token.slice(1));
    return target !== null && compareSemver(ver, target) === 0;
  }
  if (token.startsWith("^")) {
    const target = parseSemver(token.slice(1));
    if (!target) return false;
    if (compareSemver(ver, target) < 0) return false;
    const upper = target.major > 0 ? {
      major: target.major + 1,
      minor: 0,
      patch: 0
    } : target.minor > 0 ? {
      major: 0,
      minor: target.minor + 1,
      patch: 0
    } : {
      major: 0,
      minor: 0,
      patch: target.patch + 1
    };
    return compareSemver(ver, upper) < 0;
  }
  if (token.startsWith("~")) {
    const target = parseSemver(token.slice(1));
    if (!target) return false;
    if (compareSemver(ver, target) < 0) return false;
    const upper = {
      major: target.major,
      minor: target.minor + 1,
      patch: 0
    };
    return compareSemver(ver, upper) < 0;
  }
  const exact = parseSemver(token);
  return exact !== null && compareSemver(ver, exact) === 0;
}
__name(matchesSingleComparator, "matchesSingleComparator");
__name2(matchesSingleComparator, "matchesSingleComparator");
function matchesRangeExpr(ver, expr) {
  if (!ver || typeof expr !== "string") return false;
  const trimmed = expr.trim();
  if (!trimmed) return false;
  const orBranches = trimmed.split("||");
  for (const branch of orBranches) {
    const b = branch.trim();
    if (!b) continue;
    const hyphen = b.match(/^([vV]?\d+(?:\.\d+){0,3})\s+-\s+([vV]?\d+(?:\.\d+){0,3})$/);
    if (hyphen) {
      const lo = parseSemver(hyphen[1]);
      const hi = parseSemver(hyphen[2]);
      if (lo && hi && compareSemver(ver, lo) >= 0 && compareSemver(ver, hi) <= 0) {
        return true;
      }
      continue;
    }
    const normalized = b.replace(/(>=|<=|!=|==|>|<|=|\^|~)\s+/g, "$1");
    const andTokens = normalized.split(/\s+/).filter(Boolean);
    if (andTokens.length > 0 && andTokens.every((t) => matchesSingleComparator(ver, t))) {
      return true;
    }
  }
  return false;
}
__name(matchesRangeExpr, "matchesRangeExpr");
__name2(matchesRangeExpr, "matchesRangeExpr");
function matchesAnyExpr(ver, exprList) {
  if (!Array.isArray(exprList) || exprList.length === 0) return false;
  return exprList.some((expr) => typeof expr === "string" && matchesRangeExpr(ver, expr));
}
__name(matchesAnyExpr, "matchesAnyExpr");
__name2(matchesAnyExpr, "matchesAnyExpr");
function normalizeVersionConfig(raw) {
  const defaultPolicy = raw?.defaultPolicy === "deny" ? "deny" : "allow";
  const globalMinVersion = typeof raw?.globalMinVersion === "string" && raw.globalMinVersion.trim() ? parseSemver(raw.globalMinVersion.trim()) : null;
  const blockedVersions = Array.isArray(raw?.blockedVersions) ? raw.blockedVersions.filter((x) => typeof x === "string" && x.trim()) : [];
  const rules = Array.isArray(raw?.rules) ? raw.rules.filter((r) => r && typeof r === "object") : [];
  return {
    defaultPolicy,
    globalMinVersion,
    blockedVersions,
    rules
  };
}
__name(normalizeVersionConfig, "normalizeVersionConfig");
__name2(normalizeVersionConfig, "normalizeVersionConfig");
const VERSION_COMPATIBILITY_MESSAGE = "The two devices use incompatible Osmium versions. Update Osmium on both devices and try again.";

function evaluateVersionCompatibility(cfg, clientVersionRaw, hostVersionRaw) {
  const clientVer = parseSemver(clientVersionRaw);
  const hostVer = parseSemver(hostVersionRaw);
  if (!clientVer || !hostVer) {
    return {
      compatible: false,
      code: "INVALID_VERSION",
      clientVersion: String(clientVersionRaw || ""),
      hostVersion: String(hostVersionRaw || ""),
      reason: `Invalid client or host version (${clientVersionRaw || "empty"} vs ${hostVersionRaw || "empty"})`
    };
  }
  const cStr = clientVer.normalized;
  const hStr = hostVer.normalized;
  if ((compareSemver(clientVer, REMOTE_PROTOCOL_VERSION) < 0) !== (compareSemver(hostVer, REMOTE_PROTOCOL_VERSION) < 0)) {
    return { compatible: false, code: "VERSION_INCOMPATIBLE", clientVersion: cStr, hostVersion: hStr,
      reason: VERSION_COMPATIBILITY_MESSAGE };
  }
  if (matchesAnyExpr(clientVer, cfg.blockedVersions)) {
    return {
      compatible: false,
      code: "VERSION_BLOCKED",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: `Client version ${cStr} is blocked by server policy`
    };
  }
  if (matchesAnyExpr(hostVer, cfg.blockedVersions)) {
    return {
      compatible: false,
      code: "VERSION_BLOCKED",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: `Host version ${hStr} is blocked by server policy`
    };
  }
  if (cfg.globalMinVersion) {
    if (compareSemver(clientVer, cfg.globalMinVersion) < 0) {
      return {
        compatible: false,
        code: "VERSION_TOO_OLD",
        clientVersion: cStr,
        hostVersion: hStr,
        reason: `Client version ${cStr} is below minimum required version ${cfg.globalMinVersion.normalized}`
      };
    }
    if (compareSemver(hostVer, cfg.globalMinVersion) < 0) {
      return {
        compatible: false,
        code: "VERSION_TOO_OLD",
        clientVersion: cStr,
        hostVersion: hStr,
        reason: `Host version ${hStr} is below minimum required version ${cfg.globalMinVersion.normalized}`
      };
    }
  }
  let clientSubjectHasAllowlist = false;
  let clientSubjectAllowed = false;
  let clientSubjectUnmatchedReason = "";
  let hostSubjectHasAllowlist = false;
  let hostSubjectAllowed = false;
  let hostSubjectUnmatchedReason = "";
  let directionalAllowed = false;
  for (const rule of cfg.rules) {
    if (typeof rule.client === "string" || typeof rule.host === "string") {
      const cMatch = typeof rule.client === "string" ? matchesRangeExpr(clientVer, rule.client) : true;
      const hMatch = typeof rule.host === "string" ? matchesRangeExpr(hostVer, rule.host) : true;
      if (cMatch && hMatch) {
        const isDeny = rule.action === "deny" || rule.compatible === false;
        if (isDeny) {
          return {
            compatible: false,
            code: "VERSION_INCOMPATIBLE",
            clientVersion: cStr,
            hostVersion: hStr,
            reason: rule.reason || `Client ${cStr} cannot connect with host ${hStr}`
          };
        }
        directionalAllowed = true;
      }
      continue;
    }
    if (typeof rule.version === "string") {
      const allowList = Array.isArray(rule.allow) ? rule.allow : [];
      const denyList = Array.isArray(rule.deny) ? rule.deny : [];
      const bidirectional = rule.bidirectional !== false;
      if (matchesRangeExpr(clientVer, rule.version)) {
        if (matchesAnyExpr(hostVer, denyList)) {
          return {
            compatible: false,
            code: "VERSION_INCOMPATIBLE",
            clientVersion: cStr,
            hostVersion: hStr,
            reason: rule.reason || `Version ${cStr} is not allowed to connect with ${hStr}`
          };
        }
        if (allowList.length > 0) {
          clientSubjectHasAllowlist = true;
          if (matchesAnyExpr(hostVer, allowList)) {
            clientSubjectAllowed = true;
          } else if (!clientSubjectUnmatchedReason && rule.reason) {
            clientSubjectUnmatchedReason = rule.reason;
          }
        }
      }
      if (bidirectional && matchesRangeExpr(hostVer, rule.version)) {
        if (matchesAnyExpr(clientVer, denyList)) {
          return {
            compatible: false,
            code: "VERSION_INCOMPATIBLE",
            clientVersion: cStr,
            hostVersion: hStr,
            reason: rule.reason || `Version ${hStr} is not allowed to connect with ${cStr}`
          };
        }
        if (allowList.length > 0) {
          hostSubjectHasAllowlist = true;
          if (matchesAnyExpr(clientVer, allowList)) {
            hostSubjectAllowed = true;
          } else if (!hostSubjectUnmatchedReason && rule.reason) {
            hostSubjectUnmatchedReason = rule.reason;
          }
        }
      }
    }
  }
  if (clientSubjectHasAllowlist && !clientSubjectAllowed && !directionalAllowed) {
    return {
      compatible: false,
      code: "VERSION_INCOMPATIBLE",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: clientSubjectUnmatchedReason || `Version ${cStr} is not compatible with ${hStr}`
    };
  }
  if (hostSubjectHasAllowlist && !hostSubjectAllowed && !directionalAllowed) {
    return {
      compatible: false,
      code: "VERSION_INCOMPATIBLE",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: hostSubjectUnmatchedReason || `Version ${hStr} is not compatible with ${cStr}`
    };
  }
  if (clientSubjectAllowed || hostSubjectAllowed || directionalAllowed) {
    return {
      compatible: true,
      code: "OK",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: "Compatible"
    };
  }
  if (cfg.defaultPolicy === "deny") {
    return {
      compatible: false,
      code: "VERSION_INCOMPATIBLE",
      clientVersion: cStr,
      hostVersion: hStr,
      reason: `No compatibility rule allows ${cStr} to connect with ${hStr}`
    };
  }
  return {
    compatible: true,
    code: "OK",
    clientVersion: cStr,
    hostVersion: hStr,
    reason: "Compatible"
  };
}
__name(evaluateVersionCompatibility, "evaluateVersionCompatibility");
__name2(evaluateVersionCompatibility, "evaluateVersionCompatibility");
var ERR = Object.freeze({
  OK: 0,
  CAPTCHA_REQUIRED: 100,
  CHALLENGE_PENDING: 101,
  TWO_FA_REQUIRED: 102,
  INVALID_INPUT: 1001,
  UNSUPPORTED_MEDIA_TYPE: 1002,
  PAYLOAD_TOO_LARGE: 1003,
  INVALID_EMAIL: 1004,
  INVALID_PASSWORD: 1005,
  INVALID_OTP_FORMAT: 1006,
  INVALID_USERNAME: 1007,
  INVALID_AVATAR: 1008,
  INVALID_DEVICE_ID: 1009,
  INVALID_IDENTIFIER: 1010,
  ACCOUNT_DELETE_NOT_CONFIRMED: 1011,
  INVALID_EMAIL_HEADER: 1012,
  NOT_FOUND: 1013,
  OAUTH_PROVIDER_INVALID: 1014,
  PASSWORD_MATCHES_ACCOUNT: 1015,
  FORBIDDEN: 2001,
  INVALID_CREDENTIALS: 2002,
  EMAIL_ALREADY_REGISTERED: 2003,
  ACCOUNT_NOT_FOUND: 2004,
  ACCOUNT_LOCKED: 2005,
  ACCOUNT_ALREADY_LOCKED: 2006,
  ACCOUNT_NOT_LOCKED: 2007,
  EMAIL_MISMATCH: 2008,
  DEVICE_LIMIT_EXCEEDED: 2009,
  ACCOUNT_AUTH_REQUIRED: 2010,
  BLACKLISTED_BY_HOST: 2011,
  ACCOUNT_PROFILE_INCOMPLETE: 2012,
  ACCOUNT_EMAIL_REQUIRED: 2013,
  PASSWORD_ALREADY_SET: 2014,
  OAUTH_ALREADY_BOUND: 2015,
  OAUTH_PROVIDER_ALREADY_BOUND: 2016,
  TWO_FA_ALREADY_ENABLED: 2017,
  TWO_FA_NOT_ENABLED: 2018,
  LOGIN_KEY_INVALID: 2019,
  RECOVERY_EMAIL_NOT_SET: 2020,
  RECOVERY_EMAIL_ALREADY_USED: 2021,
  RECOVERY_EMAIL_SAME_AS_PRIMARY: 2022,
  CHALLENGE_EXPIRED: 3001,
  CHALLENGE_NOT_FOUND: 3002,
  CSRF_INVALID: 3003,
  CAPTCHA_FAILED: 3004,
  CAPTCHA_UPSTREAM_ERROR: 3005,
  TICKET_EXPIRED: 3006,
  OTP_EXPIRED: 3007,
  OTP_INVALID: 3008,
  OTP_TOO_MANY_ATTEMPTS: 3009,
  OTP_COOLDOWN: 3010,
  QR_EXPIRED: 3011,
  QR_NOT_FOUND: 3012,
  QR_INVALID_SIGNATURE: 3013,
  QR_STATE_INVALID: 3014,
  QR_CONFIRM_COOLDOWN: 3015,
  QR_CANCELLED: 3016,
  OAUTH_EXPIRED: 3017,
  OAUTH_FAILED: 3018,
  TWO_FA_INVALID: 3019,
  TWO_FA_EXPIRED: 3020,
  RECOVERY_SESSION_EXPIRED: 3021,
  EMAIL_CONFIRM_TOO_MANY_ATTEMPTS: 3022,
  RATE_LIMITED: 4001,
  USER_DAILY_OPS_EXCEEDED: 4002,
  CONCURRENT_OPERATION: 4003,
  SERVICE_QUOTA_EXCEEDED: 4004,
  CONNECT_COOLDOWN: 4005,
  DEVICE_OFFLINE: 4006,
  REMOTE_DISABLED: 4007,
  SELF_CONNECT: 4008,
  DUPLICATE_SESSION: 4009,
  SIGNALING_PROTOCOL_ERROR: 4010,
  POWER_DISABLED: 4011,
  POWER_UNSUPPORTED: 4012,
  POWER_COOLDOWN: 4013,
  USERNAME_CHANGE_COOLDOWN: 4014,
  AVATAR_CHANGE_COOLDOWN: 4015,
  EMAIL_CHANGE_COOLDOWN: 4016,
  PASSWORD_RESET_COOLDOWN: 4017,
  QUICK_LAUNCH_DISABLED: 4018,
  QUICK_LAUNCH_NOT_FOUND: 4019,
  QUICK_LAUNCH_LIMIT_EXCEEDED: 4020,
  QUICK_LAUNCH_UNSUPPORTED: 4021,
  LOGIN_KEY_LIMIT_EXCEEDED: 4022,
  VERSION_UNSUPPORTED: 4023,
  DEVICE_ID_CONFLICT: 4024,
  RECOVERY_EMAIL_CHANGE_COOLDOWN: 4025,
  REGISTRATION_DAILY_LIMIT: 4026,
  TOUCH_LAYOUT_LIMIT_EXCEEDED: 4027,
  REVERSE_SESSION: 4028,
  LAYOUT_SHARE_DAILY_LIMIT: 4029,
  LAYOUT_MARKET_DAILY_LIMIT: 4030,
  INTERNAL_ERROR: 5001,
  SERVER_MISCONFIGURED: 5002,
  GEETEST_NOT_CONFIGURED: 5003,
  SMTP_NOT_CONFIGURED: 5004,
  SMTP_SEND_FAILED: 5005,
  SMTP_TIMEOUT: 5006,
  OAUTH_NOT_CONFIGURED: 5007
});
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var AppError = class extends Error {
  static {
    __name(this, "AppError");
  }
  static {
    __name2(this, "AppError");
  }
  constructor(status, code, retryAfterSec = 0) {
    super(String(code));
    this.status = status;
    this.code = code;
    this.retryAfterSec = retryAfterSec;
  }
};

var MIN_SUPPORTED_CLIENT_VERSION = minimumClientVersion;
var MIN_SUPPORTED_CLIENT_SEMVER = parseSemver(MIN_SUPPORTED_CLIENT_VERSION);
var REMOTE_PROTOCOL_VERSION = parseSemver("1.3.1.0");
var BLOCKED_CLIENT_VERSION_RANGE = `<${MIN_SUPPORTED_CLIENT_VERSION}`;
var SUPPORTED_CLIENT_VERSION_RANGE = `>=${MIN_SUPPORTED_CLIENT_VERSION}`;
function isSupportedClientVersion(raw, limits) {
  const v = parseSemver(raw);
  if (!v) return false;
  const configured = limits ? parseSemver(limits.minimum) : MIN_SUPPORTED_CLIENT_SEMVER;
  return compareSemver(v, MIN_SUPPORTED_CLIENT_SEMVER) >= 0 && compareSemver(v, configured) >= 0 &&
    !matchesAnyExpr(v, limits?.blocked);
}


var QR_ANDROID_PACKAGE = "com.osmium.osmium_mobile";
var QR_APP_SCHEME = "osmium";
var QR_COUNTRY_NAMES = Object.freeze({
  CN: "\u4E2D\u56FD",
  HK: "\u4E2D\u56FD\u9999\u6E2F",
  MO: "\u4E2D\u56FD\u6FB3\u95E8",
  TW: "\u4E2D\u56FD\u53F0\u6E7E",
  US: "\u7F8E\u56FD",
  JP: "\u65E5\u672C",
  KR: "\u97E9\u56FD",
  SG: "\u65B0\u52A0\u5761",
  GB: "\u82F1\u56FD",
  DE: "\u5FB7\u56FD",
  FR: "\u6CD5\u56FD",
  CA: "\u52A0\u62FF\u5927",
  AU: "\u6FB3\u5927\u5229\u4E9A",
  RU: "\u4FC4\u7F57\u65AF",
  NL: "\u8377\u5170"
});
function extractClientGeo(request) {
  const cf = request.cf || {};
  const country = (request.headers.get("X-Osmium-Geo-Country") || cf.country || "").trim().toUpperCase().slice(0, 16);
  const region = (request.headers.get("X-Osmium-Geo-Region") || cf.region || "").trim().slice(0, 64);
  const city = (request.headers.get("X-Osmium-Geo-City") || cf.city || "").trim().slice(0, 64);
  const countryLabel = QR_COUNTRY_NAMES[country] || country;
  const parts = [];
  if (countryLabel && countryLabel !== "XX" && countryLabel !== "T1") parts.push(countryLabel);
  if (region && region.toLowerCase() !== countryLabel.toLowerCase()) parts.push(region);
  if (city && city.toLowerCase() !== region.toLowerCase()) parts.push(city);
  return parts.length ? parts.join(" \xB7 ") : "\u672A\u77E5\u4F4D\u7F6E";
}
__name(extractClientGeo, "extractClientGeo");
__name2(extractClientGeo, "extractClientGeo");

var encoder2 = new TextEncoder();
var decoder2 = new TextDecoder();

var SmtpLineReader = class {
  static {
    __name(this, "SmtpLineReader");
  }
  static {
    __name2(this, "SmtpLineReader");
  }
  constructor(readable) {
    this.reader = readable.getReader();
    this.buffer = "";
    this.closed = false;
  }
  async readLine() {
    while (true) {
      const idx = this.buffer.indexOf("\n");
      if (idx !== -1) {
        const line = this.buffer.slice(0, idx).replace(/\r$/, "");
        this.buffer = this.buffer.slice(idx + 1);
        return line;
      }
      if (this.closed) {
        if (this.buffer.length > 0) {
          const rest = this.buffer.replace(/\r$/, "");
          this.buffer = "";
          return rest;
        }
        throw new Error("SMTP connection closed unexpectedly.");
      }
      const {
        done,
        value
      } = await this.reader.read();
      if (done) {
        this.closed = true;
      } else if (value) {
        this.buffer += decoder2.decode(value, {
          stream: true
        });
        if (this.buffer.length > 65536) {
          throw new Error("SMTP response exceeded 64KB buffer.");
        }
      }
    }
  }
  async readResponse() {
    const lines = [];
    let code = 0;
    while (true) {
      const line = await this.readLine();
      if (!/^\d{3}[ -]/.test(line) && !/^\d{3}$/.test(line)) {
        throw new Error("Malformed SMTP response.");
      }
      code = Number(line.slice(0, 3));
      lines.push(line.slice(4));
      if (line.length === 3 || line[3] === " ") break;
    }
    return {
      code,
      lines
    };
  }
  release() {
    try {
      this.reader.releaseLock();
    } catch {
    }
  }
};
var APP_LOGO_URL = "https://osmium.fufu.skin/assets/logo.png?v=2";

var OSMIUM_LOGO_PNG_B64 = "iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAAAXNSR0IArs4c6QAAAARnQU1BAACxjwv8YQUAAAAJcEhZcwAADsMAAA7DAcdvqGQAABkjSURBVHhe7V0JcBxXmQ4hHKGyC6kQwlFLQQgsmyzLoWtm+pyRHWBZWAow1MIGnITo9GgOOQkJpLypOEu4KmQXdtkFkmW5KgaysWzNLcmWLDlOvAkkENuyRppTsmTrtB1HM939b/3damn0ukfqGY0kO/u+qq80skfdr+f73v/+97/XPZddRkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBUSI+pwxcKWR73uxKxd6xJRl5O74WoOf15PsoXgHYOhZ+iysd+7gz03WfMBL5rZgIPyuMhDPCSHhGjIdeEuKh88JwaEYciaScyehRMRF9wpWOPeAcPfC3W8f630Iej+ISQP1E7/vETKxdTEUjYjIyXX+6D7bMPgVbpgbANd4LrmwPONNd4Ex1aT/TXeAa7YH68V7YMjkAW2ePwJYzh8CZik070137XJmubVVH/+M15HkoLiLYBh6/0pnt+qKYjoXFZCSPgtefOQRiOgbCSAiEYZ3hgp8axSJEY6Bptk4dBlem65iYjjVedtllryLPTbGJcMVj14np2L1CJjZUPz0A9ZOHQExGCwQ343ITkMKbEaPDzXNPgzPbfZh7MfgRsh0UGwxhZP9bnaNdDwrprjPY251jPcCrogZNBDejZgIU16oJkFtxGBk7cEEYCW8n20SxAag6uueNQiZ6n5iJnd4y9xSImS7gh4Oq+JoBSmEZJoiH1Bxi6/Rh4IeCd5Hto1hHiNnY7UImlqifOwxitgv4OAq/JH4hjWIX45IJLDMexgQRts4+BdzJYCvZTooKg0uEHEImdrB+ZkAL9YvC6+KvxQSrJ4PF6Mp0Q/2pXuBPhpxkmykqAPbZx68VstEfCNkucE32FYhOGsBoAqPQK3EpKSRFXpHxENRP9IGYiGSEkZ43ke2nWAOEROQWPhvNYLjnk2HglvV6MxpNoBvBmiFKnxnoJrj57DMgDAV/SF4DRRlgT/z2ej4dedI13Q/iWA9w8QBww8FlNIpfaAIj19sEmA84010SG+98H3k9FCWAS4cb+Wxs2jXTD9zIctGtGWCTTBAPw81zRzAa/Dt5TRQWwB3f+24uE+10zQ6AkI0t9Hpjz7+YTYAJIa4psMn9V5PXR1EMu3ZdziUCt/OjXZPOmUML4urCr2wCFHplIxgNYE18cxNYMcLWmadAiIf/kbzMVySqGuA1rjblOptPuYH1v/w+bseFdy/8fiX53mK48Y97XsvEO/93q/wc8KkIsPFOQvjiBrgYTYDFISEefpy8zlcEBAGu4O/Mcaxf2sX55ADjk+KsV5pjPJLEePIK48nnWI80x3ilNOuTn+G8+Z8zPqnR7of3k8cqhC31+JVcMnwPl4lecE72ArsY/i89E7hGD2AekP7YYOB15HVesuC8ytt4v/R1rl06xt8J4LwHQLwbgN8JwPkBWN8S8XeuHQDfh+8RvwbAeCWZ9cl9bLvUUNUAbySPr4Mf6vwAl40NuOYOA5cIlWeCkSAIyTAImRiIo93qLAILR/haSMeAT4TLMMCSCVDklQzgTETBmYyC82TwJvL6LjnUtJx7K+eXH+La5UnnvQDCnQCsVwHWK61IxrOcrBeAv0szA+uX04xPubuqAd5Ang8h9Oy6gk+FH8ZIwKvJoD4kGEVfFD8ZBufEQVCrhKd7gU+EsFI4xQ0Fklw8cJKLBwb54UCKHw7Oidlu9X2uM4dASEZLMILe+1cvGW+Z7AfhZHAbeW2XFFif1MbvlMdReL4dhTcKTYpezACFxOgg3gPA+eQTrCf/afK8Otjh4C38aOyCePpgUROo1cHZAeASYYlPRfq4VHg3nwx/0pkM3lT/4hPXYBjeBXD5ZQCvEkZ6Xo+rh/xI1C4kIjuEZLhTSEVz9TOHNSPErawgrj4EIBcSwXvIa7okwLTM38T65YMY5jHEk0JbISm6GXGIwKjAeuWfCC1wFdkOhP14Rw2XjQ265gYWRA+o00NhVBOeT0ezQrZrN5uI3Uj+rRUI2Z73C9muH4jpmOKa6C3BBNpPUvhlBhgOXXpVQdYj3cG2y2dx7Ga9sioUKa5VkoIb2CYB41XUaMD65RdsrfOmGyxqjjxxjVoVnDu8KDyXiY7xmVh7pebbYiLMiNmuwfqp/oqYAHcQXVIzAdvnUleyPvmnOEZjEqcLX6oBCt9vEHwFChgJ/PJ5u1e6hWybDjYRvMs52TvGZSKP2Id+V/GNmuzg49eK6dgzlTDBljP9IMRDAfIcFyUcTS//JeuTjmJPxB7JePKLwpACl0JS5NWIxkMjMG3y/WQbdWyJR4vOICoBNJaQjmacpw6oswqj6CSXTw91A+A+RCEe7CaPf9GB2fHyZxifPIUfvANDsokwpLClkDzWasTZgjokeOWfCbvgCrK9GwHu5L6PuiYOgpDQxV2NRhPUn0YDhA6Qx76o4GiTH+AwyfNr4uskxS/VBIXvJwW2RlnPC7pZ99y1ZLs3AvxQ4El1KLBcL1hugvozfSAMRi7OCPAht3KtwyPtF9QCDYqfXxSeNACSFLgUkseySmwHto/1y8drWuY3vKDCnQw5cBgQRkopGi2ZoB43rjzfEyOPu+mwN+ccDp8c5+/We70mvlnvLyQprFWSxymF2B51muiXJ5m2/FbyWtYb3FDgRS0XKKV0rJmgfrIXuP6BHvKYmwqHW2pmfHKObQewu1F4nUsGMDOCLiQp7kosfD8prFXqbdGGKVlm2qTbyWtaT3DxwPexSKQLb90EIaif6gW24w8XhwFucCuvs7fJP+buBHB4NfE1mgtPGgBJClwKyWOVSmwPrjFoiWr+AfL61gvccOgLLiIPsGyAM33g+Mnw5hugrlF5r8MjHcFQanfLBvGLmcCMpLBWSR6nHKrt8oKaFzAe+b9xGZq81kqDHQpX4eIRzgZK6f14C5orexjsuyc31wD2HflPOzzyJLsTwLYjr9LcAMZhgBRAF5IU1yrJ41llYVvUtuEMAZNDn9zDupV1nSEw2eg7uXhwXkhpC0aWTZAKgOvYc2Bry22eAep25O9ncHrnNRN/yQQ6SfFJE5RjgML3k8KWw8I2CncDMD75BNOirNsMQTje8WYuHpxWl5BL2Ucwug/EnjjYblU23gBVDXNvtrfJHTje293KovjmJiiMAkYTmJEU2SrJ45RDso24mIRFLIc7fzP5OVQCuMefGw6eETNoAOOmEoPwOsc6gP/pHNRu32AD1Hz13IfsHmlQC/mSqfjkMLAUAS6hYUCnW1taxhmCwy19lfw81gosC3PxwNxSBLBggmQA+MEIsN8AsDVsoAGqm3OCrU2awbBf15pfpJkJyChQLAKQJtBFxL0Bzq9pu4JWWy7W/24tBigk2U4kzhDUJLctv5v8XNYC28m9N3DDQUlIRgrEN5pgmRHGOoANPgdMi9oJN8YANQ05u61NOo/jfV1rrqj45ibQPsRiJlhOLQFjfNIo4815GI90N+uXMmgEXDomxSdpPF7pJNu41FZFnyH8vFIzBD4Z5HA7GT+iC7+KCXArWmY/OB46A0zrBhmgrhHeZXNLp1H82palnr+SAZabwDwRJE2AvQyF5vxywOY7/w79/JiJc375N7hriMM9gasMEaSgVlnYFrKNS5Q1E3jlA/ams2teLmaHAs2umYEiG0yNJsDkj+t9CkM/YCRedwNs2wavrm3JP40nQ/FJAxQzQqnDAIZ5LdTndpFt0MF55fvVTaImW8fwOGs1QCHJdpLEMjfjkwftTfN/TbazFHDx4K9d04dMDGBigoXeb//mGbB9FVQD1LXm13c1sLYpdy+zc0l8MwOQ4usGIKMAfnD4evmHqfUotl3O2Nz5j5HnJ+HwSl/i2+V5dXOHSe/fKAOoyaE2Q5i2t+Y/SrbTCqqOdryBi3eO455DfcexkUsmEE7tBbbz92C7XUvANQNI62eAqgZ4Z21r/kKdWykq/koGWC0CYNVNHe/9ctDWuBTyVwPTlmP5nfKoWqwxiQKkmKVQbZdFE+D14JoH65MVxw7pDrKdq4GNBz7nmtJ6/8oGCAGf2Q/8n7rA5n8ZbE049ZaAaQewtebWbzm4tjn/CJ5kpd6/khHMDKD/jlMrJOOR/4k8rxWwzReu59rlZzEvMEsOSWHLISm4Kd0SMIszBLmkGQI71DngPNO7gvgLxGkfJn7fntB6vxun35r56nZIQfK4FQHbPHN1TXN+us693AArmWBlAywZAcdP1idnmR35j5PnLQWO25Q/Y33SXtUEPmVZckiKWQ4NYq/AghnCL27cBq8l20qCjXf+nXOyD7gRvDFlhQiQCAB/ai8wPx0G22167WXBAFiLaZV+Rx67IqhpkbY7ChK/1QyAgq9qglYJOK+aQYdsjYrlkL8aWF/++8s2mpqIWQo1QY0ir87FGcLButuV68h26sD7CLiR0JA4fsBwD4JB/PG9wPzqhNbzW2UTA+QfI49fEdS05DrsPjRAboErG8AsCiwTv0nRkqbvTvyGPFclwHqkNvUegJ2VMYFOo8irECMcbjr1yifrmuf/hmwngh3a/6/qPQgmD6RYNEJ6P/DZfcA8FlczflJ8JH6eda35b5PHXzNubBm/qqZp/nTdDoCaZmMEKGYCsvfrJkD32ndeAOfzx4Cb/9VXyPNVCow7/0muXZlVd/2aiFkODQJbIA5zuMGE8cmzjtb8Zwvb6Bjc9yU19Kv3JBqF50a0kM8di4Lje6e0sI/iL4z7pAFsrTlv4fErgurmXI0qfotkEH4lE5Di21ok9QIc3x4H7lgMnGcjwMc713XblaNl/kOcXx5SZxcmglolClmuAXQT4EZY1Qge5UFsG6c86uDHYnm8odTwYIpEALixvcCl9wOz//dgb7+wON3TE+jlBpDVWQAux5OfwZpR0zi/HcN/TXOuIAIYh4EVTdCoaNWqX54APrMP+LFOLGQo7GCgrNurSkFdm3KdetvZvWooNohbKklxrVKd9noWZgjN8mEm8swLwunQS9zYkwqPFb1MhyY6cigETOhZ3OChhfwmXGktJj7+G846FLC1Kh8gr3/NqG7K77b7lwxQyjBQh8kgOrf9ArAHjgA//iTwyU4Q0upDGc7ax8JrLp9aAdbqWb/8M3UNwbf2aFAudQFxymtvUhT7fTNjzK9PjDO9T19g+w8DE3wWmB8nwH7vOVV4e4NReDMDoLHqWvMTQsu46f2Oa0J1U+4xYwQw0iB+iwR1twLYvzUB3IsxdSzjcUwbwRstYxjyslXZDtPbtdcLWGfAjR36DKEUooCVMID6U/1dAUcLgB17eIMi25sB7Hdov6uvC4QvRt0AWAOwtUrrUwSqas7ttXmNEQB/NzdADuoaFKi7QwHmF4NayM/uU2vXGgMgjmG5MxAXeno2/E4cxiN9mWuXc+rmDtMVyNVJClsqSSFVFozvVlgYAbi7MD8ovm6yJtQ0zUdtHt0AS1HAEA0WDFCLmar/JWB7lkL+kvgLBjjVDdxw58lte/a8mjzfRsDuyfGsXx5Tt3mZCLwaSUFLJSlmKSSHAdyFpW3Dy9WS11kRVDfNd5MGMIiPxH/bDmD/ZmHIXxK90ARaBOhMbuYzbdhmuJ7zy8+pN6h6SksOSUHLJSluOcTSc11r/tiuXXA5eY0VQXVzrsvMAJoJFoaBZglqbwVw/CS+FPKxgLGs5y9RyESBi++frc9EryHPt5HQysdyByaH2l3KRrFJ4StlAlLIcqiH/7rW3N3ktVUM1Y3zoeUGKBgG0ABoBhT/FydAwJCfIkO+SRRI4lbmCLDpgGl1bKPBeOVHtK3f1ocEUtBSSYpZCguzf5tbmsGNueQ1VQzVTfNPLCWBhVEgpxqgZjuA49EhEMb3aitVBuELDbD0//hYVj4euI0832aB8Uoe9Qlk7cVvW6+EAVDAwtflEg2AC2l1O3L3kddSUVQ15R5FA1Q3EQZA8W8FsD00DkJ2HwiGZM+MugkC4Jrqw1rAXvJ8mwmHO//3XLsyp9bvi5gAhVurCQpJCmuJOPXDLWBuKV7KAzLLQk3T/D9jHWC5AXJQ0yBB7Y554J/vVg2AAuMmRaPoJBdqAakI8JnIy8JI8F3kOTcTdrfyYdYvD6vl4yImWKsBUMSyxVf/VlENUOvOr/8XRlQ35xr0IaDQBNVfAXD88jgIE08uiqvuUjUIbsYA8MMBqJ/tBza+/7/Ic6438KveuBf+5y/If9fxkTvOvQ0fMrnaDIEUtlSSwlqjrIX+1tzXyXavC6oa8yJuBFkc9/Xe770A/LEoCOnOZaKXZIJkCJwTB4A93lH5RQwTYN2BT0e/zGejx/nR2KTjZIedfI8O3MjBeOWfq08OIZJDFK8SBtBpFLkYNfHt7vyPyPauG2pa4K1VjbmXalqUZb3f/qMRNfHTBS8UvhQTYE1AGO06xxzvYMlzVwrCeM9V/Gi0gUtHXnBOHwJhvAfEiR7gR2PncDcO+f5CsB7p61g1VLesmQwJpJhWiYJaFh8LPm2KKr7NnX+UbOO6o7oxd7SubWEm0JSD6tsUtdKHd6WQBig0gVFwEw4HwDneg+sD54VEoKKPPHeOdd3EZyLf5FPhJM46UHRcY2eHkZ0goPmwKJXo3EH+bSFwmZXxy1Nq5ZAwASlsqTSIbUKs9KnPWnDL3yXbtiGobpx/SE8Eq9Xw/xLwx2IgpLTwb0aD0CtxOADiaAxck70gZKO/41Khssua/Gjkr/hstI1PRw5yyZDsmusHYUxdfNI4opFVjdAJfDoC6ncGZKL/KfQ8VvSbvOvalPeyPkXNC/DJYqSQayUpuk5c6HH4FAmftkK2acNQ1ZirrVV3BElQfbsMdfdPauInAgbhyzYB5gSJIOCNEVgp5JOhg0IqfCeXCTnwebtVcHTZ7Vf4HF4uEXwbm8SHKkRu4ZOhH3DJ0HOq6LP94DxzEPjUwtO/F0Rf9nrRBAHg8LxnB4DLRp9hTuz7YOF5lmEXXM545d2cX1HX9UkRyyUputrr20AN+Q6vPGhvyfFkUzYY8Kqqxpf/gMNA9XYA28NZEMb2GQQ3I4pbmhkWksMzB9VZgjjahWKd5UcCw9xw4HluuPMoN9L5J34kkOKGO8/xmQg4p/vANXtIG9dR9AKRDSRMoBphYUgQ8UFL2cgFNhn2k59AIRxehWP98jP65lNSUKvUhCbFlxeeUaSK/8Oqhql1fVClZVQ3zd+mDgOYAP5bAsRT5uO/GcsygU4sG2eiarLonOhRZw3iOD6TPwZCJqL+PyloWVwwAZ+JgnO2H/hs9CB3cr+D/BwWsW3Pq7F6yPjlUdz9q1UQZYPIq3Gxx3u0cX5h/2Cvw62s/xy/FNy4C15b1ZiL1+IGhhINQJrBGouVlZdE001iEHM1mkQBnXo0wCHBdf4pYOIrz05qWpVrHF7pXtYnD+GwgIki9l7Gs5ohFPVuKBRcDfUeSXZ45ZC9Lb/irGRTUdM4/3ncn2b7lwyIRWYAVmgUtRitmYAU0RJNTKDmAzgrmerDCJBjk6EHagcDf05+DmYQvgKvd/iVT+EjZxmvPIIFJJw+oiGQKPLia/VZhKroUw6PfIDxSl9jvBv/cMqyUHWLEmS/r4CQsZYDFKNR1GJc3QRlUzeBKnwnig64R5/PRg/wI4EPk9duFR9zK69jvMpNjCf/GYdH8uMjcu3u/LfsHvlBh0e60+6R/oHxKTbBD+u3irde+OAnlHfUfuOlSWe6D4RE8WmgFRpFLUYzEyz1/jWZQZ8FzBzCwtAMnwx6yGumIPAR98zNwrEjkji68JSKNdAobDGSJlieA5RlAsz8x7vVkM9lok84BgPvIa+Vogi4ocD3tp7DrylZuRZghUaxrdJoAktGUAtAYTXRE7KxYT4Z+Tx5fRSr4BMz+68Wk+HTrlM9BkGtEkUszQRkFCjHBEHA9QA+G83z2eh3quJ7Lo559qUIfqjzi1vmBkBIlD8UVM4E2s+VTICFIiwa8aOxEJcImn5fEEWJ4OKBn209fwQE3ORhIrAVVsYE+r8TJlhY9MHsXshG/8QlQ18gr4FiDcCt3WIq3Lf17OE15QOVMUGh8AEUHOrVcT46KqQj3hsCj2zaNvRXNNjn918tpiNPq0mhibhWqZvAKGwxkibQxMeVxXo0ZDY6JWSju/EZvGSbKSoM4Y97rhKz0b04HIiZaNnRoDwTaEZwjndDPYb6THRcGI0+aEvtq9iTRygsQshEv+Ec68pvmekvOzm0boKAeqexC1cDp/rw9QkhE71TyNIev6nADNt5qmufa+IAbMElXYwIJkKvxJVMoIo+2av2dj4duSBkox1iOvrZG/+4Z9UHMlFsIMTRbkEcjf1STEdnt8wOAEYF56luEFMRa9EhoX0tu5iNges07g8YUHs6n4qcEzKRLjHb3VafjF5PnpfiIoMjGXm7MBbbLmaivxLTkZNCMpRzjfdA/fQhUI2xyP5lr7GXi2l1zf+0kIocElPhh8XR6Ge5TKjolm6KixwCwBX1p/quF1MRQUyFvsSPBP3ccOduYTjwPX44+DA/EvwOPxzYxafCLXwy8ilnOvRBYbrnTeRxKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKP4f4/8ArQbSdSm6IFwAAAAASUVORK5CYII=";
var version_compatibility_default = {
  defaultPolicy: "allow",
  globalMinVersion: MIN_SUPPORTED_CLIENT_VERSION,
  blockedVersions: [BLOCKED_CLIENT_VERSION_RANGE],
  rules: [{
    version: SUPPORTED_CLIENT_VERSION_RANGE,
    allow: [SUPPORTED_CLIENT_VERSION_RANGE],
    deny: [BLOCKED_CLIENT_VERSION_RANGE],
    bidirectional: true,
    reason: `Osmium ${MIN_SUPPORTED_CLIENT_VERSION} or later is required`
  }]
};
var decoder3 = new TextDecoder();
var DEFAULT_CONNECT_COOLDOWN_MS = 2e3;
var DEFAULT_STUN_HOST = "stun.miwifi.com";
var DEFAULT_STUN_PORT = 3478;
var DEFAULT_STUN_SERVERS = Object.freeze([
  { host: "stun.miwifi.com", port: 3478 },
  { host: "stun.qq.com", port: 3478 },
  { host: "stun.chat.bilibili.com", port: 3478 },
  { host: "stun.cloudflare.com", port: 3478 }
]);

var DEFAULT_HEARTBEAT_INTERVAL_MS = 15 * 1e3;
var DEFAULT_HEARTBEAT_MAX_MISSED = 3;
var DEFAULT_OFFLINE_EVICT_MS = 10 * 60 * 1e3;
var MAX_USER_DEVICES = 10000;
var ACCOUNT_DEVICE_PAGE_SIZE = 100;
const accountStorageReads = new Map([
  ["/api/account/devices", "acct_devs"],
  ["/api/account/login-history", "acct_hist"],
  ["/api/account/remote-history", "acct_rhist"],
  ["/api/account/touch-layouts", "acct_touch_layouts"],
  ["/api/account/shell-credentials", "acct_shell_credentials"],
  ["/api/account/quick-launch/apps", "acct_ql_list"]
]);
var PENDING_TTL_MS = 90 * 1e3;
var BRIDGE_READY_REPLAY_WINDOW_MS = 30 * 1e3;
var MAX_BRIDGE_CANDIDATES = 24;
var QUICK_LAUNCH_MAX_APPS = 100;
var QUICK_LAUNCH_MAX_ICON_CHARS = 96e3;
var QUICK_LAUNCH_EXE_PATH_RE = /^[A-Za-z]:\\[^\u0000-\u001F\u007F<>:"|?*]{1,500}\.exe$/i;

var MAX_AVATAR_BYTES = 65536;
var USERNAME_CHANGE_COOLDOWN_MS = 3600 * 1e3;
var AVATAR_CHANGE_COOLDOWN_MS = 3600 * 1e3;


var DO_CACHE_TTL_MS = 5 * 60 * 1e3;
var API_SECURITY_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate, private",
  "Pragma": "no-cache",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
};
var FORBIDDEN_KEYS =   new Set(["__proto__", "constructor", "prototype"]);
var EMAIL_RE = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;

var AVATAR_DATA_URI_RE = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/;

function jsonResponse(status, payload, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...API_SECURITY_HEADERS,
      ...extraHeaders
    }
  });
}
__name(jsonResponse, "jsonResponse");
__name2(jsonResponse, "jsonResponse");
function okJson(code = Number(ERR.OK), data = void 0, status = 200, extraHeaders = {}) {
  const body = {
    ok: true,
    code
  };
  if (data !== void 0) body.data = data;
  return jsonResponse(status, body, extraHeaders);
}
__name(okJson, "okJson");
__name2(okJson, "okJson");

function formatUpdateVersionForClient(version, request) {
  const reqClientVer = (request?.headers?.get("X-Client-Version") || "").trim();
  if (isSupportedClientVersion(reqClientVer)) return version;
  const parts = version.split(".");
  return parts.length === 4 ? parts.slice(0, 3).join(".") : version;
}
__name(formatUpdateVersionForClient, "formatUpdateVersionForClient");
__name2(formatUpdateVersionForClient, "formatUpdateVersionForClient");

function updateManifestResponse(request, url, config, updates) {
  const platform = url.searchParams.get("platform");
  if (platform !== "windows" && platform !== "android" && platform !== "macos") {
    return errJson(400, ERR.INVALID_INPUT);
  }

  try {
    const arch = url.searchParams.get("arch") === "arm64" ? "arm64" : "x64";
    const routed = routeRelease(updates?.routes, platform, arch, request.headers.get("X-Client-Version"));
    const release = routed ?? (updates ? updates.manifests[platform] : config?.trim() ? JSON.parse(config)?.[platform] : null);
    const version = release?.version;
    if (typeof version !== "string" || !/^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){2,3}$/.test(version)) {
      return okJson(ERR.OK, null, 200, { Vary: "X-Client-Version" });
    }

    const versionCode = release.versionCode;
    if (platform === "android" && (!Number.isSafeInteger(versionCode) || versionCode < 1 || versionCode > 2147483647)) {
      return okJson(ERR.OK, null, 200, { Vary: "X-Client-Version" });
    }

    const preferredLanguage = url.searchParams.get("lang")?.toLowerCase().startsWith("en") ? "en-US" : "zh-CN";
    const otherLanguage = preferredLanguage === "zh-CN" ? "en-US" : "zh-CN";
    const notes = [release.notes?.[preferredLanguage], release.notes?.[otherLanguage]]
      .find((value) => typeof value === "string" && value.trim());
    const downloads = {};
    const downloadKinds = platform === "windows"
      ? ["installer", "portable"]
      : platform === "macos"
        ? ["dmg", "pkg"]
        : ["apk"];
    const downloadSource = platform === "windows" && url.searchParams.get("arch") === "arm64"
      ? release.arm64?.downloads ?? release.downloads
      : release.downloads;
    for (const kind of downloadKinds) {
      const link = downloadSource?.[kind];
      if (typeof link !== "string" || link.length > 4096 || !link.trim().startsWith("https://")) continue;
      try {
        const parsed = new URL(link.trim());
        if (parsed.hostname && !parsed.username && !parsed.password) downloads[kind] = link.trim();
      } catch {
      }
    }

    return okJson(ERR.OK, {
      version: formatUpdateVersionForClient(version, request),
      ...(platform === "android" ? {versionCode} : {}),
      notes: notes?.trim().slice(0, 12000) ?? "",
      downloads
    }, 200, { Vary: "X-Client-Version" });
  } catch {
    return errJson(503, ERR.INTERNAL_ERROR);
  }
}
function errJson(status, code, extraHeaders = {}, data = void 0) {
  const body = {
    ok: false,
    code
  };
  if (code === ERR.REGISTRATION_DAILY_LIMIT) body.message = REGISTRATION_LIMIT_MESSAGE;
  if (data !== void 0) body.data = data;
  return jsonResponse(status, body, extraHeaders);
}
__name(errJson, "errJson");
__name2(errJson, "errJson");
function getClientIp(request) {
  const cfIp = request.headers.get("CF-Connecting-IP");
  if (cfIp) {
    const clean = cfIp.trim();
    if (clean.length > 0 && clean.length <= 64 && !/[\s\r\n\0]/.test(clean)) {
      return clean;
    }
  }
  return "unknown";
}
__name(getClientIp, "getClientIp");
__name2(getClientIp, "getClientIp");
function sanitizeDeviceText(raw, fallback, maxLen = 64) {
  if (typeof raw !== "string") return fallback;
  const cleaned = raw.trim().replace(/[\u0000-\u001F\u007F]/g, "").slice(0, maxLen);
  return cleaned || fallback;
}
__name(sanitizeDeviceText, "sanitizeDeviceText");
__name2(sanitizeDeviceText, "sanitizeDeviceText");
function sanitizeCapabilities(raw) {
  if (!isPlainObject(raw)) return {};
  const out = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= 16) break;
    if (FORBIDDEN_KEYS.has(k) || k.length === 0 || k.length > 32) continue;
    if (typeof v === "boolean") {
      out[k] = v;
      count++;
    } else if (typeof v === "number" && Number.isFinite(v)) {
      out[k] = v;
      count++;
    } else if (typeof v === "string") {
      out[k] = v.replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 64);
      count++;
    }
  }
  try {
    if (JSON.stringify(out).length > 512) return {};
  } catch {
    return {};
  }
  return out;
}
__name(sanitizeCapabilities, "sanitizeCapabilities");
__name2(sanitizeCapabilities, "sanitizeCapabilities");
function sanitizeBoundedPlainObject(raw, maxBytes = 2048, maxDepth = 3) {
  const cloneSafe = (val, depth) => {
    if (val === null || typeof val === "boolean") return val;
    if (typeof val === "number") return Number.isFinite(val) ? val : 0;
    if (typeof val === "string") return val.slice(0, 256);
    if (depth >= maxDepth) return void 0;
    if (Array.isArray(val)) {
      const arr = [];
      for (let i = 0; i < Math.min(val.length, 32); i++) {
        const item = cloneSafe(val[i], depth + 1);
        if (item !== void 0) arr.push(item);
      }
      return arr;
    }
    if (isPlainObject(val)) {
      const obj = {};
      let keysAdded = 0;
      for (const [k, v] of Object.entries(val)) {
        if (keysAdded >= 32) break;
        if (FORBIDDEN_KEYS.has(k) || k.length === 0 || k.length > 64) continue;
        const next = cloneSafe(v, depth + 1);
        if (next !== void 0) {
          obj[k] = next;
          keysAdded++;
        }
      }
      return obj;
    }
    return void 0;
  };
  if (!isPlainObject(raw)) return {};
  const cleaned = cloneSafe(raw, 0) || {};
  try {
    if (JSON.stringify(cleaned).length > maxBytes) return {};
  } catch {
    return {};
  }
  return cleaned;
}
__name(sanitizeBoundedPlainObject, "sanitizeBoundedPlainObject");
__name2(sanitizeBoundedPlainObject, "sanitizeBoundedPlainObject");

function getUtcDateKey(nowMs = Date.now()) {
  return new Date(nowMs).toISOString().slice(0, 10);
}
__name(getUtcDateKey, "getUtcDateKey");
__name2(getUtcDateKey, "getUtcDateKey");
function getCurrentDayKeyUtc8(nowMs = Date.now()) {
  return new Date(nowMs + 8 * 3600 * 1e3).toISOString().slice(0, 10);
}
__name(getCurrentDayKeyUtc8, "getCurrentDayKeyUtc8");
__name2(getCurrentDayKeyUtc8, "getCurrentDayKeyUtc8");
function normalizeId(id) {
  if (typeof id !== "string") return "";
  return id.replace(/\s+/g, "");
}
__name(normalizeId, "normalizeId");
__name2(normalizeId, "normalizeId");
function requireValidDeviceId(raw) {
  if (typeof raw !== "string") {
    throw new AppError(400, ERR.INVALID_DEVICE_ID);
  }
  const cleaned = raw.replace(/\s+/g, "");
  if (!/^\d{6,12}$/.test(cleaned)) {
    throw new AppError(400, ERR.INVALID_DEVICE_ID);
  }
  return cleaned;
}
__name(requireValidDeviceId, "requireValidDeviceId");
__name2(requireValidDeviceId, "requireValidDeviceId");
function requireOptionalString(raw, errCode = ERR.INVALID_INPUT) {
  if (raw === void 0 || raw === null) return "";
  if (typeof raw !== "string") {
    throw new AppError(400, errCode);
  }
  return raw;
}
__name(requireOptionalString, "requireOptionalString");
__name2(requireOptionalString, "requireOptionalString");

function isPlainObject(v) {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
__name(isPlainObject, "isPlainObject");
__name2(isPlainObject, "isPlainObject");
function extractPublicIpv4(rawIp) {
  let ip = String(rawIp || "").trim();
  if (!ip || ip === "-" || ip.toLowerCase() === "unknown") return "";
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1).trim();
  const zoneIdx = ip.indexOf("%");
  if (zoneIdx > 0) ip = ip.slice(0, zoneIdx);
  if (/^::ffff:/i.test(ip)) ip = ip.slice(7);
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return "";
  const a = Number(m[1]), b = Number(m[2]), c = Number(m[3]), d = Number(m[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return "";
  if (a === 0 || a === 10 || a === 127 || a >= 224) return "";
  if (a === 100 && b >= 64 && b <= 127) return "";
  if (a === 169 && b === 254) return "";
  if (a === 172 && b >= 16 && b <= 31) return "";
  if (a === 192 && b === 168) return "";
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return "";
  if (a === 198 && (b === 18 || b === 19)) return "";
  if (a === 198 && b === 51 && c === 100) return "";
  if (a === 203 && b === 0 && c === 113) return "";
  return `${a}.${b}.${c}.${d}`;
}
__name(extractPublicIpv4, "extractPublicIpv4");
__name2(extractPublicIpv4, "extractPublicIpv4");
function normalizeBridgeCandidate(raw) {
  if (!isPlainObject(raw)) return null;
  let ip = typeof raw.ip === "string" ? raw.ip.trim() : "";
  if (!ip || ip.length > 64) return null;
  if (ip.startsWith("[") && ip.endsWith("]")) ip = ip.slice(1, -1).trim();
  if (/^::ffff:/i.test(ip)) ip = ip.slice(7);
  const family = isIP(ip);
  if (!family || ip === "::1" || ip.startsWith("127.")) return null;
  const port = Number(raw.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const isV6 = family === 6;
  let type = typeof raw.type === "string" ? raw.type.trim().toLowerCase() : "";
  if (!type) {
    type = isV6 ? "pub6" : extractPublicIpv4(ip) ? "srflx" : "lan4";
  } else if (type.length > 24) {
    type = type.slice(0, 24);
  }
  if (type === "loopback") return null;
  return {
    ip,
    port,
    type
  };
}
__name(normalizeBridgeCandidate, "normalizeBridgeCandidate");
__name2(normalizeBridgeCandidate, "normalizeBridgeCandidate");
function getBridgeCandidatePriority(cand) {
  switch (cand?.type) {
    case "lan4":
      return 1;
    case "pub4":
      return 2;
    case "pub6":
      return 3;
    case "srflx":
      return 5;
    default:
      if (typeof cand?.type === "string" && cand.type.startsWith("nat-s")) {
        return 4;
      }
      return 6;
  }
}
__name(getBridgeCandidatePriority, "getBridgeCandidatePriority");
__name2(getBridgeCandidatePriority, "getBridgeCandidatePriority");
function mergeOptimizedBridgeCandidates(existingList, incomingList) {
  const byEndpoint =   new Map();
  const sources = [];
  if (Array.isArray(existingList)) sources.push(...existingList);
  if (Array.isArray(incomingList)) sources.push(...incomingList);
  for (const item of sources) {
    const norm = normalizeBridgeCandidate(item);
    if (!norm) continue;
    const key = `${norm.ip.toLowerCase()}:${norm.port}`;
    const prev = byEndpoint.get(key);
    if (!prev || getBridgeCandidatePriority(norm) < getBridgeCandidatePriority(prev)) {
      byEndpoint.set(key, norm);
    }
  }
  const all = Array.from(byEndpoint.values());
  const lanList = [];
  const nonLanList = [];
  for (const c of all) {
    if (c.type === "lan4") lanList.push(c);
    else nonLanList.push(c);
  }
  nonLanList.sort((a, b) => getBridgeCandidatePriority(a) - getBridgeCandidatePriority(b));
  
  
  const keptLan = lanList.slice(0, 10);
  const keptNonLan = nonLanList.slice(0, Math.max(0, MAX_BRIDGE_CANDIDATES - keptLan.length));
  return [...keptLan, ...keptNonLan];
}
__name(mergeOptimizedBridgeCandidates, "mergeOptimizedBridgeCandidates");
__name2(mergeOptimizedBridgeCandidates, "mergeOptimizedBridgeCandidates");
function parseStunServerList(rawJson, primaryHost, primaryPort) {
  const out = [];
  const seen =   new Set();
  const push = (hostRaw, portRaw) => {
    const host = typeof hostRaw === "string" ? hostRaw.trim().slice(0, 128) : "";
    const port = Number.parseInt(String(portRaw ?? 3478), 10);
    if (!host || !Number.isFinite(port) || port < 1 || port > 65535) return;
    const key = `${host.toLowerCase()}:${port}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ host, port });
  };
  push(primaryHost, primaryPort);
  if (typeof rawJson === "string" && rawJson.trim()) {
    try {
      const arr = JSON.parse(rawJson);
      if (Array.isArray(arr)) {
        for (const item of arr) {
          if (typeof item === "string") {
            const idx = item.lastIndexOf(":");
            if (idx > 0) push(item.slice(0, idx), item.slice(idx + 1));
            else push(item, 3478);
          } else if (item && typeof item === "object") {
            push(item.host, item.port);
          }
        }
      }
    } catch {
    }
  }
  for (const item of DEFAULT_STUN_SERVERS) push(item.host, item.port);
  return out.slice(0, 8);
}
function normalizeTransportCaps(raw) {
  if (!Array.isArray(raw)) return [];
  const allowed =   new Set(["kcp-v1", "audio-sep-v2", "community-relay-v2", "community-relay-queue",
    "community-relay-recovery", "community-relay-quality-v1", "community-relay-path-v1",
    "community-relay-overlap-v1", "chat-v1"]);
  const out = [];
  const seen =   new Set();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const cap = item.trim().toLowerCase();
    if (!cap || !allowed.has(cap) || seen.has(cap)) continue;
    seen.add(cap);
    out.push(cap);
  }
  return out;
}
__name(normalizeTransportCaps, "normalizeTransportCaps");
__name2(normalizeTransportCaps, "normalizeTransportCaps");
function negotiateTransportCaps(clientCaps, hostCaps) {
  const cList = normalizeTransportCaps(clientCaps);
  const hSet = new Set(normalizeTransportCaps(hostCaps));
  return cList.filter((cap) => hSet.has(cap));
}
__name(negotiateTransportCaps, "negotiateTransportCaps");
__name2(negotiateTransportCaps, "negotiateTransportCaps");

function sanitizeUsername(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().replace(/[\u0000-\u001F\u007F<>]/g, "").slice(0, 32);
}
__name(sanitizeUsername, "sanitizeUsername");
__name2(sanitizeUsername, "sanitizeUsername");
var MAX_DEVICE_CUSTOM_NAME_CHARS = 24;
function parseDeviceCustomName(raw) {
  if (raw === null || raw === void 0) return null;
  if (typeof raw !== "string") {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
  const cleaned = raw.trim().replace(/[\u0000-\u001F\u007F]/g, "");
  if (!cleaned) return null;
  if (Array.from(cleaned).length > MAX_DEVICE_CUSTOM_NAME_CHARS) {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
  return cleaned;
}
__name(parseDeviceCustomName, "parseDeviceCustomName");
__name2(parseDeviceCustomName, "parseDeviceCustomName");
function generateDefaultUsername() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = randomBytes(6);
  let suffix = "";
  for (let i = 0; i < 6; i++) {
    suffix += chars[bytes[i] % chars.length];
  }
  return `Osmium-${suffix}`;
}
__name(generateDefaultUsername, "generateDefaultUsername");
__name2(generateDefaultUsername, "generateDefaultUsername");
function validateAndCheckAvatarDataUri(dataUri) {
  if (typeof dataUri !== "string") return {
    ok: false
  };
  const trimmed = dataUri.trim();
  if (!trimmed) return {
    ok: true,
    value: null
  };
  if (trimmed.length > 92e3) return {
    ok: false
  };
  const match = trimmed.match(AVATAR_DATA_URI_RE);
  if (!match) return {
    ok: false
  };
  const mime = match[1];
  const b64 = match[2];
  let bin;
  try {
    bin = atob(b64);
  } catch {
    return {
      ok: false
    };
  }
  if (bin.length < 16 || bin.length > MAX_AVATAR_BYTES) return {
    ok: false
  };
  const b = new Uint8Array(Math.min(16, bin.length));
  for (let i = 0; i < b.length; i++) b[i] = bin.charCodeAt(i);
  if (mime === "jpeg") {
    if (b[0] !== 255 || b[1] !== 216 || b[2] !== 255) return {
      ok: false
    };
  } else if (mime === "png") {
    if (b[0] !== 137 || b[1] !== 80 || b[2] !== 78 || b[3] !== 71 || b[4] !== 13 || b[5] !== 10 || b[6] !== 26 || b[7] !== 10) return {
      ok: false
    };
  } else if (mime === "webp") {
    if (b[0] !== 82 || b[1] !== 73 || b[2] !== 70 || b[3] !== 70 || b[8] !== 87 || b[9] !== 69 || b[10] !== 66 || b[11] !== 80) return {
      ok: false
    };
  }
  return {
    ok: true,
    value: trimmed
  };
}
__name(validateAndCheckAvatarDataUri, "validateAndCheckAvatarDataUri");
__name2(validateAndCheckAvatarDataUri, "validateAndCheckAvatarDataUri");
async function readBodyBytesWithLimit(request, maxBytes) {
  const clHeader = request.headers.get("Content-Length");
  if (clHeader !== null) {
    const declared = Number(clHeader);
    if (!Number.isFinite(declared) || declared < 0) {
      throw new AppError(400, ERR.INVALID_INPUT);
    }
    if (declared > maxBytes) {
      throw new AppError(413, ERR.PAYLOAD_TOO_LARGE);
    }
  }
  if (!request.body) {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const {
        done,
        value
      } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {
        });
        throw new AppError(413, ERR.PAYLOAD_TOO_LARGE);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  if (total === 0) {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}
__name(readBodyBytesWithLimit, "readBodyBytesWithLimit");
__name2(readBodyBytesWithLimit, "readBodyBytesWithLimit");
function decodeJsonBytes(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: false
    }).decode(bytes);
  } catch {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new AppError(400, ERR.INVALID_INPUT);
  }
}
__name(decodeJsonBytes, "decodeJsonBytes");
__name2(decodeJsonBytes, "decodeJsonBytes");
async function readJsonBody(request, maxBytes) {
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (!ct.includes("application/json")) {
    throw new AppError(415, ERR.UNSUPPORTED_MEDIA_TYPE);
  }
  const bytes = await readBodyBytesWithLimit(request, maxBytes);
  return {
    parsed: decodeJsonBytes(bytes),
    bytes
  };
}
__name(readJsonBody, "readJsonBody");
__name2(readJsonBody, "readJsonBody");
async function readOptionalJsonBody(request, maxBytes) {
  const cl = request.headers.get("Content-Length");
  if (!request.body || cl === "0") return null;
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (!ct) {
    try {
      const bytes = await readBodyBytesWithLimit(request, Math.min(maxBytes, 1024));
      if (bytes.byteLength === 0) return null;
    } catch (err) {
      if (err instanceof AppError && err.code === ERR.INVALID_INPUT) return null;
      throw err;
    }
    throw new AppError(415, ERR.UNSUPPORTED_MEDIA_TYPE);
  }
  if (!ct.includes("application/json")) {
    throw new AppError(415, ERR.UNSUPPORTED_MEDIA_TYPE);
  }
  try {
    const bytes = await readBodyBytesWithLimit(request, maxBytes);
    return decodeJsonBytes(bytes);
  } catch (err) {
    if (err instanceof AppError && err.code === ERR.INVALID_INPUT) return null;
    throw err;
  }
}
__name(readOptionalJsonBody, "readOptionalJsonBody");
__name2(readOptionalJsonBody, "readOptionalJsonBody");
async function readFormUrlEncodedBody(request, maxBytes = 16384) {
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  if (!ct.includes("application/x-www-form-urlencoded")) {
    throw new AppError(415, ERR.UNSUPPORTED_MEDIA_TYPE);
  }
  const bytes = await readBodyBytesWithLimit(request, maxBytes);
  return new URLSearchParams(decoder3.decode(bytes));
}
__name(readFormUrlEncodedBody, "readFormUrlEncodedBody");
__name2(readFormUrlEncodedBody, "readFormUrlEncodedBody");
function sendJson(ws, obj) {
  try {
    ws.send(JSON.stringify(obj));
    return true;
  } catch {
    return false;
  }
}
__name(sendJson, "sendJson");
__name2(sendJson, "sendJson");
var D1UsageTracker = class {
  static {
    __name(this, "D1UsageTracker");
  }
  static {
    __name2(this, "D1UsageTracker");
  }
  constructor() {
    this.reads = 0;
    this.writes = 0;
  }
  recordResult(res) {
    if (res && res.meta) {
      this.reads += res.meta.rows_read || 0;
      this.writes += res.meta.rows_written || 0;
    }
    return res;
  }
  recordBatch(results) {
    for (const r of results) this.recordResult(r);
    return results;
  }
};
function isQuotaError(err) {
  const msg = String(err && err.message ? err.message : err).toLowerCase();
  return msg.includes("exceeded") || msg.includes("quota") || msg.includes("limit") && (msg.includes("read") || msg.includes("write") || msg.includes("d1"));
}
__name(isQuotaError, "isQuotaError");
__name2(isQuotaError, "isQuotaError");
function isMissingTableError(err) {
  const msg = String(err && err.message ? err.message : err).toLowerCase();
  return msg.includes("no such table") || msg.includes("no such column");
}
__name(isMissingTableError, "isMissingTableError");
__name2(isMissingTableError, "isMissingTableError");
function isMobileOsVersion(osVersion) {
  return /(android|ios|iphone|ipad|harmonyos|\bweb\b)/i.test(String(osVersion || ""));
}
__name(isMobileOsVersion, "isMobileOsVersion");
__name2(isMobileOsVersion, "isMobileOsVersion");
var WEB_ALLOWED_WS_TYPES =   new Set([
  "ping",
  "register",
  "auth_update",
  "connect_request",
  "connect_auth",
  "relay_fallback",
  "relay_auth_verify",
  "relay_route_status",
  "relay_path_request",
  "relay_path_result",
  "session_confirm",
  "session_end",
  "connect_reject"
]);
function isWebOsVersion(osVersion) {
  return /^\s*web\b/i.test(String(osVersion || ""));
}
__name(isWebOsVersion, "isWebOsVersion");
__name2(isWebOsVersion, "isWebOsVersion");
function isWebClientOrigin(origin) {
  return origin === "https://web.osmiumremote.org" || origin === "https://web.osmium.fufu.skin";
}
function isWindowsOsVersion(osVersion) {
  const text = String(osVersion || "");
  return /\bwindows\b/i.test(text) && !isMobileOsVersion(text) && !isWebOsVersion(text);
}
__name(isWindowsOsVersion, "isWindowsOsVersion");
__name2(isWindowsOsVersion, "isWindowsOsVersion");

function supportsRemoteUpdate(info) {
  return info?.tokenScope === "client" && info.capabilities?.remoteUpdate === true && isWindowsOsVersion(info.osVersion);
}

function sanitizeExtendedDisplaySpec(raw) {
  if (!raw || typeof raw !== "object") return null;
  const clampInt = (v, min, max, def) => {
    const n = Number(v);
    if (!Number.isFinite(n)) return def;
    return Math.max(min, Math.min(max, Math.round(n)));
  };
  const width = clampInt(raw.width, 320, 8192, 1920) & ~1;
  const height = clampInt(raw.height, 320, 4320, 1080) & ~1;
  const refreshRate = clampInt(raw.refreshRate ?? raw.refreshHz, 30, 460, 60);
  const physicalWidthMm = raw.physicalWidthMm ? clampInt(raw.physicalWidthMm, 40, 1500, 0) : 0;
  const physicalHeightMm = raw.physicalHeightMm ? clampInt(raw.physicalHeightMm, 40, 1000, 0) : 0;
  const inviteId = typeof raw.inviteId === "string" ? raw.inviteId.trim().slice(0, 64) : "";
  return {
    width: Math.max(320, width),
    height: Math.max(320, height),
    refreshRate,
    physicalWidthMm,
    physicalHeightMm,
    ...inviteId ? { inviteId } : {}
  };
}

function normalizeWolMacs(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen =   new Set();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const hex = item.trim().replace(/[:.\-\s]/g, "").toUpperCase();
    if (!/^[0-9A-F]{12}$/.test(hex)) continue;
    if (hex === "000000000000" || hex === "FFFFFFFFFFFF") continue;
    const firstByte = Number.parseInt(hex.slice(0, 2), 16);
    if ((firstByte & 1) !== 0) continue;
    const formatted = `${hex.slice(0, 2)}:${hex.slice(2, 4)}:${hex.slice(4, 6)}:${hex.slice(6, 8)}:${hex.slice(8, 10)}:${hex.slice(10, 12)}`;
    if (!seen.has(formatted)) {
      seen.add(formatted);
      out.push(formatted);
      if (out.length >= 6) break;
    }
  }
  return out;
}
__name(normalizeWolMacs, "normalizeWolMacs");
__name2(normalizeWolMacs, "normalizeWolMacs");
function isPrivateOrBroadcastIpv4(ip) {
  if (typeof ip !== "string") return false;
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return false;
  const nums = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number.parseInt(p, 10);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }
  if (nums[0] === 255 && nums[1] === 255 && nums[2] === 255 && nums[3] === 255) return true;
  if (nums[0] === 10) return true;
  if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) return true;
  if (nums[0] === 192 && nums[1] === 168) return true;
  if (nums[0] === 100 && nums[1] >= 64 && nums[1] <= 127) return true;
  return false;
}
__name(isPrivateOrBroadcastIpv4, "isPrivateOrBroadcastIpv4");
__name2(isPrivateOrBroadcastIpv4, "isPrivateOrBroadcastIpv4");
function normalizeWolBroadcasts(raw) {
  if (!Array.isArray(raw)) return [];
  const out = [];
  const seen =   new Set();
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const clean = item.trim();
    if (!isPrivateOrBroadcastIpv4(clean)) continue;
    if (!seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
      if (out.length >= 8) break;
    }
  }
  return out;
}
__name(normalizeWolBroadcasts, "normalizeWolBroadcasts");
__name2(normalizeWolBroadcasts, "normalizeWolBroadcasts");
function parsePowerProfileFromMessage(msg) {
  if (!msg || typeof msg !== "object") return null;
  const src = msg.powerProfile && typeof msg.powerProfile === "object" ? msg.powerProfile : msg;
  const hasAllow = typeof src.allowRemotePower === "boolean";
  const hasMacs = Array.isArray(src.wolMacs);
  const hasBcasts = Array.isArray(src.wolBroadcasts);
  const hasReady = typeof src.wolReady === "boolean";
  if (!hasAllow && !hasMacs && !hasBcasts && !hasReady) return null;
  return {
    hasAllow,
    allowRemotePower: hasAllow ? Boolean(src.allowRemotePower) : false,
    hasMacs,
    wolMacs: hasMacs ? normalizeWolMacs(src.wolMacs) : [],
    hasBcasts,
    wolBroadcasts: hasBcasts ? normalizeWolBroadcasts(src.wolBroadcasts) : [],
    hasReady,
    wolReady: hasReady ? Boolean(src.wolReady) : false
  };
}
__name(parsePowerProfileFromMessage, "parsePowerProfileFromMessage");
__name2(parsePowerProfileFromMessage, "parsePowerProfileFromMessage");
function parseJsonStringArraySafe(rawJson) {
  if (typeof rawJson !== "string" || !rawJson) return [];
  try {
    const parsed = JSON.parse(rawJson);
    return Array.isArray(parsed) ? parsed.filter((x) => typeof x === "string") : [];
  } catch {
    return [];
  }
}
__name(parseJsonStringArraySafe, "parseJsonStringArraySafe");
__name2(parseJsonStringArraySafe, "parseJsonStringArraySafe");
var OsmiumSignalingHub = class extends DurableObject {
  static {
    __name(this, "OsmiumSignalingHub");
  }
  static {
    __name2(this, "OsmiumSignalingHub");
  }
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env;
    this.startupPolicy = readServicePolicy(env);
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}')
    );
    this.devices =   new Map();
    this.offlineDevices =   new Map();
    this.userOnlineDevices =   new Map();
    this.accountDevicesSnapshot =   new Map();
    this.userDevicesDbCache =   new Map();
    this.userProfileCache =   new Map();
    this.userDailyUsageCache =   new Map();
    this.ltokenMap =   new Map();
    this.userDeviceLtokenMap =   new Map();
    this.ipRateMap =   new Map();
    this.userWriteLockMap =   new Map();
    this.d1SchemaReady = false;
    this.pendingSessions =   new Map();
    this.activeSessions =   new Map();
    this.restoredSessionIds = new Set();
    this.restoredSessionsDeadline = 0;
    this.sessionHistoryStarts = new WeakMap();
    this.controllerCooldowns =   new Map();
    this.powerCooldowns =   new Map();
    this.deviceBlacklist =   new Map();
    const rawCd = Number.parseInt(env?.OSMIUM_CONNECT_COOLDOWN_MS ?? String(DEFAULT_CONNECT_COOLDOWN_MS), 10);
    this.cooldownDurationMs = Number.isFinite(rawCd) && rawCd >= 0 ? Math.floor(rawCd) : DEFAULT_CONNECT_COOLDOWN_MS;
    this.stunHost = typeof env?.OSMIUM_STUN_HOST === "string" && env.OSMIUM_STUN_HOST.trim() ? env.OSMIUM_STUN_HOST.trim() : DEFAULT_STUN_HOST;
    const rawStunPort = Number.parseInt(env?.OSMIUM_STUN_PORT ?? String(DEFAULT_STUN_PORT), 10);
    this.stunPort = Number.isFinite(rawStunPort) && rawStunPort > 0 && rawStunPort <= 65535 ? rawStunPort : DEFAULT_STUN_PORT;
    this.stunServers = parseStunServerList(env?.OSMIUM_STUN_SERVERS_JSON, this.stunHost, this.stunPort);
    const rawStep = Number.parseInt(env?.DAILY_REMOTE_CAPTCHA_STEP ?? String(DEFAULT_DAILY_CAPTCHA_STEP), 10);
    this.dailyCaptchaStep = Number.isFinite(rawStep) && rawStep >= 1 ? Math.floor(rawStep) : DEFAULT_DAILY_CAPTCHA_STEP;
    const rawHbInterval = Number.parseInt(env?.OSMIUM_HEARTBEAT_INTERVAL_MS ?? String(DEFAULT_HEARTBEAT_INTERVAL_MS), 10);
    this.heartbeatIntervalMs = Number.isFinite(rawHbInterval) && rawHbInterval >= 1e3 ? Math.floor(rawHbInterval) : DEFAULT_HEARTBEAT_INTERVAL_MS;
    const rawHbMisses = Number.parseInt(env?.OSMIUM_HEARTBEAT_MAX_MISSED ?? String(DEFAULT_HEARTBEAT_MAX_MISSED), 10);
    this.heartbeatMaxMissed = Number.isFinite(rawHbMisses) && rawHbMisses >= 1 ? Math.floor(rawHbMisses) : DEFAULT_HEARTBEAT_MAX_MISSED;
    this.heartbeatTimeoutMs = this.heartbeatIntervalMs * this.heartbeatMaxMissed;
    const rawOfflineEvict = Number.parseInt(env?.OSMIUM_OFFLINE_EVICT_MS ?? String(DEFAULT_OFFLINE_EVICT_MS), 10);
    this.offlineEvictMs = Number.isFinite(rawOfflineEvict) && rawOfflineEvict >= 1e3 ? Math.floor(rawOfflineEvict) : DEFAULT_OFFLINE_EVICT_MS;
    this.nextHeartbeatAlarmAt = 0;
    this.heartbeatAlarmSync = null;
    this.nextOnlineHeartbeatCheckAt = 0;
    let rawVersionCfg = version_compatibility_default;
    if (typeof env?.OSMIUM_VERSION_COMPAT_JSON === "string" && env.OSMIUM_VERSION_COMPAT_JSON.trim()) {
      try {
        rawVersionCfg = JSON.parse(env.OSMIUM_VERSION_COMPAT_JSON);
      } catch {
      }
    }
    this.versionConfig = normalizeVersionConfig(rawVersionCfg);
    this.releaseVersionRules = rawVersionCfg === version_compatibility_default ? [] : this.versionConfig.rules;
    if (!this.versionConfig.globalMinVersion || compareSemver(this.versionConfig.globalMinVersion, MIN_SUPPORTED_CLIENT_SEMVER) < 0) {
      this.versionConfig.globalMinVersion = MIN_SUPPORTED_CLIENT_SEMVER;
    }
    if (!this.versionConfig.blockedVersions.includes(BLOCKED_CLIENT_VERSION_RANGE)) {
      this.versionConfig.blockedVersions.push(BLOCKED_CLIENT_VERSION_RANGE);
    }
    this.loginKeyFailMap = new Map();
    this.confirmEmailFailMap = new Map();
    this.inFlightTwoFaTokens =   new Set();
    this.pendingQuickLaunchReqs =   new Map();
    this.pendingRemoteUpdates = new Map();
    this.lastExpiredCleanupAt = 0;
    this.versionLoadedAt = Date.now();
    this.ctx.blockConcurrencyWhile(async () => {
      this._initDoSqliteSchema();
      this._hydrateRuntimeState();
      try {
        await this._syncHeartbeatAlarm(Date.now());
      } catch {
      }
    });
  }
  _peerVersionCompatibility(client, host) {
    const limits = this.env.RELEASE_UPDATES?.limits;
    const clientVersion = client?.clientVersion;
    const hostVersion = host?.clientVersion;
    const policy = limits ? { ...this.versionConfig, globalMinVersion: parseSemver(limits.minimum),
      blockedVersions: limits.blocked, rules: this.releaseVersionRules } : this.versionConfig;
    if (!isSupportedClientVersion(clientVersion, limits) || !isSupportedClientVersion(hostVersion, limits)) {
      return { compatible: false, code: "VERSION_UNSUPPORTED", reason: "VERSION_UNSUPPORTED" };
    }
    return evaluateVersionCompatibility(policy, clientVersion, hostVersion);
  }
  _initDoSqliteSchema() {
    
  }
  _hydrateRuntimeState() {
    const now = Date.now();
    this.d1SchemaReady = this._getKv("d1_schema_version") === "8";
    for (const ws of this.ctx.getWebSockets()) {
      try {
        const meta = ws.deserializeAttachment();
        if (meta && meta.deviceId) {
          if (!isSupportedClientVersion(typeof meta.clientVersion === "string" ? meta.clientVersion : "", this.env.RELEASE_UPDATES?.limits)) {
            try {
              this._sendError(ws, ERR.VERSION_UNSUPPORTED);
              ws.close(4023, "Client version unsupported");
            } catch {
            }
            continue;
          }
          if (meta.heartbeatOffline) {
            this.offlineDevices.set(meta.deviceId, {
              ws,
              info: meta
            });
            continue;
          }
          let lastHb = this._getSocketLastHeartbeatAt(ws, meta);
          if (lastHb <= 0) {
            lastHb = now;
            meta.lastHeartbeatAt = now;
            try {
              ws.serializeAttachment(meta);
            } catch {
            }
          } else if (lastHb > Number(meta.lastHeartbeatAt || 0)) {
            meta.lastHeartbeatAt = lastHb;
          }
          this.devices.set(meta.deviceId, {
            ws,
            info: meta
          });
          if (meta.userId) {
            this._indexUserOnlineDevice(meta.userId, meta.deviceId);
            this._upsertSeenUserDevice(meta.userId, {
              deviceId: meta.deviceId,
              rawDeviceName: meta.deviceName,
              osVersion: meta.osVersion,
              lastIp: meta.observedIp,
              rawIp: meta.observedIp,
              hasPowerUpdate: Boolean(meta.hasPowerProfile),
              allowRemotePower: Boolean(meta.allowRemotePower),
              hasQuickLaunchUpdate: typeof meta.allowQuickLaunch === "boolean",
              allowQuickLaunch: Boolean(meta.allowQuickLaunch),
              wolMacs: Array.isArray(meta.wolMacs) ? meta.wolMacs : [],
              wolBroadcasts: Array.isArray(meta.wolBroadcasts) ? meta.wolBroadcasts : [],
              wolReady: Boolean(meta.wolReady),
              lastActiveAt: Number(meta.lastHeartbeatAt || meta.registeredAt || now)
            });
          }
        }
      } catch {
      }
    }
    this.ctx.storage.sql.exec("DELETE FROM controller_cooldowns WHERE expires_at <= ?", now);
    for (const row of this.ctx.storage.sql.exec("SELECT device_id, expires_at FROM controller_cooldowns").toArray()) {
      this.controllerCooldowns.set(String(row.device_id), Number(row.expires_at));
    }
    this.ctx.storage.sql.exec("DELETE FROM pending_sessions WHERE created_at < ?", now - PENDING_TTL_MS);
    for (const row of this.ctx.storage.sql.exec("SELECT session_id, payload_json FROM pending_sessions").toArray()) {
      try {
        const parsed = JSON.parse(String(row.payload_json));
        if (parsed && parsed.sessionId) this.pendingSessions.set(String(row.session_id), parsed);
      } catch {
      }
    }
    const STALE_BRIDGING_TTL_MS = 45 * 1e3;
    for (const row of this.ctx.storage.sql.exec("SELECT session_id, payload_json FROM active_sessions").toArray()) {
      try {
        const parsed = JSON.parse(String(row.payload_json));
        if (parsed && parsed.clientId && parsed.hostId) {
          if (typeof parsed.established !== "boolean") {
            parsed.established = Boolean(parsed.startedAt && Number(parsed.startedAt) > 0);
          }
          if (!parsed.established && now - Number(parsed.bridgedAt || parsed.startedAt || 0) > STALE_BRIDGING_TTL_MS) {
            this.ctx.storage.sql.exec("DELETE FROM active_sessions WHERE session_id = ?", String(row.session_id));
            continue;
          }
          this.activeSessions.set(String(row.session_id), parsed);
          this.restoredSessionIds.add(String(row.session_id));
        }
      } catch {
      }
    }
    if (this.restoredSessionIds.size) this.restoredSessionsDeadline = now + 30_000;
    for (const row of this.ctx.storage.sql.exec("SELECT host_device_id, target_key FROM device_blacklist").toArray()) {
      const hostId = String(row.host_device_id);
      let set = this.deviceBlacklist.get(hostId);
      if (!set) {
        set =   new Set();
        this.deviceBlacklist.set(hostId, set);
      }
      set.add(String(row.target_key));
    }
  }
  get policy() { return this.env.RUNTIME_SETTINGS?.policy ?? this.startupPolicy; }

  applyLivePolicy(previous, next) {
    if (previous.relay && !next.relay) this.env.COMMUNITY_RELAY?.rejectPending();
    const guestControllerEnabled = next.guestControllers && next.direct;
    if (previous.maxOnlineUsers === next.maxOnlineUsers &&
        guestControllerEnabled === (previous.guestControllers && previous.direct)) return;
    const active = new Set();
    const devices = [...this.devices.entries()].sort(([, a], [, b]) => a.info.registeredAt - b.info.registeredAt);
    for (const [id, { info, ws }] of devices) {
      const key = info.userId ? "u:" + info.userId : "d:" + id;
      if (next.maxOnlineUsers && !active.has(key) && active.size >= next.maxOnlineUsers) {
        this._sendError(ws, ERR.RATE_LIMITED);
        ws.close(1008);
        continue;
      }
      active.add(key);
      sendJson(ws, { type: "service_policy", guestControllerEnabled });
    }
  }

  _canAdmitOnline(deviceId, userId, previousDeviceId = deviceId) {
    const max = this.policy.maxOnlineUsers;
    if (!max) return true;
    const identities = new Set();
    for (const [id, device] of this.devices) {
      if (id !== deviceId && id !== previousDeviceId) identities.add(device.info.userId ? "u:" + device.info.userId : "d:" + id);
    }
    identities.add(userId ? "u:" + userId : "d:" + deviceId);
    return identities.size <= max;
  }
  _indexUserOnlineDevice(userId, deviceId) {
    if (!userId || !deviceId) return;
    let set = this.userOnlineDevices.get(userId);
    if (!set) {
      set =   new Set();
      this.userOnlineDevices.set(userId, set);
    }
    set.add(deviceId);
  }
  _unindexUserOnlineDevice(userId, deviceId) {
    if (!userId || !deviceId) return;
    const set = this.userOnlineDevices.get(userId);
    if (!set) return;
    set.delete(deviceId);
    if (set.size === 0) this.userOnlineDevices.delete(userId);
  }
  _upsertSeenUserDevice(userId, {
    deviceId,
    rawDeviceName = "",
    customName = null,
    hasCustomNameUpdate = false,
    osVersion = "",
    lastIp = "",
    rawIp = "",
    hasPowerUpdate = false,
    allowRemotePower = false,
    hasQuickLaunchUpdate = false,
    allowQuickLaunch = false,
    wolMacs = [],
    wolBroadcasts = [],
    wolReady = false,
    lastActiveAt = Date.now()
  }) {
    if (!userId) return;
    const normDevId = normalizeId(deviceId);
    if (!/^\d{6,12}$/.test(normDevId)) return;
    const cleanRawName = String(rawDeviceName || "").trim().slice(0, 64);
    const cleanOs = String(osVersion || "").trim().slice(0, 64);
    const maskedIp = maskIpForDisplay(lastIp);
    const rawIpCandidate = String(rawIp || lastIp || "").trim().slice(0, 64);
    const validRawIp = rawIpCandidate && rawIpCandidate !== "unknown" && !rawIpCandidate.includes("*") ? rawIpCandidate : "";
    const ts = Number.isFinite(Number(lastActiveAt)) && Number(lastActiveAt) > 0 ? Math.floor(Number(lastActiveAt)) : Date.now();
    const existing = this.ctx.storage.sql.exec(
      "SELECT raw_device_name, custom_name, os_version, last_ip, last_active_at, allow_remote_power, wol_macs_json, wol_broadcasts_json, wol_ready, last_raw_ip, allow_quick_launch FROM user_seen_devices WHERE user_id = ? AND device_id = ?",
      userId,
      normDevId
    ).toArray()[0] || null;
    const finalRawName = cleanRawName || (existing?.raw_device_name ? String(existing.raw_device_name) : "Osmium PC");
    const trimmedCustom = customName && String(customName).trim() ? String(customName).trim().slice(0, 64) : null;
    const finalCustom = hasCustomNameUpdate ? trimmedCustom : trimmedCustom || (existing?.custom_name ? String(existing.custom_name) : null);
    const finalOs = cleanOs || (existing?.os_version ? String(existing.os_version) : "Windows");
    const finalIp = maskedIp || (existing?.last_ip ? String(existing.last_ip) : "");
    const finalRawIp = validRawIp || (existing?.last_raw_ip ? String(existing.last_raw_ip) : "");
    const finalTs = Math.max(ts, Number(existing?.last_active_at || 0));
    const finalAllowPower = hasPowerUpdate ? allowRemotePower ? 1 : 0 : Number(existing?.allow_remote_power || 0);
    const finalAllowQuickLaunch = hasQuickLaunchUpdate ? allowQuickLaunch ? 1 : 0 : Number(existing?.allow_quick_launch || 0);
    const normMacs = normalizeWolMacs(wolMacs);
    const normBcasts = normalizeWolBroadcasts(wolBroadcasts);
    const finalMacsJson = hasPowerUpdate ? JSON.stringify(normMacs) : String(existing?.wol_macs_json || "[]");
    const finalBcastsJson = hasPowerUpdate ? JSON.stringify(normBcasts) : String(existing?.wol_broadcasts_json || "[]");
    const finalWolReady = hasPowerUpdate ? wolReady ? 1 : 0 : Number(existing?.wol_ready || 0);
    this.ctx.storage.sql.exec(
      `INSERT INTO user_seen_devices (user_id, device_id, raw_device_name, custom_name, os_version, last_ip, last_active_at, allow_remote_power, wol_macs_json, wol_broadcasts_json, wol_ready, last_raw_ip, allow_quick_launch)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(user_id, device_id) DO UPDATE SET
               raw_device_name = excluded.raw_device_name,
               custom_name = excluded.custom_name,
               os_version = excluded.os_version,
               last_ip = excluded.last_ip,
               last_active_at = excluded.last_active_at,
               allow_remote_power = excluded.allow_remote_power,
               wol_macs_json = excluded.wol_macs_json,
               wol_broadcasts_json = excluded.wol_broadcasts_json,
               wol_ready = excluded.wol_ready,
               last_raw_ip = excluded.last_raw_ip,
               allow_quick_launch = excluded.allow_quick_launch`,
      userId,
      normDevId,
      finalRawName,
      finalCustom,
      finalOs,
      finalIp,
      finalTs,
      finalAllowPower,
      finalMacsJson,
      finalBcastsJson,
      finalWolReady,
      finalRawIp,
      finalAllowQuickLaunch
    );
    if (!existing) {
      this.ctx.storage.sql.exec(
        `DELETE FROM user_seen_devices WHERE user_id = ? AND device_id NOT IN (
           SELECT device_id FROM user_seen_devices WHERE user_id = ? ORDER BY last_active_at DESC LIMIT ?
         )`,
        userId,
        userId,
        MAX_USER_DEVICES
      );
    }
  }
  _getSeenUserDevices(userId) {
    if (!userId) return [];
    const rows = this.ctx.storage.sql.exec(
      "SELECT device_id, raw_device_name, custom_name, os_version, last_ip, last_active_at, allow_remote_power, wol_macs_json, wol_broadcasts_json, wol_ready, last_raw_ip, allow_quick_launch FROM user_seen_devices WHERE user_id = ? ORDER BY last_active_at DESC LIMIT ?",
      userId,
      MAX_USER_DEVICES
    ).toArray();
    return rows.map((r) => {
      const rawName = String(r.raw_device_name || "Osmium PC");
      const customName = r.custom_name && String(r.custom_name).trim() ? String(r.custom_name).trim() : null;
      return {
        device_id: String(r.device_id),
        raw_device_name: rawName,
        custom_name: customName,
        device_name: customName || rawName,
        os_version: String(r.os_version || "Windows"),
        last_ip: maskIpForDisplay(r.last_ip),
        last_raw_ip: String(r.last_raw_ip || ""),
        allow_remote_power: Number(r.allow_remote_power || 0) === 1,
        allow_quick_launch: Number(r.allow_quick_launch || 0) === 1,
        wol_macs: normalizeWolMacs(parseJsonStringArraySafe(String(r.wol_macs_json || "[]"))),
        wol_broadcasts: normalizeWolBroadcasts(parseJsonStringArraySafe(String(r.wol_broadcasts_json || "[]"))),
        wol_ready: Number(r.wol_ready || 0) === 1,
        last_active_at: Number(r.last_active_at || 0)
      };
    });
  }
  _deleteSeenUserDevice(userId, deviceId) {
    if (!userId || !deviceId) return;
    this.ctx.storage.sql.exec(
      "DELETE FROM user_seen_devices WHERE user_id = ? AND device_id = ?",
      userId,
      normalizeId(deviceId)
    );
  }
  _deleteAllSeenUserDevices(userId) {
    if (!userId) return;
    this.ctx.storage.sql.exec("DELETE FROM user_seen_devices WHERE user_id = ?", userId);
  }
  _invalidateUserPresenceSnapshot(userId) {
    if (userId) this.accountDevicesSnapshot.delete(userId);
  }
  _invalidateUserDevicesCache(userId) {
    if (!userId) return;
    this.userDevicesDbCache.delete(userId);
    this.accountDevicesSnapshot.delete(userId);
  }
  _invalidateUserProfileCache(userId) {
    if (!userId) return;
    this.userProfileCache.delete(userId);
    this.accountDevicesSnapshot.delete(userId);
  }
  _evictStaleRamCaches(now = Date.now()) {
    if (this.userDevicesDbCache.size > 4e3) {
      for (const [k, v] of this.userDevicesDbCache) {
        if (v.expiresAt <= now) this.userDevicesDbCache.delete(k);
      }
      if (this.userDevicesDbCache.size > 4e3) this.userDevicesDbCache.clear();
    }
    if (this.userProfileCache.size > 4e3) {
      for (const [k, v] of this.userProfileCache) {
        if (v.expiresAt <= now) this.userProfileCache.delete(k);
      }
      if (this.userProfileCache.size > 4e3) this.userProfileCache.clear();
    }
    if (this.accountDevicesSnapshot.size > 4e3) {
      this.accountDevicesSnapshot.clear();
    }
    if (this.userDailyUsageCache.size > 4e3) {
      for (const [k, v] of this.userDailyUsageCache) {
        if (v.expiresAt <= now) this.userDailyUsageCache.delete(k);
      }
      if (this.userDailyUsageCache.size > 4e3) this.userDailyUsageCache.clear();
    }
  }
  _getKv(key) {
    const rows = this.ctx.storage.sql.exec("SELECT v FROM system_kv WHERE k = ?", key).toArray();
    return rows.length ? String(rows[0].v) : null;
  }
  _setKv(key, val) {
    this.ctx.storage.sql.exec(
      "INSERT INTO system_kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      String(val)
    );
  }
  _ensureTodayD1Row(today) {
    const existing = this.ctx.storage.sql.exec(
      "SELECT reads, writes, tripped FROM d1_daily_usage WHERE utc_date = ?",
      today
    ).toArray();
    if (existing.length) {
      return {
        reads: Number(existing[0].reads),
        writes: Number(existing[0].writes),
        tripped: Number(existing[0].tripped)
      };
    }
    const now = Date.now();
    this.ctx.storage.sql.exec("DELETE FROM d1_daily_usage WHERE utc_date < ?", today);
    this.ctx.storage.sql.exec("DELETE FROM user_daily_quotas WHERE utc_date < ?", today);
    this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec(
      "INSERT OR IGNORE INTO d1_daily_usage (utc_date, reads, writes, tripped) VALUES (?, 0, 0, 0)",
      today
    );
    return {
      reads: 0,
      writes: 0,
      tripped: 0
    };
  }
  
  _addD1Usage(today, readsDelta, writesDelta, trip = false) {
    this._ensureTodayD1Row(today);
    const r = Math.max(0, Math.trunc(readsDelta || 0));
    const w = Math.max(0, Math.trunc(writesDelta || 0));
    const t = trip ? 1 : 0;
    this.ctx.storage.sql.exec(
      "UPDATE d1_daily_usage SET reads = reads + ?, writes = writes + ?, tripped = MAX(tripped, ?) WHERE utc_date = ?",
      r,
      w,
      t,
      today
    );
  }
  _recordTracker(tracker, trip = false) {
    if (trip || tracker.reads > 0 || tracker.writes > 0) {
      this._addD1Usage(getUtcDateKey(Date.now()), tracker.reads, tracker.writes, trip);
      tracker.reads = 0;
      tracker.writes = 0;
    }
  }

  async _ensureD1Initialized(tracker, forceCheck = false) {
    if (!forceCheck && this.d1SchemaReady) return;
    if (typeof this.env?.DB?.ensureSchema === "function") {
      await this.env.DB.ensureSchema();
    }
    this.d1SchemaReady = true;
    this._setKv("d1_schema_version", "8");
  }
  async _execD1(tracker, fn) {
    await this._ensureD1Initialized(tracker, false);
    try {
      return await fn();
    } catch (err) {
      if (isQuotaError(err)) {
        this._recordTracker(tracker, true);
        throw new AppError(503, ERR.SERVICE_QUOTA_EXCEEDED);
      }
      if (isMissingTableError(err)) {
        this.d1SchemaReady = false;
        this._setKv("d1_schema_version", "0");
        await this._ensureD1Initialized(tracker, true);
        return await fn();
      }
      throw err;
    }
  }

  async _getCachedUserProfile(tracker, keys, userId, forceRefresh = false) {
    const now = Date.now();
    this._evictStaleRamCaches(now);
    if (!forceRefresh) {
      const cached = this.userProfileCache.get(userId);
      if (cached && cached.expiresAt > now) return cached.profile;
    }
    const row = await this._execD1(
      tracker,
      async () => tracker.recordResult(
        await this.env.DB.prepare(
          "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
        ).bind(userId).first()
      )
    );
    if (!row) {
      this.userProfileCache.delete(userId);
      return null;
    }
    const hasEmail = row.has_email === void 0 || row.has_email === null ? Boolean(row.email_enc) : Boolean(row.has_email);
    const hasPassword = row.has_password === void 0 || row.has_password === null ? true : Boolean(row.has_password);
    const hasRecoveryEmail = Boolean(row.has_recovery_email && row.recovery_email_enc && row.recovery_email_hmac);
    const twoFaEnabled = Boolean(row.totp_enabled);
    const email = hasEmail && row.email_enc ? await decryptField(keys.dataAesKey, row.email_enc, row.id) : "";
    const recoveryEmail = hasRecoveryEmail ? await decryptField(keys.dataAesKey, row.recovery_email_enc, row.id) : "";
    const maskedEmail = hasEmail && email ? maskEmailForDisplay(email) : "";
    const maskedRecoveryEmail = hasRecoveryEmail && recoveryEmail ? maskEmailForDisplay(recoveryEmail) : "";
    const username = await decryptField(keys.dataAesKey, row.username_enc, row.id);
    const avatar = row.avatar_enc ? await decryptField(keys.dataAesKey, row.avatar_enc, row.id) : null;
    const locked = Boolean(row.locked);
    const lockedAt = locked ? Number(row.locked_at || now) : null;
    this._setUserLockState(row.id, locked, lockedAt || 0);
    const profile = {
      id: row.id,
      emailHmac: String(row.email_hmac || ""),
      email,
      maskedEmail,
      recoveryEmailHmac: hasRecoveryEmail ? String(row.recovery_email_hmac) : "",
      recoveryEmail,
      maskedRecoveryEmail,
      hasRecoveryEmail,
      recoveryEmailChangedAt: Number(row.recovery_email_changed_at || 0),
      username: username || "Osmium User",
      avatar,
      tokenVersion: Number(row.token_version),
      locked,
      lockedAt,
      hasEmail,
      hasPassword,
      twoFaEnabled,
      profileComplete: hasEmail && hasPassword,
      usernameChangedAt: Number(row.username_changed_at || 0),
      avatarChangedAt: Number(row.avatar_changed_at || 0),
      emailChangedAt: Number(row.email_changed_at || 0),
      passwordResetAt: Number(row.password_reset_at || 0)
    };
    this.userProfileCache.set(userId, {
      profile,
      expiresAt: now + DO_CACHE_TTL_MS
    });
    return profile;
  }
  async _getCachedUserDevicesRows(tracker, keys, userId, forceRefresh = false) {
    const now = Date.now();
    this._evictStaleRamCaches(now);
    if (!forceRefresh) {
      const cached = this.userDevicesDbCache.get(userId);
      if (cached && cached.expiresAt > now) return cached.rows;
    }
    const nowSec = Math.floor(now / 1e3);
    const res = await this._execD1(
      tracker,
      async () => tracker.recordResult(
        await this.env.DB.prepare(
          "SELECT device_id, device_name_enc, custom_name_enc, os_version, last_ip_enc, created_at, last_active_at FROM user_devices WHERE user_id = ? AND stoken_expires_at > ? ORDER BY last_active_at DESC"
        ).bind(userId, nowSec).all()
      )
    );
    const decrypted = [];
    for (const r of res?.results || []) {
      let rawDeviceName = "Osmium PC";
      let customName = null;
      let lastIp = "";
      try {
        rawDeviceName = await decryptField(keys.dataAesKey, r.device_name_enc, userId);
      } catch {
      }
      if (r.custom_name_enc) {
        try {
          const decCustom = await decryptField(keys.dataAesKey, r.custom_name_enc, userId);
          customName = decCustom && decCustom.trim() ? decCustom.trim() : null;
        } catch {
        }
      }
      try {
        lastIp = await decryptField(keys.dataAesKey, r.last_ip_enc, userId);
      } catch {
      }
      decrypted.push({
        device_id: String(r.device_id),
        raw_device_name: rawDeviceName,
        custom_name: customName,
        device_name: customName || rawDeviceName,
        os_version: String(r.os_version || "Windows"),
        last_ip: lastIp,
        created_at: Number(r.created_at),
        last_active_at: Number(r.last_active_at)
      });
    }
    this.userDevicesDbCache.set(userId, {
      rows: decrypted,
      expiresAt: now + DO_CACHE_TTL_MS
    });
    return decrypted;
  }
  async _resolveEffectiveDeviceName(tracker, keys, userId, deviceId, fallbackName) {
    const cleanFallback = String(fallbackName || "Osmium PC").slice(0, 64);
    if (!userId || !deviceId) return cleanFallback;
    const normDevId = normalizeId(deviceId);
    try {
      const seen = this._getSeenUserDevices(userId).find((r) => r.device_id === normDevId);
      if (seen && seen.custom_name) return seen.custom_name;
    } catch {
    }
    try {
      const rows = await this._getCachedUserDevicesRows(tracker, keys, userId, false);
      const found = rows.find((r) => r.device_id === normDevId);
      if (found && found.custom_name) return found.custom_name;
    } catch {
    }
    return cleanFallback;
  }
  async _getDailyUsage(tracker, userId) {
    const now = Date.now();
    const dayKey = getCurrentDayKeyUtc8(now);
    const cacheKey = `${userId}:${dayKey}`;
    const cached = this.userDailyUsageCache.get(cacheKey);
    if (cached && cached.expiresAt > now) {
      return {
        dayKey,
        remoteCount: cached.remoteCount,
        verifiedBatches: cached.verifiedBatches
      };
    }
    const row = await this._execD1(
      tracker,
      async () => tracker.recordResult(
        await this.env.DB.prepare(
          "SELECT remote_count, verified_batches FROM remote_daily_usage WHERE user_id = ? AND day_key = ?"
        ).bind(userId, dayKey).first()
      )
    );
    const usage = {
      remoteCount: row ? Number(row.remote_count) : 0,
      verifiedBatches: row ? Number(row.verified_batches) : 0,
      expiresAt: now + DO_CACHE_TTL_MS
    };
    this.userDailyUsageCache.set(cacheKey, usage);
    return {
      dayKey,
      remoteCount: usage.remoteCount,
      verifiedBatches: usage.verifiedBatches
    };
  }
  async _incrementDailyRemoteCount(tracker, userId) {
    if (!userId) return;
    const now = Date.now();
    const dayKey = getCurrentDayKeyUtc8(now);
    await this._execD1(
      tracker,
      async () => tracker.recordResult(
        await this.env.DB.prepare(
          `INSERT INTO remote_daily_usage (user_id, day_key, remote_count, verified_batches, updated_at)
                     VALUES (?, ?, 1, 0, ?)
                     ON CONFLICT(user_id, day_key) DO UPDATE SET
                       remote_count = remote_count + 1,
                       updated_at = excluded.updated_at`
        ).bind(userId, dayKey, now).run()
      )
    );
    const cacheKey = `${userId}:${dayKey}`;
    const cached = this.userDailyUsageCache.get(cacheKey);
    if (cached) {
      cached.remoteCount += 1;
      cached.expiresAt = now + DO_CACHE_TTL_MS;
    }
  }
  async _incrementDailyVerifiedBatch(tracker, userId) {
    const usage = await this._getDailyUsage(tracker, userId);
    const targetBatch = Math.max(usage.verifiedBatches + 1, Math.floor(usage.remoteCount / this.dailyCaptchaStep));
    const now = Date.now();
    await this._execD1(
      tracker,
      async () => tracker.recordResult(
        await this.env.DB.prepare(
          `INSERT INTO remote_daily_usage (user_id, day_key, remote_count, verified_batches, updated_at)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT(user_id, day_key) DO UPDATE SET
                       verified_batches = excluded.verified_batches,
                       updated_at = excluded.updated_at`
        ).bind(userId, usage.dayKey, usage.remoteCount, targetBatch, now).run()
      )
    );
    const cacheKey = `${userId}:${usage.dayKey}`;
    this.userDailyUsageCache.set(cacheKey, {
      remoteCount: usage.remoteCount,
      verifiedBatches: targetBatch,
      expiresAt: now + DO_CACHE_TTL_MS
    });
    return {
      remote_count_today: usage.remoteCount,
      verified_batches: targetBatch
    };
  }
  _findActiveHostSession(hostDeviceId) {
    for (const sess of this.activeSessions.values()) {
      if (sess.hostId === hostDeviceId && sess.established === true && sess.extendedDisplay !== true) return sess;
    }
    return null;
  }
  _hasReverseSession(clientId, hostId) {
    for (const sessions of [this.pendingSessions, this.activeSessions]) {
      for (const session of sessions.values()) {
        if (session.clientId === hostId && session.hostId === clientId) return true;
      }
    }
    return false;
  }
  async _buildAccountDevicesList(tracker, keys, userId, forceDbRefresh = false) {
    const pruneNow = Date.now();
    this._purgeStaleBridgingSessions(pruneNow);
    this._pruneTimedOutDevices(pruneNow);
    if (!forceDbRefresh) {
      const snap = this.accountDevicesSnapshot.get(userId);
      if (snap && Date.now() - snap.builtAt < 6e4) return snap.devices;
    }
    let dbRows = [];
    let ownerCanPower = true;
    try {
      const ownerProfile = await this._getCachedUserProfile(tracker, keys, userId, false);
      ownerCanPower = Boolean(ownerProfile && ownerProfile.hasEmail && ownerProfile.hasPassword);
    } catch {
    }
    try {
      dbRows = await this._getCachedUserDevicesRows(tracker, keys, userId, forceDbRefresh);
    } catch {
      dbRows = [];
    }
    const now = Date.now();
    for (const r of dbRows) {
      this._upsertSeenUserDevice(userId, {
        deviceId: r.device_id,
        rawDeviceName: r.raw_device_name,
        customName: r.custom_name,
        hasCustomNameUpdate: true,
        osVersion: r.os_version,
        lastIp: r.last_ip,
        lastActiveAt: r.last_active_at
      });
    }
    const seenRows = this._getSeenUserDevices(userId);
    const byDeviceId =   new Map();
    const customNameByDevId =   new Map();
    for (const r of seenRows) {
      if (r.custom_name) customNameByDevId.set(r.device_id, r.custom_name);
    }
    for (const r of dbRows) {
      if (r.custom_name) customNameByDevId.set(r.device_id, r.custom_name);
    }
    const mergedBaseRows =   new Map();
    for (const r of seenRows) {
      mergedBaseRows.set(r.device_id, r);
    }
    for (const r of dbRows) {
      const prev = mergedBaseRows.get(r.device_id);
      mergedBaseRows.set(r.device_id, {
        device_id: r.device_id,
        raw_device_name: r.raw_device_name || prev?.raw_device_name || "Osmium PC",
        custom_name: r.custom_name || null,
        os_version: r.os_version || prev?.os_version || "Windows",
        last_ip: maskIpForDisplay(r.last_ip) || prev?.last_ip || "",
        allow_remote_power: Boolean(prev?.allow_remote_power),
        allow_quick_launch: Boolean(prev?.allow_quick_launch),
        wol_macs: Array.isArray(prev?.wol_macs) ? prev.wol_macs : [],
        wol_broadcasts: Array.isArray(prev?.wol_broadcasts) ? prev.wol_broadcasts : [],
        wol_ready: Boolean(prev?.wol_ready),
        last_active_at: Math.max(Number(r.last_active_at || 0), Number(prev?.last_active_at || 0))
      });
    }
    for (const r of mergedBaseRows.values()) {
      const live = this.devices.get(r.device_id);
      const isLiveForUser = Boolean(live && live.info.userId === userId);
      const activeSess = this._findActiveHostSession(r.device_id);
      const rawName = isLiveForUser && live.info.deviceName ? live.info.deviceName : r.raw_device_name;
      const customName = customNameByDevId.get(r.device_id) || r.custom_name || null;
      const effectiveName = customName || rawName;
      const ctrlDevName = activeSess ? activeSess.clientUserId === userId && activeSess.clientId && customNameByDevId.get(activeSess.clientId) || activeSess.clientDeviceName || null : null;
      const maskedIp = maskIpForDisplay(isLiveForUser && live.info.observedIp ? live.info.observedIp : r.last_ip);
      const effectiveOs = isLiveForUser && live.info.osVersion ? live.info.osVersion : r.os_version;
      const allowPower = ownerCanPower && !isMobileOsVersion(effectiveOs) && (isLiveForUser && live.info.hasPowerProfile ? Boolean(live.info.allowRemotePower) : Boolean(r.allow_remote_power));
      const allowQuickLaunch = !isMobileOsVersion(effectiveOs) && (isLiveForUser && typeof live.info.allowQuickLaunch === "boolean" ? Boolean(live.info.allowQuickLaunch) : Boolean(r.allow_quick_launch));
      const liveMacs = isLiveForUser && Array.isArray(live.info.wolMacs) && live.info.wolMacs.length > 0 ? live.info.wolMacs : [];
      const liveBcasts = isLiveForUser && Array.isArray(live.info.wolBroadcasts) && live.info.wolBroadcasts.length > 0 ? live.info.wolBroadcasts : [];
      const effectiveMacs = allowPower ? liveMacs.length > 0 ? liveMacs : Array.isArray(r.wol_macs) ? r.wol_macs : [] : [];
      const effectiveBcasts = allowPower ? liveBcasts.length > 0 ? liveBcasts : Array.isArray(r.wol_broadcasts) ? r.wol_broadcasts : [] : [];
      const effectiveWolReady = allowPower && (isLiveForUser && live.info.hasPowerProfile ? Boolean(live.info.wolReady) : Boolean(r.wol_ready));
      byDeviceId.set(r.device_id, {
        device_id: r.device_id,
        device_name: effectiveName,
        raw_device_name: rawName,
        custom_name: customName,
        os_version: effectiveOs,
        last_ip: maskedIp,
        is_online: isLiveForUser,
        allow_remote: isLiveForUser ? Boolean(live.info.allowRemote) : false,
        allow_remote_power: allowPower,
        allow_quick_launch: allowQuickLaunch,
        supports_remote_update: isLiveForUser && supportsRemoteUpdate(live.info),
        wol_macs: effectiveMacs,
        wol_broadcasts: effectiveBcasts,
        wol_ready: effectiveWolReady,
        is_being_controlled: isLiveForUser && Boolean(activeSess),
        active_session_id: isLiveForUser ? activeSess?.sessionId || null : null,
        controller_user_id: isLiveForUser ? activeSess?.clientUserId || null : null,
        controller_user_name: isLiveForUser ? activeSess?.clientUserName || null : null,
        controller_device_id: isLiveForUser ? activeSess?.clientId || null : null,
        controller_device_name: isLiveForUser ? ctrlDevName : null,
        host_display_name: effectiveName,
        session_started_at: isLiveForUser ? activeSess?.startedAt || 0 : 0,
        last_active_at: isLiveForUser ? now : r.last_active_at
      });
    }
    const onlineIds = this.userOnlineDevices.get(userId);
    if (onlineIds) {
      for (const devId of onlineIds) {
        if (byDeviceId.has(devId)) continue;
        const entry = this.devices.get(devId);
        if (!entry || entry.info.userId !== userId) continue;
        const activeSess = this._findActiveHostSession(devId);
        const rawName = entry.info.deviceName || "Osmium PC";
        const customName = customNameByDevId.get(devId) || null;
        const effectiveName = customName || rawName;
        const ctrlDevName = activeSess ? activeSess.clientUserId === userId && activeSess.clientId && customNameByDevId.get(activeSess.clientId) || activeSess.clientDeviceName || null : null;
        const maskedIp = maskIpForDisplay(entry.info.observedIp);
        const allowPower = ownerCanPower && !isMobileOsVersion(entry.info.osVersion) && Boolean(entry.info.allowRemotePower);
        const allowQuickLaunch = !isMobileOsVersion(entry.info.osVersion) && Boolean(entry.info.allowQuickLaunch);
        const effectiveMacs = allowPower && Array.isArray(entry.info.wolMacs) ? entry.info.wolMacs : [];
        const effectiveBcasts = allowPower && Array.isArray(entry.info.wolBroadcasts) ? entry.info.wolBroadcasts : [];
        const effectiveWolReady = allowPower && Boolean(entry.info.wolReady);
        this._upsertSeenUserDevice(userId, {
          deviceId: devId,
          rawDeviceName: rawName,
          osVersion: entry.info.osVersion,
          lastIp: maskedIp,
          rawIp: entry.info.observedIp,
          hasPowerUpdate: Boolean(entry.info.hasPowerProfile),
          allowRemotePower: allowPower,
          hasQuickLaunchUpdate: typeof entry.info.allowQuickLaunch === "boolean",
          allowQuickLaunch,
          wolMacs: effectiveMacs,
          wolBroadcasts: effectiveBcasts,
          wolReady: effectiveWolReady,
          lastActiveAt: now
        });
        byDeviceId.set(devId, {
          device_id: devId,
          device_name: effectiveName,
          raw_device_name: rawName,
          custom_name: customName,
          os_version: entry.info.osVersion || "Windows",
          last_ip: maskedIp,
          is_online: true,
          allow_remote: Boolean(entry.info.allowRemote),
          allow_remote_power: allowPower,
          allow_quick_launch: allowQuickLaunch,
          supports_remote_update: supportsRemoteUpdate(entry.info),
          wol_macs: effectiveMacs,
          wol_broadcasts: effectiveBcasts,
          wol_ready: effectiveWolReady,
          is_being_controlled: Boolean(activeSess),
          active_session_id: activeSess?.sessionId || null,
          controller_user_id: activeSess?.clientUserId || null,
          controller_user_name: activeSess?.clientUserName || null,
          controller_device_id: activeSess?.clientId || null,
          controller_device_name: ctrlDevName,
          host_display_name: effectiveName,
          session_started_at: activeSess?.startedAt || 0,
          last_active_at: now
        });
      }
    }
    const list = Array.from(byDeviceId.values()).sort((a, b) => Number(b.is_online) - Number(a.is_online) || b.last_active_at - a.last_active_at).slice(0, MAX_USER_DEVICES);
    this.accountDevicesSnapshot.set(userId, {
      devices: list,
      builtAt: now
    });
    return list;
  }
  _broadcastQuickLaunchSync(userId) {
    if (!userId) return;
    const onlineIds = this.userOnlineDevices.get(userId);
    if (!onlineIds || onlineIds.size === 0) return;
    for (const devId of onlineIds) {
      const entry = this.devices.get(devId);
      if (entry && entry.info.userId === userId) {
        sendJson(entry.ws, {
          type: "quick_launch_apps_sync"
        });
      }
    }
  }
  async _broadcastAccountDevicesSync(userId) {
    if (!userId) return;
    this._invalidateUserPresenceSnapshot(userId);
    const onlineIds = this.userOnlineDevices.get(userId);
    if (!onlineIds || onlineIds.size === 0) return;
    let cfg;
    try {
      cfg = getConfig(this.env);
    } catch {
      return;
    }
    const keys = await getKeyRing(cfg.appSecret);
    const tracker = new D1UsageTracker();
    let list;
    try {
      list = await this._buildAccountDevicesList(tracker, keys, userId, false);
    } catch {
      return;
    } finally {
      this._recordTracker(tracker, false);
    }
    const payload = {
      type: "account_devices_sync",
      userId,
      devices: list.slice(0, ACCOUNT_DEVICE_PAGE_SIZE)
    };
    for (const devId of onlineIds) {
      const entry = this.devices.get(devId);
      if (entry && entry.info.userId === userId) {
        sendJson(entry.ws, payload);
      }
    }
  }
  async _recordLoginHistory(keys, userId, deviceId, deviceName, osVersion, ip, eventType) {
    const now = Date.now();
    const devNameEnc = await encryptField(keys.dataAesKey, String(deviceName || "Osmium PC").slice(0, 64), userId);
    const ipEnc = await encryptField(keys.dataAesKey, String(ip || "unknown").slice(0, 64), userId);
    const id = crypto.randomUUID();
    try {
      this.env.ACCOUNT_STORAGE.appendHistory([{ kind: "login", uid: userId, id, at: now, value: {
        id, device_id: String(deviceId || "000000"), device_name_enc: devNameEnc, ip_enc: ipEnc,
        os_version: String(osVersion || "Windows").slice(0, 64), event_type: eventType, created_at: now
      } }]);
    } catch (error) {
      console.warn("[AccountStorage] Login history write failed", error.code || error.name);
    }
  }
  async _recordRemoteHistoryStart(active) {
    if (!active || !active.sessionId) return;
    const startedAt = Number(active.startedAt || Date.now());
    const sameAccount = Boolean(active.clientUserId && active.hostUserId && active.clientUserId === active.hostUserId);
    const viewOnly = active.viewOnly ? 1 : 0;
    const entries = [];
    if (active.clientUserId) {
      entries.push({
        userId: String(active.clientUserId),
        role: "controller",
        localDeviceId: String(active.clientId || "000000"),
        localDeviceName: String(active.clientDeviceName || "Osmium Client").slice(0, 64),
        peerDeviceId: String(active.hostId || "000000"),
        peerDeviceName: String(active.hostDeviceName || "Osmium Host").slice(0, 64),
        peerUserName: sameAccount ? "" : String(active.hostAccountUserName || "").slice(0, 64),
        sameAccount: sameAccount ? 1 : 0
      });
    }
    if (active.hostUserId && !sameAccount) {
      entries.push({
        userId: String(active.hostUserId),
        role: "host",
        localDeviceId: String(active.hostId || "000000"),
        localDeviceName: String(active.hostDeviceName || "Osmium Host").slice(0, 64),
        peerDeviceId: String(active.clientId || "000000"),
        peerDeviceName: String(active.clientDeviceName || "Osmium Client").slice(0, 64),
        peerUserName: String(active.clientUserName || "").slice(0, 64),
        sameAccount: 0
      });
    }
    if (entries.length === 0) return;
    const cfg = getConfig(this.env);
    const keys = await getKeyRing(cfg.appSecret);
    const records = [];
    for (const e of entries) {
      const id = `${active.sessionId}:${e.role}`;
      const localNameEnc = await encryptField(keys.dataAesKey, e.localDeviceName, e.userId);
      const peerNameEnc = await encryptField(keys.dataAesKey, e.peerDeviceName, e.userId);
      const peerUserEnc = await encryptField(keys.dataAesKey, e.peerUserName, e.userId);
      records.push({ kind: "remote", uid: e.userId, id, at: startedAt, ref: active.sessionId, value: {
        id, session_id: active.sessionId, role: e.role, local_device_id: e.localDeviceId,
        local_device_name_enc: localNameEnc, peer_device_id: e.peerDeviceId, peer_device_name_enc: peerNameEnc,
        peer_user_name_enc: peerUserEnc, same_account: e.sameAccount, view_only: viewOnly, started_at: startedAt
      } });
    }
    try {
      this.env.ACCOUNT_STORAGE.appendHistory(records);
    } catch (error) {
      console.warn("[AccountStorage] Remote history write failed", error.code || error.name);
    }
  }
  async _finalizeRemoteHistory(active, endedAt = Date.now()) {
    if (!active || !active.sessionId || active.established !== true) return;
    try {
      await this.sessionHistoryStarts.get(active);
      const startedAt = Number(active.startedAt || endedAt);
      const endTs = Math.max(startedAt, Number(endedAt || Date.now()));
      const durationSec = Math.max(0, Math.round((endTs - startedAt) / 1e3));
      this.env.ACCOUNT_STORAGE.finishHistory(String(active.sessionId), endTs, durationSec);
    } catch (error) {
      console.warn("[AccountStorage] Remote history update failed", error.code || error.name);
    }
  }

  async _historyDeviceNames(tracker, keys, userId, ids) {
    const names = new Map();
    if (!ids.size) return names;
    const params = [...ids];
    const placeholders = params.map(() => "?").join(",");
    const seen = this.ctx.storage.sql.exec(
      `SELECT device_id,custom_name FROM user_seen_devices WHERE user_id=? AND custom_name IS NOT NULL AND device_id IN (${placeholders})`,
      userId, ...params
    ).toArray();
    for (const row of seen) if (row.custom_name) names.set(row.device_id, row.custom_name);
    const bound = await this._execD1(tracker, async () => tracker.recordResult(await this.env.DB.prepare(
      `SELECT device_id,custom_name_enc FROM user_devices WHERE user_id=? AND custom_name_enc IS NOT NULL AND device_id IN (${placeholders})`
    ).bind(userId, ...params).all()));
    for (const row of bound.results) {
      try {
        const name = await decryptField(keys.dataAesKey, row.custom_name_enc, userId);
        if (name) names.set(row.device_id, name);
      } catch {
      }
    }
    return names;
  }

  async _layoutExchangePublishers(exchange, keys, result) {
    const authors = [...new Set((result.items ?? [result]).map(item => item.author).filter(Boolean))];
    if (!authors.length) return result;
    const publishers = await Promise.all(authors.map(async id => {
      const row = exchange.publisher(id);
      if (!row) return null;
      const [username, avatar] = await Promise.all([
        decryptField(keys.dataAesKey, row.username_enc, id).catch(() => null),
        row.avatar_enc ? decryptField(keys.dataAesKey, row.avatar_enc, id).catch(() => null) : null
      ]);
      if (!username) return null;
      return { username, avatar: validateAndCheckAvatarDataUri(avatar).value ?? null };
    }));
    if (result.items) {
      const indexes = new Map(authors.map((author, index) => [author, index]));
      return { ...result, publishers, items: result.items.map(({ author, ...item }) =>
        ({ ...item, publisherIndex: indexes.get(author) ?? null })) };
    }
    const { author, ...item } = result;
    return { ...item, publisher: publishers[0] };
  }

  async _handleLayoutExchange({ request, url, pathname, method, clientIp, cfg, keys }) {
    const exchange = this.env.LAYOUT_EXCHANGE;
    if (!exchange) return errJson(404, ERR.NOT_FOUND);
    try {
      if (pathname === "/api/account/layout-exchange" && method === "GET") {
        const { userId } = this._authorizeAccountOperation(request, cfg, "acct_layout_exchange", clientIp);
        const view = url.searchParams.get("view") ?? "market";
        if (!["inbox", "market", "mine", "games"].includes(view)) return errJson(400, ERR.INVALID_INPUT);
        const id = url.searchParams.get("id");
        const cursor = url.searchParams.get("cursor");
        const search = url.searchParams.get("q");
        const favorites = url.searchParams.get("favorites");
        if (favorites !== null && (view !== "market" || id !== null || favorites !== "1")) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const now = Date.now();
        if (view === "games") {
          if (id !== null) return errJson(400, ERR.INVALID_INPUT);
          return okJson(ERR.OK, exchange.games(search, cursor), 200, { "Cache-Control": "private, no-store" });
        }
        const result = id === null
          ? view === "market" ? exchange.marketPage(search, url.searchParams.get("game"), cursor, userId, favorites === "1") :
            exchange.page(view, userId, readListingCursor(cursor), now)
          : exchange.detail(view, userId, readListingId(id), now);
        return okJson(ERR.OK, await this._layoutExchangePublishers(exchange, keys, result), 200,
          { "Cache-Control": "private, no-store" });
      }
      if (method !== "POST" || pathname === "/api/account/layout-exchange") return errJson(405, ERR.INVALID_INPUT);
      const auth = this._authorizeAccountOperation(request, cfg, "acct_layout_exchange", clientIp);
      const deleting = pathname.endsWith("/delete");
      const engagement = pathname.endsWith("/engagement");
      if (deleting || engagement || pathname.endsWith("/import")) {
        const { parsed } = await readJsonBody(request, 512);
        validateAuthBody(parsed, deleting ? ["id"] : engagement ? ["id", "action", "enabled"] : ["view", "id"]);
        const id = readListingId(parsed.id);
        if (!this._hasActiveLtokenSession(auth.userId, auth.deviceId, Date.now(), auth.scope)) {
          return errJson(401, ERR.ACCOUNT_AUTH_REQUIRED);
        }
        if (engagement) {
          return okJson(ERR.OK, exchange.setEngagement(auth.userId, id, parsed.action, parsed.enabled));
        }
        return okJson(ERR.OK, deleting ? exchange.deleteListing(auth.userId, id) :
          exchange.importLayout(parsed.view, auth.userId, id, Date.now()));
      }
      const { parsed, bytes } = await readJsonBody(request, submissionBodyLimit);
      const input = readLayoutSubmission(parsed, bytes, validateEmail);
      const now = Date.now();
      const check = exchange.checkSubmission(auth, input, now);
      if (check.result) return okJson(ERR.OK, check.result);
      if (!check.allowed) {
        if (!cfg.geetestId || !cfg.geetestKey) return errJson(503, ERR.GEETEST_NOT_CONFIGURED);
        const { requestId, digest } = input;
        const challenge = await this._createEncryptedChallenge(url.origin, cfg, keys, "layout_exchange_submit", {
          userId: auth.userId, deviceId: auth.deviceId, scope: auth.scope, requestId, digest
        }, clientIp, now);
        return okJson(ERR.CAPTCHA_REQUIRED, challenge, 202);
      }
      const emailHash = input.kind === "share" ? await hmacHex(keys.emailHmacKey, input.email) : null;
      if (!this._hasActiveLtokenSession(auth.userId, auth.deviceId, Date.now(), auth.scope)) {
        return errJson(401, ERR.ACCOUNT_AUTH_REQUIRED);
      }
      return okJson(ERR.OK, exchange.submit(auth, input, emailHash, Date.now()));
    } catch (error) {
      if (error instanceof LayoutExchangeError) return errJson(error.status, ERR[error.code]);
      if (error.storageLimit) return errJson(409, ERR.TOUCH_LAYOUT_LIMIT_EXCEEDED);
      if (error.status === 503) return errJson(503, ERR.SERVICE_QUOTA_EXCEEDED);
      throw error;
    }
  }

  async _requestRemoteUpdate(request, cfg, clientIp) {
    const { parsed } = await readJsonBody(request, 512);
    validateAuthBody(parsed, ["device_id"]);
    const auth = this._authorizeAccountOperation(request, cfg, "acct_dev_update", clientIp);
    const targetId = requireValidDeviceId(parsed.device_id);
    if (!auth.deviceId || auth.deviceId === "000000") return errJson(403, ERR.FORBIDDEN);
    if (auth.deviceId === targetId) return errJson(400, ERR.SELF_CONNECT);

    const now = Date.now();
    const rate = this._checkIpRate(`acct_dev_update_user:${auth.userId}`, 12, 60_000, now);
    if (!rate.ok) return errJson(429, ERR.RATE_LIMITED, { "Retry-After": String(rate.retryAfterSec) });
    this._pruneTimedOutDevices(now);
    const target = this.devices.get(targetId);
    if (!target || target.info.userId !== auth.userId || !supportsRemoteUpdate(target.info) ||
        !this._hasActiveLtokenSession(auth.userId, targetId, now, "client")) {
      return okJson(ERR.OK, { status: "unavailable" });
    }
    if (this.pendingRemoteUpdates.has(targetId) || this.pendingRemoteUpdates.size >= 256) {
      return okJson(ERR.OK, { status: "busy" });
    }
    this._purgeExpiredPendingSessions(now);
    for (const sessions of [this.activeSessions, this.pendingSessions]) {
      for (const session of sessions.values()) {
        if (session.hostId === targetId || session.clientId === targetId) {
          return okJson(ERR.OK, { status: "busy" });
        }
      }
    }

    const requestId = crypto.randomUUID();
    const expiresAt = now + 15_000;
    const { promise, resolve } = Promise.withResolvers();
    const timeout = setTimeout(resolve, expiresAt - now, "unconfirmed");
    this.pendingRemoteUpdates.set(targetId, { requestId, expiresAt, userId: auth.userId, socket: target.ws, resolve });
    try {
      const delivered = sendJson(target.ws, {
        type: "remote_update_req",
        requestId,
        expiresAt,
        userId: auth.userId,
        targetDeviceId: targetId
      });
      if (!delivered) {
        return okJson(ERR.OK, { status: "unavailable" });
      }
      return okJson(ERR.OK, { status: await promise });
    } finally {
      clearTimeout(timeout);
      this.pendingRemoteUpdates.delete(targetId);
    }
  }
  async _handleHttpApi(request, url) {
    const context = await this._prepareHttpApi(request, url);
    if (context instanceof Response) return context;
    const restricted = await this._handleRestrictedHttpApi(context);
    if (restricted) return restricted;
    const { pathname, method, clientIp, cfg, keys, now } = context;
    if (pathname.startsWith("/api/account/")) {
      const store = this.env.ACCOUNT_STORAGE;
      const readOperation = method === "GET" ? accountStorageReads.get(pathname) : null;
      let readAuth;
      if (readOperation) {
        readAuth = this._authorizeAccountOperation(request, cfg, readOperation, clientIp);
        const allowance = this._checkIpRate(`storage_read:${readAuth.userId}`, 24, 60_000, now);
        if (!allowance.ok && !store.consumeReadGrant(readAuth.userId, readAuth.deviceId, now)) {
          if (!cfg.geetestId || !cfg.geetestKey) return errJson(503, ERR.GEETEST_NOT_CONFIGURED);
          const challenge = await this._createEncryptedChallenge(url.origin, cfg, keys, "account_storage_read", {
            userId: readAuth.userId, deviceId: readAuth.deviceId, scope: readAuth.scope
          }, clientIp, now);
          return okJson(ERR.CAPTCHA_REQUIRED, challenge, 202);
        }
      }
      const exchangePath = "/api/account/layout-exchange";
      if (pathname === exchangePath || pathname === exchangePath + "/submit" ||
          pathname === exchangePath + "/import" || pathname === exchangePath + "/delete" ||
          pathname === exchangePath + "/engagement") {
        return this._handleLayoutExchange(context);
      }
      if (pathname === "/api/account/touch-layouts" || pathname === "/api/account/touch-layouts/use") {
        const auth = readAuth ?? this._authorizeAccountOperation(request, cfg, "acct_touch_layouts", clientIp);
        if (pathname.endsWith("/use")) {
          if (method !== "POST") return errJson(405, ERR.INVALID_INPUT);
          const { parsed } = await readJsonBody(request, 512);
          validateAuthBody(parsed, ["id", "record_usage"]);
          if (!validTouchLayoutId(parsed.id) || (parsed.record_usage !== undefined && typeof parsed.record_usage !== "boolean")) {
            return errJson(400, ERR.INVALID_INPUT);
          }
          const preset = await store.getItem("layout", auth.userId, parsed.id, true);
          if (preset && parsed.record_usage === true) this.env.LAYOUT_EXCHANGE?.markUsed(auth.userId, parsed.id, preset);
          return okJson(ERR.OK, { preset });
        }
        if (method === "GET") {
          const id = url.searchParams.get("id");
          if (id !== null) {
            if (!validTouchLayoutId(id)) return errJson(400, ERR.INVALID_INPUT);
            const revision = store.revision(auth.userId);
            const preset = await store.getItem("layout", auth.userId, id);
            return okJson(ERR.OK, { preset, revision });
          }
          const pageVersion = url.searchParams.get("version") === "2";
          const page = readStoragePage(url.searchParams, pageVersion ? STORAGE_LAYOUT_PAGE_LIMIT : STORAGE_PAGE_LIMIT);
          if (!page) return errJson(400, ERR.INVALID_INPUT);
          const result = await store.readLayouts(auth.userId, page);
          return okJson(ERR.OK, {
            revision: !pageVersion && result.total > result.values.length ? Number.MAX_SAFE_INTEGER : result.revision,
            presets: result.values,
            total: result.total,
            degraded: result.degraded,
            next_cursor: result.next
          });
        }
        if (method !== "POST") return errJson(405, ERR.INVALID_INPUT);
        const { parsed } = await readJsonBody(request, TOUCH_LAYOUTS_MAX_BYTES);
        const legacy = parsed && Object.hasOwn(parsed, "presets");
        validateAuthBody(parsed, legacy ? ["revision", "presets"] : ["revision", "upserts", "removes"]);
        const { revision } = parsed;
        const upserts = legacy ? parsed.presets : parsed.upserts;
        const removes = legacy ? [] : parsed.removes;
        if (!Number.isSafeInteger(revision) || revision < 0 || !Array.isArray(upserts) ||
            !Array.isArray(removes) || removes.length > STORAGE_PAGE_LIMIT ||
            removes.some(id => !validTouchLayoutId(id)) || new Set(removes).size !== removes.length) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const encoded = encodeTouchLayouts(upserts);
        if (encoded.error === "limit") return errJson(409, ERR.TOUCH_LAYOUT_LIMIT_EXCEEDED);
        if (encoded.error === "size") return errJson(413, ERR.PAYLOAD_TOO_LARGE);
        const removed = new Set(removes);
        if (encoded.error || upserts.some(preset => removed.has(preset.id))) return errJson(400, ERR.INVALID_INPUT);
        if (!this._hasActiveLtokenSession(auth.userId, auth.deviceId, Date.now(), auth.scope)) {
          return errJson(401, ERR.ACCOUNT_AUTH_REQUIRED);
        }
        if (this._getUserLockState(auth.userId).locked) return errJson(423, ERR.ACCOUNT_LOCKED);
        try {
          const result = store.changeLayouts(auth.userId, revision, upserts, removes, legacy);
          return result.error ? errJson(409, ERR.CONCURRENT_OPERATION) : okJson(ERR.OK, result);
        } catch (error) {
          if (error.storageLimit) return errJson(409, ERR.TOUCH_LAYOUT_LIMIT_EXCEEDED);
          if (error.status === 503) return errJson(503, ERR.SERVICE_QUOTA_EXCEEDED);
          throw error;
        }
      }
      if (pathname === "/api/account/shell-credentials" || pathname === "/api/account/shell-credentials/delete") {
        const auth = readAuth ?? this._authorizeAccountOperation(request, cfg, "acct_shell_credentials", clientIp);
        const deleting = pathname.endsWith("/delete");
        if (method === "GET" && !deleting) {
          const rawId = url.searchParams.get("device_id");
          if (rawId === null) {
            const found = await store.read("shell", auth.userId, { limit: 100, before: null });
            return okJson(ERR.OK, { devices: found.values.map(row => row.device_id).sort(), degraded: found.degraded });
          }
          const row = await store.getItem("shell", auth.userId, requireValidDeviceId(rawId));
          return okJson(ERR.OK, { envelope: row?.envelope ?? null });
        }
        if (method !== "POST") return errJson(405, ERR.INVALID_INPUT);
        const { parsed } = await readJsonBody(request, deleting ? 512 : 22500);
        validateAuthBody(parsed, deleting ? ["device_id"] : ["device_id", "envelope"]);
        const id = requireValidDeviceId(parsed.device_id);
        if (deleting) {
          store.deleteItem("shell", auth.userId, id);
          return okJson(ERR.OK);
        }
        const value = parsed.envelope;
        if (typeof value !== "string" || value.length > 21848) return errJson(400, ERR.INVALID_INPUT);
        const blob = Buffer.from(value, "base64");
        if (blob.length < 46 || blob.length > 16384 || blob[0] !== 1 || blob.toString("base64") !== value) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        return store.setItem("shell", auth.userId, id, { device_id: id, envelope: value })
          ? okJson(ERR.OK) : errJson(409, ERR.INVALID_INPUT);
      }
      if (pathname === "/api/account/status" && method === "GET") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_status", clientIp);
        const tracker = new D1UsageTracker();
        try {
          const profile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
          if (!profile) return errJson(403, ERR.FORBIDDEN);
          const deviceCount = await this._execD1(tracker, async () => tracker.recordResult(
            await this.env.DB.prepare("SELECT count(*) AS count FROM user_devices WHERE user_id=? AND stoken_expires_at>?")
              .bind(auth.userId, Math.floor(now / 1000)).first()
          ));
          return okJson(ERR.OK, {
            user_id: profile.id,
            email: profile.maskedEmail,
            recovery_email: profile.maskedRecoveryEmail,
            has_recovery_email: profile.hasRecoveryEmail,
            username: profile.username,
            avatar_data: profile.avatar,
            account_status: profile.locked ? "locked" : "active",
            locked: profile.locked,
            locked_at: profile.lockedAt,
            has_email: profile.hasEmail,
            has_password: profile.hasPassword,
            two_fa_enabled: Boolean(profile.twoFaEnabled),
            profile_complete: profile.profileComplete,
            device_count: deviceCount.count,
            max_devices: MAX_USER_DEVICES
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/profile" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_profile", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 98304);
        validateAuthBody(parsed, ["username", "avatar_data"]);
        return await this._withUserWriteLock(auth.userId, async () => {
          const tracker = new D1UsageTracker();
          try {
            const profile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
            if (!profile) return errJson(403, ERR.FORBIDDEN);
            if (profile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
            if (!profile.hasEmail || !profile.hasPassword) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            let nextUsername = profile.username;
            if (parsed.username !== void 0) {
              const cleaned = sanitizeUsername(parsed.username);
              if (!cleaned) return errJson(400, ERR.INVALID_USERNAME);
              nextUsername = cleaned;
            }
            let nextAvatar = profile.avatar;
            if (parsed.avatar_data !== void 0) {
              const avCheck = validateAndCheckAvatarDataUri(parsed.avatar_data ?? "");
              if (!avCheck.ok) return errJson(400, ERR.INVALID_AVATAR);
              nextAvatar = avCheck.value;
            }
            const usernameChanged = parsed.username !== void 0 && nextUsername !== profile.username;
            const avatarChanged = parsed.avatar_data !== void 0 && (nextAvatar || null) !== (profile.avatar || null);
            if (!usernameChanged && !avatarChanged) {
              return okJson(ERR.OK, {
                username: profile.username,
                avatar_data: profile.avatar
              });
            }
            if (usernameChanged) {
              const lastUsernameAt = Math.max(
                Number(profile.usernameChangedAt || 0),
                this._getDoActionCooldownAt(`username:${auth.userId}`)
              );
              const usernameWaitSec = this._computeCooldownRemainingSec(
                lastUsernameAt,
                USERNAME_CHANGE_COOLDOWN_MS,
                now
              );
              if (usernameWaitSec > 0) {
                this._setDoActionCooldownAt(`username:${auth.userId}`, lastUsernameAt);
                return this._cooldownErrorResponse(ERR.USERNAME_CHANGE_COOLDOWN, usernameWaitSec);
              }
            }
            if (avatarChanged) {
              const lastAvatarAt = Math.max(
                Number(profile.avatarChangedAt || 0),
                this._getDoActionCooldownAt(`avatar:${auth.userId}`)
              );
              const avatarWaitSec = this._computeCooldownRemainingSec(
                lastAvatarAt,
                AVATAR_CHANGE_COOLDOWN_MS,
                now
              );
              if (avatarWaitSec > 0) {
                this._setDoActionCooldownAt(`avatar:${auth.userId}`, lastAvatarAt);
                return this._cooldownErrorResponse(ERR.AVATAR_CHANGE_COOLDOWN, avatarWaitSec);
              }
            }
            const nextUsernameChangedAt = usernameChanged ? now : Number(profile.usernameChangedAt || 0);
            const nextAvatarChangedAt = avatarChanged ? now : Number(profile.avatarChangedAt || 0);
            const usernameEnc = await encryptField(keys.dataAesKey, nextUsername, auth.userId);
            const avatarEnc = nextAvatar ? await encryptField(keys.dataAesKey, nextAvatar, auth.userId) : null;
            await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "UPDATE users SET username_enc = ?, avatar_enc = ?, username_changed_at = ?, avatar_changed_at = ?, updated_at = ? WHERE id = ?"
                ).bind(usernameEnc, avatarEnc, nextUsernameChangedAt, nextAvatarChangedAt, now, auth.userId).run()
              )
            );
            if (usernameChanged) {
              this._setDoActionCooldownAt(`username:${auth.userId}`, now);
            }
            if (avatarChanged) {
              this._setDoActionCooldownAt(`avatar:${auth.userId}`, now);
            }
            this._invalidateUserProfileCache(auth.userId);
            const onlineIds = this.userOnlineDevices.get(auth.userId);
            if (onlineIds) {
              for (const devId of onlineIds) {
                const entry = this.devices.get(devId);
                if (entry && entry.info.userId === auth.userId) {
                  entry.info.userName = nextUsername;
                  entry.ws.serializeAttachment(entry.info);
                }
              }
            }
            for (const entry of this.offlineDevices.values()) {
              if (entry.info.userId === auth.userId) {
                entry.info.userName = nextUsername;
                try {
                  entry.ws.serializeAttachment(entry.info);
                } catch {
                }
              }
            }
            this.ctx.waitUntil(this._broadcastAccountDevicesSync(auth.userId));
            return okJson(ERR.OK, {
              username: nextUsername,
              avatar_data: nextAvatar
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        });
      }
      if (pathname === "/api/account/devices" && method === "GET") {
        const auth = readAuth;
        const offset = Number(url.searchParams.get("offset") || 0);
        if (!Number.isSafeInteger(offset) || offset < 0 || offset >= MAX_USER_DEVICES) return errJson(400, ERR.INVALID_INPUT);
        const tracker = new D1UsageTracker();
        try {
          const devices = await this._buildAccountDevicesList(tracker, keys, auth.userId, false);
          return okJson(ERR.OK, {
            devices: devices.slice(offset, offset + ACCOUNT_DEVICE_PAGE_SIZE),
            total_devices: devices.length,
            next_offset: offset + ACCOUNT_DEVICE_PAGE_SIZE < devices.length ? offset + ACCOUNT_DEVICE_PAGE_SIZE : null,
            max_devices: MAX_USER_DEVICES
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/devices/remove" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_dev_rm", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["device_id"]);
        const targetDevId = requireValidDeviceId(parsed.device_id);
        return await this._withUserWriteLock(auth.userId, async () => {
          const tracker = new D1UsageTracker();
          try {
            await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("DELETE FROM user_devices WHERE user_id = ? AND device_id = ?").bind(auth.userId, targetDevId).run()
              )
            );
            await this._clearDeviceClaimOwner(tracker, auth.userId, targetDevId, now);
            this._revokeDeviceLtoken(auth.userId, targetDevId);
            this._deleteSeenUserDevice(auth.userId, targetDevId);
            await this._terminateSessionsForUser(auth.userId, { includeHost: true, deviceId: targetDevId, now });
            this._detachUserDeviceSocket(auth.userId, targetDevId, true);
            this._invalidateUserDevicesCache(auth.userId);
            const devices = await this._buildAccountDevicesList(tracker, keys, auth.userId, true);
            this.ctx.waitUntil(this._broadcastAccountDevicesSync(auth.userId));
            this._broadcastQuickLaunchSync(auth.userId);
            return okJson(ERR.OK, {
              devices: devices.slice(0, ACCOUNT_DEVICE_PAGE_SIZE),
              total_devices: devices.length,
              max_devices: MAX_USER_DEVICES
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        });
      }
      if (pathname === "/api/account/devices/rename" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_dev_ren", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["device_id", "custom_name"]);
        const targetDevId = requireValidDeviceId(parsed.device_id);
        const customName = parseDeviceCustomName(parsed.custom_name);
        const customNameEnc = customName ? await encryptField(keys.dataAesKey, customName, auth.userId) : null;
        return await this._withUserWriteLock(auth.userId, async () => {
          const tracker = new D1UsageTracker();
          try {
            const updateRes = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "UPDATE user_devices SET custom_name_enc = ? WHERE user_id = ? AND device_id = ?"
                ).bind(customNameEnc, auth.userId, targetDevId).run()
              )
            );
            const seenEntry = this._getSeenUserDevices(auth.userId).find((d) => d.device_id === targetDevId);
            if (!updateRes?.meta?.changes && !seenEntry) {
              return errJson(404, ERR.NOT_FOUND);
            }
            if (seenEntry || updateRes?.meta?.changes) {
              this._upsertSeenUserDevice(auth.userId, {
                deviceId: targetDevId,
                rawDeviceName: seenEntry?.raw_device_name || "",
                customName,
                hasCustomNameUpdate: true,
                osVersion: seenEntry?.os_version || "",
                lastIp: seenEntry?.last_ip || "",
                lastActiveAt: seenEntry?.last_active_at || Date.now()
              });
            }
            this._invalidateUserDevicesCache(auth.userId);
            const devices = await this._buildAccountDevicesList(tracker, keys, auth.userId, true);
            const updatedDev = devices.find((d) => d.device_id === targetDevId);
            const resolvedName = updatedDev?.device_name || null;
            if (resolvedName) {
              for (const sess of this.activeSessions.values()) {
                let dirty = false;
                if (sess.clientUserId === auth.userId && sess.clientId === targetDevId) {
                  sess.clientDeviceName = resolvedName;
                  dirty = true;
                }
                if (sess.hostUserId === auth.userId && sess.hostId === targetDevId) {
                  sess.hostDeviceName = resolvedName;
                  if (sess.clientUserId && sess.clientUserId === sess.hostUserId) {
                    sess.hostUserName = resolvedName;
                  }
                  dirty = true;
                }
                if (dirty) this._saveActiveSession(sess);
              }
            }
            this.ctx.waitUntil(this._broadcastAccountDevicesSync(auth.userId));
            return okJson(ERR.OK, {
              devices: devices.slice(0, ACCOUNT_DEVICE_PAGE_SIZE),
              total_devices: devices.length,
              max_devices: MAX_USER_DEVICES
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        });
      }
      if (pathname === "/api/account/devices/update" && method === "POST") {
        return this._requestRemoteUpdate(request, cfg, clientIp);
      }
      if (pathname === "/api/account/devices/power" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_dev_pwr", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["device_id", "action"]);
        const targetDevId = requireValidDeviceId(parsed.device_id);
        const action = typeof parsed.action === "string" ? parsed.action.trim().toLowerCase() : "";
        if (action !== "wake" && action !== "shutdown" && action !== "restart") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        if (auth.deviceId && normalizeId(auth.deviceId) === targetDevId) {
          return errJson(400, ERR.SELF_CONNECT);
        }
        const tracker = new D1UsageTracker();
        try {
          const ownerProfile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
          if (!ownerProfile) return errJson(403, ERR.FORBIDDEN);
          if (ownerProfile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
          if (!ownerProfile.hasEmail || !ownerProfile.hasPassword) {
            return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
          }
          const nowMs = Date.now();
          this._pruneTimedOutDevices(nowMs);
          const liveTarget = this.devices.get(targetDevId);
          const isLiveForUser = Boolean(liveTarget && liveTarget.info.userId === auth.userId);
          const seenList = this._getSeenUserDevices(auth.userId);
          const seenTarget = seenList.find((d) => d.device_id === targetDevId) || null;
          let belongsToUser = isLiveForUser || Boolean(seenTarget);
          if (!belongsToUser) {
            const dbRows = await this._getCachedUserDevicesRows(tracker, keys, auth.userId, false);
            belongsToUser = dbRows.some((r) => r.device_id === targetDevId);
          }
          if (!belongsToUser) {
            return errJson(403, ERR.FORBIDDEN);
          }
          const targetOs = isLiveForUser && liveTarget.info.osVersion ? liveTarget.info.osVersion : seenTarget?.os_version || "Windows";
          if (isMobileOsVersion(targetOs) || isWebOsVersion(targetOs)) {
            return errJson(400, ERR.POWER_UNSUPPORTED);
          }
          const allowPower = isLiveForUser && liveTarget.info.hasPowerProfile ? Boolean(liveTarget.info.allowRemotePower) : Boolean(seenTarget?.allow_remote_power);
          if (!allowPower) {
            return errJson(403, ERR.POWER_DISABLED);
          }
          const cooldownKey = `${auth.userId}:${targetDevId}:${action}`;
          const minIntervalMs = action === "wake" ? 3e3 : 5e3;
          const lastExecAt = this.powerCooldowns.get(cooldownKey) || 0;
          if (nowMs - lastExecAt < minIntervalMs) {
            const retrySec = Math.max(1, Math.ceil((minIntervalMs - (nowMs - lastExecAt)) / 1e3));
            return this._cooldownErrorResponse(ERR.POWER_COOLDOWN, retrySec);
          }
          if (this.powerCooldowns.size > 4096) {
            for (const [k, ts] of this.powerCooldowns) {
              if (nowMs - ts > 6e4) this.powerCooldowns.delete(k);
            }
          }
          const callerDevId = normalizeId(auth.deviceId || "");
          const callerSeen = callerDevId ? seenList.find((d) => d.device_id === callerDevId) : null;
          const callerLive = callerDevId ? this.devices.get(callerDevId) : null;
          const callerName = callerSeen?.device_name || callerLive?.info?.deviceName || "Osmium Device";
          const commandId = generateToken("pwr_", 12);
          if (action === "shutdown" || action === "restart") {
            if (!isLiveForUser) {
              return errJson(409, ERR.DEVICE_OFFLINE);
            }
            this.powerCooldowns.set(cooldownKey, nowMs);
            const delaySeconds = 3;
            const sent = sendJson(liveTarget.ws, {
              type: "power_command",
              commandId,
              action,
              targetDeviceId: targetDevId,
              requesterUserId: auth.userId,
              requesterDeviceId: callerDevId,
              requesterDeviceName: callerName,
              delaySeconds,
              issuedAt: nowMs
            });
            if (!sent) {
              return errJson(409, ERR.DEVICE_OFFLINE);
            }
            return okJson(ERR.OK, {
              action,
              target_device_id: targetDevId,
              delivered: true,
              target_online: true,
              delay_seconds: delaySeconds
            });
          }
          const liveMacs = isLiveForUser && Array.isArray(liveTarget.info.wolMacs) ? liveTarget.info.wolMacs : [];
          const liveBcasts = isLiveForUser && Array.isArray(liveTarget.info.wolBroadcasts) ? liveTarget.info.wolBroadcasts : [];
          const wolMacs = liveMacs.length > 0 ? liveMacs : seenTarget?.wol_macs || [];
          const wolBroadcasts = liveBcasts.length > 0 ? liveBcasts : seenTarget?.wol_broadcasts || [];
          if (isLiveForUser) {
            return okJson(ERR.OK, {
              action: "wake",
              target_device_id: targetDevId,
              delivered: true,
              already_online: true,
              target_online: true,
              relayed_count: 0,
              same_subnet_relayed_count: 0,
              wol_macs: wolMacs,
              wol_broadcasts: wolBroadcasts
            });
          }
          if (!wolMacs.length) {
            return errJson(400, ERR.POWER_UNSUPPORTED);
          }
          this.powerCooldowns.set(cooldownKey, nowMs);
          const targetRawIp = seenTarget?.last_raw_ip || "";
          const targetDisplayName = seenTarget?.device_name || targetDevId;
          const onlineIds = this.userOnlineDevices.get(auth.userId);
          const sameIpHelpers = [];
          const otherHelpers = [];
          if (onlineIds) {
            for (const helperId of onlineIds) {
              if (helperId === targetDevId) continue;
              const helperEntry = this.devices.get(helperId);
              if (!helperEntry || helperEntry.info.userId !== auth.userId) continue;
              if (isMobileOsVersion(helperEntry.info.osVersion)) continue;
              const helperIp = String(helperEntry.info.observedIp || "").trim();
              if (targetRawIp && helperIp && helperIp === targetRawIp) {
                sameIpHelpers.push(helperEntry);
              } else {
                otherHelpers.push(helperEntry);
              }
            }
          }
          const selectedHelpers = [...sameIpHelpers, ...otherHelpers].slice(0, 16);
          let relayedCount = 0;
          let sameSubnetRelayedCount = 0;
          for (const helperEntry of selectedHelpers) {
            const ok = sendJson(helperEntry.ws, {
              type: "power_wol_relay",
              commandId,
              targetDeviceId: targetDevId,
              targetDeviceName: targetDisplayName,
              requesterUserId: auth.userId,
              requesterDeviceId: callerDevId,
              macs: wolMacs,
              broadcasts: wolBroadcasts,
              ports: [9, 7],
              issuedAt: nowMs
            });
            if (ok) {
              relayedCount += 1;
              if (targetRawIp && String(helperEntry.info.observedIp || "").trim() === targetRawIp) {
                sameSubnetRelayedCount += 1;
              }
            }
          }
          return okJson(ERR.OK, {
            action: "wake",
            target_device_id: targetDevId,
            delivered: true,
            already_online: false,
            target_online: false,
            relayed_count: relayedCount,
            same_subnet_relayed_count: sameSubnetRelayedCount,
            wol_macs: wolMacs,
            wol_broadcasts: wolBroadcasts
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/login-history" && method === "GET") {
        const auth = readAuth;
        const page = readStoragePage(url.searchParams, STORAGE_PAGE_LIMIT);
        if (!page) return errJson(400, ERR.INVALID_INPUT);
        const tracker = new D1UsageTracker();
        try {
          const results = await store.read("login", auth.userId, page);
          const customNameMap = await this._historyDeviceNames(tracker, keys, auth.userId,
            new Set(results.values.map(row => row.device_id)));
          const records = [];
          for (const r of results.values) {
            let devName = "Osmium PC";
            let ip = "";
            try {
              devName = await decryptField(keys.dataAesKey, r.device_name_enc, auth.userId);
            } catch {
            }
            try {
              ip = await decryptField(keys.dataAesKey, r.ip_enc, auth.userId);
            } catch {
            }
            const effectiveDevName = customNameMap.get(String(r.device_id)) || devName;
            records.push({
              id: r.id,
              device_id: r.device_id,
              device_name: effectiveDevName,
              os_version: r.os_version || "Windows",
              ip: maskIpForDisplay(ip),
              event_type: r.event_type || "login",
              created_at: new Date(Number(r.created_at)).toISOString()
            });
          }
          return okJson(ERR.OK, {
            records, next_cursor: results.next, degraded: results.degraded
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/remote-history" && method === "GET") {
        const auth = readAuth;
        const page = readStoragePage(url.searchParams, STORAGE_PAGE_LIMIT);
        if (!page) return errJson(400, ERR.INVALID_INPUT);
        const tracker = new D1UsageTracker();
        try {
          const results = await store.read("remote", auth.userId, page);
          const customNameMap = await this._historyDeviceNames(tracker, keys, auth.userId,
            new Set(results.values.flatMap(row => Number(row.same_account) === 1
              ? [row.local_device_id, row.peer_device_id] : [row.local_device_id])));
          const records = [];
          for (const r of results.values) {
            let localName = "Osmium";
            let peerName = "Osmium";
            let peerUserName = "";
            try {
              localName = await decryptField(keys.dataAesKey, r.local_device_name_enc, auth.userId);
            } catch {
            }
            try {
              peerName = await decryptField(keys.dataAesKey, r.peer_device_name_enc, auth.userId);
            } catch {
            }
            try {
              peerUserName = await decryptField(keys.dataAesKey, r.peer_user_name_enc, auth.userId);
            } catch {
            }
            const isSameAcct = Number(r.same_account || 0) === 1;
            const effectiveLocalName = customNameMap.get(String(r.local_device_id)) || localName;
            const effectivePeerName = isSameAcct ? customNameMap.get(String(r.peer_device_id)) || peerName : peerName;
            const endedMs = Number(r.ended_at || 0);
            const activeRef = endedMs === 0 ? this.activeSessions.get(String(r.session_id)) : null;
            const inProgress = Boolean(activeRef && activeRef.established === true);
            records.push({
              id: r.id,
              session_id: r.session_id,
              role: r.role === "host" ? "host" : "controller",
              same_account: isSameAcct,
              view_only: Number(r.view_only || 0) === 1,
              in_progress: inProgress,
              local_device_id: r.local_device_id,
              local_device_name: effectiveLocalName,
              peer_device_id: r.peer_device_id,
              peer_device_name: effectivePeerName,
              peer_user_name: peerUserName,
              started_at: new Date(Number(r.started_at)).toISOString(),
              ended_at: endedMs > 0 ? new Date(endedMs).toISOString() : null,
              duration_sec: endedMs > 0 ? Number(r.duration_sec || 0) : 0
            });
          }
          return okJson(ERR.OK, {
            records, next_cursor: results.next, degraded: results.degraded
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/quick-launch/apps" && method === "GET") {
        const auth = readAuth;
        const tracker = new D1UsageTracker();
        try {
          await this._ensureD1Initialized(tracker);
          const devices = await this._buildAccountDevicesList(tracker, keys, auth.userId, false);
          const devMap =   new Map();
          for (const d of devices) {
            devMap.set(d.device_id, d);
          }
          const stored = await store.read("quick", auth.userId, { limit: QUICK_LAUNCH_MAX_APPS, before: null });
          const apps = [];
          for (const r of stored.values.reverse()) {
            let appName = "";
            let exePath = "";
            let iconData = null;
            try {
              appName = await decryptField(keys.dataAesKey, r.name_enc, auth.userId);
            } catch {
            }
            try {
              exePath = await decryptField(keys.dataAesKey, r.exe_path_enc, auth.userId);
            } catch {
            }
            if (r.icon_data_enc) {
              try {
                iconData = await decryptField(keys.dataAesKey, r.icon_data_enc, auth.userId);
              } catch {
              }
            }
            const devId = String(r.device_id);
            const dev = devMap.get(devId);
            apps.push({
              id: String(r.id),
              device_id: devId,
              device_name: dev?.device_name || devId,
              device_cached: Boolean(dev),
              device_online: Boolean(dev?.is_online),
              allow_remote: Boolean(dev?.allow_remote),
              allow_quick_launch: Boolean(dev?.allow_quick_launch),
              name: appName || "App",
              exe_path: exePath,
              icon_data: iconData,
              created_at: new Date(Number(r.created_at || now)).toISOString()
            });
          }
          return okJson(ERR.OK, {
            apps,
            max_apps: QUICK_LAUNCH_MAX_APPS,
            degraded: stored.degraded
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/quick-launch/apps" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_ql_add", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 163840);
        validateAuthBody(parsed, ["device_id", "name", "exe_path", "icon_data"]);
        const targetDevId = requireValidDeviceId(parsed.device_id);
        const appName = typeof parsed.name === "string" ? parsed.name.trim().replace(/[\u0000-\u001F\u007F]/g, "") : "";
        if (!appName || appName.length > 80) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const exePath = typeof parsed.exe_path === "string" ? parsed.exe_path.trim() : "";
        if (!exePath || exePath.length > 520 || exePath.includes("..") || !QUICK_LAUNCH_EXE_PATH_RE.test(exePath)) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        let iconData = null;
        if (parsed.icon_data !== void 0 && parsed.icon_data !== null && parsed.icon_data !== "") {
          if (typeof parsed.icon_data !== "string") {
            return errJson(400, ERR.INVALID_INPUT);
          }
          const trimmedIcon = parsed.icon_data.trim();
          if (trimmedIcon.length > QUICK_LAUNCH_MAX_ICON_CHARS) {
            return errJson(413, ERR.PAYLOAD_TOO_LARGE);
          }
          const iconCheck = validateAndCheckAvatarDataUri(trimmedIcon);
          if (!iconCheck.ok || !iconCheck.value) {
            return errJson(400, ERR.INVALID_INPUT);
          }
          iconData = iconCheck.value;
        }
        return await this._withUserWriteLock(auth.userId, async () => {
          const tracker = new D1UsageTracker();
          try {
            await this._ensureD1Initialized(tracker);
            const ownerProfile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
            if (!ownerProfile) return errJson(403, ERR.FORBIDDEN);
            if (ownerProfile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
            const devices = await this._buildAccountDevicesList(tracker, keys, auth.userId, false);
            const targetDev = devices.find((d) => d.device_id === targetDevId);
            if (!targetDev) {
              return errJson(403, ERR.FORBIDDEN);
            }
            if (isMobileOsVersion(targetDev.os_version)) {
              return errJson(400, ERR.QUICK_LAUNCH_UNSUPPORTED);
            }
            if (!targetDev.allow_quick_launch) {
              return errJson(403, ERR.QUICK_LAUNCH_DISABLED);
            }
            if (store.total("quick", auth.userId) >= QUICK_LAUNCH_MAX_APPS) {
              return errJson(409, ERR.QUICK_LAUNCH_LIMIT_EXCEEDED);
            }
            const appId = generateToken("ql_", 12);
            const tsNow = Date.now();
            const nameEnc = await encryptField(keys.dataAesKey, appName, auth.userId);
            const pathEnc = await encryptField(keys.dataAesKey, exePath, auth.userId);
            const iconEnc = iconData ? await encryptField(keys.dataAesKey, iconData, auth.userId) : null;
            if (!store.setItem("quick", auth.userId, appId, {
              id: appId, device_id: targetDevId, name_enc: nameEnc, exe_path_enc: pathEnc,
              icon_data_enc: iconEnc, created_at: tsNow, updated_at: tsNow
            }, tsNow)) return errJson(409, ERR.QUICK_LAUNCH_LIMIT_EXCEEDED);
            this._broadcastQuickLaunchSync(auth.userId);
            return okJson(ERR.OK, {
              app: {
                id: appId,
                device_id: targetDevId,
                device_name: targetDev.device_name,
                device_cached: true,
                device_online: Boolean(targetDev.is_online),
                allow_remote: Boolean(targetDev.allow_remote),
                allow_quick_launch: Boolean(targetDev.allow_quick_launch),
                name: appName,
                exe_path: exePath,
                icon_data: iconData,
                created_at: new Date(tsNow).toISOString()
              }
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        });
      }
      if (pathname === "/api/account/quick-launch/apps/delete" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_ql_del", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["id"]);
        const appId = typeof parsed.id === "string" ? parsed.id.trim() : "";
        if (!appId || appId.length > 64) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        return await this._withUserWriteLock(auth.userId, async () => {
          store.deleteItem("quick", auth.userId, appId);
          this._broadcastQuickLaunchSync(auth.userId);
          return okJson(ERR.OK);
        });
      }
      if (pathname === "/api/account/blacklist" && method === "GET") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_bl", clientIp);
        const tracker = new D1UsageTracker();
        try {
          const res = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT blocked_user_id, blocked_username_enc, created_at FROM user_blacklist WHERE user_id = ? ORDER BY created_at DESC"
              ).bind(auth.userId).all()
            )
          );
          const items = [];
          for (const r of res?.results || []) {
            let name = "Osmium User";
            try {
              name = await decryptField(keys.dataAesKey, r.blocked_username_enc, auth.userId);
            } catch {
            }
            items.push({
              blocked_user_id: r.blocked_user_id,
              blocked_username: name,
              created_at: new Date(Number(r.created_at)).toISOString()
            });
          }
          return okJson(ERR.OK, {
            items
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/account/blacklist/remove" && method === "POST") {
        const auth = this._authorizeAccountOperation(request, cfg, "acct_bl_rm", clientIp);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["blocked_user_id"]);
        const blockedUserId = typeof parsed.blocked_user_id === "string" ? parsed.blocked_user_id.trim() : "";
        if (!blockedUserId || blockedUserId.length > 64) {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const ownedDeviceIds =   new Set();
        const onlineSet = this.userOnlineDevices.get(auth.userId);
        if (onlineSet) {
          for (const dId of onlineSet) ownedDeviceIds.add(dId);
        }
        for (const d of this._getSeenUserDevices(auth.userId)) {
          if (d?.device_id) ownedDeviceIds.add(String(d.device_id));
        }
        const tracker = new D1UsageTracker();
        try {
          await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare("DELETE FROM user_blacklist WHERE user_id = ? AND blocked_user_id = ?").bind(auth.userId, blockedUserId).run()
            )
          );
          try {
            const dbDevs = await this._getCachedUserDevicesRows(tracker, keys, auth.userId, false);
            for (const d of dbDevs) {
              if (d?.device_id) ownedDeviceIds.add(String(d.device_id));
            }
          } catch {
          }
        } finally {
          this._recordTracker(tracker, false);
        }
        const targetKey = `u:${blockedUserId}`;
        for (const hostId of ownedDeviceIds) {
          const set = this.deviceBlacklist.get(hostId);
          if (set && set.delete(targetKey)) {
            this.ctx.storage.sql.exec(
              "DELETE FROM device_blacklist WHERE host_device_id = ? AND target_key = ?",
              hostId,
              targetKey
            );
            if (set.size === 0) this.deviceBlacklist.delete(hostId);
          }
        }
        return okJson(ERR.OK);
      }
    }
    return errJson(404, ERR.NOT_FOUND);
  }
  
  _detachUserDeviceSocket(userId, deviceId, notifyRevoked) {
    const live = this.devices.get(deviceId);
    if (live && live.info.userId === userId) {
      this._unindexUserOnlineDevice(userId, deviceId);
      live.info.userId = null;
      live.info.userName = null;
      live.info.accountLocked = false;
      live.ws.serializeAttachment(live.info);
      if (notifyRevoked) {
        sendJson(live.ws, {
          type: "account_revoked",
          code: ERR.FORBIDDEN
        });
      }
    }
    const offline = this.offlineDevices.get(deviceId);
    if (offline && offline.info.userId === userId) {
      offline.info.userId = null;
      offline.info.userName = null;
      offline.info.accountLocked = false;
      try {
        offline.ws.serializeAttachment(offline.info);
      } catch {
      }
      if (notifyRevoked) {
        sendJson(offline.ws, {
          type: "account_revoked",
          code: ERR.FORBIDDEN
        });
      }
    }
  }
  _detachAllUserSockets(userId) {
    const onlineIds = this.userOnlineDevices.get(userId);
    if (onlineIds) {
      for (const devId of Array.from(onlineIds)) {
        this._detachUserDeviceSocket(userId, devId, true);
      }
      this.userOnlineDevices.delete(userId);
    }
    for (const [devId, entry] of Array.from(this.offlineDevices.entries())) {
      if (entry.info.userId === userId) {
        this._detachUserDeviceSocket(userId, devId, true);
      }
    }
  }
  _savePendingSession(sess) {
    this.pendingSessions.set(sess.sessionId, sess);
    this.ctx.storage.sql.exec(
      "INSERT INTO pending_sessions (session_id, payload_json, created_at) VALUES (?, ?, ?) ON CONFLICT(session_id) DO UPDATE SET payload_json = excluded.payload_json, created_at = excluded.created_at",
      sess.sessionId,
      JSON.stringify(sess),
      sess.createdAt
    );
  }
  _deletePendingSession(sid) {
    if (this.pendingSessions.delete(sid)) {
      this.ctx.storage.sql.exec("DELETE FROM pending_sessions WHERE session_id = ?", sid);
    }
  }
  _purgeExpiredPendingSessions(now = Date.now()) {
    let removed = false;
    for (const [sid, sess] of this.pendingSessions) {
      if (now - sess.createdAt > PENDING_TTL_MS) {
        this.pendingSessions.delete(sid);
        removed = true;
      }
    }
    if (removed) {
      this.ctx.storage.sql.exec("DELETE FROM pending_sessions WHERE created_at < ?", now - PENDING_TTL_MS);
    }
    this._purgeStaleBridgingSessions(now);
  }
  _purgeStaleBridgingSessions(now = Date.now()) {
    const STALE_BRIDGING_TTL_MS = 45 * 1e3;
    for (const [sid, sess] of Array.from(this.activeSessions.entries())) {
      if (sess.established === true) continue;
      const ts = Number(sess.bridgedAt || sess.startedAt || 0);
      if (ts > 0 && now - ts > STALE_BRIDGING_TTL_MS && !this.env.COMMUNITY_RELAY?.pending(sid)) {
        this._deleteActiveSession(sid);
        this._closeRelaySession(sid);
      }
    }
  }
  _saveActiveSession(sess) {
    this.activeSessions.set(sess.sessionId, sess);
    this.ctx.storage.sql.exec(
      "INSERT INTO active_sessions (session_id, payload_json) VALUES (?, ?) ON CONFLICT(session_id) DO UPDATE SET payload_json = excluded.payload_json",
      sess.sessionId,
      JSON.stringify(sess)
    );
  }
  _deleteActiveSession(sid) {
    const session = this.activeSessions.get(sid);
    if (this.activeSessions.delete(sid)) {
      this.restoredSessionIds.delete(sid);
      this.ctx.storage.sql.exec("DELETE FROM active_sessions WHERE session_id = ?", sid);
      if (session.hostUserId) this._invalidateUserPresenceSnapshot(session.hostUserId);
      if (session.clientUserId) this._invalidateUserPresenceSnapshot(session.clientUserId);
    }
  }
  _expireRestoredSessions(now) {
    if (!this.restoredSessionsDeadline || now < this.restoredSessionsDeadline) return;
    this.restoredSessionsDeadline = 0;
    const affectedUsers = new Set();
    for (const sid of this.restoredSessionIds) {
      const session = this.activeSessions.get(sid);
      const client = this.devices.get(session.clientId);
      const host = this.devices.get(session.hostId);
      const clientReturned = client && (!session.clientInstanceId || client.info.instanceId === session.clientInstanceId);
      const hostReturned = host && (!session.hostInstanceId || host.info.instanceId === session.hostInstanceId);
      if (clientReturned && hostReturned) continue;
      this._deleteActiveSession(sid);
      this._closeRelaySession(sid);
      if (client) sendJson(client.ws, { type: "session_end", sessionId: sid, fromDeviceId: session.hostId });
      if (host) sendJson(host.ws, { type: "session_end", sessionId: sid, fromDeviceId: session.clientId });
      if (session.established === true) this.ctx.waitUntil(this._finalizeRemoteHistory(session, now));
      if (session.clientUserId) affectedUsers.add(session.clientUserId);
      if (session.hostUserId) affectedUsers.add(session.hostUserId);
    }
    this.restoredSessionIds.clear();
    for (const uid of affectedUsers) this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
  }
  _purgeExpiredCooldowns(now = Date.now()) {
    let removed = false;
    for (const [devId, exp] of this.controllerCooldowns) {
      if (exp <= now) {
        this.controllerCooldowns.delete(devId);
        removed = true;
      }
    }
    if (removed) {
      this.ctx.storage.sql.exec("DELETE FROM controller_cooldowns WHERE expires_at <= ?", now);
    }
  }
  _getControllerCooldownRemainingMs(deviceId) {
    if (!deviceId) return 0;
    const exp = this.controllerCooldowns.get(deviceId);
    if (!exp) return 0;
    const rem = exp - Date.now();
    if (rem <= 0) {
      this.controllerCooldowns.delete(deviceId);
      this.ctx.storage.sql.exec("DELETE FROM controller_cooldowns WHERE device_id = ?", deviceId);
      return 0;
    }
    return rem;
  }
  _grantControllerCooldown(clientDeviceId, durationMs = this.cooldownDurationMs) {
    if (!clientDeviceId || durationMs <= 0) return 0;
    const now = Date.now();
    const existingUntil = this.controllerCooldowns.get(clientDeviceId) || 0;
    const expiresAt = Math.max(existingUntil, now + durationMs);
    this.controllerCooldowns.set(clientDeviceId, expiresAt);
    this.ctx.storage.sql.exec(
      "INSERT INTO controller_cooldowns (device_id, expires_at) VALUES (?, ?) ON CONFLICT(device_id) DO UPDATE SET expires_at = excluded.expires_at",
      clientDeviceId,
      expiresAt
    );
    const remainingMs = Math.max(0, expiresAt - now);
    const client = this.devices.get(clientDeviceId);
    if (client && remainingMs > 0) {
      sendJson(client.ws, {
        type: "connect_cooldown",
        remainingMs,
        cooldownMs: durationMs,
        code: ERR.CONNECT_COOLDOWN
      });
    }
    return remainingMs;
  }
  async _isBlacklisted(tracker, hostUserId, hostDeviceId, controllerUserId, controllerDeviceId) {
    if (hostDeviceId && controllerUserId) {
      const devSet = this.deviceBlacklist.get(hostDeviceId);
      if (devSet && (devSet.has(`u:${controllerUserId}`) || controllerDeviceId && devSet.has(`d:${controllerDeviceId}`))) {
        return true;
      }
    }
    if (hostUserId && controllerUserId) {
      const row = await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            "SELECT 1 AS hit FROM user_blacklist WHERE user_id = ? AND blocked_user_id = ?"
          ).bind(hostUserId, controllerUserId).first()
        )
      );
      if (row) return true;
    }
    return false;
  }
  async _forceDisconnectHostSession(hostDeviceId) {
    const active = this._findActiveHostSession(hostDeviceId);
    if (!active) return false;
    this._deleteActiveSession(active.sessionId);
    this._closeRelaySession(active.sessionId);
    if (active.established === true) {
      this.ctx.waitUntil(this._finalizeRemoteHistory(active, Date.now()));
    }
    const appliedCooldownMs = this._grantControllerCooldown(active.clientId);
    const client = this.devices.get(active.clientId);
    const hostEntry = this.devices.get(active.hostId);
    if (client) {
      sendJson(client.ws, {
        type: "session_end",
        sessionId: active.sessionId,
        fromDeviceId: active.hostId,
        ...appliedCooldownMs > 0 ? {
          cooldownMs: appliedCooldownMs,
          remainingMs: appliedCooldownMs
        } : {}
      });
    }
    if (hostEntry) {
      sendJson(hostEntry.ws, {
        type: "session_end",
        sessionId: active.sessionId,
        fromDeviceId: active.clientId
      });
    }
    if (active.hostUserId) this.ctx.waitUntil(this._broadcastAccountDevicesSync(active.hostUserId));
    if (active.clientUserId && active.clientUserId !== active.hostUserId) {
      this.ctx.waitUntil(this._broadcastAccountDevicesSync(active.clientUserId));
    }
    return true;
  }
  async _terminateSessionsForUser(userId, {
    includeHost = false,
    deviceId = null,
    now = Date.now()
  } = {}) {
    if (!userId) return;
    const normDev = deviceId ? normalizeId(deviceId) : "";
    const affectedUsers =   new Set();
    for (const [sid, sess] of Array.from(this.pendingSessions.entries())) {
      const matchClient = sess.clientUserId === userId && (!normDev || sess.clientId === normDev);
      const matchHost = includeHost && sess.hostUserId === userId && (!normDev || sess.hostId === normDev);
      if (!matchClient && !matchHost) continue;
      this._deletePendingSession(sid);
      const clientPeer = sess.clientId ? this.devices.get(sess.clientId) : null;
      const hostPeer = sess.hostId ? this.devices.get(sess.hostId) : null;
      if (clientPeer) {
        sendJson(clientPeer.ws, {
          type: "connect_reject",
          sessionId: sid,
          hostDeviceId: sess.hostId,
          code: ERR.FORBIDDEN
        });
      }
      if (hostPeer) {
        sendJson(hostPeer.ws, {
          type: "session_end",
          sessionId: sid,
          fromDeviceId: sess.clientId
        });
      }
    }
    for (const [sid, sess] of Array.from(this.activeSessions.entries())) {
      const matchClient = sess.clientUserId === userId && (!normDev || sess.clientId === normDev);
      const matchHost = includeHost && sess.hostUserId === userId && (!normDev || sess.hostId === normDev);
      if (!matchClient && !matchHost) continue;
      const wasEstablished = sess.established === true;
      this._deleteActiveSession(sid);
      this._closeRelaySession(sid);
      if (wasEstablished) {
        this.ctx.waitUntil(this._finalizeRemoteHistory(sess, now));
      }
      const clientPeer = sess.clientId ? this.devices.get(sess.clientId) : null;
      const hostPeer = sess.hostId ? this.devices.get(sess.hostId) : null;
      if (clientPeer) {
        sendJson(clientPeer.ws, {
          type: "session_end",
          sessionId: sid,
          fromDeviceId: sess.hostId
        });
      }
      if (hostPeer) {
        sendJson(hostPeer.ws, {
          type: "session_end",
          sessionId: sid,
          fromDeviceId: sess.clientId
        });
      }
      if (sess.hostUserId) {
        this._invalidateUserPresenceSnapshot(sess.hostUserId);
        affectedUsers.add(sess.hostUserId);
      }
      if (sess.clientUserId) {
        this._invalidateUserPresenceSnapshot(sess.clientUserId);
        affectedUsers.add(sess.clientUserId);
      }
    }
    for (const uid of affectedUsers) {
      this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
    }
  }
  _sendError(ws, code, sessionId = null) {
    sendJson(ws, {
      type: "error",
      code,
      sessionId
    });
  }
  _recordDeviceRtt(entry, sampleMs) {
    if (!entry?.info || !Number.isFinite(sampleMs)) return;
    const clamped = Math.max(1, Math.min(1500, Math.round(sampleMs)));
    const prev = Number(entry.info.rttMs || 0);
    entry.info.rttMs = prev > 0 ? Math.round(prev * 0.65 + clamped * 0.35) : clamped;
  }
  _computeSamePublicNetwork(leftCandidates = [], rightCandidates = []) {
    if (!leftCandidates?.length || !rightCandidates?.length) return false;
    const publicAddress = ({ ip, type }) => {
      if (type === "lan4" || type === "vpn4" || type === "vpn6") return "";
      if (/^[23][0-9a-f]{3}:/i.test(ip) && isIP(ip) === 6) return new URL(`http://[${ip}]`).hostname;
      return extractPublicIpv4(ip);
    };
    const left = new Set(leftCandidates.map(publicAddress).filter(Boolean));
    return rightCandidates.some(candidate => left.has(publicAddress(candidate)));
  }
  _computePunchDelays(clientEntry, hostEntry) {
    const cRtt = Math.max(0, Math.min(600, Number(clientEntry?.info?.rttMs || 0)));
    const hRtt = Math.max(0, Math.min(600, Number(hostEntry?.info?.rttMs || 0)));
    if (cRtt <= 0 || hRtt <= 0) return { clientDelayMs: 0, hostDelayMs: 0 };
    const delta = Math.min(250, Math.round(Math.abs(cRtt - hRtt) / 2));
    if (delta < 4) return { clientDelayMs: 0, hostDelayMs: 0 };
    return cRtt < hRtt
      ? { clientDelayMs: delta, hostDelayMs: 0 }
      : { clientDelayMs: 0, hostDelayMs: delta };
  }
  _finalizeAndDispatchBridgeReady(session) {
    const client = this.devices.get(session.clientId);
    const hostEntry = this.devices.get(session.hostId);
    if (!client || !hostEntry) {
      this._deletePendingSession(session.sessionId);
      if (client && !hostEntry) {
        sendJson(client.ws, {
          type: "connect_reject",
          sessionId: session.sessionId,
          hostDeviceId: session.hostId,
          code: ERR.DEVICE_OFFLINE
        });
      }
      return false;
    }
    if (!this._peerVersionCompatibility(client.info, hostEntry.info).compatible) {
      this._deletePendingSession(session.sessionId);
      for (const entry of [client, hostEntry]) {
        sendJson(entry.ws, { type: "connect_reject", sessionId: session.sessionId,
          hostDeviceId: session.hostId, code: ERR.VERSION_UNSUPPORTED });
      }
      return false;
    }
    const mergeCandidates = this.policy.direct && !session.relayOnly ? mergeOptimizedBridgeCandidates : () => [];
    const finalClientCandidates = mergeCandidates(session.clientCandidates);
    const finalHostCandidates = mergeCandidates(session.hostCandidates);
    const finalClientAudioCandidates = mergeCandidates(session.clientAudioCandidates);
    const finalHostAudioCandidates = mergeCandidates(session.hostAudioCandidates);
    const clientTransportCaps = normalizeTransportCaps(session.clientTransportCaps);
    const hostTransportCaps = normalizeTransportCaps(session.hostTransportCaps);
    const negotiatedCaps = negotiateTransportCaps(clientTransportCaps, hostTransportCaps);
    const kcpEnabled = negotiatedCaps.includes("kcp-v1");
    const samePublicNetwork = this._computeSamePublicNetwork(
      [...finalClientCandidates, ...finalClientAudioCandidates],
      [...finalHostCandidates, ...finalHostAudioCandidates]
    );
    const { clientDelayMs, hostDelayMs } = this._computePunchDelays(client, hostEntry);
    const chatSupported = Boolean(
      !session.extendedDisplay &&
      !session.webrtcRequested &&
      this.policy.direct &&
      negotiatedCaps.includes("chat-v1") &&
      !isWebOsVersion(client.info?.osVersion) &&
      !isWebOsVersion(hostEntry.info?.osVersion)
    );
    const bridgedAt = Date.now();
    this._saveActiveSession({
      sessionId: session.sessionId,
      clientId: session.clientId,
      clientInstanceId: client.info.instanceId,
      clientUserId: session.clientUserId,
      clientUserName: session.clientUserName,
      clientDeviceName: session.clientDeviceName,
      hostId: session.hostId,
      hostInstanceId: hostEntry.info.instanceId,
      hostUserId: session.hostUserId,
      hostUserName: session.hostUserName,
      hostAccountUserName: session.hostAccountUserName || "",
      hostDeviceName: session.hostDeviceName,
      viewOnly: Boolean(session.viewOnlyRequested),
      extendedDisplay: Boolean(session.extendedDisplay),
      extendedDisplaySpec: session.extendedDisplaySpec || null,
      clientCandidates: finalClientCandidates,
      hostCandidates: finalHostCandidates,
      clientAudioCandidates: finalClientAudioCandidates,
      hostAudioCandidates: finalHostAudioCandidates,
      clientTransportCaps,
      hostTransportCaps,
      encryptedKeyExchange: session.encryptedKeyExchange === true,
      relayOnly: session.relayOnly === true,
      webController: session.webController === true,
      chatSupported,
      clientConfirmed: false,
      hostConfirmed: false,
      established: false,
      bridgedAt,
      startedAt: 0
    });
    this._deletePendingSession(session.sessionId);
    sendJson(client.ws, {
      type: "bridge_ready",
      sessionId: session.sessionId,
      peerDeviceId: session.hostId,
      candidates: finalHostCandidates,
      audioCandidates: finalHostAudioCandidates,
      stunHost: this.stunHost,
      stunPort: this.stunPort,
      stunServers: this.stunServers,
      transportCaps: negotiatedCaps,
      kcpEnabled,
      samePublicNetwork,
      chatSupported,
      punchDelayMs: clientDelayMs
    });
    sendJson(hostEntry.ws, {
      type: "bridge_ready",
      sessionId: session.sessionId,
      peerDeviceId: session.clientId,
      candidates: finalClientCandidates,
      audioCandidates: finalClientAudioCandidates,
      stunHost: this.stunHost,
      stunPort: this.stunPort,
      stunServers: this.stunServers,
      transportCaps: negotiatedCaps,
      kcpEnabled,
      samePublicNetwork,
      chatSupported,
      punchDelayMs: hostDelayMs
    });
    return true;
  }
  getActiveAnnouncements() {
    try {
      return this.env?.ANNOUNCEMENTS ? this.env.ANNOUNCEMENTS.listActive() : [];
    } catch {
      return [];
    }
  }
  broadcastActiveAnnouncements() {
    const announcements = this.getActiveAnnouncements();
    if (!announcements.length) return 0;
    const payload = {
      type: "announcement_push",
      announcements
    };
    let sent = 0;
    for (const entry of this.devices.values()) {
      if (entry?.ws && !entry.info?.heartbeatOffline) {
        sendJson(entry.ws, payload);
        sent++;
      }
    }
    return sent;
  }
  
  async fetch(request) {
    const now = Date.now();
    this._pruneTimedOutDevices(now);
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      this._purgeExpiredCooldowns(now);
      this._purgeExpiredPendingSessions(now);
      const body = JSON.stringify({
        ok: true,
        code: ERR.OK
      });
      return new Response(body, {
        status: 200,
        headers: {
          ...API_SECURITY_HEADERS,
          "Cache-Control": "public, max-age=2"
        }
      });
    }
    if (url.pathname === "/api/update") {
      if (request.method !== "GET") {
        return errJson(405, ERR.INVALID_INPUT, { Allow: "GET" });
      }
      return updateManifestResponse(request, url, this.env?.OSMIUM_UPDATE_MANIFEST_JSON, this.env?.RELEASE_UPDATES);
    }
    if (url.pathname.startsWith("/captcha/") || url.pathname.startsWith("/api/") || url.pathname === "/qr/login") {
      try {
        return await this._handleHttpApi(request, url);
      } catch (err) {
        if (err instanceof AppError) {
          const extra = err.retryAfterSec ? {
            "Retry-After": String(err.retryAfterSec)
          } : {};
          const data = err.retryAfterSec > 0 ? {
            retry_after: Math.max(1, Math.trunc(err.retryAfterSec))
          } : void 0;
          return errJson(err.status, err.code, extra, data);
        }
        return errJson(500, ERR.INTERNAL_ERROR);
      }
    }
    if (url.pathname === "/relay" || url.pathname === "/relay-audio") {
      return new Response(null, { status: 410 });
    }
    const upgrade = request.headers.get("Upgrade");
    if (upgrade && upgrade.toLowerCase() === "websocket") {
      const wsOriginHeader = (request.headers.get("Origin") || "").trim();
      const allowedOrigins = new Set(
        String(this.env?.ALLOWED_WEB_ORIGINS || "https://web.osmiumremote.org,https://api.osmiumremote.org,https://web.osmium.fufu.skin,https://osmium.fufu.skin")
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      );
      if (typeof this.env?.PUBLIC_ORIGIN === "string" && this.env.PUBLIC_ORIGIN.trim()) {
        try {
          allowedOrigins.add(new URL(this.env.PUBLIC_ORIGIN.trim()).origin);
        } catch {
        }
      }
      if (wsOriginHeader && !allowedOrigins.has(wsOriginHeader)) {
        return errJson(403, ERR.FORBIDDEN);
      }
      const wsClientIp = getClientIp(request);
      const wsOpenRl = this._limitSignaling("ws_open", wsClientIp, now);
      if (!wsOpenRl.ok) {
        return errJson(429, ERR.RATE_LIMITED, {
          "Retry-After": String(wsOpenRl.retryAfterSec)
        });
      }
      if (this.ctx.pendingRegistrationCount(wsClientIp) >= 16) {
        return errJson(429, ERR.RATE_LIMITED, {
          "Retry-After": "10"
        });
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      server.serializeAttachment({
        deviceId: null,
        userId: null,
        userName: null,
        accountLocked: false,
        observedIp: wsClientIp,
        wsOrigin: url.origin,
        wsClientOrigin: wsOriginHeader,
        tokenScope: null,
        connectedAt: now,
        lastHeartbeatAt: now,
        heartbeatOffline: false,
        offlineAt: 0
      });
      this.ctx.waitUntil(this._syncHeartbeatAlarm(now));
      return new Response(null, {
        status: 101,
        webSocket: client
      });
    }
    return errJson(404, ERR.NOT_FOUND);
  }
  _closeRelaySession(sessionId) {
    this.env.COMMUNITY_RELAY?.close(sessionId);
  }
  async webSocketMessage(ws, rawMessage) {
    let meta = null;
    try {
      meta = ws.deserializeAttachment();
    } catch {
      meta = null;
    }
    if (typeof rawMessage !== "string") {
      return;
    }
    let msg;
    try {
      const text = rawMessage;
      if (text.length > 131072) return;
      msg = JSON.parse(text);
    } catch {
      this._sendError(ws, ERR.INVALID_INPUT);
      return;
    }
    if (!msg || typeof msg.type !== "string") return;
    const now = Date.now();
    this._pruneTimedOutDevices(now);
    meta = meta || {
      deviceId: null,
      userId: null,
      userName: null,
      accountLocked: false,
      observedIp: "unknown",
      wsOrigin: "https://osmium.fufu.skin",
      wsClientOrigin: "",
      tokenScope: null,
      connectedAt: now,
      lastHeartbeatAt: now,
      heartbeatOffline: false,
      offlineAt: 0
    };
    const deviceId = meta.deviceId;
    if (deviceId && msg.type !== "register") {
      const offlineEntry = this.offlineDevices.get(deviceId);
      if (offlineEntry && offlineEntry.ws === ws) {
        const affectedUsers =   new Set();
        if (this._resurrectOfflineDevice(deviceId, offlineEntry, now, affectedUsers)) {
          meta = offlineEntry.info;
          for (const uid of affectedUsers) {
            this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
          }
          this.ctx.waitUntil(this._syncHeartbeatAlarm(now));
        }
      }
      const currentEntry = this.devices.get(deviceId);
      if (!currentEntry || currentEntry.ws !== ws) {
        return;
      }
      if (!isSupportedClientVersion(typeof currentEntry.info?.clientVersion === "string" ? currentEntry.info.clientVersion : "", this.env.RELEASE_UPDATES?.limits)) {
        this._sendError(ws, ERR.VERSION_UNSUPPORTED, typeof msg.sessionId === "string" ? msg.sessionId : null);
        this._handleSocketClosed(ws);
        try {
          ws.close(4023, "Client version unsupported");
        } catch {
        }
        return;
      }
    }
    if (!deviceId && msg.type !== "ping" && msg.type !== "register") {
      this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, typeof msg.sessionId === "string" ? msg.sessionId : null);
      return;
    }
    const wsFloodRl = deviceId
      ? this._checkIpRate(`ws_msg:${deviceId}`, 300, 1e4, now)
      : this._checkIpRate(`ws_msg_unauth:${meta.observedIp || "unknown"}`, 30, 1e4, now);
    if (!wsFloodRl.ok) {
      this._sendError(ws, ERR.RATE_LIMITED, typeof msg.sessionId === "string" ? msg.sessionId : null);
      return;
    }
    const isWebWsSession = meta.tokenScope === "web" || isWebClientOrigin(meta.wsClientOrigin);
    if (isWebWsSession && !WEB_ALLOWED_WS_TYPES.has(msg.type)) {
      this._sendError(ws, ERR.FORBIDDEN, typeof msg.sessionId === "string" ? msg.sessionId : null);
      return;
    }
    const tracker = new D1UsageTracker();
    try {
      switch (msg.type) {
        case "ping": {
          const clientTs = Number.isFinite(Number(msg.clientTs)) ? Math.trunc(Number(msg.clientTs)) : null;
          const reportedRtt = Number(msg.rttMs);
          if (deviceId) {
            const entry = this.devices.get(deviceId);
            if (!entry || entry.ws !== ws) return;
            entry.info.lastHeartbeatAt = now;
            entry.info.heartbeatOffline = false;
            entry.info.offlineAt = 0;
            if (Number.isFinite(reportedRtt) && reportedRtt >= 1 && reportedRtt <= 5000) {
              this._recordDeviceRtt(entry, reportedRtt);
            }
            try {
              ws.serializeAttachment(entry.info);
            } catch {
            }
            if (Array.isArray(msg.sessionIds)) {
              for (const sid of new Set(msg.sessionIds.slice(0, 64))) {
                if (typeof sid !== "string" || !/^[0-9a-fA-F]{32}$/.test(sid)) continue;
                const session = this.activeSessions.get(sid) ?? this.pendingSessions.get(sid);
                if (session?.clientId === deviceId || session?.hostId === deviceId) continue;
                sendJson(ws, { type: "session_end", sessionId: sid });
              }
            }
          } else {
            meta.lastHeartbeatAt = now;
            try {
              ws.serializeAttachment(meta);
            } catch {
            }
          }
          sendJson(ws, {
            type: "pong",
            ts: now,
            ...clientTs !== null ? { clientTs } : {}
          });
          this.ctx.waitUntil(this._syncHeartbeatAlarm(now));
          break;
        }
        case "register": {
          const rl = this._limitSignaling("ws_reg", meta.observedIp);
          if (!rl.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const clientVerStr = typeof msg.clientVersion === "string" ? msg.clientVersion.trim() : "";
          if (!isSupportedClientVersion(clientVerStr, this.env.RELEASE_UPDATES?.limits)) {
            this._sendError(ws, ERR.VERSION_UNSUPPORTED);
            try {
              ws.close(4023, "Client version unsupported");
            } catch {
            }
            return;
          }
          let newDeviceId = normalizeId(msg.deviceId);
          if (!/^\d{6,12}$/.test(newDeviceId)) {
            this._sendError(ws, ERR.INVALID_DEVICE_ID);
            return;
          }
          const regNow = Date.now();
          const registerToken = typeof msg.ltoken === "string" ? msg.ltoken.trim() : "";
          if (registerToken.startsWith("lt_")) {
            const session = this._validateLtokenSession(registerToken, regNow);
            if (session.ok && session.deviceId !== "000000" && session.deviceId !== newDeviceId) {
              this._sendError(ws, ERR.DEVICE_ID_CONFLICT);
              return;
            }
          }
          const authUser = await this._resolveWsAuthenticatedUser(tracker, msg.ltoken, null, newDeviceId);
          if (isWebClientOrigin(meta.wsClientOrigin) && authUser && authUser.tokenScope !== "web") {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          const isWebToken = authUser?.tokenScope === "web" || isWebClientOrigin(meta.wsClientOrigin);
          const rawDevSecret = isWebToken ? "" : normalizeDeviceSecret(msg.deviceSecret);
          const instanceId = typeof msg.instanceId === "string" ? msg.instanceId.trim().slice(0, 64) : "";
          const supportsDeviceIdReassign = !isWebToken && msg.supportsDeviceIdReassign === true;
          let effectiveSecretHmac = "";
          if (rawDevSecret) {
            try {
              const wsCfg = getConfig(this.env);
              const wsKeys = await getKeyRing(wsCfg.appSecret);
              effectiveSecretHmac = await hmacHex(wsKeys.authPepperKey, rawDevSecret);
            } catch {
              effectiveSecretHmac = "";
            }
          }
          let existing = this.devices.get(newDeviceId);
          let existingOffline = this.offlineDevices.get(newDeviceId);
          let deviceIdReassigned = false;
          let previousDeviceId = "";
          if (!isWebToken) {
            const existingLastHb = existing ? this._getSocketLastHeartbeatAt(existing.ws, existing.info) : 0;
            const existingAlive = Boolean(existing && !existing.info.heartbeatOffline && regNow - existingLastHb < this.heartbeatTimeoutMs);
            const sameObservedIp = Boolean(existing && meta.observedIp && meta.observedIp !== "unknown" && existing.info.observedIp === meta.observedIp);
            const sameLiveSecret = Boolean(
              existing && existing.ws !== ws &&
              effectiveSecretHmac && existing.info.secretHmac &&
              timingSafeEqualStr(existing.info.secretHmac, effectiveSecretHmac)
            );
            const sameOfflineSecret = Boolean(
              existingOffline && existingOffline.ws !== ws &&
              effectiveSecretHmac && existingOffline.info.secretHmac &&
              timingSafeEqualStr(existingOffline.info.secretHmac, effectiveSecretHmac)
            );
            const isOccupiedByOtherLive = Boolean(
              existing && existing.ws !== ws && (
                (existing.info.userId && authUser?.id !== existing.info.userId && !(sameLiveSecret && !authUser)) ||
                (!existing.info.userId && existingAlive && !sameObservedIp && !existing.info.secretHmac) ||
                (existing.info.secretHmac && (!effectiveSecretHmac || !timingSafeEqualStr(existing.info.secretHmac, effectiveSecretHmac)))
              )
            ) || Boolean(
              existingOffline && existingOffline.ws !== ws && (
                (existingOffline.info.userId && authUser?.id !== existingOffline.info.userId && !(sameOfflineSecret && !authUser)) ||
                (existingOffline.info.secretHmac && (!effectiveSecretHmac || !timingSafeEqualStr(existingOffline.info.secretHmac, effectiveSecretHmac)))
              )
            );
            const claimRes = await this._resolveDeviceClaimOrReassign(tracker, {
              requestedDeviceId: newDeviceId,
              secretHmac: effectiveSecretHmac,
              ownerUserId: authUser?.id || "",
              
              
              allowReassign: !authUser && supportsDeviceIdReassign && Boolean(effectiveSecretHmac),
              forceReassign: isOccupiedByOtherLive,
              rateIp: meta.observedIp || "",
              now: regNow
            });
            if (!claimRes.ok) {
              this._sendError(ws, claimRes.rateLimited ? ERR.RATE_LIMITED : ERR.DEVICE_ID_CONFLICT);
              return;
            }
            if (claimRes.reassigned) {
              previousDeviceId = newDeviceId;
              newDeviceId = claimRes.deviceId;
              deviceIdReassigned = true;
            }
          }
          existing = this.devices.get(newDeviceId);
          existingOffline = this.offlineDevices.get(newDeviceId);
          if (!isWebToken && existing && existing.ws !== ws && !existing.info.heartbeatOffline &&
              instanceId && existing.info.instanceId && instanceId !== existing.info.instanceId &&
              effectiveSecretHmac && existing.info.secretHmac &&
              timingSafeEqualStr(existing.info.secretHmac, effectiveSecretHmac) &&
              Date.now() - this._getSocketLastHeartbeatAt(existing.ws, existing.info) < this.heartbeatTimeoutMs) {
            this._sendError(ws, ERR.DEVICE_ID_CONFLICT);
            return;
          }
          const canTakeoverLiveWithSecret = Boolean(
            !isWebToken && !authUser &&
            existing && existing.ws !== ws &&
            effectiveSecretHmac && existing.info.secretHmac &&
            timingSafeEqualStr(existing.info.secretHmac, effectiveSecretHmac)
          );
          const canTakeoverOfflineWithSecret = Boolean(
            !isWebToken && !authUser &&
            existingOffline && existingOffline.ws !== ws &&
            effectiveSecretHmac && existingOffline.info.secretHmac &&
            timingSafeEqualStr(existingOffline.info.secretHmac, effectiveSecretHmac)
          );
          if (existing && existing.ws !== ws && existing.info.userId && authUser?.id !== existing.info.userId && !canTakeoverLiveWithSecret) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          if (existing && existing.ws !== ws && existing.info.secretHmac && (!effectiveSecretHmac || !timingSafeEqualStr(existing.info.secretHmac, effectiveSecretHmac))) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          if (existing && existing.ws !== ws && !existing.info.userId && !existing.info.secretHmac) {
            const existingLastHb = this._getSocketLastHeartbeatAt(existing.ws, existing.info);
            const existingAlive = !existing.info.heartbeatOffline && regNow - existingLastHb < this.heartbeatTimeoutMs;
            const sameObservedIp = Boolean(meta.observedIp && meta.observedIp !== "unknown" && existing.info.observedIp === meta.observedIp);
            if (existingAlive && !sameObservedIp) {
              this._sendError(ws, ERR.FORBIDDEN);
              return;
            }
          }
          if (existingOffline && existingOffline.ws !== ws && existingOffline.info.userId && authUser?.id !== existingOffline.info.userId && !canTakeoverOfflineWithSecret) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          if (existingOffline && existingOffline.ws !== ws && existingOffline.info.secretHmac && (!effectiveSecretHmac || !timingSafeEqualStr(existingOffline.info.secretHmac, effectiveSecretHmac))) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          if (deviceId && deviceId !== newDeviceId) {
            const prevSelf = this.devices.get(deviceId);
            const prevSelfUserId = prevSelf?.info?.userId || null;
            if (prevSelf && prevSelf.ws === ws) {
              this.devices.delete(deviceId);
              if (prevSelfUserId) {
                this._unindexUserOnlineDevice(prevSelfUserId, deviceId);
                this._invalidateUserPresenceSnapshot(prevSelfUserId);
              }
            }
            const prevOfflineSelf = this.offlineDevices.get(deviceId);
            if (prevOfflineSelf && prevOfflineSelf.ws === ws) {
              this.offlineDevices.delete(deviceId);
            }
            const affectedSwitch =   new Set();
            this._teardownOfflineDeviceSessions(deviceId, prevSelfUserId, affectedSwitch);
            for (const uid of affectedSwitch) {
              this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
            }
          }
          if (existing && existing.ws !== ws) {
            if (existing.info.instanceId && instanceId && existing.info.instanceId !== instanceId) {
              const affected = new Set();
              this._teardownOfflineDeviceSessions(newDeviceId, existing.info.userId, affected);
              for (const uid of affected) this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
            }
            if (existing.info.userId) {
              this._unindexUserOnlineDevice(existing.info.userId, newDeviceId);
              this._invalidateUserPresenceSnapshot(existing.info.userId);
            }
            sendJson(existing.ws, {
              type: "replaced"
            });
            try {
              existing.ws.serializeAttachment({
                deviceId: null,
                userId: null,
                userName: null,
                accountLocked: false,
                observedIp: existing.info.observedIp || "unknown",
                wsOrigin: existing.info.wsOrigin || "https://osmium.fufu.skin",
                connectedAt: Number(existing.info.connectedAt || 0),
                lastHeartbeatAt: Number(existing.info.lastHeartbeatAt || 0),
                heartbeatOffline: false,
                offlineAt: 0
              });
              existing.ws.close(1e3);
            } catch {
            }
          }
          if (existingOffline) {
            this.offlineDevices.delete(newDeviceId);
            const previous = existingOffline.info;
            const differentInstance = previous.instanceId && instanceId && previous.instanceId !== instanceId;
            if (differentInstance || previous.relayRecoveryUntil && (previous.relayRecoveryUntil <= regNow ||
                previous.instanceId !== instanceId || !effectiveSecretHmac ||
                !timingSafeEqualStr(previous.secretHmac, effectiveSecretHmac) ||
                (authUser && previous.userId !== authUser.id))) {
              const affected = new Set();
              this._teardownOfflineDeviceSessions(newDeviceId, previous.userId, affected, !differentInstance);
              for (const uid of affected) this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
            }
            if (existingOffline.ws !== ws) {
              if (existingOffline.info.userId) {
                this._invalidateUserPresenceSnapshot(existingOffline.info.userId);
              }
              sendJson(existingOffline.ws, {
                type: "replaced"
              });
              try {
                existingOffline.ws.serializeAttachment({
                  deviceId: null,
                  userId: null,
                  userName: null,
                  accountLocked: false,
                  observedIp: existingOffline.info.observedIp || "unknown",
                  wsOrigin: existingOffline.info.wsOrigin || "https://osmium.fufu.skin",
                  connectedAt: Number(existingOffline.info.connectedAt || 0),
                  lastHeartbeatAt: Number(existingOffline.info.lastHeartbeatAt || 0),
                  heartbeatOffline: false,
                  offlineAt: 0
                });
                existingOffline.ws.close(1e3);
              } catch {
              }
            }
          }
          const parsedPower = parsePowerProfileFromMessage(msg);
          const osVerStr = isWebToken ? "Web" : sanitizeDeviceText(msg.osVersion, "Windows", 64);
          const isMobileDev = isMobileOsVersion(osVerStr) || isWebToken;
          const info = {
            deviceId: newDeviceId,
            clientVersion: clientVerStr,
            deviceName: sanitizeDeviceText(msg.deviceName, isWebToken ? "Osmium Web" : "Osmium PC", 64),
            allowRemote: isWebToken ? false : Boolean(msg.allowRemote),
            hasPowerProfile: Boolean(parsedPower) && !isMobileDev,
            allowRemotePower: !isMobileDev && Boolean(parsedPower?.allowRemotePower),
            allowQuickLaunch: !isMobileDev && Boolean(msg.allowQuickLaunch),
            wolMacs: !isMobileDev && parsedPower ? parsedPower.wolMacs : [],
            wolBroadcasts: !isMobileDev && parsedPower ? parsedPower.wolBroadcasts : [],
            wolReady: !isMobileDev && Boolean(parsedPower?.wolReady),
            osVersion: osVerStr,
            capabilities: sanitizeCapabilities(msg.capabilities),
            observedIp: meta.observedIp || "unknown",
            wsOrigin: meta.wsOrigin || "https://osmium.fufu.skin",
            wsClientOrigin: meta.wsClientOrigin || "",
            tokenScope: authUser?.tokenScope || (isWebClientOrigin(meta.wsClientOrigin) ? "web" : null),
            secretHmac: effectiveSecretHmac,
            instanceId,
            userId: authUser?.id || null,
            userName: authUser?.username || null,
            accountLocked: Boolean(authUser?.locked),
            connectedAt: Number(meta.connectedAt || regNow),
            registeredAt: regNow,
            lastHeartbeatAt: regNow,
            heartbeatOffline: false,
            offlineAt: 0
          };
          try {
            ws.serializeAttachment(info);
          } catch {
            info.capabilities = {};
            try {
              ws.serializeAttachment(info);
            } catch {
            }
          }
          if (!this._canAdmitOnline(newDeviceId, info.userId, deviceId)) {
            this._sendError(ws, ERR.RATE_LIMITED);
            ws.close(1008);
            return;
          }
          this.devices.set(newDeviceId, {
            ws,
            info
          });
          this.nextOnlineHeartbeatCheckAt = Math.min(
            this.nextOnlineHeartbeatCheckAt, regNow + this.heartbeatTimeoutMs
          );
          this.ctx.waitUntil(this._syncHeartbeatAlarm(regNow));
          if (authUser?.id) {
            this._indexUserOnlineDevice(authUser.id, newDeviceId);
            this._upsertSeenUserDevice(authUser.id, {
              deviceId: newDeviceId,
              rawDeviceName: info.deviceName,
              osVersion: info.osVersion,
              lastIp: info.observedIp,
              rawIp: info.observedIp,
              hasPowerUpdate: info.hasPowerProfile,
              allowRemotePower: info.allowRemotePower,
              hasQuickLaunchUpdate: !isMobileDev && typeof msg.allowQuickLaunch === "boolean",
              allowQuickLaunch: info.allowQuickLaunch,
              wolMacs: info.wolMacs,
              wolBroadcasts: info.wolBroadcasts,
              wolReady: info.wolReady,
              lastActiveAt: info.registeredAt
            });
          }
          const cooldownRemainingMs = this._getControllerCooldownRemainingMs(newDeviceId);
          sendJson(ws, {
            type: "registered",
            sessionEndAck: true,
            guestControllerEnabled: this.policy.guestControllers && this.policy.direct,
            encryptionRequired: Boolean(this.env.COMMUNITY_RELAY),
            deviceId: newDeviceId,
            deviceIdReassigned,
            ...deviceIdReassigned ? {
              previousDeviceId,
              useFallbackSecret: false
            } : {},
            stunHost: this.stunHost,
            stunPort: this.stunPort,
            stunServers: this.stunServers,
            observedIp: maskIpForDisplay(info.observedIp),
            serverTime: Date.now(),
            cooldownRemainingMs,
            accountAuthenticated: Boolean(authUser),
            userId: authUser?.id || null,
            userName: authUser?.username || null
          });
          const activeAnnouncements = this.getActiveAnnouncements();
          if (activeAnnouncements.length > 0) {
            sendJson(ws, {
              type: "announcement_push",
              announcements: activeAnnouncements
            });
          }
          if (cooldownRemainingMs > 0) {
            sendJson(ws, {
              type: "connect_cooldown",
              remainingMs: cooldownRemainingMs,
              cooldownMs: this.cooldownDurationMs,
              code: ERR.CONNECT_COOLDOWN
            });
          }
          if (authUser?.id) await this._broadcastAccountDevicesSync(authUser.id);
          break;
        }
        case "auth_update":
          return await this._refreshSignalingAuth(ws, msg, deviceId, meta, tracker, now);
        case "update_status": {
          if (!deviceId) return;
          const rl = this._limitSignaling("ws_status", deviceId, now);
          if (!rl.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const entry = this.devices.get(deviceId);
          if (!entry) return;
          if (typeof msg.allowRemote === "boolean") entry.info.allowRemote = msg.allowRemote;
          if (typeof msg.deviceName === "string") entry.info.deviceName = sanitizeDeviceText(msg.deviceName, entry.info.deviceName || "Osmium PC", 64);
          if (msg.capabilities !== void 0) entry.info.capabilities = sanitizeCapabilities(msg.capabilities);
          let quickLaunchUpdated = false;
          if (typeof msg.allowQuickLaunch === "boolean" && !isMobileOsVersion(entry.info.osVersion)) {
            entry.info.allowQuickLaunch = msg.allowQuickLaunch;
            quickLaunchUpdated = true;
          }
          const parsedPower = parsePowerProfileFromMessage(msg);
          let powerUpdated = false;
          if (parsedPower && !isMobileOsVersion(entry.info.osVersion)) {
            entry.info.hasPowerProfile = true;
            if (parsedPower.hasAllow) entry.info.allowRemotePower = parsedPower.allowRemotePower;
            if (parsedPower.hasMacs) entry.info.wolMacs = parsedPower.wolMacs;
            if (parsedPower.hasBcasts) entry.info.wolBroadcasts = parsedPower.wolBroadcasts;
            if (parsedPower.hasReady) entry.info.wolReady = parsedPower.wolReady;
            powerUpdated = true;
          }
          try {
            ws.serializeAttachment(entry.info);
          } catch {
          }
          if (entry.info.userId) {
            this._upsertSeenUserDevice(entry.info.userId, {
              deviceId,
              rawDeviceName: entry.info.deviceName,
              osVersion: entry.info.osVersion,
              lastIp: entry.info.observedIp,
              rawIp: entry.info.observedIp,
              hasPowerUpdate: powerUpdated,
              allowRemotePower: Boolean(entry.info.allowRemotePower),
              hasQuickLaunchUpdate: quickLaunchUpdated,
              allowQuickLaunch: Boolean(entry.info.allowQuickLaunch),
              wolMacs: Array.isArray(entry.info.wolMacs) ? entry.info.wolMacs : [],
              wolBroadcasts: Array.isArray(entry.info.wolBroadcasts) ? entry.info.wolBroadcasts : [],
              wolReady: Boolean(entry.info.wolReady),
              lastActiveAt: Date.now()
            });
            await this._broadcastAccountDevicesSync(entry.info.userId);
          }
          break;
        }
        case "connect_request": {
          if (!deviceId) {
            this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            return;
          }
          const rl = this._limitSignaling("ws_conn", deviceId, now);
          const rlIp = this._limitSignaling("ws_conn_ip", meta.observedIp, now);
          if (!rl.ok || !rlIp.ok) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          if (typeof msg.sessionId !== "string" || !/^[0-9a-fA-F]{32}$/.test(msg.sessionId)) {
            this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            return;
          }
          this._purgeExpiredCooldowns();
          this._purgeExpiredPendingSessions();
          if (this.pendingSessions.has(msg.sessionId) || this.activeSessions.has(msg.sessionId)) {
            this._sendError(ws, ERR.DUPLICATE_SESSION, msg.sessionId);
            return;
          }
          const targetId = normalizeId(msg.targetDeviceId);
          if (!/^\d{6,12}$/.test(targetId)) {
            this._sendError(ws, ERR.INVALID_DEVICE_ID, msg.sessionId);
            return;
          }
          let authUser = await this._resolveWsAuthenticatedUser(tracker, msg.ltoken, meta.userId, deviceId);
          if ((isWebClientOrigin(meta.wsClientOrigin) || meta.tokenScope === "web") && authUser && authUser.tokenScope !== "web") {
            this._sendError(ws, ERR.FORBIDDEN, msg.sessionId);
            return;
          }
          const webController = isWebWsSession || authUser?.tokenScope === "web";
          const webrtcRequested = msg.webrtc === true;
          const relayOnly = webController || !this.policy.direct || msg.relayOnly === true;
          if (relayOnly && (webrtcRequested || !this.policy.relay)) {
            sendJson(ws, { type: "connect_reject", sessionId: msg.sessionId, code: ERR.FORBIDDEN });
            return;
          }
          const forceEncryption = webController || this._requiresRelayEncryption(msg);
          if (!this._allowsRelayKey(forceEncryption, msg.clientPublicKey, msg.enableEncryption)) {
            this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            return;
          }
          if (authUser && (meta.userId !== authUser.id || meta.userName !== authUser.username || meta.accountLocked !== authUser.locked || meta.tokenScope !== authUser.tokenScope)) {
            if (!this._canAdmitOnline(deviceId, authUser.id)) {
              this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
              return;
            }
            if (meta.userId && meta.userId !== authUser.id) {
              this._unindexUserOnlineDevice(meta.userId, deviceId);
            }
            meta.userId = authUser.id;
            meta.userName = authUser.username;
            meta.accountLocked = authUser.locked;
            meta.tokenScope = authUser.tokenScope;
            if (authUser.tokenScope === "web") {
              meta.osVersion = "Web";
              meta.allowRemote = false;
              meta.hasPowerProfile = false;
              meta.allowRemotePower = false;
              meta.allowQuickLaunch = false;
              meta.wolMacs = [];
              meta.wolBroadcasts = [];
              meta.wolReady = false;
            }
            ws.serializeAttachment(meta);
            const devEntry = this.devices.get(deviceId);
            if (devEntry) devEntry.info = meta;
            this._indexUserOnlineDevice(authUser.id, deviceId);
            this._upsertSeenUserDevice(authUser.id, {
              deviceId,
              rawDeviceName: meta.deviceName,
              osVersion: meta.osVersion,
              lastIp: meta.observedIp,
              lastActiveAt: Date.now()
            });
          }
          if (authUser ? !this.policy.controllers : !this.policy.guestControllers) {
            sendJson(ws, {
              type: "connect_reject",
              sessionId: msg.sessionId,
              hostDeviceId: targetId,
              code: ERR.ACCOUNT_AUTH_REQUIRED
            });
            return;
          }
          authUser ??= { id: null, username: "", locked: false };
          if (authUser.locked) {
            sendJson(ws, {
              type: "connect_reject",
              sessionId: msg.sessionId,
              hostDeviceId: targetId,
              code: ERR.ACCOUNT_LOCKED
            });
            return;
          }
          const rlUser = this._limitSignaling("ws_conn_user", authUser.id || deviceId, now);
          if (!rlUser.ok) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          let clientPendingCount = 0;
          let hostPendingCount = 0;
          for (const ps of this.pendingSessions.values()) {
            if (ps.clientId === deviceId || authUser.id && ps.clientUserId === authUser.id) clientPendingCount++;
            if (ps.hostId === targetId) hostPendingCount++;
          }
          if (clientPendingCount >= 5 || hostPendingCount >= 10) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          const extendedDisplayRequested = msg.extendedDisplay === true;
          const cooldownRemainingMs = extendedDisplayRequested ? 0 : this._getControllerCooldownRemainingMs(deviceId);
          if (cooldownRemainingMs > 0) {
            sendJson(ws, {
              type: "connect_cooldown",
              remainingMs: cooldownRemainingMs,
              cooldownMs: this.cooldownDurationMs,
              code: ERR.CONNECT_COOLDOWN
            });
            sendJson(ws, {
              type: "connect_reject",
              sessionId: msg.sessionId,
              hostDeviceId: targetId,
              code: ERR.CONNECT_COOLDOWN,
              remainingMs: cooldownRemainingMs,
              cooldownMs: cooldownRemainingMs
            });
            return;
          }
          if (targetId === deviceId) {
            this._sendError(ws, ERR.SELF_CONNECT, msg.sessionId);
            return;
          }
          const target = this.devices.get(targetId);
          if (!target) {
            this._sendError(ws, ERR.DEVICE_OFFLINE, msg.sessionId);
            return;
          }
          if (!target.info.allowRemote || (target.info.userId ? !this.policy.hosts : !this.policy.guestHosts)) {
            this._sendError(ws, ERR.REMOTE_DISABLED, msg.sessionId);
            return;
          }
          const verCheck = this._peerVersionCompatibility(meta, target.info);
          if (!verCheck.compatible) {
            sendJson(ws, { type: "connect_reject", sessionId: msg.sessionId, hostDeviceId: targetId,
              code: ERR.VERSION_UNSUPPORTED, reason: VERSION_COMPATIBILITY_MESSAGE });
            return;
          }
          if (await this._isBlacklisted(tracker, target.info.userId, targetId, authUser.id, deviceId)) {
            sendJson(ws, {
              type: "connect_reject",
              sessionId: msg.sessionId,
              hostDeviceId: targetId,
              code: ERR.BLACKLISTED_BY_HOST
            });
            return;
          }
          const rejectReverseSession = () => sendJson(ws, {
            type: "connect_reject",
            sessionId: msg.sessionId,
            hostDeviceId: targetId,
            code: ERR.REVERSE_SESSION
          });
          if (this._hasReverseSession(deviceId, targetId)) {
            rejectReverseSession();
            return;
          }
          const usage = this.policy.captcha && authUser.id ? await this._getDailyUsage(tracker, authUser.id) : { remoteCount: 0, verifiedBatches: 0 };
          const requiredBatches = Math.floor(usage.remoteCount / this.dailyCaptchaStep);
          if (usage.remoteCount >= this.dailyCaptchaStep && usage.verifiedBatches < requiredBatches) {
            const cfg = getConfig(this.env);
            const keys = await getKeyRing(cfg.appSecret);
            const challenge = await this._createEncryptedChallenge(
              meta.wsOrigin || "https://osmium.fufu.skin",
              cfg,
              keys,
              "remote_connect",
              {
                userId: authUser.id,
                deviceId
              },
              meta.observedIp
            );
            sendJson(ws, {
              type: "connect_reject",
              sessionId: msg.sessionId,
              hostDeviceId: targetId,
              code: ERR.CAPTCHA_REQUIRED,
              challenge
            });
            return;
          }
          const sameOwner = Boolean(
            authUser.id && target.info.userId && authUser.id === target.info.userId
          );
          if (extendedDisplayRequested) {
            if (!sameOwner || !isMobileOsVersion(meta.osVersion) || !isWindowsOsVersion(target.info?.osVersion)) {
              sendJson(ws, {
                type: "connect_reject",
                sessionId: msg.sessionId,
                hostDeviceId: targetId,
                code: ERR.FORBIDDEN,
                reason: !sameOwner ? "EXTENDED_DISPLAY_SAME_ACCOUNT_REQUIRED" : "EXTENDED_DISPLAY_UNSUPPORTED_PLATFORM"
              });
              return;
            }
          }
          const isSameAccount = Boolean((msg.sameAccountConnect || extendedDisplayRequested) && sameOwner);
          const sameAccountAuthSecret = isSameAccount ? generateRandomToken(24) : null;
          const viewOnlyRequested = Boolean(msg.viewOnly);
          const extendedDisplaySpec = extendedDisplayRequested
            ? (sanitizeExtendedDisplaySpec(msg.extendedDisplaySpec) || {
              width: 1920,
              height: 1080,
              refreshRate: 60,
              physicalWidthMm: 0,
              physicalHeightMm: 0
            })
            : null;
          let resolvedClientDevName = meta.deviceName || sanitizeDeviceText(msg.clientName, "Osmium Client", 64);
          let resolvedHostDevName = target.info.deviceName || "Osmium Host";
          try {
            const nameCfg = getConfig(this.env);
            const nameKeys = await getKeyRing(nameCfg.appSecret);
            if (authUser.id) resolvedClientDevName = await this._resolveEffectiveDeviceName(tracker, nameKeys, authUser.id, deviceId, resolvedClientDevName);
            if (target.info.userId) {
              resolvedHostDevName = await this._resolveEffectiveDeviceName(tracker, nameKeys, target.info.userId, targetId, resolvedHostDevName);
            }
          } catch {
          }
          const hostDisplayName = sameOwner ? resolvedHostDevName : target.info.userName ? `${target.info.userName} \xB7 ${resolvedHostDevName}` : resolvedHostDevName;
          if (this._hasReverseSession(deviceId, targetId)) {
            rejectReverseSession();
            return;
          }
          this._savePendingSession({
            sessionId: msg.sessionId,
            clientId: deviceId,
            clientUserId: authUser.id,
            clientUserName: authUser.username,
            clientDeviceName: resolvedClientDevName,
            hostId: targetId,
            hostUserId: target.info.userId || null,
            hostUserName: hostDisplayName,
            hostAccountUserName: target.info.userName || "",
            hostDeviceName: resolvedHostDevName,
            sameAccountAuthSecret,
            viewOnlyRequested,
            extendedDisplay: extendedDisplayRequested,
            extendedDisplaySpec,
            webrtcRequested,
            relayOnly,
            webController,
            forceEncryption,
            clientSupportsBoundAuth: msg.boundAuth === true,
            boundAuth: false,
            authVerified: false,
            versionEvaluated: true,
            versionVerified: true,
            clientVersion: verCheck.clientVersion,
            hostVersion: verCheck.hostVersion,
            clientCandidates: null,
            hostCandidates: null,
            clientCandidatesReported: false,
            hostCandidatesReported: false,
            clientAudioCandidates: null,
            hostAudioCandidates: null,
            clientTransportCaps: [],
            hostTransportCaps: [],
            reqSentAt: now,
            challengeAt: 0,
            createdAt: Date.now()
          });
          const safeClientPubKey = typeof msg.clientPublicKey === "string" ? msg.clientPublicKey.slice(0, 512) : msg.clientPublicKey === null || msg.clientPublicKey === void 0 ? msg.clientPublicKey : "";
          const safeInitialCandidates = !relayOnly ? mergeOptimizedBridgeCandidates(msg.candidates) : [];
          const safeRequestedProfile = sanitizeBoundedPlainObject(msg.requestedProfile, 2048, 3);
          sendJson(target.ws, {
            type: "incoming_connect",
            sessionId: msg.sessionId,
            clientDeviceId: deviceId,
            clientName: sameOwner ? resolvedClientDevName : authUser.username || resolvedClientDevName,
            controllerUserId: authUser.id,
            controllerUserName: authUser.username,
            controllerDeviceName: resolvedClientDevName,
            hostDisplayName,
            clientPublicKey: safeClientPubKey,
            enableEncryption: forceEncryption || msg.enableEncryption !== false,
            encryptionRequired: forceEncryption,
            sameAccountVerified: isSameAccount,
            ...sameAccountAuthSecret ? {
              sameAccountAuthSecret
            } : {},
            viewOnlyRequested,
            extendedDisplay: extendedDisplayRequested,
            ...extendedDisplaySpec ? { extendedDisplaySpec } : {},
            webrtcRequested,
            relayOnly,
            candidates: safeInitialCandidates,
            requestedProfile: safeRequestedProfile,
            observedClientIp: maskIpForDisplay(meta.observedIp) || "unknown",
            stunHost: this.stunHost,
            stunPort: this.stunPort,
            stunServers: this.stunServers
          });
          break;
        }
        case "connect_challenge": {
          const session = this.pendingSessions.get(msg.sessionId);
          if (!session || session.hostId !== deviceId) return;
          const client = this.devices.get(session.clientId);
          if (!client) return;
          if (!this._allowsRelayKey(session.forceEncryption, msg.hostPublicKey, msg.enableEncryption)) {
            this._sendError(client.ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            this._deletePendingSession(msg.sessionId);
            return;
          }
          if (!session.webrtcRequested && msg.relayOnly === true) {
            if (!this.policy.relay) {
              sendJson(client.ws, { type: "connect_reject", sessionId: msg.sessionId,
                hostDeviceId: deviceId, code: ERR.FORBIDDEN });
              this._deletePendingSession(msg.sessionId);
              return;
            }
            session.relayOnly = true;
          }
          if (session.reqSentAt > 0 && now >= session.reqSentAt) {
            this._recordDeviceRtt(this.devices.get(deviceId), now - session.reqSentAt);
          }
          session.challengeAt = now;
          session.encryptedKeyExchange = session.forceEncryption === true;
          session.hostWebRtcSupported = msg.webrtcSupported === true;
          session.boundAuth = session.forceEncryption === true &&
            session.clientSupportsBoundAuth === true && msg.boundAuth === true;
          this._savePendingSession(session);
          sendJson(client.ws, {
            type: "connect_challenge",
            sessionId: msg.sessionId,
            hostDeviceId: deviceId,
            hostName: session.hostUserName || this.devices.get(deviceId)?.info.deviceName || "Osmium Host",
            controllerUserName: session.clientUserName,
            hostPublicKey: typeof msg.hostPublicKey === "string" ? msg.hostPublicKey.slice(0, 512) : "",
            hostChallengeNonce: typeof msg.hostChallengeNonce === "string" ? msg.hostChallengeNonce.slice(0, 256) : "",
            enableEncryption: session.forceEncryption || msg.enableEncryption !== false,
            encryptionRequired: session.forceEncryption === true,
            boundAuth: session.boundAuth,
            relayOnly: session.relayOnly === true,
            webrtcSupported: msg.webrtcSupported === true,
            ...session.sameAccountAuthSecret ? {
              sameAccountAuthSecret: session.sameAccountAuthSecret
            } : {},
            stunHost: this.stunHost,
            stunPort: this.stunPort,
            stunServers: this.stunServers
          });
          break;
        }
        case "connect_auth": {
          const session = this.pendingSessions.get(msg.sessionId);
          if (!session || session.clientId !== deviceId) return;
          const hostEntry = this.devices.get(session.hostId);
          if (!hostEntry) return;
          const clientEntry = this.devices.get(deviceId);
          if (session.challengeAt > 0 && now >= session.challengeAt) {
            this._recordDeviceRtt(clientEntry, now - session.challengeAt);
          }
          const mergeCandidates = this.policy.direct && !session.relayOnly ? mergeOptimizedBridgeCandidates : () => [];
          if (Array.isArray(msg.candidates)) {
            session.clientCandidatesReported = true;
            session.clientCandidates = mergeCandidates(session.clientCandidates, msg.candidates);
          }
          if (Array.isArray(msg.audioCandidates)) {
            session.clientAudioCandidates = mergeCandidates(session.clientAudioCandidates, msg.audioCandidates);
          }
          const authCaps = normalizeTransportCaps(msg.transportCaps);
          if (authCaps.length > 0) {
            session.clientTransportCaps = normalizeTransportCaps([...session.clientTransportCaps || [], ...authCaps]);
          }
          if (session.clientCandidatesReported || authCaps.length > 0) {
            this._savePendingSession(session);
          }
          sendJson(hostEntry.ws, {
            type: "connect_auth",
            sessionId: msg.sessionId,
            clientDeviceId: deviceId,
            boundAuth: session.boundAuth === true,
            authTag: typeof msg.authTag === "string" ? msg.authTag.slice(0, 512) : ""
          });
          break;
        }
        case "connect_auth_verified": {
          const session = this.pendingSessions.get(msg.sessionId);
          if (!session || session.hostId !== deviceId) return;
          const client = this.devices.get(session.clientId);
          if (!client || !this._peerVersionCompatibility(client.info, meta).compatible) {
            this._deletePendingSession(msg.sessionId);
            this._sendError(ws, ERR.VERSION_UNSUPPORTED, msg.sessionId);
            if (client) sendJson(client.ws, { type: "connect_reject", sessionId: msg.sessionId,
              hostDeviceId: deviceId, code: ERR.VERSION_UNSUPPORTED });
            return;
          }
          session.authVerified = true;
          const mergeCandidates = this.policy.direct && !session.relayOnly ? mergeOptimizedBridgeCandidates : () => [];
          if (Array.isArray(msg.candidates)) {
            session.hostCandidatesReported = true;
            session.hostCandidates = mergeCandidates(session.hostCandidates, msg.candidates);
          }
          if (Array.isArray(msg.audioCandidates)) {
            session.hostAudioCandidates = mergeCandidates(session.hostAudioCandidates, msg.audioCandidates);
          }
          const hostAuthCaps = normalizeTransportCaps(msg.transportCaps);
          if (hostAuthCaps.length > 0) {
            session.hostTransportCaps = normalizeTransportCaps([...session.hostTransportCaps || [], ...hostAuthCaps]);
          }
          const isWebRtc = Boolean(session.webrtcRequested && session.hostWebRtcSupported);
          if (client) {
            sendJson(client.ws, {
              type: "connect_auth_verified",
              sessionId: msg.sessionId,
              hostDeviceId: deviceId,
              clientVersion: session.clientVersion,
              hostVersion: session.hostVersion,
              ...isWebRtc ? {
                webrtc: true,
                stunHost: this.stunHost,
                stunPort: this.stunPort,
                stunServers: this.stunServers
              } : {}
            });
          }
          if (isWebRtc) {
            this._saveActiveSession({
              sessionId: session.sessionId,
              clientId: session.clientId,
              clientInstanceId: client?.info.instanceId,
              clientUserId: session.clientUserId,
              clientUserName: session.clientUserName,
              clientDeviceName: session.clientDeviceName,
              hostId: session.hostId,
              hostInstanceId: meta.instanceId,
              hostUserId: session.hostUserId,
              hostUserName: session.hostUserName,
              hostAccountUserName: session.hostAccountUserName || "",
              hostDeviceName: session.hostDeviceName,
              viewOnly: Boolean(session.viewOnlyRequested),
              webrtc: true,
              clientConfirmed: false,
              hostConfirmed: false,
              established: false,
              bridgedAt: Date.now(),
              startedAt: 0
            });
            this._deletePendingSession(session.sessionId);
          } else if (session.clientCandidatesReported && session.hostCandidatesReported) {
            this._finalizeAndDispatchBridgeReady(session);
          } else {
            this._savePendingSession(session);
          }
          break;
        }
        case "bridge_candidates": {
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const session = sid ? this.pendingSessions.get(sid) : null;
          const active = !session && sid ? this.activeSessions.get(sid) : null;
          const mergeCandidates = this.policy.direct && !(session ?? active)?.relayOnly ? mergeOptimizedBridgeCandidates : () => [];
          if (!session) {
            if (active && (deviceId === active.clientId || deviceId === active.hostId) && Date.now() - Number(active.bridgedAt || active.startedAt || 0) <= BRIDGE_READY_REPLAY_WINDOW_MS) {
              const isClientSender = deviceId === active.clientId;
              const prevSide = isClientSender ? active.clientCandidates : active.hostCandidates;
              const mergedSide = mergeCandidates(prevSide, msg.candidates);
              const prevKeys = new Set((Array.isArray(prevSide) ? prevSide : []).map((c) => `${String(c.ip).toLowerCase()}:${c.port}`));
              const added = mergedSide.filter((c) => !prevKeys.has(`${String(c.ip).toLowerCase()}:${c.port}`));
              if (isClientSender) active.clientCandidates = mergedSide;
              else active.hostCandidates = mergedSide;
              const prevAudioSide = isClientSender ? active.clientAudioCandidates : active.hostAudioCandidates;
              const mergedAudioSide = mergeCandidates(prevAudioSide, msg.audioCandidates);
              const prevAudioKeys = new Set((Array.isArray(prevAudioSide) ? prevAudioSide : []).map((c) => `${String(c.ip).toLowerCase()}:${c.port}`));
              const addedAudio = mergedAudioSide.filter((c) => !prevAudioKeys.has(`${String(c.ip).toLowerCase()}:${c.port}`));
              if (isClientSender) active.clientAudioCandidates = mergedAudioSide;
              else active.hostAudioCandidates = mergedAudioSide;
              const incomingCaps2 = normalizeTransportCaps(msg.transportCaps);
              let capsChanged = false;
              if (incomingCaps2.length > 0) {
                const prevCaps = normalizeTransportCaps(isClientSender ? active.clientTransportCaps : active.hostTransportCaps);
                const mergedCaps = normalizeTransportCaps([...prevCaps, ...incomingCaps2]);
                if (mergedCaps.length !== prevCaps.length) {
                  if (isClientSender) active.clientTransportCaps = mergedCaps;
                  else active.hostTransportCaps = mergedCaps;
                  capsChanged = true;
                }
              }
              if (added.length > 0 || addedAudio.length > 0 || capsChanged) {
                this._saveActiveSession(active);
              }
              if (added.length > 0 || addedAudio.length > 0) {
                const otherPeerId = isClientSender ? active.hostId : active.clientId;
                const otherPeer = this.devices.get(otherPeerId);
                if (otherPeer) {
                  for (const cand of added) {
                    sendJson(otherPeer.ws, {
                      type: "candidate_trickle",
                      sessionId: active.sessionId,
                      fromDeviceId: deviceId,
                      channel: "video",
                      candidate: cand
                    });
                  }
                  for (const cand of addedAudio) {
                    sendJson(otherPeer.ws, {
                      type: "candidate_trickle",
                      sessionId: active.sessionId,
                      fromDeviceId: deviceId,
                      channel: "audio",
                      candidate: cand
                    });
                  }
                }
              }
              const peerId = isClientSender ? active.hostId : active.clientId;
              const peerCands = mergeCandidates(isClientSender ? active.hostCandidates : active.clientCandidates);
              const peerAudioCands = mergeCandidates(isClientSender ? active.hostAudioCandidates : active.clientAudioCandidates);
              const negotiatedCaps = negotiateTransportCaps(active.clientTransportCaps, active.hostTransportCaps);
              sendJson(ws, {
                type: "bridge_ready",
                sessionId: active.sessionId,
                peerDeviceId: peerId,
                candidates: peerCands,
                audioCandidates: peerAudioCands,
                stunHost: this.stunHost,
                stunPort: this.stunPort,
                stunServers: this.stunServers,
                transportCaps: negotiatedCaps,
                kcpEnabled: negotiatedCaps.includes("kcp-v1"),
                samePublicNetwork: this._computeSamePublicNetwork(
                  [...mergedSide, ...mergedAudioSide], [...peerCands, ...peerAudioCands]
                ),
                chatSupported: this.policy.direct && active.chatSupported === true,
                punchDelayMs: 0
              });
            }
            return;
          }
          if (!session.authVerified) {
            this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR, msg.sessionId);
            return;
          }
          const incomingCaps = normalizeTransportCaps(msg.transportCaps);
          if (deviceId === session.clientId) {
            session.clientCandidatesReported = true;
            session.clientCandidates = mergeCandidates(
              session.clientCandidates,
              msg.candidates
            );
            if (Array.isArray(msg.audioCandidates)) {
              session.clientAudioCandidates = mergeCandidates(
                session.clientAudioCandidates,
                msg.audioCandidates
              );
            }
            if (incomingCaps.length > 0) {
              session.clientTransportCaps = normalizeTransportCaps([...session.clientTransportCaps || [], ...incomingCaps]);
            }
          } else if (deviceId === session.hostId) {
            session.hostCandidatesReported = true;
            session.hostCandidates = mergeCandidates(
              session.hostCandidates,
              msg.candidates
            );
            if (Array.isArray(msg.audioCandidates)) {
              session.hostAudioCandidates = mergeCandidates(
                session.hostAudioCandidates,
                msg.audioCandidates
              );
            }
            if (incomingCaps.length > 0) {
              session.hostTransportCaps = normalizeTransportCaps([...session.hostTransportCaps || [], ...incomingCaps]);
            }
          } else {
            return;
          }
          if (session.clientCandidatesReported && session.hostCandidatesReported) {
            this._finalizeAndDispatchBridgeReady(session);
          } else {
            this._savePendingSession(session);
          }
          break;
        }
        case "p2p_upgrade_signal": {
          const sid = typeof msg.sessionId === "string" ? msg.sessionId.trim() : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || active.relayOnly === true || !this.policy.direct) return;
          const isClientSender = deviceId === active.clientId;
          const isHostSender = deviceId === active.hostId;
          if (!isClientSender && !isHostSender) return;
          const rl = this._limitSignaling("ws_rtc_candidates", deviceId, now);
          if (!rl.ok) return;
          const peerId = isClientSender ? active.hostId : active.clientId;
          const peerEntry = this.devices.get(peerId);
          if (!peerEntry) return;
          const senderEntry = this.devices.get(deviceId);
          const op = typeof msg.op === "string" ? msg.op.trim().toLowerCase() : "";
          if (!["offer", "answer", "decline"].includes(op)) return;
          const roundId = Number.isInteger(msg.roundId) && msg.roundId >= 1 && msg.roundId <= 64 ? msg.roundId : 1;
          const probeToken = typeof msg.probeToken === "string" && /^[0-9a-fA-F]{32}$/.test(msg.probeToken)
            ? msg.probeToken
            : "";
          const cands = mergeOptimizedBridgeCandidates(msg.candidates);
          const peerCandidates = isClientSender ? active.hostCandidates : active.clientCandidates;
          const { clientDelayMs, hostDelayMs } = this._computePunchDelays(
            isClientSender ? senderEntry : peerEntry,
            isClientSender ? peerEntry : senderEntry
          );
          sendJson(peerEntry.ws, {
            type: "p2p_upgrade_signal",
            sessionId: sid,
            fromDeviceId: deviceId,
            op,
            roundId,
            probeToken,
            candidates: cands,
            samePublicNetwork: this._computeSamePublicNetwork(cands, peerCandidates),
            punchDelayMs: isClientSender ? hostDelayMs : clientDelayMs
          });
          break;
        }
        case "connect_reject": {
          const sid = typeof msg.sessionId === "string" ? msg.sessionId.trim() : "";
          if (!deviceId || !sid) return;
          const pending = this.pendingSessions.get(sid) || null;
          const active = this.activeSessions.get(sid) || null;
          const isPendingParticipant = Boolean(pending && (deviceId === pending.hostId || deviceId === pending.clientId));
          const isActiveParticipant = Boolean(active && (deviceId === active.hostId || deviceId === active.clientId));
          if (!isPendingParticipant && !isActiveParticipant) {
            return;
          }
          let rejectedEstablishedHostUserId = null;
          let rejectedEstablishedClientUserId = null;
          if (isPendingParticipant) {
            this._deletePendingSession(sid);
          }
          if (isActiveParticipant) {
            if (active.established === true) {
              rejectedEstablishedHostUserId = active.hostUserId;
              rejectedEstablishedClientUserId = active.clientUserId;
              this.ctx.waitUntil(this._finalizeRemoteHistory(active, Date.now()));
            }
            this._deleteActiveSession(sid);
            this._closeRelaySession(sid);
          }
          const sessionRef = isPendingParticipant ? pending : active;
          const isAuthorizedHost = deviceId === sessionRef.hostId;
          const rejectCode = typeof msg.code === "number" ? msg.code : typeof msg.code === "string" && msg.code.trim() ? msg.code.trim().slice(0, 64) : "REJECTED";
          if (isAuthorizedHost) {
            const clientId = sessionRef.clientId;
            let appliedCooldownMs = 0;
            if (rejectCode === "INVALID_ACCESS_CODE" && clientId) {
              appliedCooldownMs = this._grantControllerCooldown(clientId);
            }
            const client = clientId ? this.devices.get(clientId) : null;
            if (client) {
              sendJson(client.ws, {
                type: "connect_reject",
                sessionId: sid,
                hostDeviceId: deviceId,
                code: rejectCode,
                ...appliedCooldownMs > 0 ? {
                  cooldownMs: appliedCooldownMs,
                  remainingMs: appliedCooldownMs
                } : {}
              });
            }
          } else {
            const hostPeer = sessionRef.hostId ? this.devices.get(sessionRef.hostId) : null;
            if (hostPeer) {
              sendJson(hostPeer.ws, {
                type: "session_end",
                sessionId: sid,
                fromDeviceId: deviceId
              });
            }
          }
          if (rejectedEstablishedHostUserId) await this._broadcastAccountDevicesSync(rejectedEstablishedHostUserId);
          if (rejectedEstablishedClientUserId && rejectedEstablishedClientUserId !== rejectedEstablishedHostUserId) {
            await this._broadcastAccountDevicesSync(rejectedEstablishedClientUserId);
          }
          break;
        }
        case "candidate_trickle": {
          if (!this.policy.direct) break;
          const rlTrickle = this._limitSignaling("ws_trickle", deviceId, now);
          if (!rlTrickle.ok) return;
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const activeSess = sid ? this.activeSessions.get(sid) : null;
          const pendingSess = !activeSess && sid ? this.pendingSessions.get(sid) : null;
          const sess = activeSess || pendingSess;
          if (!sess || sess.relayOnly) return;
          const peerId = normalizeId(msg.targetDeviceId);
          const validPair = sess.clientId === deviceId && sess.hostId === peerId || sess.hostId === deviceId && sess.clientId === peerId;
          if (!validPair) return;
          const normCand = normalizeBridgeCandidate(msg.candidate);
          if (!normCand) return;
          const ch = msg.channel === "audio" ? "audio" : "video";
          if (ch === "audio") {
            if (sess.clientId === deviceId) {
              sess.clientAudioCandidates = mergeOptimizedBridgeCandidates(sess.clientAudioCandidates, [normCand]);
            } else {
              sess.hostAudioCandidates = mergeOptimizedBridgeCandidates(sess.hostAudioCandidates, [normCand]);
            }
          } else {
            if (sess.clientId === deviceId) {
              sess.clientCandidates = mergeOptimizedBridgeCandidates(sess.clientCandidates, [normCand]);
            } else {
              sess.hostCandidates = mergeOptimizedBridgeCandidates(sess.hostCandidates, [normCand]);
            }
          }
          if (activeSess) this._saveActiveSession(activeSess);
          else if (pendingSess) this._savePendingSession(pendingSess);
          const peer = this.devices.get(peerId);
          if (!peer) return;
          sendJson(peer.ws, {
            type: "candidate_trickle",
            sessionId: msg.sessionId,
            fromDeviceId: deviceId,
            channel: ch,
            candidate: normCand
          });
          break;
        }
        case "relay_fallback": {
          const rlFb = this._limitSignaling("ws_relay_fb", deviceId, now);
          if (!rlFb.ok) return;
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || deviceId !== active.clientId && deviceId !== active.hostId) {
            return;
          }
          const channel = msg.channel === "audio" ? "audio" : "video";
          const community = this.env.COMMUNITY_RELAY;
          const clientPeer = this.devices.get(active.clientId);
          const hostPeer = this.devices.get(active.hostId);
          if ((!clientPeer || !hostPeer) && this._canRecoverRelaySession(active) &&
              [active.clientId, active.hostId].some(id => this.offlineDevices.get(id)?.info.relayRecoveryUntil > now)) {
            break;
          }
          const capabilities = negotiateTransportCaps(active.clientTransportCaps, active.hostTransportCaps);
          const deliver = (route, reason) => {
            const relayNode = route ? community.clientNodeInfo(route.node) : undefined;
            for (const [role, peerId] of [["client", active.clientId], ["host", active.hostId]]) {
              const peer = this.devices.get(peerId);
              if (!peer) continue;
              sendJson(peer.ws, {
                type: "relay_fallback", sessionId: sid, fromDeviceId: deviceId, channel,
                routeId: route?.routeId ?? "", unavailable: !route,
                replacement: Boolean(route?.parent),
                browserProof: Boolean(route?.node.browserProof),
                code: reason === "account_limit" ? ERR.RATE_LIMITED : undefined,
                bitrateKbps: route ? community.videoKbps(route.grant) : undefined,
                relayNode,
                relayToken: channel === "video" ? route?.tokens[role] ?? "" : "",
                relayPath: channel === "video" ? route?.path ?? "" : "",
                audioRelayToken: channel === "audio" ? route?.tokens[role] ?? "" : "",
                audioRelayPath: channel === "audio" ? route?.path ?? "" : ""
              });
            }
          };
          if (!this.policy.relay || !active.clientUserId || !community || !active.encryptedKeyExchange || !clientPeer || !hostPeer ||
              active.clientUserId !== clientPeer.info.userId || (active.hostUserId || null) !== (hostPeer.info.userId || null) ||
              !capabilities.includes("community-relay-v2")) {
            deliver(null);
            break;
          }
          const notifyQueue = capabilities.includes("community-relay-queue") ? ({ position, total }) => {
            for (const peerId of [active.clientId, active.hostId]) {
              const peer = this.devices.get(peerId);
              if (peer) sendJson(peer.ws, { type: "relay_queue", sessionId: sid, channel, position, total });
            }
          } : undefined;
          const notifyQuota = (routeId, bitrateKbps) => {
            if (channel !== "video") return;
            for (const peerId of [active.clientId, active.hostId]) {
              const peer = this.devices.get(peerId);
              if (peer) sendJson(peer.ws, { type: "relay_quota", sessionId: sid, channel, routeId, bitrateKbps });
            }
          };
          const notifyDiagnosis = (routeId, role) => {
            const peer = this.devices.get(active[`${role}Id`]);
            if (peer && (peer.info.userId ?? null) === (active[`${role}UserId`] ?? null)) {
              sendJson(peer.ws, { type: "relay_diagnosis_request", sessionId: sid, channel, routeId });
            }
          };
          const notifyCommit = routeId => {
            for (const role of ["client", "host"]) {
              const peer = this.devices.get(active[`${role}Id`]);
              if (peer && (peer.info.userId ?? null) === (active[`${role}UserId`] ?? null)) {
                sendJson(peer.ws, { type: "relay_switch_commit", sessionId: sid, channel, routeId });
              }
            }
          };
          community.request({ sid, channel, clientIp: clientPeer.info?.observedIp, hostIp: hostPeer.info?.observedIp,
            user: active.clientUserId, hostUser: active.hostUserId, webController: active.webController === true,
            measureQuality: active.clientTransportCaps?.includes("community-relay-quality-v1"),
            canStage: capabilities.includes("community-relay-overlap-v1"),
            deliver, notifyQueue, notifyQuota, notifyDiagnosis, notifyCommit });
          break;
        }
        case "relay_route_status":
          return await this._handleRelayRouteStatus(msg, deviceId, now);
        case "relay_path_request":
        case "relay_path_result": {
          const peer = this.devices.get(deviceId);
          const community = this.env.COMMUNITY_RELAY;
          if (!peer || !community || peer.ws !== ws ||
              !this._limitSignaling("ws_relay_status", deviceId, now).ok) break;
          if (msg.type === "relay_path_request") {
            const probe = community.startPathProbe(deviceId, peer.info.observedIp, isWebWsSession);
            if (probe) sendJson(ws, probe);
          } else {
            community.reportPathProbe(deviceId, msg.probeId, msg.results, peer.info.observedIp,
              peer.info.userId || deviceId);
          }
          break;
        }
        case "relay_auth_verify":
          return await this._handleRelayAuthVerification(ws, msg, deviceId, now);
        case "webrtc_offer": {
          if (!this.policy.direct) break;
          if (!deviceId) return;
          const rl = this._limitSignaling("ws_rtc", deviceId);
          if (!rl.ok) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || !active.webrtc || deviceId !== active.clientId) return;
          const sdp = typeof msg.sdp === "string" ? msg.sdp : "";
          if (!sdp || sdp.length > 32768) {
            this._sendError(ws, ERR.INVALID_INPUT, sid);
            return;
          }
          const hostPeer = this.devices.get(active.hostId);
          if (!hostPeer) return;
          sendJson(hostPeer.ws, {
            type: "webrtc_offer",
            sessionId: sid,
            fromDeviceId: deviceId,
            sdp
          });
          break;
        }
        case "webrtc_answer": {
          if (!this.policy.direct) break;
          if (!deviceId) return;
          const rl = this._limitSignaling("ws_rtc", deviceId);
          if (!rl.ok) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || !active.webrtc || deviceId !== active.hostId) return;
          const sdp = typeof msg.sdp === "string" ? msg.sdp : "";
          if (!sdp || sdp.length > 32768) {
            this._sendError(ws, ERR.INVALID_INPUT, sid);
            return;
          }
          const clientPeer = this.devices.get(active.clientId);
          if (!clientPeer) return;
          sendJson(clientPeer.ws, {
            type: "webrtc_answer",
            sessionId: sid,
            fromDeviceId: deviceId,
            sdp
          });
          break;
        }
        case "webrtc_ice": {
          if (!this.policy.direct) break;
          if (!deviceId) return;
          const rl = this._limitSignaling("ws_rtc_candidates", deviceId);
          if (!rl.ok) return;
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || !active.webrtc || deviceId !== active.clientId && deviceId !== active.hostId) return;
          const candidate = typeof msg.candidate === "string" ? msg.candidate : "";
          if (candidate.length > 2048) return;
          const sdpMid = typeof msg.sdpMid === "string" ? msg.sdpMid.slice(0, 64) : null;
          const sdpMLineIndex = typeof msg.sdpMLineIndex === "number" && Number.isInteger(msg.sdpMLineIndex) && msg.sdpMLineIndex >= 0 && msg.sdpMLineIndex <= 64 ? msg.sdpMLineIndex : 0;
          const peerId = deviceId === active.clientId ? active.hostId : active.clientId;
          const peer = this.devices.get(peerId);
          if (!peer) return;
          sendJson(peer.ws, {
            type: "webrtc_ice",
            sessionId: sid,
            fromDeviceId: deviceId,
            candidate,
            sdpMid,
            sdpMLineIndex
          });
          break;
        }
        case "chat_signal": {
          if (!deviceId) return;
          const rlChat = this._limitSignaling("ws_chat", deviceId, now);
          if (!rlChat.ok) {
            this._sendError(ws, ERR.RATE_LIMITED, msg.sessionId);
            return;
          }
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active) return;
          const isClientSender = deviceId === active.clientId;
          const isHostSender = deviceId === active.hostId;
          if (!isClientSender && !isHostSender) return;
          const action = typeof msg.action === "string" ? msg.action.trim().toLowerCase() : "";
          if (action !== "open" && action !== "accept" && action !== "reject" && action !== "close") return;
          const senderEntry = this.devices.get(deviceId);
          const peerId = isClientSender ? active.hostId : active.clientId;
          const peerEntry = this.devices.get(peerId);
          if (!senderEntry || !peerEntry) {
            if (action === "open" || action === "accept") {
              sendJson(ws, {
                type: "chat_signal",
                sessionId: sid,
                action: "reject",
                reason: "PEER_OFFLINE"
              });
            }
            return;
          }
          if (!this.policy.direct || active.chatSupported !== true) {
            sendJson(ws, {
              type: "chat_signal",
              sessionId: sid,
              action: "reject",
              reason: "UNSUPPORTED_PLATFORM"
            });
            return;
          }
          const forwardPayload = {
            type: "chat_signal",
            sessionId: sid,
            fromDeviceId: deviceId,
            fromRole: isClientSender ? "client" : "host",
            action
          };
          if (action === "open" || action === "accept") {
            const safeCandidates = mergeOptimizedBridgeCandidates(msg.candidates);
            const peerCandidates = isClientSender ? active.hostCandidates : active.clientCandidates;
            const samePublicNetwork = this._computeSamePublicNetwork(safeCandidates, peerCandidates);
            const clientEntry = isClientSender ? senderEntry : peerEntry;
            const hostEntry = isHostSender ? senderEntry : peerEntry;
            const { clientDelayMs, hostDelayMs } = this._computePunchDelays(clientEntry, hostEntry);
            forwardPayload.candidates = safeCandidates;
            forwardPayload.stunHost = this.stunHost;
            forwardPayload.stunPort = this.stunPort;
            forwardPayload.stunServers = this.stunServers;
            forwardPayload.samePublicNetwork = samePublicNetwork;
            forwardPayload.punchDelayMs = isClientSender ? hostDelayMs : clientDelayMs;
          } else if (action === "reject") {
            forwardPayload.reason = typeof msg.reason === "string" && msg.reason.trim()
              ? msg.reason.trim().slice(0, 64)
              : "REJECTED";
          }
          sendJson(peerEntry.ws, forwardPayload);
          break;
        }
        case "extended_display_invite": {
          if (!deviceId) return;
          const rlExt = this._limitSignaling("ws_ext_disp", deviceId, now);
          const inviteId = typeof msg.inviteId === "string" ? msg.inviteId.trim().slice(0, 64) : "";
          const targetId = normalizeId(msg.targetDeviceId);
          if (!rlExt.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const sendInviteReject = (code, reason) => {
            sendJson(ws, {
              type: "extended_display_invite_reply",
              inviteId,
              targetDeviceId: targetId,
              accepted: false,
              code,
              reason
            });
          };
          if (!inviteId || !/^\d{6,12}$/.test(targetId) || targetId === deviceId) {
            sendInviteReject(ERR.INVALID_INPUT, "INVALID_TARGET");
            return;
          }
          if (!meta.userId || meta.accountLocked) {
            sendInviteReject(ERR.ACCOUNT_AUTH_REQUIRED, "ACCOUNT_AUTH_REQUIRED");
            return;
          }
          if (!isWindowsOsVersion(meta.osVersion)) {
            sendInviteReject(ERR.FORBIDDEN, "UNSUPPORTED_HOST_PLATFORM");
            return;
          }
          const target = this.devices.get(targetId);
          if (!target) {
            sendInviteReject(ERR.DEVICE_OFFLINE, "DEVICE_OFFLINE");
            return;
          }
          if (!target.info?.userId || target.info.userId !== meta.userId) {
            sendInviteReject(ERR.FORBIDDEN, "SAME_ACCOUNT_REQUIRED");
            return;
          }
          if (!isMobileOsVersion(target.info?.osVersion)) {
            sendInviteReject(ERR.FORBIDDEN, "UNSUPPORTED_TARGET_PLATFORM");
            return;
          }
          if (!this._peerVersionCompatibility(target.info, meta).compatible) {
            sendInviteReject(ERR.VERSION_UNSUPPORTED, VERSION_COMPATIBILITY_MESSAGE);
            return;
          }
          let hostDeviceName = meta.deviceName || sanitizeDeviceText(msg.hostDeviceName, "Osmium PC", 64);
          try {
            const nameCfg = getConfig(this.env);
            const nameKeys = await getKeyRing(nameCfg.appSecret);
            hostDeviceName = await this._resolveEffectiveDeviceName(tracker, nameKeys, meta.userId, deviceId, hostDeviceName);
          } catch {
          }
          sendJson(target.ws, {
            type: "extended_display_invite",
            inviteId,
            hostDeviceId: deviceId,
            hostDeviceName,
            hostUserName: meta.userName || ""
          });
          break;
        }
        case "extended_display_invite_reply": {
          if (!deviceId) return;
          const rlExt = this._limitSignaling("ws_ext_disp", deviceId, now);
          if (!rlExt.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const inviteId = typeof msg.inviteId === "string" ? msg.inviteId.trim().slice(0, 64) : "";
          const hostId = normalizeId(msg.hostDeviceId);
          if (!inviteId || !/^\d{6,12}$/.test(hostId) || !meta.userId) return;
          const host = this.devices.get(hostId);
          if (!host || !host.info?.userId || host.info.userId !== meta.userId) return;
          if (!this._peerVersionCompatibility(meta, host.info).compatible) return;
          const safeSpec = sanitizeExtendedDisplaySpec(msg.displaySpec);
          sendJson(host.ws, {
            type: "extended_display_invite_reply",
            inviteId,
            targetDeviceId: deviceId,
            targetDeviceName: meta.deviceName || "",
            accepted: msg.accepted === true,
            reason: typeof msg.reason === "string" ? msg.reason.trim().slice(0, 64) : "",
            ...safeSpec ? { displaySpec: safeSpec } : {}
          });
          break;
        }
        case "session_confirm": {
          const sid = typeof msg.sessionId === "string" ? msg.sessionId : "";
          const active = sid ? this.activeSessions.get(sid) : null;
          if (!active || deviceId !== active.clientId && deviceId !== active.hostId) {
            return;
          }
          if (deviceId === active.clientId) {
            active.clientConfirmed = true;
          } else if (deviceId === active.hostId) {
            active.hostConfirmed = true;
          }
          if (active.clientConfirmed === true && active.hostConfirmed === true && active.established !== true) {
            active.established = true;
            active.startedAt = Date.now();
            this._saveActiveSession(active);
            const historyStart = this._recordRemoteHistoryStart(active).catch(() => {});
            this.sessionHistoryStarts.set(active, historyStart);
            const estPayload = {
              type: "session_established",
              sessionId: active.sessionId,
              startedAt: active.startedAt,
              clientDeviceId: active.clientId,
              hostDeviceId: active.hostId
            };
            const clientPeer = this.devices.get(active.clientId);
            const hostPeer = this.devices.get(active.hostId);
            if (clientPeer) sendJson(clientPeer.ws, estPayload);
            if (hostPeer) sendJson(hostPeer.ws, estPayload);
            if (active.clientUserId) {
              try {
                await this._incrementDailyRemoteCount(tracker, active.clientUserId);
              } catch {
              }
            }
            await historyStart;
            if (active.hostUserId) await this._broadcastAccountDevicesSync(active.hostUserId);
            if (active.clientUserId && active.clientUserId !== active.hostUserId) {
              await this._broadcastAccountDevicesSync(active.clientUserId);
            }
          } else if (active.established === true) {
            sendJson(ws, {
              type: "session_established",
              sessionId: active.sessionId,
              startedAt: active.startedAt,
              clientDeviceId: active.clientId,
              hostDeviceId: active.hostId
            });
          } else {
            this._saveActiveSession(active);
          }
          break;
        }
        case "session_end": {
          const sid = typeof msg.sessionId === "string" ? msg.sessionId.trim() : "";
          if (!deviceId || !/^[0-9a-fA-F]{32}$/.test(sid)) return;
          const isFailedAttempt = msg.failed === true;
          const active = this.activeSessions.get(sid) || null;
          const pending = this.pendingSessions.get(sid) || null;
          const isActiveParticipant = Boolean(active && (deviceId === active.clientId || deviceId === active.hostId));
          const isPendingParticipant = Boolean(pending && (deviceId === pending.clientId || deviceId === pending.hostId));
          if (!isActiveParticipant && !isPendingParticipant) {
            if (msg.ack === true) sendJson(ws, { type: "session_end_ack", sessionId: sid });
            return;
          }
          let controllerId = null;
          let hostUserId = null;
          let clientUserId = null;
          if (isActiveParticipant) {
            const wasEstablished = active.established === true;
            this._deleteActiveSession(sid);
            this._closeRelaySession(sid);
            if (wasEstablished) {
              controllerId = active.clientId;
              hostUserId = active.hostUserId;
              clientUserId = active.clientUserId;
              this.ctx.waitUntil(this._finalizeRemoteHistory(active, Date.now()));
            }
          }
          if (isPendingParticipant) {
            this._deletePendingSession(sid);
            if (!isActiveParticipant) this._closeRelaySession(sid);
          }
          let appliedCooldownMs = 0;
          if (controllerId && !isFailedAttempt && active?.extendedDisplay !== true) {
            appliedCooldownMs = this._grantControllerCooldown(controllerId);
          }
          const sessionRef = isActiveParticipant ? active : pending;
          const peerId = deviceId === sessionRef.clientId ? sessionRef.hostId : sessionRef.clientId;
          const peer = peerId ? this.devices.get(peerId) : null;
          if (peer) {
            sendJson(peer.ws, {
              type: "session_end",
              sessionId: sid,
              fromDeviceId: deviceId,
              ...appliedCooldownMs > 0 && peerId === controllerId ? {
                cooldownMs: appliedCooldownMs,
                remainingMs: appliedCooldownMs
              } : {}
            });
          }
          if (msg.ack === true) sendJson(ws, { type: "session_end_ack", sessionId: sid });
          if (hostUserId) await this._broadcastAccountDevicesSync(hostUserId);
          if (clientUserId && clientUserId !== hostUserId) await this._broadcastAccountDevicesSync(clientUserId);
          break;
        }
        case "account_force_disconnect": {
          const rlOp = this._limitSignaling("ws_acct_op", deviceId, now);
          if (!rlOp.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const targetHostDeviceId = normalizeId(msg.targetHostDeviceId || deviceId);
          const active = this._findActiveHostSession(targetHostDeviceId);
          if (!active) return;
          const isSelfHost = deviceId === targetHostDeviceId;
          const isCrossDeviceOwner = !isSelfHost && Boolean(
            meta.userId && active.hostUserId && meta.userId === active.hostUserId && this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")
          );
          if (!isSelfHost && !isCrossDeviceOwner) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          await this._forceDisconnectHostSession(targetHostDeviceId);
          break;
        }
        case "account_blacklist_user": {
          const rlOp = this._limitSignaling("ws_acct_op", deviceId, now);
          if (!rlOp.ok) {
            this._sendError(ws, ERR.RATE_LIMITED);
            return;
          }
          const targetHostDeviceId = normalizeId(msg.targetHostDeviceId || deviceId);
          const active = this._findActiveHostSession(targetHostDeviceId);
          if (!active) return;
          const isSelfHost = deviceId === targetHostDeviceId;
          const isCrossDeviceOwner = !isSelfHost && Boolean(
            meta.userId && active.hostUserId && meta.userId === active.hostUserId && this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")
          );
          if (!isSelfHost && !isCrossDeviceOwner) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          const ownerUserId = active.hostUserId || meta.userId;
          if (ownerUserId && this._getUserLockState(ownerUserId).locked) {
            this._sendError(ws, ERR.ACCOUNT_LOCKED);
            return;
          }
          if (ownerUserId && active.clientUserId && ownerUserId === active.clientUserId) {
            this._sendError(ws, ERR.FORBIDDEN);
            return;
          }
          let devSet = this.deviceBlacklist.get(targetHostDeviceId);
          if (!devSet) {
            devSet =   new Set();
            this.deviceBlacklist.set(targetHostDeviceId, devSet);
          }
          if (active.clientUserId) {
            devSet.add(`u:${active.clientUserId}`);
            this.ctx.storage.sql.exec(
              "INSERT OR IGNORE INTO device_blacklist (host_device_id, target_key) VALUES (?, ?)",
              targetHostDeviceId,
              `u:${active.clientUserId}`
            );
          }
          if (active.clientId) {
            devSet.add(`d:${active.clientId}`);
            this.ctx.storage.sql.exec(
              "INSERT OR IGNORE INTO device_blacklist (host_device_id, target_key) VALUES (?, ?)",
              targetHostDeviceId,
              `d:${active.clientId}`
            );
          }
          if (ownerUserId && active.clientUserId) {
            try {
              const cfg = getConfig(this.env);
              const keys = await getKeyRing(cfg.appSecret);
              const nameEnc = await encryptField(keys.dataAesKey, active.clientUserName || "Osmium User", ownerUserId);
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    `INSERT INTO user_blacklist (user_id, blocked_user_id, blocked_username_enc, created_at)
                                         VALUES (?, ?, ?, ?)
                                         ON CONFLICT(user_id, blocked_user_id) DO UPDATE SET
                                           blocked_username_enc = excluded.blocked_username_enc,
                                           created_at = excluded.created_at`
                  ).bind(ownerUserId, active.clientUserId, nameEnc, Date.now()).run()
                )
              );
            } catch {
            }
          }
          await this._forceDisconnectHostSession(targetHostDeviceId);
          break;
        }
        case "remote_update_res": {
          const pending = this.pendingRemoteUpdates.get(deviceId);
          if (!pending || pending.socket !== ws || pending.requestId !== msg.requestId ||
              pending.expiresAt <= now || pending.userId !== meta.userId || !supportsRemoteUpdate(meta) ||
              !this._hasActiveLtokenSession(pending.userId, deviceId, now, "client") ||
              this._getUserLockState(pending.userId).locked) return;
          if (["started", "current", "busy", "unavailable", "failed"].includes(msg.status)) pending.resolve(msg.status);
          break;
        }
        case "quick_launch_browse_req":
        case "quick_launch_validate_req": {
          const isValidate = msg.type === "quick_launch_validate_req";
          const resType = isValidate ? "quick_launch_validate_res" : "quick_launch_browse_res";
          const requestId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          const sendFail = (code, reason = "") => {
            sendJson(ws, {
              type: resType,
              requestId,
              ok: false,
              code,
              reason
            });
          };
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) {
            sendFail(ERR.ACCOUNT_AUTH_REQUIRED);
            return;
          }
          if (meta.accountLocked || this._getUserLockState(meta.userId).locked) {
            sendFail(ERR.ACCOUNT_LOCKED);
            return;
          }
          const rl = this._limitSignaling("ws_ql", deviceId, now);
          if (!rl.ok) {
            sendFail(ERR.RATE_LIMITED);
            return;
          }
          const targetId = normalizeId(msg.targetDeviceId);
          if (!/^\d{6,12}$/.test(targetId)) {
            sendFail(ERR.INVALID_DEVICE_ID);
            return;
          }
          this._pruneTimedOutDevices(Date.now());
          const target = this.devices.get(targetId);
          if (!target) {
            sendFail(ERR.DEVICE_OFFLINE);
            return;
          }
          if (!target.info.userId || target.info.userId !== meta.userId) {
            sendFail(ERR.FORBIDDEN);
            return;
          }
          if (!this._peerVersionCompatibility(meta, target.info).compatible) {
            sendFail(ERR.VERSION_UNSUPPORTED);
            return;
          }
          if (isMobileOsVersion(target.info.osVersion) || isWebOsVersion(target.info.osVersion)) {
            sendFail(ERR.QUICK_LAUNCH_UNSUPPORTED);
            return;
          }
          if (!target.info.allowQuickLaunch) {
            sendFail(ERR.QUICK_LAUNCH_DISABLED);
            return;
          }
          const pathStr = typeof msg.path === "string" ? msg.path.trim().slice(0, 520) : "";
          if (/[\u0000-\u001F\u007F]/.test(pathStr) || pathStr.includes("..") || pathStr.startsWith("\\\\") || pathStr.startsWith("//")) {
            sendFail(ERR.INVALID_INPUT);
            return;
          }
          if (!requestId) {
            sendFail(ERR.INVALID_INPUT);
            return;
          }
          if (!this.pendingQuickLaunchReqs) this.pendingQuickLaunchReqs =   new Map();
          if (this.pendingQuickLaunchReqs.size > 2048) {
            for (const [k, v] of this.pendingQuickLaunchReqs) {
              if (!v || v.expiresAt <= now) this.pendingQuickLaunchReqs.delete(k);
            }
            if (this.pendingQuickLaunchReqs.size > 2048) {
              const drop = Math.max(1, Math.floor(this.pendingQuickLaunchReqs.size / 4));
              let removed = 0;
              for (const k of this.pendingQuickLaunchReqs.keys()) {
                this.pendingQuickLaunchReqs.delete(k);
                if (++removed >= drop) break;
              }
            }
          }
          this.pendingQuickLaunchReqs.set(`${meta.userId}:${requestId}`, {
            userId: meta.userId,
            requesterDeviceId: deviceId,
            targetDeviceId: targetId,
            kind: isValidate ? "validate" : "browse",
            expiresAt: now + 6e4
          });
          const delivered = sendJson(target.ws, {
            type: msg.type,
            requestId,
            requesterDeviceId: deviceId,
            requesterUserId: meta.userId,
            path: pathStr
          });
          if (!delivered) {
            this.pendingQuickLaunchReqs?.delete(`${meta.userId}:${requestId}`);
            sendFail(ERR.DEVICE_OFFLINE);
          }
          break;
        }
        case "quick_launch_browse_res": {
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) return;
          const reqId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          if (!reqId) return;
          const requesterId = normalizeId(msg.requesterDeviceId);
          const pendingKey = `${meta.userId}:${reqId}`;
          const pendingReq = this.pendingQuickLaunchReqs?.get(pendingKey) || null;
          if (!pendingReq || pendingReq.expiresAt <= now || pendingReq.targetDeviceId !== deviceId || pendingReq.requesterDeviceId !== requesterId || pendingReq.kind !== "browse") {
            return;
          }
          this.pendingQuickLaunchReqs.delete(pendingKey);
          const requester = this.devices.get(requesterId);
          if (!requester || requester.info.userId !== meta.userId) return;
          const sanitizeList = (arr, limit) => {
            if (!Array.isArray(arr)) return [];
            const out = [];
            for (const item of arr.slice(0, limit)) {
              if (typeof item === "string") {
                out.push(item.replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 520));
              } else if (isPlainObject(item)) {
                out.push(sanitizeBoundedPlainObject(item, 1024, 2));
              }
            }
            return out;
          };
          sendJson(requester.ws, {
            type: "quick_launch_browse_res",
            requestId: reqId,
            hostDeviceId: deviceId,
            ok: Boolean(msg.ok),
            code: typeof msg.code === "number" ? msg.code : msg.ok ? ERR.OK : ERR.INVALID_INPUT,
            reason: typeof msg.reason === "string" ? msg.reason.slice(0, 200) : "",
            currentPath: typeof msg.currentPath === "string" ? msg.currentPath.slice(0, 520) : "",
            parentPath: typeof msg.parentPath === "string" ? msg.parentPath.slice(0, 520) : "",
            directories: sanitizeList(msg.directories, 300),
            executables: sanitizeList(msg.executables, 200)
          });
          break;
        }
        case "quick_launch_validate_res": {
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) return;
          const reqId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          if (!reqId) return;
          const requesterId = normalizeId(msg.requesterDeviceId);
          const pendingKey = `${meta.userId}:${reqId}`;
          const pendingReq = this.pendingQuickLaunchReqs?.get(pendingKey) || null;
          if (!pendingReq || pendingReq.expiresAt <= now || pendingReq.targetDeviceId !== deviceId || pendingReq.requesterDeviceId !== requesterId || pendingReq.kind !== "validate") {
            return;
          }
          this.pendingQuickLaunchReqs.delete(pendingKey);
          const requester = this.devices.get(requesterId);
          if (!requester || requester.info.userId !== meta.userId) return;
          let safeIcon = null;
          if (typeof msg.iconData === "string" && msg.iconData.length > 0 && msg.iconData.length <= QUICK_LAUNCH_MAX_ICON_CHARS) {
            const ic = validateAndCheckAvatarDataUri(msg.iconData);
            if (ic.ok && ic.value) safeIcon = ic.value;
          }
          const safeCandidates = [];
          if (Array.isArray(msg.candidates)) {
            for (const item of msg.candidates.slice(0, 100)) {
              if (typeof item === "string") {
                safeCandidates.push(item.replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 520));
              } else if (isPlainObject(item)) {
                safeCandidates.push(sanitizeBoundedPlainObject(item, 1024, 2));
              }
            }
          }
          sendJson(requester.ws, {
            type: "quick_launch_validate_res",
            requestId: reqId,
            hostDeviceId: deviceId,
            ok: Boolean(msg.ok),
            code: typeof msg.code === "number" ? msg.code : msg.ok ? ERR.OK : ERR.INVALID_INPUT,
            reason: typeof msg.reason === "string" ? msg.reason.slice(0, 200) : "",
            needsExeSelection: Boolean(msg.needsExeSelection),
            directoryPath: typeof msg.directoryPath === "string" ? msg.directoryPath.slice(0, 520) : "",
            resolvedExePath: typeof msg.resolvedExePath === "string" ? msg.resolvedExePath.slice(0, 520) : "",
            suggestedName: typeof msg.suggestedName === "string" ? msg.suggestedName.slice(0, 80) : "",
            iconData: safeIcon,
            candidates: safeCandidates
          });
          break;
        }
        case "quick_launch_start_req": {
          const requestId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          const sendStartFail = (code, reason = "") => {
            sendJson(ws, {
              type: "quick_launch_start_res",
              requestId,
              status: "failed",
              ok: false,
              code,
              reason
            });
          };
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) {
            sendStartFail(ERR.ACCOUNT_AUTH_REQUIRED);
            return;
          }
          if (meta.accountLocked || this._getUserLockState(meta.userId).locked) {
            sendStartFail(ERR.ACCOUNT_LOCKED);
            return;
          }
          const rl = this._limitSignaling("ws_ql_start", deviceId, now);
          if (!rl.ok) {
            sendStartFail(ERR.RATE_LIMITED);
            return;
          }
          const targetId = normalizeId(msg.targetDeviceId);
          if (!/^\d{6,12}$/.test(targetId)) {
            sendStartFail(ERR.INVALID_DEVICE_ID);
            return;
          }
          if (targetId === deviceId) {
            sendStartFail(ERR.SELF_CONNECT);
            return;
          }
          this._pruneTimedOutDevices(Date.now());
          const target = this.devices.get(targetId);
          if (!target) {
            sendStartFail(ERR.DEVICE_OFFLINE);
            return;
          }
          if (!target.info.userId || target.info.userId !== meta.userId) {
            sendStartFail(ERR.FORBIDDEN);
            return;
          }
          if (!this._peerVersionCompatibility(meta, target.info).compatible) {
            sendStartFail(ERR.VERSION_UNSUPPORTED);
            return;
          }
          if (isMobileOsVersion(target.info.osVersion) || isWebOsVersion(target.info.osVersion)) {
            sendStartFail(ERR.QUICK_LAUNCH_UNSUPPORTED);
            return;
          }
          if (!target.info.allowQuickLaunch) {
            sendStartFail(ERR.QUICK_LAUNCH_DISABLED);
            return;
          }
          if (!target.info.allowRemote) {
            sendStartFail(ERR.REMOTE_DISABLED);
            return;
          }
          this._purgeExpiredPendingSessions();
          if (this._hasReverseSession(deviceId, targetId)) {
            sendStartFail(ERR.REVERSE_SESSION);
            return;
          }
          if (this._findActiveHostSession(targetId)) {
            sendStartFail(ERR.CONCURRENT_OPERATION);
            return;
          }
          const exePath = typeof msg.exePath === "string" ? msg.exePath.trim() : "";
          if (!exePath || exePath.length > 520 || exePath.includes("..") || !QUICK_LAUNCH_EXE_PATH_RE.test(exePath)) {
            sendStartFail(ERR.INVALID_INPUT);
            return;
          }
          if (!requestId) {
            sendStartFail(ERR.INVALID_INPUT);
            return;
          }
          if (!this.pendingQuickLaunchReqs) this.pendingQuickLaunchReqs =   new Map();
          if (this.pendingQuickLaunchReqs.size > 2048) {
            for (const [k, v] of this.pendingQuickLaunchReqs) {
              if (!v || v.expiresAt <= now) this.pendingQuickLaunchReqs.delete(k);
            }
            if (this.pendingQuickLaunchReqs.size > 2048) {
              const drop = Math.max(1, Math.floor(this.pendingQuickLaunchReqs.size / 4));
              let removed = 0;
              for (const k of this.pendingQuickLaunchReqs.keys()) {
                this.pendingQuickLaunchReqs.delete(k);
                if (++removed >= drop) break;
              }
            }
          }
          this.pendingQuickLaunchReqs.set(`${meta.userId}:${requestId}`, {
            userId: meta.userId,
            requesterDeviceId: deviceId,
            targetDeviceId: targetId,
            kind: "start",
            expiresAt: now + 12e4
          });
          const delivered = sendJson(target.ws, {
            type: "quick_launch_start_req",
            requestId,
            requesterDeviceId: deviceId,
            requesterUserId: meta.userId,
            appId: typeof msg.appId === "string" ? msg.appId.slice(0, 64) : "",
            exePath,
            appName: typeof msg.appName === "string" ? msg.appName.replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 80) : ""
          });
          if (!delivered) {
            this.pendingQuickLaunchReqs?.delete(`${meta.userId}:${requestId}`);
            sendStartFail(ERR.DEVICE_OFFLINE);
          }
          break;
        }
        case "quick_launch_start_res": {
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) return;
          const reqId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          if (!reqId) return;
          const requesterId = normalizeId(msg.requesterDeviceId);
          const pendingKey = `${meta.userId}:${reqId}`;
          const pendingReq = this.pendingQuickLaunchReqs?.get(pendingKey) || null;
          const statusStr = typeof msg.status === "string" ? msg.status.slice(0, 32) : msg.ok ? "ready" : "failed";
          if (!pendingReq || pendingReq.expiresAt <= now || pendingReq.targetDeviceId !== deviceId || pendingReq.requesterDeviceId !== requesterId || pendingReq.kind !== "start") {
            return;
          }
          if (statusStr === "ready" || statusStr === "failed" || statusStr === "cancelled") {
            this.pendingQuickLaunchReqs.delete(pendingKey);
          }
          const requester = this.devices.get(requesterId);
          if (!requester || requester.info.userId !== meta.userId) return;
          sendJson(requester.ws, {
            type: "quick_launch_start_res",
            requestId: reqId,
            hostDeviceId: deviceId,
            status: statusStr,
            ok: Boolean(msg.ok),
            code: typeof msg.code === "number" ? msg.code : msg.ok ? ERR.OK : ERR.INTERNAL_ERROR,
            reason: typeof msg.reason === "string" ? msg.reason.slice(0, 200) : "",
            pid: typeof msg.pid === "number" ? msg.pid : 0
          });
          break;
        }
        case "quick_launch_cancel": {
          if (!deviceId || !meta.userId || !this._hasActiveLtokenSession(meta.userId, deviceId, now, "client")) return;
          const targetId = normalizeId(msg.targetDeviceId);
          const target = this.devices.get(targetId);
          if (!target || target.info.userId !== meta.userId) return;
          const reqId = typeof msg.requestId === "string" ? msg.requestId.trim().slice(0, 64) : "";
          if (reqId) this.pendingQuickLaunchReqs?.delete(`${meta.userId}:${reqId}`);
          sendJson(target.ws, {
            type: "quick_launch_cancel",
            requestId: reqId,
            requesterDeviceId: deviceId
          });
          break;
        }
        default:
          this._sendError(ws, ERR.SIGNALING_PROTOCOL_ERROR);
      }
    } finally {
      this._recordTracker(tracker, false);
    }
  }
  _readAutoResponseTimestampMs(ws) {
    try {
      if (typeof this.ctx.getWebSocketAutoResponseTimestamp === "function") {
        const ts = this.ctx.getWebSocketAutoResponseTimestamp(ws);
        if (ts instanceof Date) {
          const ms = ts.getTime();
          return Number.isFinite(ms) ? ms : 0;
        }
        if (typeof ts === "number" && Number.isFinite(ts)) {
          return ts;
        }
      }
    } catch {
    }
    return 0;
  }
  _getSocketLastHeartbeatAt(ws, meta) {
    const storedHb = Number(meta?.lastHeartbeatAt || 0);
    const baseAt = Number(meta?.registeredAt || meta?.connectedAt || 0);
    const autoMs = this._readAutoResponseTimestampMs(ws);
    return Math.max(storedHb, baseAt, autoMs);
  }
  _resurrectOfflineDevice(deviceId, entry, hbAt, affectedUsers) {
    if (!deviceId || !entry || entry.info.relayRecoveryUntil) return false;
    const curOffline = this.offlineDevices.get(deviceId);
    if (!curOffline || curOffline.ws !== entry.ws) return false;
    this.offlineDevices.delete(deviceId);
    const curOnline = this.devices.get(deviceId);
    if (curOnline && curOnline.ws !== entry.ws) {
      return false;
    }
    entry.info.heartbeatOffline = false;
    entry.info.offlineAt = 0;
    entry.info.lastHeartbeatAt = hbAt;
    try {
      entry.ws.serializeAttachment(entry.info);
    } catch {
    }
    this.devices.set(deviceId, entry);
    this.nextOnlineHeartbeatCheckAt = Math.min(
      this.nextOnlineHeartbeatCheckAt, hbAt + this.heartbeatTimeoutMs
    );
    const userId = entry.info.userId || null;
    if (userId) {
      this._indexUserOnlineDevice(userId, deviceId);
      this._upsertSeenUserDevice(userId, {
        deviceId,
        rawDeviceName: entry.info.deviceName,
        osVersion: entry.info.osVersion,
        lastIp: entry.info.observedIp,
        lastActiveAt: hbAt
      });
      this._invalidateUserPresenceSnapshot(userId);
      affectedUsers.add(userId);
    }
    return true;
  }
  _cancelPendingSessionsForOfflineDevice(deviceId) {
    for (const [sid, sess] of Array.from(this.pendingSessions.entries())) {
      if (sess.clientId === deviceId || sess.hostId === deviceId) {
        this._deletePendingSession(sid);
        if (sess.hostId === deviceId && sess.clientId && sess.clientId !== deviceId) {
          const clientPeer = this.devices.get(sess.clientId);
          if (clientPeer) {
            sendJson(clientPeer.ws, {
              type: "connect_reject",
              sessionId: sid,
              hostDeviceId: sess.hostId,
              code: ERR.DEVICE_OFFLINE
            });
          }
        } else if (sess.clientId === deviceId && sess.hostId !== deviceId) {
          const hostPeer = this.devices.get(sess.hostId);
          if (hostPeer) {
            sendJson(hostPeer.ws, { type: "session_end", sessionId: sid, fromDeviceId: deviceId });
          }
        }
      }
    }
  }
  _canRecoverRelaySession(session) {
    return session.established === true && session.encryptedKeyExchange === true &&
      session.clientTransportCaps?.includes("community-relay-recovery") &&
      session.hostTransportCaps?.includes("community-relay-recovery");
  }
  _teardownOfflineDeviceSessions(deviceId, userId, affectedUsers, peerOffline = false, preserveRelay = false) {
    if (userId) affectedUsers.add(userId);
    this._cancelPendingSessionsForOfflineDevice(deviceId);
    for (const [sid, sess] of Array.from(this.activeSessions.entries())) {
      if (sess.clientId === deviceId || sess.hostId === deviceId) {
        if (preserveRelay && this._canRecoverRelaySession(sess)) continue;
        const wasEstablished = sess.established === true;
        this._deleteActiveSession(sid);
        this._closeRelaySession(sid);
        const appliedCd = wasEstablished ? this._grantControllerCooldown(sess.clientId) : 0;
        const otherPeerId = sess.clientId === deviceId ? sess.hostId : sess.clientId;
        const otherPeer = this.devices.get(otherPeerId);
        if (otherPeer) {
          sendJson(otherPeer.ws, {
            type: "session_end",
            sessionId: sid,
            fromDeviceId: deviceId,
            ...(peerOffline ? { peerOffline: true } : {}),
            ...appliedCd > 0 && otherPeerId === sess.clientId ? {
              cooldownMs: appliedCd,
              remainingMs: appliedCd
            } : {}
          });
        }
        if (wasEstablished) {
          this.ctx.waitUntil(this._finalizeRemoteHistory(sess, Date.now()));
          if (sess.hostUserId) {
            this._invalidateUserPresenceSnapshot(sess.hostUserId);
            affectedUsers.add(sess.hostUserId);
          }
          if (sess.clientUserId) {
            this._invalidateUserPresenceSnapshot(sess.clientUserId);
            affectedUsers.add(sess.clientUserId);
          }
        }
      }
    }
  }
  _pruneTimedOutDevices(now = Date.now(), {
    awaitBroadcast = false
  } = {}) {
    const affectedUsers =   new Set();
    let stateChanged = false;
    for (const [deviceId, entry] of Array.from(this.offlineDevices.entries())) {
      const autoMs = this._readAutoResponseTimestampMs(entry.ws);
      const prevHb = Number(entry.info?.lastHeartbeatAt || 0);
      if (autoMs > prevHb && now - autoMs < this.heartbeatTimeoutMs &&
          this._resurrectOfflineDevice(deviceId, entry, autoMs, affectedUsers)) {
        stateChanged = true;
        continue;
      }
      const offlineAt = Number(entry.info?.offlineAt || 0);
      if (offlineAt <= 0) {
        entry.info.offlineAt = now;
        try {
          entry.ws.serializeAttachment(entry.info);
        } catch {
        }
        continue;
      }
      if (now >= (entry.info.relayRecoveryUntil || offlineAt + this.offlineEvictMs)) {
        this.offlineDevices.delete(deviceId);
        try {
          entry.ws.serializeAttachment({
            deviceId: null,
            userId: null,
            userName: null,
            accountLocked: false,
            observedIp: entry.info?.observedIp || "unknown",
            wsOrigin: entry.info?.wsOrigin || "https://osmium.fufu.skin",
            connectedAt: Number(entry.info?.connectedAt || 0),
            lastHeartbeatAt: prevHb,
            heartbeatOffline: false,
            offlineAt: 0
          });
        } catch {
        }
        try {
          entry.ws.close(4e3, "Offline timeout");
        } catch {
        }
        this._teardownOfflineDeviceSessions(deviceId, null, affectedUsers, true);
        stateChanged = true;
      }
    }
    const timedOutEntries = now >= this.nextOnlineHeartbeatCheckAt
      ? this._collectTimedOutDevices(now)
      : [];
    if (timedOutEntries.length > 0) {
      for (const item of timedOutEntries) {
        const cur = this.devices.get(item.deviceId);
        if (!cur || cur.ws !== item.ws) continue;
        const userId = item.info?.userId || null;
        if (userId) {
          this._upsertSeenUserDevice(userId, {
            deviceId: item.deviceId,
            rawDeviceName: item.info.deviceName,
            osVersion: item.info.osVersion,
            lastIp: item.info.observedIp,
            lastActiveAt: item.lastHb || now
          });
        }
        this.devices.delete(item.deviceId);
        if (userId) {
          this._unindexUserOnlineDevice(userId, item.deviceId);
          this._invalidateUserPresenceSnapshot(userId);
          affectedUsers.add(userId);
        }
        item.info.lastHeartbeatAt = item.lastHb || 0;
        item.info.heartbeatOffline = true;
        item.info.offlineAt = now;
        this.offlineDevices.set(item.deviceId, {
          ws: item.ws,
          info: item.info
        });
        try {
          item.ws.serializeAttachment(item.info);
        } catch {
        }
        stateChanged = true;
      }
      for (const item of timedOutEntries) {
        this._cancelPendingSessionsForOfflineDevice(item.deviceId);
      }
    }
    const broadcastPromises = [];
    for (const uid of affectedUsers) {
      const p = this._broadcastAccountDevicesSync(uid);
      if (awaitBroadcast) broadcastPromises.push(p);
      else this.ctx.waitUntil(p);
    }
    if (stateChanged && !awaitBroadcast) {
      this.ctx.waitUntil(this._syncHeartbeatAlarm(now));
    }
    return broadcastPromises;
  }
  _collectTimedOutDevices(now) {
    const timedOutEntries = [];
    const timeoutMs = this.heartbeatTimeoutMs;
    let nextCheckAt = Infinity;
    for (const [deviceId, entry] of this.devices.entries()) {
      const cachedHb = Number(entry.info?.lastHeartbeatAt || entry.info?.registeredAt || entry.info?.connectedAt || 0);
      if (cachedHb > 0 && now - cachedHb < timeoutMs) {
        nextCheckAt = Math.min(nextCheckAt, cachedHb + timeoutMs);
        continue;
      }
      const actualHb = this._getSocketLastHeartbeatAt(entry.ws, entry.info);
      if (actualHb <= 0) {
        entry.info.lastHeartbeatAt = now;
        nextCheckAt = Math.min(nextCheckAt, now + timeoutMs);
        try {
          entry.ws.serializeAttachment(entry.info);
        } catch {
        }
        continue;
      }
      if (now - actualHb < timeoutMs) {
        nextCheckAt = Math.min(nextCheckAt, actualHb + timeoutMs);
        if (actualHb > Number(entry.info.lastHeartbeatAt || 0)) {
          entry.info.lastHeartbeatAt = actualHb;
          try {
            entry.ws.serializeAttachment(entry.info);
          } catch {
          }
        }
        continue;
      }
      timedOutEntries.push({
        deviceId,
        ws: entry.ws,
        info: entry.info,
        lastHb: actualHb
      });
    }
    this.nextOnlineHeartbeatCheckAt = nextCheckAt;
    return timedOutEntries;
  }
  _syncHeartbeatAlarm() {
    if (this.heartbeatAlarmSync) return this.heartbeatAlarmSync;
    this.heartbeatAlarmSync = new Promise(resolve => setTimeout(resolve, 25)).then(() => {
      this.heartbeatAlarmSync = null;
      return this._updateHeartbeatAlarm(Date.now());
    });
    return this.heartbeatAlarmSync;
  }
  async _updateHeartbeatAlarm(now) {
    let earliestDeadline = this.restoredSessionsDeadline || Infinity;
    for (const entry of this.devices.values()) {
      const lastHb = this._getSocketLastHeartbeatAt(entry.ws, entry.info);
      if (lastHb > Number(entry.info.lastHeartbeatAt || 0)) {
        entry.info.lastHeartbeatAt = lastHb;
      }
      const deadline = (lastHb > 0 ? lastHb : now) + this.heartbeatTimeoutMs;
      if (deadline < earliestDeadline) earliestDeadline = deadline;
    }
    for (const entry of this.offlineDevices.values()) {
      const offlineAt = Number(entry.info?.offlineAt || now);
      const evictDeadline = entry.info.relayRecoveryUntil || offlineAt + this.offlineEvictMs;
      const offlineAge = Math.max(0, now - offlineAt);
      const pollMs = offlineAge < 5 * 60 * 1e3 ? this.heartbeatIntervalMs : 60 * 1e3;
      const deadline = Math.min(evictDeadline, now + pollMs);
      if (deadline < earliestDeadline) earliestDeadline = deadline;
    }
    try {
      for (const sock of this.ctx.pendingRegistrationSockets()) {
        const m = sock.deserializeAttachment();
        const connAt = Number(m?.connectedAt || now);
        const deadline = connAt + 3e4;
        if (deadline < earliestDeadline) earliestDeadline = deadline;
      }
    } catch {
    }
    if (!Number.isFinite(earliestDeadline)) {
      const cur2 = this.nextHeartbeatAlarmAt || await this.ctx.storage.getAlarm() || 0;
      if (cur2) {
        await this.ctx.storage.deleteAlarm();
      }
      this.nextHeartbeatAlarmAt = 0;
      return;
    }
    const target = Math.max(now + 250, earliestDeadline);
    const cur = this.nextHeartbeatAlarmAt || await this.ctx.storage.getAlarm() || 0;
    if (!cur || cur <= now || Math.abs(target - cur) >= 1e3) {
      await this.ctx.storage.setAlarm(target);
      this.nextHeartbeatAlarmAt = target;
    }
  }
  async alarm() {
    this.nextHeartbeatAlarmAt = 0;
    const now = Date.now();
    this._purgeExpiredCooldowns(now);
    this._purgeExpiredPendingSessions(now);
    this._purgeExpiredDoSessions(now);
    try {
      for (const sock of this.ctx.pendingRegistrationSockets()) {
        const connAt = Number(sock.deserializeAttachment()?.connectedAt || 0);
        if (connAt > 0 && now - connAt > 3e4) {
          try {
            sock.close(4001, "Registration timeout");
          } catch {
          }
        }
      }
    } catch {
    }
    const broadcasts = this._pruneTimedOutDevices(now, {
      awaitBroadcast: true
    });
    this._expireRestoredSessions(now);
    if (broadcasts.length > 0) {
      await Promise.allSettled(broadcasts);
    }
    await this._syncHeartbeatAlarm(Date.now());
  }
  _handleSocketClosed(ws, peerOffline) {
    let meta = null;
    try {
      meta = ws.deserializeAttachment();
    } catch {
    }
    const deviceId = meta?.deviceId;
    if (!deviceId) return;
    const pendingUpdate = this.pendingRemoteUpdates.get(deviceId);
    if (pendingUpdate?.socket === ws) pendingUpdate.resolve("unconfirmed");
    const online = this.devices.get(deviceId);
    const offline = this.offlineDevices.get(deviceId);
    const existing = online?.ws === ws ? online : offline?.ws === ws ? offline : null;
    if (!existing || existing.info.relayRecoveryUntil) return;
    const info = existing.info;
    const preserveRelay = Boolean(peerOffline && this.env.COMMUNITY_RELAY && info.secretHmac && info.instanceId &&
      [...this.activeSessions.values()].some(session =>
        (session.clientId === deviceId || session.hostId === deviceId) && this._canRecoverRelaySession(session)));
    const userId = info.userId;
    const now = Date.now();
    if (online === existing) {
      this.devices.delete(deviceId);
      if (userId) {
        this._upsertSeenUserDevice(userId, {
          deviceId, rawDeviceName: info.deviceName, osVersion: info.osVersion,
          lastIp: info.observedIp, lastActiveAt: now
        });
        this._unindexUserOnlineDevice(userId, deviceId);
        this._invalidateUserPresenceSnapshot(userId);
      }
    }
    if (preserveRelay) {
      this.offlineDevices.set(deviceId, { ws, info: { ...info,
        heartbeatOffline: true, offlineAt: now, relayRecoveryUntil: now + 30_000
      } });
    } else if (offline === existing) {
      this.offlineDevices.delete(deviceId);
    }
    const affectedUsers = new Set();
    this._teardownOfflineDeviceSessions(deviceId, userId, affectedUsers, peerOffline, preserveRelay);
    for (const uid of affectedUsers) {
      this.ctx.waitUntil(this._broadcastAccountDevicesSync(uid));
    }
  }
  async webSocketClose(ws, code) {
    this._handleSocketClosed(ws, code === 1006);
    await this._syncHeartbeatAlarm(Date.now());
  }
  async webSocketError(ws) {
    this._handleSocketClosed(ws, true);
    await this._syncHeartbeatAlarm(Date.now());
  }
};
var cachedOsmiumLogoBytes = null;
function getOsmiumLogoBytes() {
  if (!cachedOsmiumLogoBytes) {
    const bin = atob(OSMIUM_LOGO_PNG_B64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    cachedOsmiumLogoBytes = out;
  }
  return cachedOsmiumLogoBytes;
}
__name(getOsmiumLogoBytes, "getOsmiumLogoBytes");
__name2(getOsmiumLogoBytes, "getOsmiumLogoBytes");
var worker_default = {
  async fetch(request, env, ctx) {
    const tlsVer = request.cf?.tlsVersion;
    if (typeof tlsVer === "string" && tlsVer && tlsVer !== "TLSv1.2" && tlsVer !== "TLSv1.3") {
      return new Response("TLS 1.2 or higher is required.", {
        status: 426,
        headers: {
          "Content-Type": "text/plain; charset=utf-8",
          "Cache-Control": "no-store"
        }
      });
    }
    const url = new URL(request.url);
    if (url.pathname === "/api/update") {
      if (request.method !== "GET") {
        return errJson(405, ERR.INVALID_INPUT, { Allow: "GET" });
      }
      return updateManifestResponse(request, url, env.OSMIUM_UPDATE_MANIFEST_JSON, env.RELEASE_UPDATES);
    }
    if (url.pathname === "/api/announcements/active") {
      if (request.method !== "GET") {
        return errJson(405, ERR.INVALID_INPUT, { Allow: "GET" });
      }
      const reqClientVer = (request.headers.get("X-Client-Version") || "").trim();
      if (!isSupportedClientVersion(reqClientVer, env.RELEASE_UPDATES?.limits)) {
        return errJson(426, ERR.VERSION_UNSUPPORTED);
      }
      const list = env.ANNOUNCEMENTS ? env.ANNOUNCEMENTS.listActive() : [];
      return okJson(ERR.OK, { announcements: list });
    }
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/" && !request.headers.has("Upgrade")) {
      return new Response(null, {
        status: 302,
        headers: {
          Location: "https://github.com/OsmiumRemote/Osmium",
          "Cache-Control": "no-store, no-cache, must-revalidate, private",
          "Referrer-Policy": "no-referrer",
          "X-Content-Type-Options": "nosniff"
        }
      });
    }
    if ((request.method === "GET" || request.method === "HEAD") && url.pathname === "/assets/logo.png") {
      const bytes = getOsmiumLogoBytes();
      return new Response(request.method === "HEAD" ? null : bytes, {
        status: 200,
        headers: {
          "Content-Type": "image/png",
          "Content-Length": String(bytes.byteLength),
          "ETag": '"osmium-logo-v2"',
          "Cache-Control": "public, max-age=3600",
          "X-Content-Type-Options": "nosniff",
          "Cross-Origin-Resource-Policy": "cross-origin"
        }
      });
    }
    if (request.method === "GET" && url.pathname === "/health") {
      const cache = caches.default;
      const cacheKey = new Request(`${url.origin}/health`, {
        method: "GET"
      });
      const cached = await cache.match(cacheKey);
      if (cached) return cached;
      const stub2 = env.SIGNALING_HUB.get(env.SIGNALING_HUB.idFromName("global"));
      const resp = await stub2.fetch(request);
      if (resp.status === 200) {
        ctx.waitUntil(cache.put(cacheKey, resp.clone()));
      }
      return resp;
    }
    const stub = env.SIGNALING_HUB.get(env.SIGNALING_HUB.idFromName("global"));
    const isWebSocketUpgrade = (request.headers.get("Upgrade") || "").trim().toLowerCase() === "websocket" && !url.pathname.startsWith("/api/") && !url.pathname.startsWith("/captcha/") && url.pathname !== "/qr/login";
    if (!isWebSocketUpgrade) {
      const cf = request.cf || {};
      const forwardedHeaders = new Headers(request.headers);
      forwardedHeaders.delete("X-Osmium-Geo-Country");
      forwardedHeaders.delete("X-Osmium-Geo-Region");
      forwardedHeaders.delete("X-Osmium-Geo-City");
      if (typeof cf.country === "string" && cf.country) {
        forwardedHeaders.set("X-Osmium-Geo-Country", cf.country.slice(0, 16));
      }
      if (typeof cf.region === "string" && cf.region) {
        forwardedHeaders.set("X-Osmium-Geo-Region", cf.region.slice(0, 64));
      }
      if (typeof cf.city === "string" && cf.city) {
        forwardedHeaders.set("X-Osmium-Geo-City", cf.city.slice(0, 64));
      }
      return stub.fetch(new Request(request, {
        headers: forwardedHeaders
      }));
    }
    return stub.fetch(request);
  }
};

const { helpers, methods } = createCoreSecurity({
  API_SECURITY_HEADERS,
  APP_LOGO_URL,
  AppError,
  D1UsageTracker,
  DO_CACHE_TTL_MS,
  EMAIL_RE,
  ERR,
  FORBIDDEN_KEYS,
  MAX_AVATAR_BYTES,
  MAX_USER_DEVICES,
  QR_ANDROID_PACKAGE,
  QR_APP_SCHEME,
  SmtpLineReader,
  __name2,
  connect,
  decoder,
  encoder,
  encoder2,
  errJson,
  jsonResponse,
  extractClientGeo,
  generateDefaultUsername,
  getClientIp,
  getUtcDateKey,
  isPlainObject,
  isSupportedClientVersion,
  isWebOsVersion,
  isWebClientOrigin,
  normalizeId,
  okJson,
  readFormUrlEncodedBody,
  readJsonBody,
  readOptionalJsonBody,
  requireOptionalString,
  requireValidDeviceId,
  sanitizeDeviceText,
  sanitizeUsername,
  sendJson,
  validateAndCheckAvatarDataUri,
  validRelayPublicKey
});
const {
  DEFAULT_DAILY_CAPTCHA_STEP,
  base32Encode,
  buildOtpAuthUri,
  decryptField,
  encryptField,
  generateRandomToken,
  generateToken,
  getConfig,
  getKeyRing,
  hmacHex,
  maskEmailForDisplay,
  maskIpForDisplay,
  normalizeDeviceSecret,
  provisionAppAccount,
  randomBytes,
  registrationEnabled,
  sendCommunityOfflineNotice,
  sendCommunityVerification,
  sendLayoutShareEmail,
  sendReleaseEmail,
  timingSafeEqualStr,
  validateAuthBody,
  validateEmail,
  verifyGeetestV4,
  verifyTotpCode
} = helpers;
Object.defineProperties(OsmiumSignalingHub.prototype, Object.fromEntries(
  Object.entries(methods).map(([name, value]) => [name, { value, configurable: true, writable: true }])
));
export { registrationEnabled, provisionAppAccount, sendCommunityOfflineNotice, sendCommunityVerification,
  verifyGeetestV4, sendReleaseEmail, sendLayoutShareEmail, base32Encode, buildOtpAuthUri, verifyTotpCode };

export {
  OsmiumSignalingHub,
  worker_default as default
};
