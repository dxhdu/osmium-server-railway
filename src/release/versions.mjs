import { requireRelease } from "./data.mjs";

export const releasePlatforms = ["windows", "android", "macos"];
export const releaseKinds = ["version", "limits", "routes", "announcement"];
export const minimumClientVersion = "1.3.0.0";
const versionPattern = /^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){2,3}$/;
const rangeToken = /^(?:>=|<=|!=|==|>|<|=|\^|~)?[vV]?(?:\d{1,9}|[xX*])(?:\.(?:\d{1,9}|[xX*])){0,3}$/;

function text(value, max, required = false) {
  requireRelease(typeof value === "string" && value.length <= max && (!required || value.trim()) &&
    !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(value));
  return value.trim();
}

export function releaseVersion(value) {
  requireRelease(typeof value === "string" && versionPattern.test(value));
  return value;
}

export function compareReleaseVersions(left, right) {
  const a = left.split(".").map(Number);
  const b = right.split(".").map(Number);
  for (let i = 0; i < 4; i++) {
    const delta = (a[i] ?? 0) - (b[i] ?? 0);
    if (delta) return delta;
  }
  return 0;
}

export function httpsUrl(raw) {
  requireRelease(typeof raw === "string" && raw.length <= 4096 && !/[\x00-\x20\x7f]/.test(raw));
  let url;
  try { url = new URL(raw); } catch { requireRelease(false); }
  requireRelease(url.protocol === "https:" && url.hostname && !url.username && !url.password);
  return url;
}

function downloads(input, kinds, allowEmpty = false) {
  const result = {};
  for (const kind of kinds) {
    const raw = input?.[kind];
    if (raw === "" || raw === undefined) continue;
    result[kind] = httpsUrl(raw).href;
  }
  requireRelease(allowEmpty || Object.keys(result).length > 0);
  return result;
}

function manifest(platform, input) {
  requireRelease(releasePlatforms.includes(platform));
  const kinds = platform === "windows" ? ["installer", "portable"] : platform === "macos" ? ["dmg", "pkg"] : ["apk"];
  const result = {
    version: releaseVersion(input?.version),
    downloads: downloads(input.downloads, kinds),
    notes: { "zh-CN": text(input.notes?.["zh-CN"] ?? "", 12000), "en-US": text(input.notes?.["en-US"] ?? "", 12000) }
  };
  if (platform === "windows") {
    const arm = downloads(input.arm64?.downloads, kinds, true);
    if (Object.keys(arm).length) result.arm64 = { downloads: { ...result.downloads, ...arm } };
  }
  if (platform === "android") {
    requireRelease(Number.isSafeInteger(input.versionCode) && input.versionCode > 0 && input.versionCode <= 2147483647);
    result.versionCode = input.versionCode;
  }
  return result;
}

function limits(input) {
  const minimum = releaseVersion(input?.minimum);
  requireRelease(Array.isArray(input.blocked) && input.blocked.length <= 64);
  const blocked = input.blocked.map(value => {
    const expression = text(value, 160, true);
    requireRelease(expression.split("||").every(branch => branch.trim() &&
      branch.trim().split(/\s+/).every(token => rangeToken.test(token))));
    return expression;
  });
  return { minimum, blocked: [...new Set(blocked)] };
}

function route(value) {
  const platform = value?.platform;
  const arch = value?.arch || "any";
  requireRelease(releasePlatforms.includes(platform) &&
    (arch === "any" || (platform === "windows" && ["x64", "arm64"].includes(arch))));
  const from = value.from ? releaseVersion(value.from) : "";
  const through = value.through ? releaseVersion(value.through) : "";
  requireRelease(!from || !through || compareReleaseVersions(from, through) <= 0);
  return { platform, arch, from, through, release: manifest(platform, value.release) };
}

export function routeRelease(routes, platform, arch, clientVersion) {
  if (!Array.isArray(routes) || typeof clientVersion !== "string") return null;
  const core = clientVersion.trim().replace(/^[vV]/, "").split(/[+-]/)[0];
  if (!versionPattern.test(core)) return null;
  return routes.find(item => item.platform === platform && (item.arch === "any" || item.arch === arch) &&
    (!item.from || compareReleaseVersions(core, item.from) >= 0) &&
    (!item.through || compareReleaseVersions(core, item.through) <= 0))?.release ?? null;
}

function announcement(input) {
  if (input?.action === "toggle") {
    requireRelease(typeof input.id === "string" && /^[a-f0-9-]{36}$/i.test(input.id) && typeof input.enabled === "boolean");
    return { action: "toggle", id: input.id, enabled: input.enabled };
  }
  requireRelease(input?.action === "create");
  const closeDelaySec = input.important === true ? input.closeDelaySec : 0;
  requireRelease(Number.isInteger(closeDelaySec) && closeDelaySec >= (input.important === true ? 1 : 0) && closeDelaySec <= 60);
  return { action: "create", title: text(input.title, 120, true), content: text(input.content, 8000, true),
    important: input.important === true, closeDelaySec, enabled: true };
}

export function validateReleaseChange(kind, input) {
  if (kind === "announcement") return { value: announcement(input?.value) };
  requireRelease(Number.isSafeInteger(input?.revision) && input.revision >= 0);
  const revision = input.revision;
  if (kind === "version") {
    const platform = input.platform;
    return { platform, revision, value: manifest(platform, input.value) };
  }
  if (kind === "limits") return { revision, value: limits(input.value) };
  requireRelease(kind === "routes" && Array.isArray(input.value) && input.value.length <= 16);
  return { revision, value: input.value.map(route) };
}

export function openReleaseVersions(store, env) {
  const read = value => {
    try { return JSON.parse(value || "{}") ?? {}; } catch { return {}; }
  };
  const existing = read(env.OSMIUM_UPDATE_MANIFEST_JSON);
  const previousLimits = read(env.OSMIUM_VERSION_COMPAT_JSON);
  const minimum = previousLimits.globalMinVersion || minimumClientVersion;
  const base = { minimum: versionPattern.test(minimum) ? minimum : minimumClientVersion,
    blocked: Array.isArray(previousLimits.blockedVersions) ? previousLimits.blockedVersions : [] };

  function snapshot() {
    return {
      manifests: Object.fromEntries(releasePlatforms.map(platform =>
        [platform, store.getSetting("manifest:" + platform, existing[platform] ?? null)])),
      limits: store.getSetting("limits", base),
      routes: store.getSetting("routes", [])
    };
  }

  function refresh() {
    const current = snapshot();
    env.RELEASE_UPDATES = {
      manifests: Object.fromEntries(releasePlatforms.map(platform => [platform, current.manifests[platform].value])),
      routes: current.routes.value,
      limits: current.limits.revision ? current.limits.value : null
    };
  }

  function apply(kind, data) {
    if (kind === "announcement") {
      const value = data.value;
      const outcome = value.action === "toggle"
        ? env.ANNOUNCEMENTS.setEnabled(value.id, value.enabled) : env.ANNOUNCEMENTS.create(value);
      requireRelease(outcome.status === 200 || outcome.status === 201, outcome.status);
      return { announcementId: outcome.announcement.id };
    }
    const name = kind === "version" ? "manifest:" + data.platform : kind;
    requireRelease(store.getSetting(name, null).revision === data.revision, 409, 2001);
    return { revision: store.setSetting(name, data.value, data.revision) };
  }

  refresh();
  return { snapshot, refresh, apply };
}
