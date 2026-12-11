import { randomUUID } from "node:crypto";
import { readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { compareReleaseVersions, httpsUrl, releaseVersion } from "./versions.mjs";

function publishedRelease(value) {
  try {
    releaseVersion(value?.version);
    return value;
  } catch {
    return null;
  }
}

function artifact(raw, format) {
  if (typeof raw !== "string" || !raw.trim().startsWith("https://")) return null;
  try {
    const url = httpsUrl(raw.trim());
    const extension = /\.(apk|dmg|exe|pkg|zip)$/i.exec(url.pathname)?.[1];
    return { url: url.href, format: extension?.toUpperCase() ?? format };
  } catch {
    return null;
  }
}

function windowsArtifacts(downloads) {
  return [artifact(downloads?.installer, "EXE"), artifact(downloads?.portable, "ZIP")].filter(Boolean);
}

function windowsLink(release, arch, archive) {
  const base = windowsArtifacts(release?.downloads);
  let configured = base[0];
  if (arch === "arm64") {
    const arm = windowsArtifacts(release?.arm64?.downloads);
    configured = arm.find(file => !base.some(x64 => x64.url === file.url)) ?? arm[0];
  }
  const signed = publishedRelease(archive);
  const zip = Array.isArray(signed?.urls) ? signed.urls.map(url => artifact(url, "ZIP")).find(Boolean) : null;
  return zip && (!configured || compareReleaseVersions(signed.version, release.version) > 0) ? zip : configured;
}

function currentDownloads(manifests, windows) {
  const android = publishedRelease(manifests.android);
  const macos = publishedRelease(manifests.macos);
  const windowsRelease = publishedRelease(manifests.windows);
  const versionCode = android?.versionCode;
  const hasApk = Number.isSafeInteger(versionCode) && versionCode > 0 && versionCode <= 2147483647;
  return {
    android: hasApk ? artifact(android.downloads?.apk, "APK") : null,
    "windows-x64": windowsLink(windowsRelease, "x64", windows.publishedArchive("x64")),
    "windows-arm64": windowsLink(windowsRelease, "arm64", windows.publishedArchive("arm64")),
    macos: artifact(macos?.downloads?.dmg, "DMG") ?? artifact(macos?.downloads?.pkg, "PKG")
  };
}

function escapeAttribute(value) {
  return value.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}

function render(template, downloads) {
  const counts = new Map();
  const page = template.replace(/\b(data-download-link="([a-z0-9-]+)")\s+aria-disabled="true"/g, (_, marker, target) => {
    counts.set(target, (counts.get(target) ?? 0) + 1);
    const link = downloads[target];
    return link ? marker + ' href="' + escapeAttribute(link.url) + '"' : marker + ' aria-disabled="true"';
  }).replace(/\b(data-download-format="([a-z0-9-]+)">)[^<]*(?=<\/span>)/g, (_, marker, target) =>
    marker + (downloads[target]?.format ?? "暂未发布")
  ).replace(/\b(data-mac-install="(DMG|PKG)")(?: hidden)?/g, (_, marker, format) =>
    marker + (downloads.macos?.format === format ? "" : " hidden")
  );
  if (Object.keys(downloads).some(target => counts.get(target) !== (target === "macos" ? 2 : 1))) {
    throw new Error("Invalid public download page template");
  }
  return page;
}

export function openDownloadPage(env, windows) {
  const templateFile = env.OSMIUM_DOWNLOAD_PAGE_TEMPLATE_FILE?.trim();
  const outputFile = env.OSMIUM_DOWNLOAD_PAGE_OUTPUT_FILE?.trim();
  if (!templateFile && !outputFile) return null;
  let published;
  return manifests => {
    if (!templateFile || !outputFile || resolve(templateFile) === resolve(outputFile)) {
      throw new Error("Invalid public download page paths");
    }
    const downloads = currentDownloads(manifests, windows);
    const snapshot = JSON.stringify(downloads);
    if (snapshot === published) return;
    const html = render(readFileSync(templateFile, "utf8"), downloads);
    const temporary = outputFile + "." + randomUUID() + ".tmp";
    try {
      writeFileSync(temporary, html, { flag: "wx", mode: 0o644 });
      renameSync(temporary, outputFile);
    } finally {
      rmSync(temporary, { force: true });
    }
    published = snapshot;
  };
}
