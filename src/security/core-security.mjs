import { readServicePolicy } from "../service-policy.mjs";
import { REGISTRATION_LIMIT_MESSAGE } from "../registration-quota.mjs";
import { passwordMatchesAccount } from "./password-policy.mjs";

export function createCoreSecurity(dependencies) {
  const {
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
  } = dependencies;

  const OPAQUE_ID_RE = /^[a-zA-Z0-9_-]{16,128}$/;

  const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

  const PASSWORD_RESET_COOLDOWN_MS = 24 * 3600 * 1e3;

  const EMAIL_CONFIRM_MAX_ATTEMPTS = 5;

  const EMAIL_CONFIRM_FAIL_WINDOW_MS = 15 * 60 * 1e3;

  const EMAIL_CHANGE_COOLDOWN_MS = 24 * 3600 * 1e3;

  function toBase64Url(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = "";
    const chunkSize = 32768;
    for (let i = 0; i < arr.length; i += chunkSize) {
      binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromBase64Url(str) {
    const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((str.length + 3) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function toHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let out = "";
    for (let i = 0; i < arr.length; i++) {
      out += arr[i].toString(16).padStart(2, "0");
    }
    return out;
  }

  function randomBytes(length) {
    const buf = new Uint8Array(length);
    crypto.getRandomValues(buf);
    return buf;
  }

  function generateRandomToken(byteLength = 32) {
    return toBase64Url(randomBytes(byteLength));
  }

  function generateToken(prefix, byteLength = 32) {
    return `${prefix}${toBase64Url(randomBytes(byteLength))}`;
  }

  function generateNumericOtp6() {
    const limit = 4294e6;
    const buf = new Uint32Array(1);
    while (true) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) {
        return String(buf[0] % 1e6).padStart(6, "0");
      }
    }
  }

  function timingSafeEqualStr(a, b) {
    if (typeof a !== "string" || typeof b !== "string") return false;
    const bufA = encoder.encode(a);
    const bufB = encoder.encode(b);
    if (bufA.byteLength !== bufB.byteLength) {
      crypto.subtle.timingSafeEqual(bufA, bufA);
      return false;
    }
    return crypto.subtle.timingSafeEqual(bufA, bufB);
  }

  function maskEmailForDisplay(rawEmail) {
    if (typeof rawEmail !== "string") return "";
    const trimmed = rawEmail.trim().toLowerCase();
    const atIdx = trimmed.lastIndexOf("@");
    if (atIdx <= 0 || atIdx >= trimmed.length - 1) return "";
    const local = trimmed.slice(0, atIdx);
    const domain = trimmed.slice(atIdx + 1);
    const maskSeg = (seg) => {
      if (seg.length <= 1) return "*";
      if (seg.length === 2) return `${seg[0]}*`;
      return `${seg.slice(0, 2)}***`;
    };
    const maskedLocal = maskSeg(local);
    const dotIdx = domain.lastIndexOf(".");
    if (dotIdx <= 0 || dotIdx >= domain.length - 1) {
      return `${maskedLocal}@${maskSeg(domain)}`;
    }
    const host = domain.slice(0, dotIdx);
    const tld = domain.slice(dotIdx + 1);
    return `${maskedLocal}@${maskSeg(host)}.${tld}`;
  }

  function base32Encode(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let bits = 0;
    let value = 0;
    let out = "";
    for (let i = 0; i < arr.length; i++) {
      value = (value << 8) | arr[i];
      bits += 8;
      while (bits >= 5) {
        out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
        bits -= 5;
      }
    }
    if (bits > 0) {
      out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
    }
    return out;
  }

  function base32Decode(str) {
    const clean = String(str || "").toUpperCase().replace(/[\s=-]+/g, "");
    let bits = 0;
    let value = 0;
    const out = [];
    for (let i = 0; i < clean.length; i++) {
      const idx = BASE32_ALPHABET.indexOf(clean[i]);
      if (idx < 0) return null;
      value = (value << 5) | idx;
      bits += 5;
      if (bits >= 8) {
        out.push((value >>> (bits - 8)) & 255);
        bits -= 8;
      }
    }
    return new Uint8Array(out);
  }

  async function computeTotpAtStep(secretBytes, step) {
    const counter = new Uint8Array(8);
    const hi = Math.floor(step / 4294967296);
    const lo = step >>> 0;
    counter[0] = (hi >>> 24) & 255;
    counter[1] = (hi >>> 16) & 255;
    counter[2] = (hi >>> 8) & 255;
    counter[3] = hi & 255;
    counter[4] = (lo >>> 24) & 255;
    counter[5] = (lo >>> 16) & 255;
    counter[6] = (lo >>> 8) & 255;
    counter[7] = lo & 255;
    const key = await crypto.subtle.importKey(
      "raw",
      secretBytes,
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"]
    );
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
    const offset = sig[sig.length - 1] & 15;
    const binCode = ((sig[offset] & 127) << 24) |
      ((sig[offset + 1] & 255) << 16) |
      ((sig[offset + 2] & 255) << 8) |
      (sig[offset + 3] & 255);
    return String(binCode % 1e6).padStart(6, "0");
  }

  async function verifyTotpCode(secretBase32, rawCode, nowMs = Date.now(), minStepExclusive = 0) {
    const code = String(rawCode || "").replace(/\s+/g, "");
    if (!/^\d{6}$/.test(code)) return { ok: false, matchedStep: 0 };
    const secretBytes = base32Decode(secretBase32);
    if (!secretBytes || secretBytes.length < 10) return { ok: false, matchedStep: 0 };
    const curStep = Math.floor(nowMs / 1e3 / 30);
    for (const delta of [0, -1, 1]) {
      const step = curStep + delta;
      if (step <= minStepExclusive) continue;
      const expected = await computeTotpAtStep(secretBytes, step);
      if (timingSafeEqualStr(expected, code)) {
        return { ok: true, matchedStep: step };
      }
    }
    return { ok: false, matchedStep: 0 };
  }

  function buildOtpAuthUri(accountLabel, secretBase32) {
    const issuer = "Osmium";
    const cleanLabel = String(accountLabel || "User").trim().slice(0, 128) || "User";
    const label = encodeURIComponent(`${issuer}:${cleanLabel}`);
    return `otpauth://totp/${label}?secret=${encodeURIComponent(secretBase32)}&issuer=${encodeURIComponent(issuer)}&algorithm=SHA1&digits=6&period=30`;
  }

  function sanitizeLoginKeyName(raw) {
    if (raw !== void 0 && raw !== null && typeof raw !== "string") {
      throw new AppError(400, ERR.INVALID_INPUT);
    }
    const s = typeof raw === "string" ? raw.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, 40) : "";
    return s || "\u767B\u5F55\u5BC6\u94A5";
  }

  var isolateKeyCache =   new Map();

  async function getKeyRing(appSecret) {
    const cached = isolateKeyCache.get(appSecret);
    if (cached) return cached;
    const baseKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(appSecret),
      "HKDF",
      false,
      ["deriveKey"]
    );
    const derive =   __name2((info, algorithm, usages) => crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: encoder.encode("osmium-worker:salt:v1"),
        info: encoder.encode(info)
      },
      baseKey,
      algorithm,
      false,
      usages
    ), "derive");
    const [dataAesKey, emailHmacKey, authPepperKey, qrSignKey] = await Promise.all([
      derive("d1-field-aes-gcm-256", {
        name: "AES-GCM",
        length: 256
      }, ["encrypt", "decrypt"]),
      derive("d1-email-blind-index-hmac", {
        name: "HMAC",
        hash: "SHA-256",
        length: 256
      }, ["sign", "verify"]),
      derive("auth-pepper-hmac-sha256", {
        name: "HMAC",
        hash: "SHA-256",
        length: 256
      }, ["sign", "verify"]),
      derive("qr-login-url-hmac-sha256", {
        name: "HMAC",
        hash: "SHA-256",
        length: 256
      }, ["sign", "verify"])
    ]);
    const ring = {
      dataAesKey,
      emailHmacKey,
      authPepperKey,
      qrSignKey
    };
    if (isolateKeyCache.size > 4) isolateKeyCache.clear();
    isolateKeyCache.set(appSecret, ring);
    return ring;
  }

  async function hmacHex(hmacKey, data) {
    const sig = await crypto.subtle.sign("HMAC", hmacKey, encoder.encode(data));
    return toHex(new Uint8Array(sig));
  }

  async function hmacBase64Url(hmacKey, data) {
    const sig = await crypto.subtle.sign("HMAC", hmacKey, encoder.encode(data));
    return toBase64Url(new Uint8Array(sig));
  }

  async function hmacSha256RawHex(secret, data) {
    const key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      {
        name: "HMAC",
        hash: "SHA-256"
      },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(data));
    return toHex(new Uint8Array(sig));
  }

  async function encryptField(aesKey, plaintext, aad = "") {
    const iv = randomBytes(12);
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad ? encoder.encode(aad) : void 0,
        tagLength: 128
      },
      aesKey,
      encoder.encode(String(plaintext))
    );
    return `v1:${toBase64Url(iv)}:${toBase64Url(new Uint8Array(cipherBuf))}`;
  }

  async function decryptField(aesKey, encoded, aad = "") {
    if (typeof encoded !== "string") throw new Error("Invalid ciphertext.");
    const parts = encoded.split(":");
    if (parts.length !== 3 || parts[0] !== "v1") throw new Error("Unsupported ciphertext format.");
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(parts[1]),
        additionalData: aad ? encoder.encode(aad) : void 0,
        tagLength: 128
      },
      aesKey,
      fromBase64Url(parts[2])
    );
    return decoder.decode(plainBuf);
  }

  async function hashPassword(password, pepperKey, iterations = 1e5) {
    const salt = randomBytes(16);
    const pwKey = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const derived = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations
    }, pwKey, 256);
    const peppered = new Uint8Array(await crypto.subtle.sign("HMAC", pepperKey, derived));
    return `v1$${iterations}$${toBase64Url(salt)}$${toBase64Url(peppered)}`;
  }

  const DUMMY_PASSWORD_HASH = `v1$100000$${toBase64Url(new Uint8Array(16))}$${toBase64Url(new Uint8Array(32))}`;

  function evictOldestEntries(map, maxSize) {
    if (map.size <= maxSize) return;
    const drop = Math.max(1, Math.floor(map.size / 4));
    let removed = 0;
    for (const k of map.keys()) {
      map.delete(k);
      if (++removed >= drop) break;
    }
  }

  async function verifyPassword(password, storedHash, pepperKey) {
    if (typeof storedHash !== "string") return false;
    const parts = storedHash.split("$");
    if (parts.length !== 4 || parts[0] !== "v1") return false;
    const iterations = Number(parts[1]);
    if (!Number.isSafeInteger(iterations) || iterations < 1e3 || iterations > 1e5) return false;
    let salt, expected;
    try {
      salt = fromBase64Url(parts[2]);
      expected = fromBase64Url(parts[3]);
    } catch {
      return false;
    }
    if (salt.byteLength !== 16 || expected.byteLength !== 32) return false;
    const pwKey = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
    const derived = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      hash: "SHA-256",
      salt,
      iterations
    }, pwKey, 256);
    const actual = new Uint8Array(await crypto.subtle.sign("HMAC", pepperKey, derived));
    return actual.byteLength === expected.byteLength && crypto.subtle.timingSafeEqual(actual, expected);
  }

  function escapeHtmlAttr(val) {
    return String(val).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function safeJsonForScript(val) {
    return JSON.stringify(val).replace(/</g, "\\u003c").replace(/>/g, "\\u003e").replace(/&/g, "\\u0026").replace(/\u2028/g, "\\u2028").replace(/\u2029/g, "\\u2029");
  }

  function renderMinimalGeetestPage({
    challengeId,
    csrfToken,
    captchaId,
    mode = ""
  }) {
    const nonce = toBase64Url(randomBytes(16));
    const safeChallengeId = escapeHtmlAttr(challengeId);
    const safeCsrfToken = escapeHtmlAttr(csrfToken);
    const safeCaptchaId = safeJsonForScript(captchaId);
    const isWebMode = mode === "web";
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="icon" type="image/png" href="/assets/logo.png?v=2">
<title>Osmium - \u5B89\u5168\u9A8C\u8BC1</title>
<style nonce="${nonce}">
html,body{margin:0;padding:0;width:100%;height:100%;display:flex;align-items:center;justify-content:center;background:#fff}
#gt-box{min-height:44px}
</style>
</head>
<body>
<div id="gt-box"></div>
<form id="gt-form" method="POST" action="/captcha/${safeChallengeId}/submit">
<input type="hidden" name="csrf_token" value="${safeCsrfToken}">
${isWebMode ? '<input type="hidden" name="mode" value="web">' : ""}
<input type="hidden" name="lot_number" id="f-lot">
<input type="hidden" name="captcha_output" id="f-out">
<input type="hidden" name="pass_token" id="f-pass">
<input type="hidden" name="gen_time" id="f-time">
</form>
<script nonce="${nonce}" src="https://static.geetest.com/v4/gt4.js"><\/script>
<script nonce="${nonce}">
(function(){
  if(typeof initGeetest4!=='function')return;
  let submitted=false;
  initGeetest4({captchaId:${safeCaptchaId},product:'float',language:'zho'},function(captcha){
    captcha.onSuccess(function(){
      var r=captcha.getValidate();
      if(submitted||!r||!r.lot_number||!r.captcha_output||!r.pass_token||!r.gen_time)return;
      submitted=true;
      document.getElementById('f-lot').value=r.lot_number;
      document.getElementById('f-out').value=r.captcha_output;
      document.getElementById('f-pass').value=r.pass_token;
      document.getElementById('f-time').value=r.gen_time;
      document.getElementById('gt-form').submit();
    });
    captcha.appendTo('#gt-box');
  });
})();
<\/script>
</body>
</html>`;
    const csp = [
      "default-src 'none'",
      `script-src 'nonce-${nonce}' https://static.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com`,
      `style-src 'nonce-${nonce}' 'unsafe-inline' https://static.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com`,
      "img-src data: blob: https://static.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com",
      "connect-src https://gcaptcha4.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com",
      "frame-src https://gcaptcha4.geetest.com https://*.geetest.com https://*.geevisit.com https://*.gsensebot.com",
      "form-action 'self'",
      "base-uri 'none'",
      "frame-ancestors 'none'"
    ].join("; ");
    return new Response(html, {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": csp,
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
      }
    });
  }

  function renderWebCaptchaDonePage({
    ok,
    challengeId = ""
  }) {
    const nonce = toBase64Url(randomBytes(16));
    const title = ok ? "\u5B89\u5168\u9A8C\u8BC1\u5DF2\u5B8C\u6210" : "\u9A8C\u8BC1\u672A\u901A\u8FC7";
    const desc = ok ? "\u6B63\u5728\u8FD4\u56DEOsmium Web\uFF0C\u60A8\u53EF\u4EE5\u5173\u95ED\u6B64\u7A97\u53E3" : "\u8BF7\u8FD4\u56DEOsmium Web\u91CD\u8BD5";
    const statusIconSvg = ok ? `<svg class="icon ok" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8.5 12.5l2.5 2.5 5-5.5"/></svg>` : `<svg class="icon err" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>`;
    const payloadJson = safeJsonForScript({
      type: "osmium-captcha-done",
      challengeId: String(challengeId || ""),
      ok: Boolean(ok)
    });
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<link rel="icon" type="image/png" href="/assets/logo.png?v=2">
<title>${title} - Osmium Web</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#ffffff;--text:#181b20;--sub:#646b77;--ok:#107c10;--err:#d13438}
@media(prefers-color-scheme:dark){:root{--bg:#111315;--text:#f3f5f8;--sub:#9ba3af;--ok:#6ccb5f;--err:#ff6b72}}
*{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;background:var(--bg);color:var(--text)}
body{display:flex;align-items:center;justify-content:center;padding:32px 24px;text-align:center}
main{max-width:380px}
.icon{display:block;margin:0 auto 14px}
.icon.ok{color:var(--ok)}
.icon.err{color:var(--err)}
h1{margin:0 0 8px;font-size:20px;font-weight:600;line-height:1.35}
p{margin:0;font-size:14px;line-height:1.55;color:var(--sub)}
</style>
</head>
<body>
<main>
${statusIconSvg}
<h1>${title}</h1>
<p>${desc}</p>
</main>
<script nonce="${nonce}">
(function(){
  try{if(window.opener){window.opener.postMessage(${payloadJson},'https://web.osmiumremote.org');}}catch(_){}
  setTimeout(function(){try{window.close();}catch(_){}},450);
})();
<\/script>
</body>
</html>`;
    const csp = [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "img-src 'self' data:",
      "base-uri 'none'",
      "frame-ancestors 'none'"
    ].join("; ");
    return new Response(html, {
      status: ok ? 200 : 400,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": csp,
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
      }
    });
  }

  async function buildQrUrlSignature(qrSignKey, {
    qrId,
    tsSec,
    expSec,
    nonce
  }) {
    return hmacBase64Url(qrSignKey, `v1|qr|${qrId}|${tsSec}|${expSec}|${nonce}`);
  }

  async function buildQrExternalSignature(qrSignKey, {
    qrId,
    extTsSec,
    expSec,
    extNonce
  }) {
    return hmacBase64Url(qrSignKey, `v1|qr-ext|${qrId}|${extTsSec}|${expSec}|${extNonce}`);
  }

  async function parseAndVerifyQrParams(qrSignKey, searchParams, nowMs = Date.now()) {
    const ver = (searchParams.get("v") || "").trim();
    const qrId = (searchParams.get("qid") || "").trim();
    const tsRaw = (searchParams.get("ts") || "").trim();
    const expRaw = (searchParams.get("exp") || "").trim();
    const nonce = (searchParams.get("nonce") || "").trim();
    const sig = (searchParams.get("sig") || "").trim();
    if (ver !== "1" || !OPAQUE_ID_RE.test(qrId) || !/^\d{10,13}$/.test(tsRaw) || !/^\d{10,13}$/.test(expRaw) || !OPAQUE_ID_RE.test(nonce) || !sig || sig.length > 128) {
      return {
        ok: false,
        status: 400,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    const tsSec = Number.parseInt(tsRaw, 10);
    const expSec = Number.parseInt(expRaw, 10);
    if (!Number.isFinite(tsSec) || !Number.isFinite(expSec) || expSec <= tsSec) {
      return {
        ok: false,
        status: 400,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    const expectedSig = await buildQrUrlSignature(qrSignKey, {
      qrId,
      tsSec,
      expSec,
      nonce
    });
    if (!timingSafeEqualStr(sig, expectedSig)) {
      return {
        ok: false,
        status: 403,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    if (expSec * 1e3 <= nowMs) {
      return {
        ok: false,
        status: 410,
        code: ERR.QR_EXPIRED
      };
    }
    return {
      ok: true,
      qrId,
      tsSec,
      expSec,
      nonce,
      sig
    };
  }

  async function parseAndVerifyQrUrl(qrSignKey, rawUrl, expectedOrigin, nowMs = Date.now()) {
    if (typeof rawUrl !== "string" || rawUrl.length < 24 || rawUrl.length > 1024) {
      return {
        ok: false,
        status: 400,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    let parsed;
    try {
      parsed = new URL(rawUrl.trim());
    } catch {
      return {
        ok: false,
        status: 400,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    if (parsed.origin !== expectedOrigin || parsed.pathname !== "/qr/login") {
      return {
        ok: false,
        status: 403,
        code: ERR.QR_INVALID_SIGNATURE
      };
    }
    const res = await parseAndVerifyQrParams(qrSignKey, parsed.searchParams, nowMs);
    if (!res.ok) return res;
    return {
      ...res,
      canonicalUrl: `${expectedOrigin}/qr/login?v=1&qid=${encodeURIComponent(res.qrId)}&ts=${res.tsSec}&exp=${res.expSec}&nonce=${encodeURIComponent(res.nonce)}&sig=${encodeURIComponent(res.sig)}`
    };
  }

  function renderQrExternalLandingPage({
    valid,
    statusCode = 200,
    reason = "",
    appSchemeUrl = "",
    androidIntentUrl = "",
    pcDeviceName = "",
    pcLocation = "",
    expiresInSec = 0
  }) {
    const nonce = toBase64Url(randomBytes(16));
    const safeDevice = escapeHtmlAttr(pcDeviceName || "Osmium PC");
    const safeLoc = escapeHtmlAttr(pcLocation || "");
    const safeReason = escapeHtmlAttr(reason || "\u8BF7\u8FD4\u56DE\u7535\u8111\u7AEF\u5237\u65B0\u4E8C\u7EF4\u7801\u540E\u91CD\u65B0\u626B\u63CF\u3002");
    const safeIntentHref = escapeHtmlAttr(androidIntentUrl || appSchemeUrl || "#");
    const safeSchemeHref = escapeHtmlAttr(appSchemeUrl || "#");
    const jsonIntent = safeJsonForScript(androidIntentUrl || "");
    const jsonScheme = safeJsonForScript(appSchemeUrl || "");
    const metaLine = safeLoc ? `${safeDevice} \xB7 ${safeLoc}` : safeDevice;
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<link rel="icon" type="image/png" href="/assets/logo.png?v=2">
<title>Osmium\u626B\u7801\u767B\u5F55</title>
<style nonce="${nonce}">
:root{color-scheme:light;--bg:#ffffff;--text:#1b1b1b;--sub:#5f6368;--divider:rgba(0,0,0,.08);--accent:#0067c0;--accent-hover:#1975c5;--accent-active:#3183ca;--accent-fg:#ffffff;--ctrl-bg:#ffffff;--ctrl-border:rgba(0,0,0,.12);--ctrl-bottom:rgba(0,0,0,.35);--hover:rgba(0,0,0,.038);--pressed:rgba(0,0,0,.065);--err:#c42b1c;--ease:cubic-bezier(.1,.9,.2,1)}
*{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%;font-family:"Segoe UI Variable","Segoe UI","Microsoft YaHei UI","PingFang SC",sans-serif;background:var(--bg);color:var(--text);-webkit-font-smoothing:antialiased}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 24px}
main{width:100%;max-width:360px;text-align:center;animation:enter 220ms var(--ease) both}
@keyframes enter{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:translateY(0)}}
.brand{display:inline-flex;align-items:center;justify-content:center;gap:10px;margin-bottom:24px}
.logo{width:28px;height:28px;border-radius:4px;display:block}
.brand-name{font-size:18px;font-weight:600;color:var(--text);letter-spacing:-.01em}
.err-icon{display:block;margin:0 auto 16px;color:var(--err)}
h1{margin:0 0 8px;font-size:22px;font-weight:600;line-height:1.3;color:var(--text)}
.desc{margin:0;font-size:14px;line-height:1.55;color:var(--sub)}
.meta{display:flex;align-items:center;justify-content:center;gap:6px;margin:20px 0 24px;padding:10px 0;border-top:1px solid var(--divider);border-bottom:1px solid var(--divider);font-size:13px;color:var(--sub)}
.meta span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.actions{display:flex;flex-direction:column;gap:8px}
.win-btn{display:flex;align-items:center;justify-content:center;width:100%;height:38px;padding:0 16px;border-radius:4px;border:1px solid var(--ctrl-border);border-bottom-color:var(--ctrl-bottom);background:var(--ctrl-bg);color:var(--text);font-family:inherit;font-size:14px;font-weight:500;text-decoration:none;cursor:pointer;transition:background 140ms var(--ease),border-color 140ms var(--ease)}
.win-btn:hover{background:var(--hover)}
.win-btn:active{background:var(--pressed)}
.win-btn.accent{background:var(--accent);border-color:transparent;color:var(--accent-fg);font-weight:600}
.win-btn.accent:hover{background:var(--accent-hover)}
.win-btn.accent:active{background:var(--accent-active)}
.foot{margin:18px 0 0;font-size:12px;color:var(--sub);line-height:1.5}
</style>
</head>
<body>
<main>
<div class="brand">
<img class="logo" src="/assets/logo.png?v=2" alt="Osmium">
<span class="brand-name">Osmium</span>
</div>
${valid ? `
<h1>\u5728Osmium\u4E2D\u786E\u8BA4\u767B\u5F55</h1>
<p class="desc">\u8BF7\u6253\u5F00Osmium\u5BA2\u6237\u7AEF\u786E\u8BA4\u6B64\u6B21\u767B\u5F55\u8BF7\u6C42\u3002</p>
<div class="meta"><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg><span>${metaLine}</span></div>
<div class="actions">
<a id="open-app" class="win-btn accent" href="${safeIntentHref}">\u6253\u5F00Osmium</a>
<a id="open-scheme" class="win-btn" href="${safeSchemeHref}">\u5907\u7528\u65B9\u5F0F\u6253\u5F00</a>
</div>
<p class="foot">\u7EA6${Math.max(1, Math.floor(expiresInSec))}\u79D2\u5185\u6709\u6548\uFF0C\u672A\u81EA\u52A8\u8DF3\u8F6C\u8BF7\u70B9\u51FB\u4E0A\u65B9\u6309\u94AE</p>
` : `
<svg class="err-icon" viewBox="0 0 24 24" width="40" height="40" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>
<h1>\u4E8C\u7EF4\u7801\u5DF2\u5931\u6548</h1>
<p class="desc">${safeReason}</p>
`}
</main>
${valid ? `<script nonce="${nonce}">
(function(){
  var isAndroid=/Android/i.test(navigator.userAgent||'');
  var intentUrl=${jsonIntent};
  var schemeUrl=${jsonScheme};
  var btn=document.getElementById('open-app');
  if(btn){btn.setAttribute('href',isAndroid&&intentUrl?intentUrl:schemeUrl);}
  setTimeout(function(){
    try{window.location.href=isAndroid&&intentUrl?intentUrl:schemeUrl;}catch(_){}
  },220);
})();
<\/script>` : ""}
</body>
</html>`;
    const csp = [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "img-src 'self' data:",
      "base-uri 'none'",
      "frame-ancestors 'none'"
    ].join("; ");
    return new Response(html, {
      status: statusCode,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": csp,
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
      }
    });
  }

  var OAUTH_BIND_COOKIE_NAME = "__Host-osmium_oauth_bind";

  function parseCookieHeader(request) {
    const raw = request?.headers?.get("Cookie") || "";
    const map = Object.create(null);
    if (!raw) return map;
    for (const part of raw.split(";")) {
      const idx = part.indexOf("=");
      if (idx <= 0) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      if (k) map[k] = v;
    }
    return map;
  }

  function formatOAuthBindCookie(state, nonce, maxAgeSec = 600) {
    return `${OAUTH_BIND_COOKIE_NAME}=${state}.${nonce}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${Math.max(0, Math.floor(maxAgeSec))}`;
  }

  function clearOAuthBindCookie() {
    return `${OAUTH_BIND_COOKIE_NAME}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
  }

  async function computePkceChallenge(verifier) {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(String(verifier || "")));
    return toBase64Url(new Uint8Array(digest));
  }

  function renderOAuthResultPage({
    ok,
    provider = "",
    platform = "",
    state = "",
    intent = "login",
    message = "",
    clearBindCookie = false
  }) {
    const nonce = toBase64Url(randomBytes(16));
    const providerLabel = provider === "google" ? "Google" : provider === "qq" ? "QQ" : provider === "wechat" ? "\u5FAE\u4FE1" : "\u8D26\u53F7";
    const isBind = intent === "bind";
    const defaultTitle = isBind ? ok ? `${providerLabel}\u7ED1\u5B9A\u6210\u529F` : `${providerLabel}\u7ED1\u5B9A\u5931\u8D25` : ok ? `${providerLabel}\u767B\u5F55\u6210\u529F` : `${providerLabel}\u767B\u5F55\u5931\u8D25`;
    const safeTitle = escapeHtmlAttr(defaultTitle);
    const isWebHint = platform === "web";
    const safeDesc = escapeHtmlAttr(
      message || (ok ? isWebHint ? "\u8BF7\u8FD4\u56DEOsmium Web\u7EE7\u7EED\u4F7F\u7528" : "\u8BF7\u8FD4\u56DEOsmium\u7EE7\u7EED\u4F7F\u7528" : isWebHint ? "\u8BF7\u8FD4\u56DEOsmium Web\u91CD\u8BD5" : "\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5")
    );
    const appReturnUrl = `${QR_APP_SCHEME}://oauth-done?state=${encodeURIComponent(state || "")}&ok=${ok ? "1" : "0"}&intent=${encodeURIComponent(intent || "login")}`;
    const safeReturnHref = escapeHtmlAttr(appReturnUrl);
    const jsonReturnUrl = safeJsonForScript(appReturnUrl);
    const webPostPayload = safeJsonForScript({
      type: "osmium-oauth-done",
      state: String(state || ""),
      ok: Boolean(ok)
    });
    const isAndroidHint = platform === "android";
    const statusIconSvg = ok ? `<svg class="icon ok" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M8.5 12.5l2.5 2.5 5-5.5"/></svg>` : `<svg class="icon err" viewBox="0 0 24 24" width="44" height="44" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M15 9l-6 6M9 9l6 6"/></svg>`;
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<link rel="icon" type="image/png" href="/assets/logo.png?v=2">
<title>${safeTitle} - Osmium</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#ffffff;--text:#181b20;--sub:#646b77;--accent:#0067c0;--ok:#107c10;--err:#d13438}
@media(prefers-color-scheme:dark){:root{--bg:#111315;--text:#f3f5f8;--sub:#9ba3af;--accent:#4cc2ff;--ok:#6ccb5f;--err:#ff6b72}}
*{box-sizing:border-box}
html,body{margin:0;padding:0;min-height:100%;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;background:var(--bg);color:var(--text)}
body{display:flex;align-items:center;justify-content:center;padding:32px 24px;text-align:center}
main{max-width:380px}
.icon{display:block;margin:0 auto 14px}
.icon.ok{color:var(--ok)}
.icon.err{color:var(--err)}
h1{margin:0 0 8px;font-size:20px;font-weight:600;line-height:1.35}
p{margin:0;font-size:14px;line-height:1.55;color:var(--sub)}
a{display:inline-block;margin-top:16px;font-size:14px;font-weight:500;color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
</style>
</head>
<body>
<main>
${statusIconSvg}
<h1>${safeTitle}</h1>
<p>${safeDesc}</p>
${isAndroidHint ? `<a href="${safeReturnHref}">\u8FD4\u56DEOsmium</a>` : ""}
</main>
${isAndroidHint ? `<script nonce="${nonce}">
(function(){
  setTimeout(function(){
    try{window.location.href=${jsonReturnUrl};}catch(_){}
  },250);
})();
<\/script>` : isWebHint ? `<script nonce="${nonce}">
(function(){
  try{if(window.opener){window.opener.postMessage(${webPostPayload},'https://web.osmiumremote.org');}}catch(_){}
  setTimeout(function(){try{window.close();}catch(_){}},450);
})();
<\/script>` : ""}
</body>
</html>`;
    const csp = [
      "default-src 'none'",
      `script-src 'nonce-${nonce}'`,
      `style-src 'nonce-${nonce}'`,
      "img-src 'self' data:",
      "base-uri 'none'",
      "frame-ancestors 'none'"
    ].join("; ");
    const respHeaders = {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": csp,
      "Cache-Control": "no-store, no-cache, must-revalidate, private",
      "Pragma": "no-cache",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
    };
    if (clearBindCookie) {
      respHeaders["Set-Cookie"] = clearOAuthBindCookie();
    }
    return new Response(html, {
      status: ok ? 200 : 400,
      headers: respHeaders
    });
  }

  function parseQqJsonOrForm(rawText) {
    const text = String(rawText || "").trim();
    if (!text) return null;
    if (text.startsWith("{")) {
      try {
        return JSON.parse(text);
      } catch {
      }
    }
    const cbMatch = text.match(/callback\s*\(\s*(\{[\s\S]*\})\s*\)/i);
    if (cbMatch) {
      try {
        return JSON.parse(cbMatch[1]);
      } catch {
      }
    }
    if (text.includes("=")) {
      const params = new URLSearchParams(text);
      const obj = {};
      for (const [k, v] of params.entries()) obj[k] = v;
      return obj;
    }
    return null;
  }

  function bytesToBase64Standard(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let binary = "";
    const chunkSize = 32768;
    for (let i = 0; i < arr.length; i += chunkSize) {
      binary += String.fromCharCode(...arr.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function isAllowedOAuthAvatarUrl(rawUrl) {
    let u;
    try {
      u = new URL(rawUrl);
    } catch {
      return null;
    }
    if (u.protocol !== "https:") return null;
    if (u.username || u.password) return null;
    if (u.port && u.port !== "443") return null;
    const host = u.hostname.toLowerCase();
    const allowedSuffixes = [
      ".googleusercontent.com",
      ".ggpht.com",
      ".qlogo.cn",
      ".qpic.cn"
    ];
    const allowedExact = new Set([
      "googleusercontent.com",
      "ggpht.com",
      "qlogo.cn",
      "qpic.cn"
    ]);
    const hostAllowed = allowedExact.has(host) || allowedSuffixes.some((s) => host.endsWith(s));
    if (!hostAllowed) return null;
    return u.toString();
  }

  async function fetchOAuthAvatarDataUri(rawUrl) {
    if (typeof rawUrl !== "string" || !rawUrl.trim() || rawUrl.length > 1024) return null;
    let urlStr = rawUrl.trim();
    if (urlStr.startsWith("http://")) {
      urlStr = "https://" + urlStr.slice(7);
    }
    let safeUrl = isAllowedOAuthAvatarUrl(urlStr);
    if (!safeUrl) return null;
    if (safeUrl.includes("googleusercontent.com") && /=s\d+(-c)?$/.test(safeUrl)) {
      safeUrl = safeUrl.replace(/=s\d+(-c)?$/, "=s128-c");
    } else if (safeUrl.includes("thirdwx.qlogo.cn") && safeUrl.endsWith("/0")) {
      safeUrl = safeUrl.slice(0, -2) + "/132";
    }
    try {
      let currentUrl = safeUrl;
      let resp = null;
      for (let hop = 0; hop < 3; hop++) {
        resp = await fetch(currentUrl, {
          method: "GET",
          redirect: "manual",
          signal: AbortSignal.timeout(5e3)
        });
        if (resp.status >= 300 && resp.status < 400) {
          const loc = resp.headers.get("location");
          try {
            await resp.body?.cancel();
          } catch {
          }
          if (!loc) return null;
          let nextResolved;
          try {
            nextResolved = new URL(loc, currentUrl).toString();
          } catch {
            return null;
          }
          if (nextResolved.startsWith("http://")) {
            nextResolved = "https://" + nextResolved.slice(7);
          }
          const validatedNext = isAllowedOAuthAvatarUrl(nextResolved);
          if (!validatedNext) return null;
          currentUrl = validatedNext;
          resp = null;
          continue;
        }
        break;
      }
      if (!resp || !resp.ok || !resp.body) return null;
      const ct = String(resp.headers.get("content-type") || "").toLowerCase();
      let mime = "";
      if (ct.includes("image/jpeg") || ct.includes("image/jpg")) mime = "image/jpeg";
      else if (ct.includes("image/png")) mime = "image/png";
      else if (ct.includes("image/webp")) mime = "image/webp";
      else {
        try {
          await resp.body.cancel();
        } catch {
        }
        return null;
      }
      const cl = resp.headers.get("content-length");
      if (cl !== null) {
        const declared = Number(cl);
        if (Number.isFinite(declared) && declared > MAX_AVATAR_BYTES) {
          try {
            await resp.body.cancel();
          } catch {
          }
          return null;
        }
      }
      const reader = resp.body.getReader();
      const chunks = [];
      let total = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value || value.byteLength === 0) continue;
          total += value.byteLength;
          if (total > MAX_AVATAR_BYTES) {
            await reader.cancel().catch(() => {
            });
            return null;
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      if (total < 16 || total > MAX_AVATAR_BYTES) return null;
      const buf = new Uint8Array(total);
      let offset = 0;
      for (const c of chunks) {
        buf.set(c, offset);
        offset += c.byteLength;
      }
      const dataUri = `data:${mime};base64,${bytesToBase64Standard(buf)}`;
      const checked = validateAndCheckAvatarDataUri(dataUri);
      return checked.ok ? checked.value : null;
    } catch {
      return null;
    }
  }

  function buildOAuthAuthorizeUrl(provider, provCfg, platform, state, codeChallenge = "") {
    if (provider === "google") {
      const qp2 = new URLSearchParams({
        client_id: provCfg.clientId,
        redirect_uri: provCfg.redirectUri,
        response_type: "code",
        scope: "openid email profile",
        state,
        prompt: "select_account"
      });
      if (codeChallenge) {
        qp2.set("code_challenge", codeChallenge);
        qp2.set("code_challenge_method", "S256");
      }
      return `https://accounts.google.com/o/oauth2/v2/auth?${qp2.toString()}`;
    }
    if (provider === "qq") {
      const qp2 = new URLSearchParams({
        response_type: "code",
        client_id: provCfg.clientId,
        redirect_uri: provCfg.redirectUri,
        scope: "get_user_info",
        state
      });
      if (platform === "android") qp2.set("display", "mobile");
      return `https://graph.qq.com/oauth2.0/authorize?${qp2.toString()}`;
    }
    const qp = new URLSearchParams({
      appid: provCfg.clientId,
      redirect_uri: provCfg.redirectUri,
      response_type: "code",
      scope: provCfg.useMobile ? "snsapi_userinfo" : "snsapi_login",
      state
    });
    const wxBase = provCfg.useMobile ? "https://open.weixin.qq.com/connect/oauth2/authorize" : "https://open.weixin.qq.com/connect/qrconnect";
    return `${wxBase}?${qp.toString()}#wechat_redirect`;
  }

  function getOAuthProviderRuntimeConfig(cfg, provider, origin, platform) {
    if (provider === "google") {
      const clientId = cfg.oauth.google.clientId;
      const clientSecret = cfg.oauth.google.clientSecret;
      const redirectUri = cfg.oauth.google.redirectUri || `${origin}/api/auth/oauth/google/callback`;
      return {
        configured: Boolean(clientId && clientSecret),
        clientId,
        clientSecret,
        redirectUri
      };
    }
    if (provider === "qq") {
      const clientId = cfg.oauth.qq.appId;
      const clientSecret = cfg.oauth.qq.appKey;
      const redirectUri = cfg.oauth.qq.redirectUri || `${origin}/api/auth/oauth/qq/callback`;
      return {
        configured: Boolean(clientId && clientSecret),
        clientId,
        clientSecret,
        redirectUri
      };
    }
    if (provider === "wechat") {
      const useMobile = platform === "android" && cfg.oauth.wechat.mobileAppId && cfg.oauth.wechat.mobileAppSecret;
      const clientId = useMobile ? cfg.oauth.wechat.mobileAppId : cfg.oauth.wechat.appId;
      const clientSecret = useMobile ? cfg.oauth.wechat.mobileAppSecret : cfg.oauth.wechat.appSecret;
      const redirectUri = cfg.oauth.wechat.redirectUri || `${origin}/api/auth/oauth/wechat/callback`;
      return {
        configured: Boolean(clientId && clientSecret),
        clientId,
        clientSecret,
        redirectUri,
        useMobile: Boolean(useMobile)
      };
    }
    return {
      configured: false,
      clientId: "",
      clientSecret: "",
      redirectUri: ""
    };
  }

  async function exchangeOAuthCodeForProfile(provider, code, provCfg, codeVerifier = "") {
    if (provider === "google") {
      const tokenParams = {
        code,
        client_id: provCfg.clientId,
        client_secret: provCfg.clientSecret,
        redirect_uri: provCfg.redirectUri,
        grant_type: "authorization_code"
      };
      if (codeVerifier) {
        tokenParams.code_verifier = codeVerifier;
      }
      const tokenBody = new URLSearchParams(tokenParams);
      const tokResp = await fetch("https://oauth2.googleapis.com/token", {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: tokenBody.toString(),
        signal: AbortSignal.timeout(1e4)
      });
      if (!tokResp.ok) throw new AppError(502, ERR.OAUTH_FAILED);
      const tokJson = await tokResp.json();
      const accessToken = typeof tokJson?.access_token === "string" ? tokJson.access_token : "";
      if (!accessToken) throw new AppError(502, ERR.OAUTH_FAILED);
      const infoResp = await fetch("https://openidconnect.googleapis.com/v1/userinfo", {
        method: "GET",
        headers: {
          Authorization: `Bearer ${accessToken}`
        },
        signal: AbortSignal.timeout(1e4)
      });
      if (!infoResp.ok) throw new AppError(502, ERR.OAUTH_FAILED);
      const info = await infoResp.json();
      const sub = typeof info?.sub === "string" ? info.sub.trim() : "";
      if (!sub) throw new AppError(502, ERR.OAUTH_FAILED);
      const rawEmail = typeof info?.email === "string" ? info.email.trim().toLowerCase() : "";
      const emailVerified = info?.email_verified === true || info?.email_verified === "true";
      const validEmail = emailVerified && EMAIL_RE.test(rawEmail) ? rawEmail : "";
      const rawName = typeof info?.name === "string" ? info.name.trim() : "";
      const rawPicture = typeof info?.picture === "string" ? info.picture.trim() : "";
      return {
        providerUid: sub,
        email: validEmail,
        hasEmail: Boolean(validEmail),
        username: rawName,
        avatarUrl: rawPicture
      };
    }
    if (provider === "qq") {
      const tokUrl = `https://graph.qq.com/oauth2.0/token?grant_type=authorization_code&client_id=${encodeURIComponent(provCfg.clientId)}&client_secret=${encodeURIComponent(provCfg.clientSecret)}&code=${encodeURIComponent(code)}&redirect_uri=${encodeURIComponent(provCfg.redirectUri)}&fmt=json`;
      const tokResp = await fetch(tokUrl, {
        method: "GET",
        signal: AbortSignal.timeout(1e4)
      });
      if (!tokResp.ok) throw new AppError(502, ERR.OAUTH_FAILED);
      const tokData = parseQqJsonOrForm(await tokResp.text());
      const accessToken = typeof tokData?.access_token === "string" ? tokData.access_token.trim() : "";
      if (!accessToken) throw new AppError(502, ERR.OAUTH_FAILED);
      const meResp = await fetch(`https://graph.qq.com/oauth2.0/me?access_token=${encodeURIComponent(accessToken)}&unionid=1&fmt=json`, {
        method: "GET",
        signal: AbortSignal.timeout(1e4)
      });
      if (!meResp.ok) throw new AppError(502, ERR.OAUTH_FAILED);
      const meData = parseQqJsonOrForm(await meResp.text());
      const openid = typeof meData?.openid === "string" ? meData.openid.trim() : "";
      const unionid = typeof meData?.unionid === "string" ? meData.unionid.trim() : "";
      if (!openid) throw new AppError(502, ERR.OAUTH_FAILED);
      let nickname = "";
      let avatarUrl = "";
      try {
        const uResp = await fetch(
          `https://graph.qq.com/user/get_user_info?access_token=${encodeURIComponent(accessToken)}&oauth_consumer_key=${encodeURIComponent(provCfg.clientId)}&openid=${encodeURIComponent(openid)}`,
          {
            method: "GET",
            signal: AbortSignal.timeout(1e4)
          }
        );
        if (uResp.ok) {
          const uJson = await uResp.json();
          nickname = typeof uJson?.nickname === "string" ? uJson.nickname.trim() : "";
          avatarUrl = typeof uJson?.figureurl_qq_2 === "string" && uJson.figureurl_qq_2.trim() ? uJson.figureurl_qq_2.trim() : typeof uJson?.figureurl_qq_1 === "string" ? uJson.figureurl_qq_1.trim() : "";
        }
      } catch {
      }
      return {
        providerUid: unionid || openid,
        email: "",
        hasEmail: false,
        username: nickname,
        avatarUrl
      };
    }
    if (provider === "wechat") {
      const tokUrl = `https://api.weixin.qq.com/sns/oauth2/access_token?appid=${encodeURIComponent(provCfg.clientId)}&secret=${encodeURIComponent(provCfg.clientSecret)}&code=${encodeURIComponent(code)}&grant_type=authorization_code`;
      const tokResp = await fetch(tokUrl, {
        method: "GET",
        signal: AbortSignal.timeout(1e4)
      });
      if (!tokResp.ok) throw new AppError(502, ERR.OAUTH_FAILED);
      const tokJson = await tokResp.json();
      const accessToken = typeof tokJson?.access_token === "string" ? tokJson.access_token.trim() : "";
      const openid = typeof tokJson?.openid === "string" ? tokJson.openid.trim() : "";
      const unionid = typeof tokJson?.unionid === "string" ? tokJson.unionid.trim() : "";
      if (!accessToken || !openid) throw new AppError(502, ERR.OAUTH_FAILED);
      let nickname = "";
      let avatarUrl = "";
      let resolvedUid = unionid || openid;
      try {
        const uResp = await fetch(
          `https://api.weixin.qq.com/sns/userinfo?access_token=${encodeURIComponent(accessToken)}&openid=${encodeURIComponent(openid)}&lang=zh_CN`,
          {
            method: "GET",
            signal: AbortSignal.timeout(1e4)
          }
        );
        if (uResp.ok) {
          const uJson = await uResp.json();
          if (typeof uJson?.unionid === "string" && uJson.unionid.trim()) {
            resolvedUid = uJson.unionid.trim();
          }
          nickname = typeof uJson?.nickname === "string" ? uJson.nickname.trim() : "";
          avatarUrl = typeof uJson?.headimgurl === "string" ? uJson.headimgurl.trim() : "";
        }
      } catch {
      }
      return {
        providerUid: resolvedUid,
        email: "",
        hasEmail: false,
        username: nickname,
        avatarUrl
      };
    }
    throw new AppError(400, ERR.OAUTH_PROVIDER_INVALID);
  }

  var usedGeetestLots =   new Map();
  var inFlightGeetestLots =   new Set();

  async function verifyGeetestV4(captchaId, captchaKey, params) {
    if (!captchaId || !captchaKey) {
      throw new AppError(503, ERR.GEETEST_NOT_CONFIGURED);
    }
    const lotNumber = typeof params.lot_number === "string" ? params.lot_number.trim() : "";
    const captchaOutput = typeof params.captcha_output === "string" ? params.captcha_output.trim() : "";
    const passToken = typeof params.pass_token === "string" ? params.pass_token.trim() : "";
    const genTime = typeof params.gen_time === "string" ? params.gen_time.trim() : "";
    if (!lotNumber || lotNumber.length > 128 || !captchaOutput || captchaOutput.length > 2048 || !passToken || passToken.length > 512 || !/^\d{10,16}$/.test(genTime)) {
      throw new AppError(403, ERR.CAPTCHA_FAILED);
    }
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1e3);
    if (Math.abs(nowSec - Number(genTime)) > 300) {
      throw new AppError(403, ERR.CAPTCHA_FAILED);
    }
    const prevLotExp = usedGeetestLots.get(lotNumber) || 0;
    if (prevLotExp > nowMs || inFlightGeetestLots.has(lotNumber)) {
      throw new AppError(403, ERR.CAPTCHA_FAILED);
    }
    inFlightGeetestLots.add(lotNumber);
    try {
      const signToken = await hmacSha256RawHex(captchaKey, lotNumber);
      const body = new URLSearchParams({
        lot_number: lotNumber,
        captcha_output: captchaOutput,
        pass_token: passToken,
        gen_time: genTime,
        sign_token: signToken
      });
      let resp;
      try {
        resp = await fetch(`https://gcaptcha4.geetest.com/validate?captcha_id=${encodeURIComponent(captchaId)}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded"
          },
          body: body.toString(),
          signal: AbortSignal.timeout(8e3)
        });
      } catch {
        throw new AppError(502, ERR.CAPTCHA_UPSTREAM_ERROR);
      }
      if (!resp.ok) {
        throw new AppError(502, ERR.CAPTCHA_UPSTREAM_ERROR);
      }
      let data;
      try {
        data = await resp.json();
      } catch {
        throw new AppError(502, ERR.CAPTCHA_UPSTREAM_ERROR);
      }
      if (typeof data !== "object" || data === null || !("result" in data) || data.result !== "success") {
        throw new AppError(403, ERR.CAPTCHA_FAILED);
      }
      if (usedGeetestLots.size > 4096) {
        for (const [k, exp] of usedGeetestLots) {
          if (exp <= nowMs) usedGeetestLots.delete(k);
        }
        evictOldestEntries(usedGeetestLots, 4096);
      }
      usedGeetestLots.set(lotNumber, Date.now() + 36e4);
    } finally {
      inFlightGeetestLots.delete(lotNumber);
    }
  }

  function isSmtpConfigured(env) {
    return Boolean(
      env?.SMTP_UPSTREAM_ROUTER || env?.SMTP_HOST && String(env.SMTP_HOST).trim() && env?.SMTP_USER && String(env.SMTP_USER).trim() && env?.SMTP_PASS && String(env.SMTP_PASS).trim()
    );
  }

  function toBase64Utf8(str) {
    const bytes = encoder2.encode(str);
    let binary = "";
    const chunkSize = 32768;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function wrapBase64(b64, width = 76) {
    const lines = [];
    for (let i = 0; i < b64.length; i += width) {
      lines.push(b64.slice(i, i + width));
    }
    return lines.join("\r\n");
  }

  function withTimeout(promise, ms) {
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
      timer = setTimeout(() => {
        reject(new AppError(504, ERR.SMTP_TIMEOUT));
      }, ms);
    });
    return Promise.race([promise, timeoutPromise]).finally(() => clearTimeout(timer));
  }

  var OTP_EMAIL_TEMPLATES = {
    release_login: {
      subjectTag: "版本发布登录验证码",
      headline: "版本发布登录验证",
      description: () => "请在版本发布控制台输入下方验证码。如非本人操作，请忽略此邮件。",
      plainText: (otp, ttl) => `你的版本发布登录验证码为${otp}，${ttl}分钟内有效。`
    },
    release_approval: {
      subjectTag: "版本发布待审批",
      headline: "有变更等待审批",
      description: () => "协作者提交了一项变更。请登录版本发布控制台查看详情并决定是否批准。",
      plainText: (_otp, _ttl, url) => `请登录版本发布控制台审批待处理变更。\n${url}`
    },
    register: {
      subjectTag: "\u6CE8\u518C\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u6CE8\u518C\u90AE\u7BB1\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u5728 ${app} \u4F7F\u7528\u8BE5\u90AE\u7BB1\u6CE8\u518C\u8D26\u53F7\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u5B8C\u6210\u6CE8\u518C\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u7684\u6CE8\u518C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "plainText")
    },
    reset: {
      subjectTag: "\u91CD\u7F6E\u5BC6\u7801\u9A8C\u8BC1\u7801",
      headline: "\u91CD\u7F6E\u5BC6\u7801\u5B89\u5168\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u91CD\u7F6E ${app} \u8D26\u53F7\u5BC6\u7801\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u7EE7\u7EED\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7533\u8BF7\u91CD\u7F6E\u8D26\u53F7\u5BC6\u7801\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "plainText")
    },
    lock: {
      subjectTag: "\u9501\u5B9A\u8D26\u6237\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u9501\u5B9A\u8D26\u6237\u5B89\u5168\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u7533\u8BF7\u9501\u5B9A ${app} \u8D26\u6237\u7684\u8BF7\u6C42\u3002\u9501\u5B9A\u540E\u5C06\u7981\u6B62\u53D1\u8D77\u8FDC\u63A7\u4E0E\u4FEE\u6539\u8D26\u6237\u914D\u7F6E\uFF0C\u53EA\u6709\u624B\u52A8\u89E3\u9501\u5E76\u901A\u8FC7\u90AE\u7BB1\u9A8C\u8BC1\u624D\u53EF\u7EE7\u7EED\u6B63\u5E38\u4F7F\u7528\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7533\u8BF7\u9501\u5B9A\u8D26\u6237\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u9501\u5B9A\u540E\u5C06\u7981\u6B62\u53D1\u8D77\u8FDC\u63A7\u4E0E\u4FEE\u6539\u8D26\u6237\u914D\u7F6E\uFF0C\u9700\u624B\u52A8\u901A\u8FC7\u90AE\u7BB1\u9A8C\u8BC1\u89E3\u9501\u624D\u53EF\u6062\u590D\u3002\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002`, "plainText")
    },
    unlock: {
      subjectTag: "\u89E3\u9501\u8D26\u6237\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u89E3\u9664\u8D26\u6237\u9501\u5B9A\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u7533\u8BF7\u89E3\u9664 ${app} \u8D26\u6237\u9501\u5B9A\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u6062\u590D\u6B63\u5E38\u4F7F\u7528\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u4FEE\u6539\u8D26\u53F7\u5BC6\u7801\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7533\u8BF7\u89E3\u9664\u8D26\u6237\u9501\u5B9A\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u4FEE\u6539\u5BC6\u7801\u3002`, "plainText")
    },
    change_email: {
      subjectTag: "\u66F4\u6362\u7ED1\u5B9A\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u66F4\u6362\u7ED1\u5B9A\u90AE\u7BB1\u5B89\u5168\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u5728 ${app} \u66F4\u6362\u7ED1\u5B9A\u90AE\u7BB1\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u5B8C\u6210\u90AE\u7BB1\u7ED1\u5B9A\u53D8\u66F4\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7533\u8BF7\u66F4\u6362\u7ED1\u5B9A\u90AE\u7BB1\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "plainText")
    },
    set_password: {
      subjectTag: "\u8BBE\u7F6E\u767B\u5F55\u5BC6\u7801\u9A8C\u8BC1\u7801",
      headline: "\u8BBE\u7F6E\u767B\u5F55\u5BC6\u7801\u5B89\u5168\u9A8C\u8BC1",
      description:   __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u4E3A${app}\u8D26\u53F7\u8BBE\u7F6E\u767B\u5F55\u5BC6\u7801\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B96\u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u5B8C\u6210\u8BBE\u7F6E\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "description"),
      plainText:   __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u4E3A\u8D26\u53F7\u8BBE\u7F6E\u767B\u5F55\u5BC6\u7801\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F${ttlMin}\u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "plainText")
    },
    login_key: {
      subjectTag: "\u521B\u5EFA\u767B\u5F55\u5BC6\u94A5\u9A8C\u8BC1\u7801",
      headline: "\u521B\u5EFA\u767B\u5F55\u5BC6\u94A5\u5B89\u5168\u9A8C\u8BC1",
      description: __name2((app) => `\u6211\u4EEC\u6536\u5230\u60A8\u4E3A${app}\u8D26\u53F7\u521B\u5EFA\u767B\u5F55\u5BC6\u94A5\u7684\u8BF7\u6C42\u3002\u8BF7\u5728\u5BA2\u6237\u7AEF\u8F93\u5165\u4E0B\u65B96\u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u5B8C\u6210\u521B\u5EFA\uFF1B\u5982\u679C\u8FD9\u4E0D\u662F\u60A8\u672C\u4EBA\u7684\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "description"),
      plainText: __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u4E3A\u8D26\u53F7\u521B\u5EFA\u767B\u5F55\u5BC6\u94A5\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F${ttlMin}\u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "plainText")
    },
    recovery_login: {
      subjectTag: "\u4FDD\u5BC6\u90AE\u7BB1\u767B\u5F55\u9A8C\u8BC1\u7801",
      headline: "\u4FDD\u5BC6\u90AE\u7BB1\u5B89\u5168\u767B\u5F55\u9A8C\u8BC1",
      description: __name2((app) => `\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u4F7F\u7528\u4FDD\u5BC6\u90AE\u7BB1\u767B\u5F55 ${app} \u8D26\u53F7\uFF1B\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "description"),
      plainText: __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u4F7F\u7528\u4FDD\u5BC6\u90AE\u7BB1\u767B\u5F55\u8D26\u53F7\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "plainText")
    },
    bind_recovery_email: {
      subjectTag: "\u7ED1\u5B9A\u4FDD\u5BC6\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u7ED1\u5B9A\u4FDD\u5BC6\u90AE\u7BB1\u5B89\u5168\u9A8C\u8BC1",
      description: __name2((app) => `\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u5C06\u8BE5\u90AE\u7BB1\u7ED1\u5B9A\u4E3A ${app} \u8D26\u53F7\u7684\u4FDD\u5BC6\u90AE\u7BB1\uFF1B\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\uFF0C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "description"),
      plainText: __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7ED1\u5B9A\u4FDD\u5BC6\u90AE\u7BB1\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u5FFD\u7565\u6B64\u90AE\u4EF6\u3002`, "plainText")
    },
    remove_recovery_email: {
      subjectTag: "\u79FB\u9664\u4FDD\u5BC6\u90AE\u7BB1\u9A8C\u8BC1\u7801",
      headline: "\u79FB\u9664\u4FDD\u5BC6\u90AE\u7BB1\u5B89\u5168\u9A8C\u8BC1",
      description: __name2((app) => `\u8F93\u5165\u4E0B\u65B9 6 \u4F4D\u6570\u5B57\u9A8C\u8BC1\u7801\u4EE5\u79FB\u9664 ${app} \u8D26\u53F7\u7684\u4FDD\u5BC6\u90AE\u7BB1\uFF1B\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\uFF0C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "description"),
      plainText: __name2((otp, ttlMin) => `\u60A8\u6B63\u5728\u7533\u8BF7\u79FB\u9664\u4FDD\u5BC6\u90AE\u7BB1\uFF0C\u9A8C\u8BC1\u7801\u4E3A\uFF1A${otp}
\u6709\u6548\u671F ${ttlMin} \u5206\u949F\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002\u82E5\u975E\u672C\u4EBA\u64CD\u4F5C\u8BF7\u7ACB\u5373\u68C0\u67E5\u8D26\u53F7\u5B89\u5168\u3002`, "plainText")
    }
  };

  function buildOtpEmailMessage({
    appName,
    purpose,
    email,
    otp,
    ttlMinutes = 10,
    actionUrl = ""
  }) {
    const brand = appName && String(appName).trim() ? String(appName).trim() : "Osmium";
    const normalizedPurpose = purpose === "reset_password" ? "reset" : purpose === "lock_account" ? "lock" : purpose === "unlock_account" ? "unlock" : purpose;
    const tpl = OTP_EMAIL_TEMPLATES[normalizedPurpose] || OTP_EMAIL_TEMPLATES.register;
    const safeApp = escapeHtmlAttr(brand);
    const safeHeadline = escapeHtmlAttr(tpl.headline);
    const safeDesc = escapeHtmlAttr(tpl.description(brand));
    const safeEmail = escapeHtmlAttr(email);
    const safeOtp = escapeHtmlAttr(otp);
    const safeTtl = Math.max(1, Math.trunc(ttlMinutes));
    const year = (  new Date()).getUTCFullYear();
    const subject = `[${brand}] ${tpl.subjectTag}`;
    const body = tpl.plainText(otp, safeTtl, actionUrl);
    const html = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<meta name="supported-color-schemes" content="light">
<title>${safeApp} - ${safeHeadline}</title>
</head>
<body style="margin:0;padding:0;background-color:#ffffff;color:#202124;-webkit-font-smoothing:antialiased;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="width:100%;background-color:#ffffff;">
  <tr>
    <td align="center" style="padding:28px 14px;">
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:516px;width:100%;background-color:#ffffff;border:1px solid #dadce0;border-radius:8px;border-collapse:separate;">
        <tr>
          <td style="padding:40px 28px 36px 28px;text-align:center;font-family:'Google Sans',Roboto,'PingFang SC','Microsoft YaHei','Helvetica Neue',Arial,sans-serif;">
            <div style="margin:0 0 18px 0;text-align:center;">
              <img src="${APP_LOGO_URL}" alt="${safeApp}" width="52" height="52" style="display:block;margin:0 auto 8px auto;width:52px;height:52px;border:0;outline:none;text-decoration:none;border-radius:10px;" />
              <div style="font-size:15px;line-height:20px;font-weight:600;color:#202124;letter-spacing:0.2px;">${safeApp}</div>
            </div>
            <h1 style="margin:0 0 14px 0;font-size:22px;line-height:30px;font-weight:400;color:#202124;">${safeHeadline}</h1>
            <div style="margin:0 0 22px 0;font-size:14px;line-height:20px;color:#3c4043;">
              <span style="color:#3c4043;">${safeEmail}</span>
            </div>
            <div style="border-top:1px solid #dadce0;font-size:0;line-height:0;margin:0 0 24px 0;">&nbsp;</div>
            <p style="margin:0 0 26px 0;font-size:14px;line-height:22px;color:#202124;text-align:center;">${safeDesc}</p>
            ${actionUrl ? `<div style="margin:0 0 22px 0;text-align:center;"><a href="${escapeHtmlAttr(actionUrl)}" style="display:inline-block;background-color:#0b57d0;color:#fff;padding:12px 30px;border-radius:24px;text-decoration:none;">查看待审批变更</a></div>` : `<div style="margin:0 0 22px 0;text-align:center;">
              <span style="display:inline-block;background-color:#0b57d0;color:#ffffff;font-size:22px;font-weight:600;line-height:28px;letter-spacing:6px;padding:12px 32px;border-radius:24px;font-family:'Google Sans',Roboto,'Segoe UI',Arial,monospace;">${safeOtp}</span>
            </div>
            <div style="margin:0;font-size:12px;line-height:18px;color:#5f6368;">
              \u8BE5\u9A8C\u8BC1\u7801\u5C06\u5728 <span style="color:#1a73e8;font-weight:500;">${safeTtl} \u5206\u949F</span>\u540E\u5931\u6548\uFF0C\u8BF7\u52FF\u6CC4\u9732\u7ED9\u4ED6\u4EBA\u3002
            </div>`}
          </td>
        </tr>
      </table>
      <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:516px;width:100%;margin:14px auto 0 auto;">
        <tr>
          <td style="text-align:center;font-family:'Google Sans',Roboto,'PingFang SC','Microsoft YaHei','Helvetica Neue',Arial,sans-serif;font-size:11px;line-height:18px;color:#70757a;">
            <div>\u6211\u4EEC\u5411\u60A8\u53D1\u9001\u8FD9\u5C01\u7535\u5B50\u90AE\u4EF6\uFF0C\u76EE\u7684\u662F\u8BA9\u60A8\u4E86\u89E3\u5E76\u786E\u8BA4\u60A8\u7684 ${safeApp} \u8D26\u53F7\u4E0E\u8FDC\u63A7\u5B89\u5168\u64CD\u4F5C\u3002</div>
            <div style="margin-top:4px;">&copy; ${year} ${safeApp}</div>
          </td>
        </tr>
      </table>
    </td>
  </tr>
</table>
</body>
</html>`;
    return {
      subject,
      body,
      html
    };
  }

  async function sendEmailSmtp(smtpConfig, {
    to,
    subject,
    body,
    html = ""
  }) {
    const senderEmail = smtpConfig.from ?? smtpConfig.user;
    if (/[\r\n\0]/.test(smtpConfig.user) || /[\r\n\0<>]/.test(senderEmail) || /[\r\n\0]/.test(smtpConfig.fromName) || /[\r\n\0<>]/.test(to) || /[\r\n\0]/.test(subject)) {
      throw new AppError(400, ERR.INVALID_EMAIL_HEADER);
    }
    const senderDomain = senderEmail.includes("@") ? senderEmail.split("@")[1] : "worker.local";
    const ehloDomain = /^[a-zA-Z0-9.-]+$/.test(senderDomain) ? senderDomain : "worker.local";
    const socket = connect({
      hostname: smtpConfig.host,
      port: smtpConfig.port
    }, {
      secureTransport: smtpConfig.transport === "plain" ? "off" : "on",
      allowHalfOpen: false
    });
    let lineReader = null;
    let writer = null;
    let submitted = false;
    let permanentRejection = false;
    const writeCmd =   __name2((cmd) => writer.write(encoder2.encode(`${cmd}\r
`)), "writeCmd");
    const expectCode =   __name2(async (codes) => {
      const res = await lineReader.readResponse();
      if (!codes.includes(res.code)) {
        permanentRejection = res.code >= 500;
        throw new AppError(502, ERR.SMTP_SEND_FAILED);
      }
      return res;
    }, "expectCode");
    try {
      await withTimeout(socket.opened, 1e4);
      lineReader = new SmtpLineReader(socket.readable);
      writer = socket.writable.getWriter();
      await withTimeout(
        (async () => {
          await expectCode([220]);
          await writeCmd(`EHLO ${ehloDomain}`);
          const ehloRes = await expectCode([250]);
          const caps = ehloRes.lines.join(" ").toUpperCase();
          const supportsPlain = /\bAUTH\b[^\n]*\bPLAIN\b/.test(caps);
          const supportsLogin = /\bAUTH\b[^\n]*\bLOGIN\b/.test(caps);
          if (supportsPlain || !supportsLogin) {
            await writeCmd(`AUTH PLAIN ${toBase64Utf8(`\0${smtpConfig.user}\0${smtpConfig.pass}`)}`);
            const authRes = await lineReader.readResponse();
            if (authRes.code !== 235) {
              if (supportsLogin) {
                await writeCmd("AUTH LOGIN");
                await expectCode([334]);
                await writeCmd(toBase64Utf8(smtpConfig.user));
                await expectCode([334]);
                await writeCmd(toBase64Utf8(smtpConfig.pass));
                await expectCode([235]);
              } else {
                permanentRejection = authRes.code >= 500;
                throw new AppError(502, ERR.SMTP_SEND_FAILED);
              }
            }
          } else {
            await writeCmd("AUTH LOGIN");
            await expectCode([334]);
            await writeCmd(toBase64Utf8(smtpConfig.user));
            await expectCode([334]);
            await writeCmd(toBase64Utf8(smtpConfig.pass));
            await expectCode([235]);
          }
          await writeCmd(`MAIL FROM:<${senderEmail}>`);
          await expectCode([250]);
          await writeCmd(`RCPT TO:<${to}>`);
          await expectCode([250, 251]);
          await writeCmd("DATA");
          await expectCode([354]);
          const encodedFrom = `=?UTF-8?B?${toBase64Utf8(smtpConfig.fromName)}?=`;
          const encodedSubj = `=?UTF-8?B?${toBase64Utf8(subject)}?=`;
          const dateHeader = (  new Date()).toUTCString().replace("GMT", "+0000");
          const msgId = `<${crypto.randomUUID()}@${ehloDomain}>`;
          const bodyB64 = wrapBase64(toBase64Utf8(body));
          let payloadLines;
          if (html) {
            const boundary = `b_${crypto.randomUUID().replace(/-/g, "")}`;
            const htmlB64 = wrapBase64(toBase64Utf8(html));
            payloadLines = [
              `From: ${encodedFrom} <${senderEmail}>`,
              `To: <${to}>`,
              `Subject: ${encodedSubj}`,
              `Date: ${dateHeader}`,
              `Message-ID: ${msgId}`,
              "MIME-Version: 1.0",
              `Content-Type: multipart/alternative; boundary="${boundary}"`,
              "",
              `--${boundary}`,
              "Content-Type: text/plain; charset=UTF-8",
              "Content-Transfer-Encoding: base64",
              "",
              bodyB64,
              `--${boundary}`,
              "Content-Type: text/html; charset=UTF-8",
              "Content-Transfer-Encoding: base64",
              "",
              htmlB64,
              `--${boundary}--`,
              "."
            ];
          } else {
            payloadLines = [
              `From: ${encodedFrom} <${senderEmail}>`,
              `To: <${to}>`,
              `Subject: ${encodedSubj}`,
              `Date: ${dateHeader}`,
              `Message-ID: ${msgId}`,
              "MIME-Version: 1.0",
              "Content-Type: text/plain; charset=UTF-8",
              "Content-Transfer-Encoding: base64",
              "",
              bodyB64,
              "."
            ];
          }
          const payload = payloadLines.join("\r\n");
          submitted = true;
          await writeCmd(payload);
          await expectCode([250]);
          await writeCmd("QUIT").catch(() => {
          });
          await lineReader.readResponse().catch(() => {
          });
        })(),
        15e3
      );
    } catch (err) {
      const failure = err instanceof AppError ? err : new AppError(502, ERR.SMTP_SEND_FAILED);
      failure.smtpRetryable = !submitted && !permanentRejection;
      throw failure;
    } finally {
      lineReader?.release();
      try {
        writer?.releaseLock();
      } catch {
      }
      await socket.close().catch(() => {
      });
    }
  }

  var DEFAULT_DAILY_CAPTCHA_STEP = 50;

  var LOGIN_KEY_MAX_COUNT = 10;

  var TWO_FA_CAPTCHA_THRESHOLD = 3;

  var TWO_FA_LOGIN_TTL_MS = 5 * 60 * 1e3;

  var TOTP_SETUP_TTL_MS = 10 * 60 * 1e3;

  var LOGIN_KEY_FAIL_CAPTCHA_THRESHOLD = 5;

  var LOGIN_KEY_FAIL_WINDOW_MS = 15 * 60 * 1e3;

  var RECOVERY_EMAIL_CHANGE_COOLDOWN_MS = 24 * 3600 * 1e3;

  var RECOVERY_LOOKUP_TTL_MS = 10 * 60 * 1e3;

  var OTP_RE = /^\d{6}$/;

  function parsePositiveInt(raw, fallback, min = 1, max = Number.MAX_SAFE_INTEGER) {
    if (raw === void 0 || raw === null || raw === "") return fallback;
    const num = Number(raw);
    if (!Number.isSafeInteger(num) || num < min || num > max) return fallback;
    return num;
  }

  function stripTrailingCrLf(val) {
    return typeof val === "string" ? val.replace(/[\r\n]+$/g, "") : "";
  }

  function getConfig(env) {
    const appSecret = stripTrailingCrLf(env.APP_SECRET);
    const geetestId = typeof env.GEETEST_CAPTCHA_ID === "string" ? env.GEETEST_CAPTCHA_ID.trim() : "";
    const geetestKey = typeof env.GEETEST_CAPTCHA_KEY === "string" ? env.GEETEST_CAPTCHA_KEY.trim() : "";
    const smtpHost = typeof env.SMTP_HOST === "string" ? env.SMTP_HOST.trim() : "";
    const smtpUser = typeof env.SMTP_USER === "string" ? env.SMTP_USER.trim() : "";
    const smtpPass = stripTrailingCrLf(env.SMTP_PASS);
    if (appSecret.length < 32) {
      throw new AppError(500, ERR.SERVER_MISCONFIGURED);
    }
    if (!env.DB) {
      throw new AppError(500, ERR.SERVER_MISCONFIGURED);
    }
    return {
      appSecret,
      geetestId,
      geetestKey,
      smtp: {
        host: smtpHost,
        port: parsePositiveInt(env.SMTP_PORT, 465, 1, 65535),
        user: smtpUser,
        pass: smtpPass,
        fromName: typeof env.SMTP_FROM_NAME === "string" && env.SMTP_FROM_NAME.trim() ? env.SMTP_FROM_NAME.trim().slice(0, 64) : "Osmium"
      },
      quotas: {
        d1DailyReadLimit: parsePositiveInt(env.D1_DAILY_READ_LIMIT, 1e12, 100, 1e12),
        d1DailyWriteLimit: parsePositiveInt(env.D1_DAILY_WRITE_LIMIT, 1e12, 10, 1e12),
        userDailyMaxOps: parsePositiveInt(env.USER_DAILY_MAX_OPS, 500, 10, 1e5)
      },
      ttl: {
        stokenMs: parsePositiveInt(env.STOKEN_TTL_SECONDS, 30 * 24 * 3600, 60) * 1e3,
        ltokenMs: parsePositiveInt(env.LTOKEN_TTL_SECONDS, 86400, 60) * 1e3,
        webStokenMs: parsePositiveInt(env.WEB_STOKEN_TTL_SECONDS, 7 * 24 * 3600, 60) * 1e3,
        webLtokenMs: parsePositiveInt(env.WEB_LTOKEN_TTL_SECONDS, 900, 60) * 1e3,
        challengeMs: parsePositiveInt(env.CAPTCHA_CHALLENGE_TTL_SECONDS, 300, 30, 1800) * 1e3,
        otpMs: parsePositiveInt(env.OTP_TTL_SECONDS, 600, 60, 1800) * 1e3,
        otpCooldownMs: parsePositiveInt(env.OTP_SEND_COOLDOWN_SECONDS, 60, 10, 600) * 1e3,
        qrLoginMs: parsePositiveInt(env.QR_LOGIN_TTL_SECONDS, 180, 60, 600) * 1e3,
        qrConfirmDelayMs: parsePositiveInt(env.QR_CONFIRM_DELAY_SECONDS, 3, 2, 15) * 1e3,
        qrRefreshCaptchaWindowMs: parsePositiveInt(env.QR_REFRESH_CAPTCHA_WINDOW_SECONDS, 60, 10, 600) * 1e3,
        qrRefreshCaptchaThreshold: parsePositiveInt(env.QR_REFRESH_CAPTCHA_THRESHOLD, 3, 1, 20),
        oauthLoginMs: parsePositiveInt(env.OAUTH_LOGIN_TTL_SECONDS, 300, 60, 900) * 1e3
      },
      oauth: {
        google: {
          clientId: typeof env.GOOGLE_CLIENT_ID === "string" ? env.GOOGLE_CLIENT_ID.trim() : "",
          clientSecret: stripTrailingCrLf(env.GOOGLE_CLIENT_SECRET),
          redirectUri: typeof env.GOOGLE_REDIRECT_URI === "string" ? env.GOOGLE_REDIRECT_URI.trim() : ""
        },
        qq: {
          appId: typeof env.QQ_APP_ID === "string" ? env.QQ_APP_ID.trim() : "",
          appKey: stripTrailingCrLf(env.QQ_APP_KEY),
          redirectUri: typeof env.QQ_REDIRECT_URI === "string" ? env.QQ_REDIRECT_URI.trim() : ""
        },
        wechat: {
          appId: typeof env.WECHAT_APP_ID === "string" ? env.WECHAT_APP_ID.trim() : "",
          appSecret: stripTrailingCrLf(env.WECHAT_APP_SECRET),
          redirectUri: typeof env.WECHAT_REDIRECT_URI === "string" ? env.WECHAT_REDIRECT_URI.trim() : "",
          mobileAppId: typeof env.WECHAT_MOBILE_APP_ID === "string" ? env.WECHAT_MOBILE_APP_ID.trim() : "",
          mobileAppSecret: stripTrailingCrLf(env.WECHAT_MOBILE_APP_SECRET)
        }
      },
      crypto: {
        pbkdf2Iterations: parsePositiveInt(env.PBKDF2_ITERATIONS, 1e5, 1e3, 1e5)
      }
    };
  }

  function maskIpForDisplay(rawIp) {
    let ip = String(rawIp || "").trim();
    if (!ip || ip === "-" || ip.toLowerCase() === "unknown") return "";
    if (ip.includes("*")) return ip;
    if (ip.startsWith("[") && ip.endsWith("]")) {
      ip = ip.slice(1, -1).trim();
    }
    const zoneIdx = ip.indexOf("%");
    if (zoneIdx > 0) ip = ip.slice(0, zoneIdx);
    if (/^::ffff:/i.test(ip)) {
      ip = ip.slice(7);
    }
    const v4 = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (v4) {
      return `${v4[1]}.${v4[2]}.*.*`;
    }
    if (ip.includes(":")) {
      const parts = ip.split("::");
      let groups;
      if (parts.length === 2) {
        const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
        const right = parts[1] ? parts[1].split(":").filter(Boolean) : [];
        const missing = Math.max(0, 8 - left.length - right.length);
        groups = [...left, ...Array(missing).fill("0"), ...right];
      } else {
        groups = ip.split(":").filter(Boolean);
      }
      if (groups.length >= 2) {
        return `${groups[0]}:${groups[1]}:*:*`;
      }
      if (groups.length === 1) {
        return `${groups[0]}:*:*`;
      }
    }
    if (ip.length <= 3) return "***";
    return `${ip.slice(0, 3)}***`;
  }

  function extractBearerOrHeader(request, headerName) {
    const direct = request.headers.get(headerName);
    if (direct) return direct.trim();
    const auth = request.headers.get("Authorization");
    if (auth && auth.startsWith("Bearer ")) return auth.slice(7).trim();
    return "";
  }

  function requireOptionalDeviceSecret(raw) {
    if (raw === void 0 || raw === null || raw === "") return "";
    if (typeof raw !== "string") {
      throw new AppError(400, ERR.INVALID_INPUT);
    }
    const norm = normalizeDeviceSecret(raw);
    if (!norm) {
      throw new AppError(400, ERR.INVALID_INPUT);
    }
    return norm;
  }

  function assertAllowedKeys(obj, allowedKeys) {
    if (!isPlainObject(obj)) {
      throw new AppError(400, ERR.INVALID_INPUT);
    }
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (FORBIDDEN_KEYS.has(k) || !allowedKeys.has(k)) {
        throw new AppError(400, ERR.INVALID_INPUT);
      }
    }
  }

  function validateAuthBody(body, allowedFields) {
    assertAllowedKeys(body, new Set(allowedFields));
    return body;
  }

  function validateEmail(email) {
    if (typeof email !== "string" || /[\r\n\0]/.test(email)) {
      throw new AppError(400, ERR.INVALID_EMAIL);
    }
    const normalized = email.trim().toLowerCase();
    if (normalized.length < 5 || normalized.length > 254 || !EMAIL_RE.test(normalized)) {
      throw new AppError(400, ERR.INVALID_EMAIL);
    }
    return normalized;
  }

  function validatePassword(password) {
    if (typeof password !== "string" || password.length < 8 || password.length > 128 || /[\0\r\n]/.test(password)) {
      throw new AppError(400, ERR.INVALID_PASSWORD);
    }
    return password;
  }

  function validateRegistrationPassword(password, email, username) {
    if (passwordMatchesAccount(password, email, username)) {
      throw new AppError(400, ERR.PASSWORD_MATCHES_ACCOUNT);
    }
  }

  function validateOtpCode(code) {
    if (typeof code !== "string" || !OTP_RE.test(code.trim())) {
      throw new AppError(400, ERR.INVALID_OTP_FORMAT);
    }
    return code.trim();
  }

  function validateOpaqueId(value) {
    if (typeof value !== "string" || !OPAQUE_ID_RE.test(value)) {
      throw new AppError(400, ERR.INVALID_IDENTIFIER);
    }
    return value;
  }

  function resolveRequestTokenScope(request, osVersion = "", platform = "") {
    const scopeHdr = (request?.headers?.get("X-Osmium-Client-Scope") || "").trim().toLowerCase();
    if (scopeHdr === "web" || String(platform || "").trim().toLowerCase() === "web" || isWebOsVersion(osVersion)) {
      return "web";
    }
    return "client";
  }

  function normalizeDeviceSecret(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (trimmed.length < 16 || trimmed.length > 128) return "";
    if (!/^[a-zA-Z0-9_.\-=+/]+$/.test(trimmed)) return "";
    return trimmed;
  }

  function generateCandidateDeviceId() {
    const buf = new Uint32Array(1);
    const limit = 36e8;
    while (true) {
      crypto.getRandomValues(buf);
      if (buf[0] < limit) {
        return String(1e8 + buf[0] % 9e8);
      }
    }
  }

  function registrationEnabled(env) {
    return readServicePolicy(env).registration;
  }

  async function provisionAppAccount(env, input) {
    const cfg = getConfig(env);
    const keys = await getKeyRing(cfg.appSecret);
    const email = validateEmail(input.email);
    const password = validatePassword(input.password);
    const username = sanitizeUsername(requireOptionalString(input.username)) || generateDefaultUsername();
    validateRegistrationPassword(password, email, username);
    const id = crypto.randomUUID();
    const now = Date.now();
    const emailHmac = await hmacHex(keys.emailHmacKey, email);
    if (await env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?")
      .bind(emailHmac, emailHmac).first()) throw new Error("Email already exists");
    const passwordHash = await hashPassword(password, keys.authPepperKey, cfg.crypto.pbkdf2Iterations);
    const [emailEnc, usernameEnc, passwordEnc] = await Promise.all([
      encryptField(keys.dataAesKey, email, id),
      encryptField(keys.dataAesKey, username, id),
      encryptField(keys.dataAesKey, passwordHash, id)
    ]);
    await env.DB.prepare(`INSERT INTO users
    (id,email_hmac,email_enc,username_enc,password_enc,last_accessed_at,created_at,updated_at)
    VALUES(?,?,?,?,?,?,?,?)`).bind(id, emailHmac, emailEnc, usernameEnc, passwordEnc, now, now, now).run();
    return id;
  }

  async function sendCommunityVerification(env, to, code, purpose = "register") {
    const { smtp } = getConfig(env);
    const messages = {
      register: {
        subject: "Osmium社区中继注册验证码",
        body: `你的注册验证码为${code}，10分钟内有效。`
      },
      node_create: {
        subject: "Osmium社区中继创建节点验证码",
        body: `你正在贡献平台创建中继节点，验证码为${code}，10分钟内有效。如非本人操作请忽略。`
      },
      password_reset: {
        subject: "Osmium贡献平台密码重置验证码",
        body: `你的贡献者账户密码重置验证码为${code}，10分钟内有效。如非本人操作，请忽略此邮件。`
      }
    };
    const message = messages[purpose] ?? messages.register;
    await sendViaConfiguredSmtp(env, smtp, { to, ...message });
  }

  async function sendCommunityOfflineNotice(env, to, name, offlineSince) {
    const { smtp } = getConfig(env);
    const time = new Intl.DateTimeFormat("zh-CN", {
      timeZone: "Asia/Shanghai", dateStyle: "long", timeStyle: "medium"
    }).format(offlineSince);
    await sendViaConfiguredSmtp(env, smtp, {
      to,
      subject: "Osmium 社区中继节点掉线提醒",
      body: "你的中继节点" + name + "于 " + time + "（北京时间）离线。请在贡献平台查看节点状态。"
    });
  }

  async function sendReleaseEmail(env, to, { code = "", url = "" }) {
    const { smtp } = getConfig(env);
    const message = buildOtpEmailMessage({
      appName: "Osmium版本发布",
      purpose: url ? "release_approval" : "release_login",
      email: to,
      otp: code,
      actionUrl: url
    });
    await sendViaConfiguredSmtp(env, smtp, { to, ...message });
  }

  async function sendLayoutShareEmail(env, uid, encodedAddress) {
    const cfg = getConfig(env);
    const keys = await getKeyRing(cfg.appSecret);
    const to = validateEmail(await decryptField(keys.dataAesKey, encodedAddress, uid));
    await sendViaConfiguredSmtp(env, cfg.smtp, {
      to,
      subject: "Osmium键位模板分享",
      body: "有人向你分享了一个Osmium键位模板。请打开Osmium，进入键位模板的收件箱确认接收。"
    });
  }

  async function sendViaConfiguredSmtp(env, smtp, message) {
    if (!env.SMTP_UPSTREAM_ROUTER) return sendEmailSmtp(smtp, message);
    if (!await env.SMTP_UPSTREAM_ROUTER(smtp.fromName, message, sendEmailSmtp)) {
      throw new AppError(503, ERR.SMTP_SEND_FAILED);
    }
  }

  const accountPolicy = {
    acct_status: {
      rateMax: 120,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false,
      allowWebScope: true
    },
    acct_profile: {
      rateMax: 30,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true
    },
    acct_devs: {
      rateMax: 120,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false,
      allowWebScope: true
    },
    acct_dev_rm: {
      rateMax: 30,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true
    },
    acct_dev_ren: {
      rateMax: 40,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true
    },
    acct_dev_pwr: {
      rateMax: 30,
      rateWindowMs: 5 * 6e4,
      requireUnlocked: true,
      countDailyOp: false,
      allowWebScope: true
    },
    acct_dev_update: {
      rateMax: 24,
      rateWindowMs: 60_000,
      requireUnlocked: true,
      countDailyOp: false,
      allowWebScope: true
    },
    acct_hist: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false
    },
    acct_rhist: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false
    },
    acct_touch_layouts: {
      rateMax: 120,
      rateWindowMs: 5 * 6e4,
      requireUnlocked: true,
      countDailyOp: false
    },
    acct_layout_exchange: {
      rateMax: 120,
      rateWindowMs: 60_000,
      requireUnlocked: true,
      countDailyOp: false
    },
    acct_shell_credentials: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true,
      countDailyOp: false
    },
    acct_ql_list: {
      rateMax: 120,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false
    },
    acct_ql_add: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true,
      countDailyOp: false
    },
    acct_ql_del: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true,
      countDailyOp: false
    },
    acct_bl: {
      rateMax: 60,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: false,
      countDailyOp: false
    },
    acct_bl_rm: {
      rateMax: 30,
      rateWindowMs: 15 * 6e4,
      requireUnlocked: true
    }
  };
  const signalingPolicy = {
    ws_open: ["ws_open", 60, 6e4],
    ws_reg: ["ws_reg", 60, 6e4],
    ws_auth: ["ws_auth", 30, 6e4],
    ws_status: ["ws_status", 60, 6e4],
    ws_conn: ["ws_conn", 25, 6e4],
    ws_conn_ip: ["ws_conn_ip", 40, 6e4],
    ws_conn_user: ["ws_conn_user", 35, 6e4],
    ws_trickle: ["ws_trickle", 200, 6e4],
    ws_relay_fb: ["ws_relay_fb", 30, 6e4],
    ws_relay_status: ["ws_relay_status", 60, 6e4],
    ws_relay_quality: ["ws_relay_quality", 360, 6e4],
    ws_relay_auth: ["ws_relay_auth", 60, 6e4],
    ws_rtc: ["ws_rtc", 180, 6e4],
    ws_rtc_candidates: ["ws_rtc", 300, 6e4],
    ws_acct_op: ["ws_acct_op", 30, 6e4],
    ws_ql: ["ws_ql", 90, 6e4],
    ws_ql_start: ["ws_ql_start", 25, 6e4],
    ws_chat: ["ws_chat", 40, 6e4],
    ws_ext_disp: ["ws_ext_disp", 30, 6e4]
  };

  const methods = {
    _requiresRelayEncryption(message) {
      return Boolean(this.env.COMMUNITY_RELAY && message.webrtc !== true);
    },

    _allowsRelayKey(required, key, requested) {
      return !required || requested !== false && validRelayPublicKey(key);
    },

    _authorizeAccountOperation(request, cfg, operation, ip) {
      const policy = accountPolicy[operation];
      if (!policy) throw new AppError(403, ERR.FORBIDDEN);
      return this._authorizeSecurityOp(request, cfg, { ...policy, rateKey: `${operation}:${ip}` });
    },

    _limitSignaling(operation, identity, now) {
      const [bucket, limit, window] = signalingPolicy[operation];
      return this._checkIpRate(`${bucket}:${identity}`, limit, window, now);
    },

    async _refreshSignalingAuth(ws, msg, deviceId, meta, tracker, now) {
      if (!deviceId) return;
      const rl = this._limitSignaling("ws_auth", deviceId, now);
      if (!rl.ok) {
        this._sendError(ws, ERR.RATE_LIMITED);
        return;
      }
      const entry = this.devices.get(deviceId);
      if (!entry) return;
      const prevUserId = entry.info.userId;
      const authUser = await this._resolveWsAuthenticatedUser(tracker, msg.ltoken, null, deviceId);
      if (!this._canAdmitOnline(deviceId, authUser?.id)) {
        this._sendError(ws, ERR.RATE_LIMITED);
        ws.close(1008);
        return;
      }
      if ((isWebClientOrigin(meta.wsClientOrigin) || isWebClientOrigin(entry.info.wsClientOrigin) || entry.info.tokenScope === "web") && authUser && authUser.tokenScope !== "web") {
        this._sendError(ws, ERR.FORBIDDEN);
        return;
      }
      if (prevUserId && prevUserId !== authUser?.id) {
        this._unindexUserOnlineDevice(prevUserId, deviceId);
        await this._terminateSessionsForUser(prevUserId, { includeHost: false, deviceId, now });
      }
      entry.info.userId = authUser?.id || null;
      entry.info.userName = authUser?.username || null;
      entry.info.accountLocked = Boolean(authUser?.locked);
      entry.info.tokenScope = authUser?.tokenScope || (isWebClientOrigin(entry.info.wsClientOrigin) ? "web" : null);
      if (entry.info.tokenScope === "web") {
        entry.info.osVersion = "Web";
        entry.info.allowRemote = false;
        entry.info.hasPowerProfile = false;
        entry.info.allowRemotePower = false;
        entry.info.allowQuickLaunch = false;
        entry.info.wolMacs = [];
        entry.info.wolBroadcasts = [];
        entry.info.wolReady = false;
      }
      try {
        ws.serializeAttachment(entry.info);
      } catch {
      }
      if (entry.info.userId) {
        this._indexUserOnlineDevice(entry.info.userId, deviceId);
        this._upsertSeenUserDevice(entry.info.userId, {
          deviceId,
          rawDeviceName: entry.info.deviceName,
          osVersion: entry.info.osVersion,
          lastIp: entry.info.observedIp,
          rawIp: entry.info.observedIp,
          hasPowerUpdate: Boolean(entry.info.hasPowerProfile),
          allowRemotePower: Boolean(entry.info.allowRemotePower),
          hasQuickLaunchUpdate: typeof entry.info.allowQuickLaunch === "boolean",
          allowQuickLaunch: Boolean(entry.info.allowQuickLaunch),
          wolMacs: Array.isArray(entry.info.wolMacs) ? entry.info.wolMacs : [],
          wolBroadcasts: Array.isArray(entry.info.wolBroadcasts) ? entry.info.wolBroadcasts : [],
          wolReady: Boolean(entry.info.wolReady),
          lastActiveAt: Date.now()
        });
      }
      sendJson(ws, {
        type: "auth_updated",
        accountAuthenticated: Boolean(entry.info.userId),
        userId: entry.info.userId || null,
        userName: entry.info.userName || null
      });
      if (prevUserId && prevUserId !== entry.info.userId) await this._broadcastAccountDevicesSync(prevUserId);
      if (entry.info.userId) await this._broadcastAccountDevicesSync(entry.info.userId);
    },

    async _handleRelayRouteStatus(msg, deviceId, now) {
      const active = this.activeSessions.get(msg.sessionId);
      const role = active?.clientId === deviceId ? "client" : active?.hostId === deviceId ? "host" : null;
      if (!role || (active[`${role}UserId`] || null) !== (this.devices.get(deviceId)?.info.userId || null) ||
          typeof msg.routeId !== "string" || msg.routeId.length !== 36 || !["video", "audio"].includes(msg.channel) ||
          !["ready", "failed", "prepared", "quality", "diagnosis"].includes(msg.status)) return;
      const quality = msg.status === "quality";
      if (quality && (role !== "client" || msg.channel !== "video" ||
          !Number.isFinite(msg.loss) || msg.loss < 0 || msg.loss > 100)) return;
      if (msg.status === "diagnosis" && !["relay_unreachable", "media_timeout", "transport_closed", "unknown"].includes(msg.reason)) return;
      const rate = this._limitSignaling(quality ? "ws_relay_quality" : "ws_relay_status", deviceId, now);
      if (rate.ok) this.env.COMMUNITY_RELAY?.report(msg.sessionId, msg.channel, msg.routeId, role, msg.status,
        quality ? msg.loss : msg.reason);
    },

    async _handleRelayAuthVerification(ws, msg, deviceId, now) {
      const active = this.activeSessions.get(msg.sessionId);
      const role = active?.clientId === deviceId ? "client" : active?.hostId === deviceId ? "host" : null;
      if (!role || (active[`${role}UserId`] || null) !== (this.devices.get(deviceId)?.info.userId || null) ||
          typeof msg.routeId !== "string" || msg.routeId.length !== 36 ||
          !["video", "audio"].includes(msg.channel)) return;
      const rate = this._limitSignaling("ws_relay_auth", deviceId, now);
      const reply = ok => sendJson(ws, {
        type: "relay_auth_result", sessionId: msg.sessionId, channel: msg.channel, routeId: msg.routeId,
        ok, code: ok ? ERR.OK : ERR.FORBIDDEN
      });
      if (rate.ok && this.env.COMMUNITY_RELAY) {
        this.env.COMMUNITY_RELAY.verifyProof(msg.sessionId, msg.channel, msg.routeId, role, msg.proof, reply);
      } else reply(false);
    },

    _checkD1Quota(today, readLimit, writeLimit) {
      const row = this._ensureTodayD1Row(today);
      return !(row.tripped === 1 || row.reads >= readLimit || row.writes >= writeLimit);
    },

    _checkIpRate(rateKey, maxReq, windowMs, now = Date.now()) {
      if (!rateKey) return {
        ok: true,
        retryAfterSec: 0
      };
      if (this.ipRateMap.size > 1e4) {
        for (const [k, v] of this.ipRateMap) {
          if (v.resetAt <= now) this.ipRateMap.delete(k);
        }
        evictOldestEntries(this.ipRateMap, 1e4);
      }
      let entry = this.ipRateMap.get(rateKey);
      if (!entry || entry.resetAt <= now) {
        entry = {
          count: 1,
          resetAt: now + windowMs
        };
        this.ipRateMap.set(rateKey, entry);
        return {
          ok: true,
          retryAfterSec: 0
        };
      }
      if (entry.count >= maxReq) {
        return {
          ok: false,
          retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1e3))
        };
      }
      entry.count += 1;
      return {
        ok: true,
        retryAfterSec: 0
      };
    },

    _consumeUserDailyOp(today, userId, maxOps) {
      this.ctx.storage.sql.exec(
        "INSERT OR IGNORE INTO user_daily_quotas (utc_date, user_id, ops) VALUES (?, ?, 0)",
        today,
        userId
      );
      const row = this.ctx.storage.sql.exec(
        "SELECT ops FROM user_daily_quotas WHERE utc_date = ? AND user_id = ?",
        today,
        userId
      ).toArray()[0];
      const ops = Number(row?.ops || 0);
      if (ops >= maxOps) {
        return {
          ok: false,
          status: 429,
          code: ERR.USER_DAILY_OPS_EXCEEDED
        };
      }
      this.ctx.storage.sql.exec(
        "UPDATE user_daily_quotas SET ops = ops + 1 WHERE utc_date = ? AND user_id = ?",
        today,
        userId
      );
      return {
        ok: true
      };
    },

    _preFlightCheck(cfg, rateKey, rateMax, rateWindowMs, now = Date.now()) {
      const today = getUtcDateKey(now);
      if (!this._checkD1Quota(today, cfg.quotas.d1DailyReadLimit, cfg.quotas.d1DailyWriteLimit)) {
        throw new AppError(503, ERR.SERVICE_QUOTA_EXCEEDED);
      }
      const rl = this._checkIpRate(rateKey, rateMax, rateWindowMs, now);
      if (!rl.ok) {
        const err = new AppError(429, ERR.RATE_LIMITED);
        err.retryAfterSec = rl.retryAfterSec;
        throw err;
      }
    },

    async _withUserWriteLock(userId, fn) {
      const now = Date.now();
      if (this.userWriteLockMap.size > 5e3) {
        for (const [uid, exp] of this.userWriteLockMap) {
          if (exp <= now) this.userWriteLockMap.delete(uid);
        }
      }
      let acquired = false;
      for (let i = 0; i < 4; i++) {
        const curNow = Date.now();
        const until = this.userWriteLockMap.get(userId) || 0;
        if (until <= curNow) {
          this.userWriteLockMap.set(userId, curNow + 3e4);
          acquired = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 120));
      }
      if (!acquired) {
        throw new AppError(409, ERR.CONCURRENT_OPERATION);
      }
      try {
        return await fn();
      } finally {
        this.userWriteLockMap.delete(userId);
      }
    },

    _setUserLockState(userId, locked, lockedAt = 0) {
      if (locked) {
        const ts = lockedAt > 0 ? Math.trunc(lockedAt) : Date.now();
        this.ctx.storage.sql.exec(
          "INSERT INTO user_locks (user_id, locked_at) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET locked_at = excluded.locked_at",
          userId,
          ts
        );
      } else {
        this.ctx.storage.sql.exec("DELETE FROM user_locks WHERE user_id = ?", userId);
      }
    },

    _getUserLockState(userId) {
      const rows = this.ctx.storage.sql.exec("SELECT locked_at FROM user_locks WHERE user_id = ?", userId).toArray();
      if (!rows.length) return {
        locked: false,
        lockedAt: 0
      };
      return {
        locked: true,
        lockedAt: Number(rows[0].locked_at)
      };
    },

    _issueLtokenSession(userId, deviceId, ttlMs, now = Date.now(), lockInfo = null, tokenScope = "client") {
      if (lockInfo && typeof lockInfo.locked === "boolean") {
        this._setUserLockState(userId, lockInfo.locked, lockInfo.lockedAt || now);
      }
      const normScope = tokenScope === "web" ? "web" : "client";
      const key = `${userId}:${deviceId}`;
      const oldToken = this.userDeviceLtokenMap.get(key);
      if (oldToken) {
        this.ltokenMap.delete(oldToken);
        this.userDeviceLtokenMap.delete(key);
      }
      if (this.ltokenMap.size > 1e4) {
        this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE expires_at <= ?", now);
        for (const [tok, info] of this.ltokenMap) {
          if (info.expiresAt <= now) {
            this.ltokenMap.delete(tok);
            const k = `${info.userId}:${info.deviceId}`;
            if (this.userDeviceLtokenMap.get(k) === tok) this.userDeviceLtokenMap.delete(k);
          }
        }
        if (this.ltokenMap.size > 1e4) {
          this.ltokenMap.clear();
          this.userDeviceLtokenMap.clear();
        }
      }
      const ltoken = generateToken(normScope === "web" ? "wlt_" : "lt_", 32);
      const expiresAt = now + ttlMs;
      this.ctx.storage.sql.exec(
        `INSERT INTO ltoken_sessions (user_id, device_id, ltoken, expires_at, token_scope) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(user_id, device_id) DO UPDATE SET ltoken = excluded.ltoken, expires_at = excluded.expires_at, token_scope = excluded.token_scope`,
        userId,
        deviceId,
        ltoken,
        expiresAt,
        normScope
      );
      this.ltokenMap.set(ltoken, {
        userId,
        deviceId,
        expiresAt,
        scope: normScope
      });
      this.userDeviceLtokenMap.set(key, ltoken);
      return {
        ltoken,
        scope: normScope,
        expiresInSec: Math.floor(ttlMs / 1e3)
      };
    },

    _revokeDeviceLtoken(userId, deviceId) {
      const key = `${userId}:${deviceId}`;
      const oldToken = this.userDeviceLtokenMap.get(key);
      if (oldToken) {
        this.ltokenMap.delete(oldToken);
        this.userDeviceLtokenMap.delete(key);
      }
      this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE user_id = ? AND device_id = ?", userId, deviceId);
    },

    _revokeAllUserLtokens(userId) {
      for (const [tok, info] of this.ltokenMap) {
        if (info.userId === userId) {
          this.ltokenMap.delete(tok);
          this.userDeviceLtokenMap.delete(`${userId}:${info.deviceId}`);
        }
      }
      this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE user_id = ?", userId);
    },

    async _getOrLoadDeviceClaim(tracker, deviceId) {
      const normId = normalizeId(deviceId);
      if (!/^\d{6,12}$/.test(normId)) return null;
      const localRows = this.ctx.storage.sql.exec(
        "SELECT device_id, secret_hmac, owner_user_id FROM device_id_claims WHERE device_id = ?",
        normId
      ).toArray();
      if (localRows.length) {
        return {
          deviceId: normId,
          secretHmac: String(localRows[0].secret_hmac || ""),
          ownerUserId: String(localRows[0].owner_user_id || ""),
          legacy: false
        };
      }
      const dbRow = await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            "SELECT device_id, secret_hmac, owner_user_id FROM device_registry WHERE device_id = ?"
          ).bind(normId).first()
        )
      );
      if (dbRow) {
        const claim = {
          deviceId: normId,
          secretHmac: String(dbRow.secret_hmac || ""),
          ownerUserId: String(dbRow.owner_user_id || ""),
          legacy: false
        };
        this.ctx.storage.sql.exec(
          `INSERT INTO device_id_claims (device_id, secret_hmac, owner_user_id, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(device_id) DO UPDATE SET secret_hmac = excluded.secret_hmac, owner_user_id = excluded.owner_user_id, updated_at = excluded.updated_at`,
          normId,
          claim.secretHmac,
          claim.ownerUserId,
          Date.now()
        );
        return claim;
      }
      const legacyRow = await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            "SELECT user_id FROM user_devices WHERE device_id = ? AND token_scope != 'web' ORDER BY last_active_at DESC LIMIT 1"
          ).bind(normId).first()
        )
      );
      if (legacyRow && legacyRow.user_id) {
        return {
          deviceId: normId,
          secretHmac: "",
          ownerUserId: String(legacyRow.user_id),
          legacy: true
        };
      }
      return null;
    },

    async _persistDeviceClaim(tracker, deviceId, secretHmac, ownerUserId, now = Date.now()) {
      const normId = normalizeId(deviceId);
      const owner = String(ownerUserId || "");
      await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            `INSERT INTO device_registry (device_id, secret_hmac, owner_user_id, created_at, last_seen_at)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET
             secret_hmac = excluded.secret_hmac,
             owner_user_id = excluded.owner_user_id,
             last_seen_at = excluded.last_seen_at`
          ).bind(normId, secretHmac, owner, now, now).run()
        )
      );
      this.ctx.storage.sql.exec(
        `INSERT INTO device_id_claims (device_id, secret_hmac, owner_user_id, updated_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(device_id) DO UPDATE SET secret_hmac = excluded.secret_hmac, owner_user_id = excluded.owner_user_id, updated_at = excluded.updated_at`,
        normId,
        secretHmac,
        owner,
        now
      );
    },

    async _clearDeviceClaimOwner(tracker, userId, deviceId = null, now = Date.now()) {
      if (!userId) return;
      if (deviceId) {
        const normId = normalizeId(deviceId);
        await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "UPDATE device_registry SET owner_user_id = '', last_seen_at = ? WHERE device_id = ? AND owner_user_id = ?"
            ).bind(now, normId, userId).run()
          )
        );
        this.ctx.storage.sql.exec(
          "UPDATE device_id_claims SET owner_user_id = '', updated_at = ? WHERE device_id = ? AND owner_user_id = ?",
          now,
          normId,
          userId
        );
      } else {
        await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "UPDATE device_registry SET owner_user_id = '', last_seen_at = ? WHERE owner_user_id = ?"
            ).bind(now, userId).run()
          )
        );
        this.ctx.storage.sql.exec(
          "UPDATE device_id_claims SET owner_user_id = '', updated_at = ? WHERE owner_user_id = ?",
          now,
          userId
        );
      }
    },

    async _allocateUniqueDeviceId(tracker, secretHmac, ownerUserId = "", now = Date.now()) {
      const owner = String(ownerUserId || "");
      for (let attempt = 0; attempt < 24; attempt++) {
        const cand = generateCandidateDeviceId();
        if (this.devices.has(cand) || this.offlineDevices.has(cand)) continue;
        const localCheck = this.ctx.storage.sql.exec(
          "SELECT 1 FROM device_id_claims WHERE device_id = ?",
          cand
        ).toArray();
        if (localCheck.length) continue;
        const legacyBusy = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT 1 AS hit FROM user_devices WHERE device_id = ? LIMIT 1"
            ).bind(cand).first()
          )
        );
        if (legacyBusy) continue;
        const insRes = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "INSERT OR IGNORE INTO device_registry (device_id, secret_hmac, owner_user_id, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)"
            ).bind(cand, secretHmac, owner, now, now).run()
          )
        );
        if (Number(insRes?.meta?.changes || 0) > 0) {
          this.ctx.storage.sql.exec(
            `INSERT INTO device_id_claims (device_id, secret_hmac, owner_user_id, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET secret_hmac = excluded.secret_hmac, owner_user_id = excluded.owner_user_id, updated_at = excluded.updated_at`,
            cand,
            secretHmac,
            owner,
            now
          );
          return cand;
        }
      }
      throw new AppError(503, ERR.INTERNAL_ERROR);
    },

    async _resolveDeviceClaimOrReassign(tracker, {
      requestedDeviceId,
      secretHmac = "",
      ownerUserId = "",
      allowReassign = false,
      forceReassign = false,
      rateIp = "",
      now = Date.now()
    }) {
      const normId = normalizeId(requestedDeviceId);
      const owner = String(ownerUserId || "");
      const tryAllocate = async () => {
        if (!allowReassign || !secretHmac) {
          return { ok: false, conflict: true, deviceId: normId, reassigned: false };
        }
        if (rateIp && rateIp !== "unknown") {
          const allocRl = this._checkIpRate(`dev_alloc:${rateIp}`, 12, 15 * 6e4, now);
          if (!allocRl.ok) {
            return { ok: false, rateLimited: true, retryAfterSec: allocRl.retryAfterSec, deviceId: normId, reassigned: false };
          }
        }
        const allocated = await this._allocateUniqueDeviceId(tracker, secretHmac, owner, now);
        return { ok: true, deviceId: allocated, reassigned: true };
      };
      if (!secretHmac) {
        const claim2 = await this._getOrLoadDeviceClaim(tracker, normId);
        if (claim2 && ((claim2.ownerUserId && claim2.ownerUserId !== owner) || (!claim2.legacy && claim2.secretHmac))) {
          return { ok: false, conflict: true, deviceId: normId, reassigned: false };
        }
        return { ok: true, deviceId: normId, reassigned: false };
      }
      if (forceReassign) {
        return await tryAllocate();
      }
      let claim = await this._getOrLoadDeviceClaim(tracker, normId);
      if (!claim) {
        const insRes = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "INSERT OR IGNORE INTO device_registry (device_id, secret_hmac, owner_user_id, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?)"
            ).bind(normId, secretHmac, owner, now, now).run()
          )
        );
        if (Number(insRes?.meta?.changes || 0) > 0) {
          this.ctx.storage.sql.exec(
            `INSERT INTO device_id_claims (device_id, secret_hmac, owner_user_id, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(device_id) DO UPDATE SET secret_hmac = excluded.secret_hmac, owner_user_id = excluded.owner_user_id, updated_at = excluded.updated_at`,
            normId,
            secretHmac,
            owner,
            now
          );
          return { ok: true, deviceId: normId, reassigned: false };
        }
        claim = await this._getOrLoadDeviceClaim(tracker, normId);
      }
      if (claim && claim.legacy) {
        if (owner && claim.ownerUserId === owner) {
          await this._persistDeviceClaim(tracker, normId, secretHmac, owner, now);
          return { ok: true, deviceId: normId, reassigned: false };
        }
        return await tryAllocate();
      }
      if (claim && claim.secretHmac && timingSafeEqualStr(claim.secretHmac, secretHmac)) {
        if (owner && claim.ownerUserId !== owner) {
          await this._persistDeviceClaim(tracker, normId, secretHmac, owner, now);
        }
        return { ok: true, deviceId: normId, reassigned: false };
      }
      return await tryAllocate();
    },

    _validateLtokenSession(ltoken, now = Date.now()) {
      if (!ltoken || typeof ltoken !== "string" || ltoken.length > 128) {
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      const expectedScope = ltoken.startsWith("wlt_") ? "web" : ltoken.startsWith("lt_") ? "client" : "";
      if (!expectedScope) {
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      const cached = this.ltokenMap.get(ltoken);
      if (cached) {
        const key2 = `${cached.userId}:${cached.deviceId}`;
        if (cached.expiresAt <= now) {
          this.ltokenMap.delete(ltoken);
          if (this.userDeviceLtokenMap.get(key2) === ltoken) this.userDeviceLtokenMap.delete(key2);
          this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE ltoken = ?", ltoken);
          return {
            ok: false,
            status: 403,
            code: ERR.FORBIDDEN
          };
        }
        const cachedScope = cached.scope === "web" ? "web" : "client";
        if (cachedScope !== expectedScope) {
          this.ltokenMap.delete(ltoken);
          return {
            ok: false,
            status: 403,
            code: ERR.FORBIDDEN
          };
        }
        if (this.userDeviceLtokenMap.get(key2) === ltoken) {
          return {
            ok: true,
            userId: cached.userId,
            deviceId: cached.deviceId,
            scope: cachedScope
          };
        }
        this.ltokenMap.delete(ltoken);
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      const rows = this.ctx.storage.sql.exec(
        "SELECT user_id, device_id, expires_at, token_scope FROM ltoken_sessions WHERE ltoken = ?",
        ltoken
      ).toArray();
      if (!rows.length) {
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      const userId = String(rows[0].user_id);
      const deviceId = String(rows[0].device_id);
      const expiresAt = Number(rows[0].expires_at);
      const storedScope = String(rows[0].token_scope || "client") === "web" ? "web" : "client";
      if (expiresAt <= now || storedScope !== expectedScope) {
        if (expiresAt <= now) {
          this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE ltoken = ?", ltoken);
        }
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      const key = `${userId}:${deviceId}`;
      const prevInRam = this.userDeviceLtokenMap.get(key);
      if (prevInRam && prevInRam !== ltoken) this.ltokenMap.delete(prevInRam);
      if (this.ltokenMap.size > 1e4) {
        this.ltokenMap.clear();
        this.userDeviceLtokenMap.clear();
      }
      this.ltokenMap.set(ltoken, {
        userId,
        deviceId,
        expiresAt,
        scope: storedScope
      });
      this.userDeviceLtokenMap.set(key, ltoken);
      return {
        ok: true,
        userId,
        deviceId,
        scope: storedScope
      };
    },

    _hasActiveLtokenSession(userId, deviceId, now = Date.now(), requiredScope = null) {
      if (!userId) return false;
      const normDev = normalizeId(deviceId || "");
      const candidateDevices = normDev && normDev !== "000000" ? [normDev, "000000"] : ["000000"];
      for (const dev of candidateDevices) {
        const key = `${userId}:${dev}`;
        const cachedTok = this.userDeviceLtokenMap.get(key);
        if (cachedTok) {
          const res = this._validateLtokenSession(cachedTok, now);
          if (res.ok && res.userId === userId && (!requiredScope || res.scope === requiredScope)) return true;
        }
      }
      const rows = normDev && normDev !== "000000"
        ? this.ctx.storage.sql.exec(
          "SELECT token_scope FROM ltoken_sessions WHERE user_id = ? AND device_id IN (?, '000000') AND expires_at > ?",
          userId,
          normDev,
          now
        ).toArray()
        : this.ctx.storage.sql.exec(
          "SELECT token_scope FROM ltoken_sessions WHERE user_id = ? AND device_id = '000000' AND expires_at > ?",
          userId,
          now
        ).toArray();
      if (!rows.length) return false;
      if (!requiredScope) return true;
      return rows.some((r) => (String(r.token_scope || "client") === "web" ? "web" : "client") === requiredScope);
    },

    _purgeExpiredDoSessions(now = Date.now()) {
      if (now - Number(this.lastExpiredCleanupAt || 0) < 10 * 60 * 1e3) return;
      this.lastExpiredCleanupAt = now;
      try {
        this.ctx.storage.sql.exec("DELETE FROM ltoken_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM otp_codes WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM challenge_results WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM result_tickets WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE expires_at <= ? OR (status = 'consumed' AND updated_at <= ?)", now, now - 6e4);
        this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE expires_at <= ?", now);
      } catch {
      }
      if (this.pendingQuickLaunchReqs && this.pendingQuickLaunchReqs.size > 0) {
        for (const [k, v] of this.pendingQuickLaunchReqs) {
          if (!v || v.expiresAt <= now) this.pendingQuickLaunchReqs.delete(k);
        }
      }
    },

    _authorizeSecurityOp(request, cfg, {
      rateKey,
      rateMax,
      rateWindowMs,
      requireUnlocked = false,
      countDailyOp = true,
      allowWebScope = false
    }) {
      const now = Date.now();
      const today = getUtcDateKey(now);
      if (!this._checkD1Quota(today, cfg.quotas.d1DailyReadLimit, cfg.quotas.d1DailyWriteLimit)) {
        throw new AppError(503, ERR.SERVICE_QUOTA_EXCEEDED);
      }
      const ltoken = extractBearerOrHeader(request, "X-LToken");
      const sess = this._validateLtokenSession(ltoken, now);
      if (!sess.ok) {
        throw new AppError(sess.status, sess.code);
      }
      const reqScopeHdr = (request.headers.get("X-Osmium-Client-Scope") || "").trim().toLowerCase();
      if (sess.scope === "web" && !allowWebScope) {
        throw new AppError(403, ERR.FORBIDDEN);
      }
      if (reqScopeHdr === "web" && sess.scope !== "web") {
        throw new AppError(403, ERR.FORBIDDEN);
      }
      const lockState = this._getUserLockState(sess.userId);
      if (requireUnlocked && lockState.locked) {
        throw new AppError(423, ERR.ACCOUNT_LOCKED);
      }
      if (rateKey) {
        const rl = this._checkIpRate(rateKey, rateMax, rateWindowMs, now);
        if (!rl.ok) {
          const err = new AppError(429, ERR.RATE_LIMITED);
          err.retryAfterSec = rl.retryAfterSec;
          throw err;
        }
      }
      if (countDailyOp) {
        const q = this._consumeUserDailyOp(today, sess.userId, cfg.quotas.userDailyMaxOps);
        if (!q.ok) throw new AppError(q.status, q.code);
      }
      return {
        userId: sess.userId,
        deviceId: sess.deviceId,
        scope: sess.scope,
        lockState,
        now
      };
    },

    _checkOtpCooldown(scopeKey, cooldownMs, now = Date.now()) {
      const rows = this.ctx.storage.sql.exec("SELECT last_sent_at FROM otp_codes WHERE scope_key = ?", scopeKey).toArray();
      if (rows.length) {
        const lastSentAt = Number(rows[0].last_sent_at);
        if (now - lastSentAt < cooldownMs) {
          return {
            ok: false,
            retryAfter: Math.ceil((cooldownMs - (now - lastSentAt)) / 1e3)
          };
        }
      }
      return {
        ok: true,
        retryAfter: 0
      };
    },

    _computeCooldownRemainingSec(lastAt, cooldownMs, now = Date.now()) {
      const ts = Number(lastAt || 0);
      if (!Number.isFinite(ts) || ts <= 0) return 0;
      const elapsed = now - ts;
      if (elapsed >= cooldownMs) return 0;
      return Math.max(1, Math.ceil((cooldownMs - elapsed) / 1e3));
    },

    _getDoActionCooldownAt(scopeKey) {
      if (!scopeKey) return 0;
      const rows = this.ctx.storage.sql.exec(
        "SELECT last_at FROM account_action_cooldowns WHERE scope_key = ?",
        scopeKey
      ).toArray();
      return rows.length ? Number(rows[0].last_at || 0) : 0;
    },

    _setDoActionCooldownAt(scopeKey, ts) {
      if (!scopeKey) return;
      const val = Number(ts || 0);
      if (!Number.isFinite(val) || val <= 0) return;
      this.ctx.storage.sql.exec(
        `INSERT INTO account_action_cooldowns (scope_key, last_at) VALUES (?, ?)
             ON CONFLICT(scope_key) DO UPDATE SET last_at = MAX(account_action_cooldowns.last_at, excluded.last_at)`,
        scopeKey,
        Math.trunc(val)
      );
    },

    _deleteDoActionCooldown(scopeKey) {
      if (!scopeKey) return;
      this.ctx.storage.sql.exec("DELETE FROM account_action_cooldowns WHERE scope_key = ?", scopeKey);
    },

    _cooldownErrorResponse(code, retryAfterSec) {
      const sec = Math.max(1, Math.trunc(retryAfterSec || 1));
      return errJson(429, code, {
        "Retry-After": String(sec)
      }, {
        retry_after: sec
      });
    },

    _checkCooldownAndStoreOtp(scopeKey, codeHash, cooldownMs, expiresAt, now = Date.now()) {
      const cd = this._checkOtpCooldown(scopeKey, cooldownMs, now);
      if (!cd.ok) return cd;
      this.ctx.storage.sql.exec(
        `INSERT INTO otp_codes (scope_key, code_hash, attempts, expires_at, last_sent_at)
             VALUES (?, ?, 0, ?, ?)
             ON CONFLICT(scope_key) DO UPDATE SET
               code_hash = excluded.code_hash,
               attempts = 0,
               expires_at = excluded.expires_at,
               last_sent_at = excluded.last_sent_at`,
        scopeKey,
        codeHash,
        expiresAt,
        now
      );
      return {
        ok: true,
        retryAfter: 0
      };
    },

    _verifyAndConsumeOtp(scopeKey, codeHash, now = Date.now()) {
      const rows = this.ctx.storage.sql.exec(
        "SELECT code_hash, attempts, expires_at FROM otp_codes WHERE scope_key = ?",
        scopeKey
      ).toArray();
      if (!rows.length || Number(rows[0].expires_at) <= now) {
        if (rows.length) this.ctx.storage.sql.exec("DELETE FROM otp_codes WHERE scope_key = ?", scopeKey);
        return {
          ok: false,
          status: 400,
          code: ERR.OTP_EXPIRED
        };
      }
      const row = rows[0];
      if (!timingSafeEqualStr(String(row.code_hash), codeHash)) {
        const nextAttempts = Number(row.attempts) + 1;
        if (nextAttempts >= 5) {
          this.ctx.storage.sql.exec("DELETE FROM otp_codes WHERE scope_key = ?", scopeKey);
          return {
            ok: false,
            status: 429,
            code: ERR.OTP_TOO_MANY_ATTEMPTS
          };
        }
        this.ctx.storage.sql.exec("UPDATE otp_codes SET attempts = ? WHERE scope_key = ?", nextAttempts, scopeKey);
        return {
          ok: false,
          status: 400,
          code: ERR.OTP_INVALID
        };
      }
      this.ctx.storage.sql.exec("DELETE FROM otp_codes WHERE scope_key = ?", scopeKey);
      return {
        ok: true
      };
    },

    async _createEncryptedChallenge(origin, cfg, keys, action, plainPayload, rateIp, now = Date.now()) {
      const today = getUtcDateKey(now);
      if (!this._checkD1Quota(today, cfg.quotas.d1DailyReadLimit, cfg.quotas.d1DailyWriteLimit)) {
        throw new AppError(503, ERR.SERVICE_QUOTA_EXCEEDED);
      }
      if (rateIp) {
        const rl = this._checkIpRate(`captcha_create:${rateIp}`, 30, 15 * 6e4, now);
        if (!rl.ok) {
          const err = new AppError(429, ERR.RATE_LIMITED);
          err.retryAfterSec = rl.retryAfterSec;
          throw err;
        }
      }
      const challengeId = toBase64Url(randomBytes(24));
      const csrfToken = toBase64Url(randomBytes(24));
      const challengeSecret = toBase64Url(randomBytes(24));
      const secretHash = await hmacHex(keys.authPepperKey, challengeSecret);
      const payloadEnc = await encryptField(keys.dataAesKey, JSON.stringify(plainPayload), challengeId);
      const expiresAt = now + cfg.ttl.challengeMs;
      this.ctx.storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ?", now);
      this.ctx.storage.sql.exec("DELETE FROM challenge_results WHERE expires_at <= ?", now);
      this.ctx.storage.sql.exec("DELETE FROM result_tickets WHERE expires_at <= ?", now);
      this.ctx.storage.sql.exec(
        `INSERT INTO challenges (id, action, payload_enc, csrf_token, secret_hash, status, expires_at)
             VALUES (?, ?, ?, ?, ?, 'pending', ?)`,
        challengeId,
        action,
        payloadEnc,
        csrfToken,
        secretHash,
        expiresAt
      );
      const base = origin || "";
      return {
        challenge_id: challengeId,
        challenge_secret: challengeSecret,
        captcha_url: `${base}/captcha/${challengeId}`,
        poll_url: `${base}/api/auth/challenge/status?challenge_id=${challengeId}`,
        expires_in: Math.floor(cfg.ttl.challengeMs / 1e3)
      };
    },

    _getPendingChallenge(id, now = Date.now()) {
      const rows = this.ctx.storage.sql.exec(
        "SELECT id, csrf_token, expires_at FROM challenges WHERE id = ? AND status = 'pending' AND expires_at > ?",
        id,
        now
      ).toArray();
      if (!rows.length) return null;
      return {
        id: String(rows[0].id),
        csrf_token: String(rows[0].csrf_token),
        expires_at: Number(rows[0].expires_at)
      };
    },

    _consumePendingChallenge(id, csrfToken, now = Date.now()) {
      const rows = this.ctx.storage.sql.exec(
        "SELECT * FROM challenges WHERE id = ? AND status = 'pending' AND expires_at > ?",
        id,
        now
      ).toArray();
      if (!rows.length) {
        return {
          ok: false,
          status: 410,
          code: ERR.CHALLENGE_EXPIRED
        };
      }
      const row = rows[0];
      if (!timingSafeEqualStr(String(row.csrf_token), csrfToken)) {
        return {
          ok: false,
          status: 403,
          code: ERR.CSRF_INVALID
        };
      }
      const upd = this.ctx.storage.sql.exec("UPDATE challenges SET status = 'consumed' WHERE id = ? AND status = 'pending'", id);
      if (Number(upd.rowsWritten || 0) === 0) {
        return {
          ok: false,
          status: 410,
          code: ERR.CHALLENGE_EXPIRED
        };
      }
      return {
        ok: true,
        action: String(row.action),
        payloadEnc: String(row.payload_enc),
        secretHash: String(row.secret_hash)
      };
    },

    _storeChallengeOutcome(challengeId, secretHash, statusCode, body, ticket, now = Date.now()) {
      const ticketExpires = now + 12e4;
      if (ticket) {
        this.ctx.storage.sql.exec(
          "INSERT INTO result_tickets (ticket, status_code, body_json, expires_at, challenge_id) VALUES (?, ?, ?, ?, ?)",
          ticket,
          statusCode,
          JSON.stringify({ ok: body.ok, code: body.code }),
          ticketExpires,
          ""
        );
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO challenge_results (challenge_id, secret_hash, status_code, body_json, expires_at, ticket)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(challenge_id) DO UPDATE SET
               status_code = excluded.status_code,
               body_json = excluded.body_json,
               expires_at = excluded.expires_at,
               ticket = excluded.ticket`,
        challengeId,
        secretHash,
        statusCode,
        JSON.stringify(body),
        ticketExpires,
        ""
      );
      this.challengeOutcomeWaiters?.get(challengeId)?.();
    },

    async _waitForChallengeOutcome(challengeId, signal) {
      const waiters = this.challengeOutcomeWaiters ??= new Map();
      if (waiters.size >= 512 || waiters.has(challengeId) || signal.aborted) return false;
      await new Promise(resolve => {
        const done = () => {
          clearTimeout(timer);
          signal.removeEventListener("abort", done);
          waiters.delete(challengeId);
          resolve();
        };
        const timer = setTimeout(done, 12_000);
        waiters.set(challengeId, done);
        signal.addEventListener("abort", done, { once: true });
      });
      return !signal.aborted;
    },

    _consumeResultTicket(ticket, now = Date.now()) {
      const rows = this.ctx.storage.sql.exec(
        "SELECT status_code, body_json FROM result_tickets WHERE ticket = ? AND expires_at > ?",
        ticket,
        now
      ).toArray();
      if (!rows.length) return null;
      const del = this.ctx.storage.sql.exec("DELETE FROM result_tickets WHERE ticket = ?", ticket);
      if (Number(del.rowsWritten || 0) === 0) return null;
      const { ok, code } = JSON.parse(rows[0].body_json);
      return {
        status_code: Number(rows[0].status_code),
        body_json: JSON.stringify({ ok, code })
      };
    },

    _pollChallengeStatus(challengeId, secretHash, now = Date.now()) {
      const resRows = this.ctx.storage.sql.exec(
        "SELECT secret_hash, status_code, body_json FROM challenge_results WHERE challenge_id = ? AND expires_at > ?",
        challengeId,
        now
      ).toArray();
      if (resRows.length) {
        const r = resRows[0];
        if (!timingSafeEqualStr(String(r.secret_hash), secretHash)) {
          return {
            ok: false,
            status: 403,
            code: ERR.FORBIDDEN
          };
        }
        const del = this.ctx.storage.sql.exec("DELETE FROM challenge_results WHERE challenge_id = ?", challengeId);
        if (Number(del.rowsWritten || 0) === 0) {
          return {
            ok: false,
            status: 404,
            code: ERR.CHALLENGE_NOT_FOUND
          };
        }
        this.ctx.storage.sql.exec("DELETE FROM challenges WHERE id = ?", challengeId);
        return {
          ok: true,
          state: "completed",
          statusCode: Number(r.status_code),
          bodyJson: String(r.body_json)
        };
      }
      const chRows = this.ctx.storage.sql.exec(
        "SELECT secret_hash, status, expires_at FROM challenges WHERE id = ?",
        challengeId
      ).toArray();
      if (!chRows.length || Number(chRows[0].expires_at) <= now) {
        return {
          ok: false,
          status: 404,
          code: ERR.CHALLENGE_NOT_FOUND
        };
      }
      if (!timingSafeEqualStr(String(chRows[0].secret_hash), secretHash)) {
        return {
          ok: false,
          status: 403,
          code: ERR.FORBIDDEN
        };
      }
      return {
        ok: true,
        state: String(chRows[0].status)
      };
    },

    async _issueSessionForDevice(tracker, cfg, keys, userRow, {
      deviceId,
      deviceName,
      osVersion,
      ip,
      eventType,
      tokenScope = "client",
      deviceSecretHmac = ""
    }) {
      const nowMs = Date.now();
      const nowSec = Math.floor(nowMs / 1e3);
      let normDevId = /^\d{6,12}$/.test(normalizeId(deviceId)) ? normalizeId(deviceId) : "000000";
      const effectiveScope = tokenScope === "web" || isWebOsVersion(osVersion) ? "web" : "client";
      const effectiveOsVersion = effectiveScope === "web" ? "Web" : sanitizeDeviceText(osVersion, "Windows", 64);
      const effectiveDeviceName = effectiveScope === "web" ? sanitizeDeviceText(deviceName, "Osmium Web", 64) : sanitizeDeviceText(deviceName, "Osmium PC", 64);
      let deviceIdReassigned = false;
      if (effectiveScope !== "web" && normDevId !== "000000") {
        const claimRes = await this._resolveDeviceClaimOrReassign(tracker, {
          requestedDeviceId: normDevId,
          secretHmac: String(deviceSecretHmac || ""),
          ownerUserId: String(userRow.id),
          allowReassign: Boolean(deviceSecretHmac),
          rateIp: String(ip || ""),
          now: nowMs
        });
        if (!claimRes.ok) {
          if (claimRes.rateLimited) {
            return { ok: false, status: 429, code: ERR.RATE_LIMITED };
          }
          return { ok: false, status: 409, code: ERR.DEVICE_ID_CONFLICT };
        }
        normDevId = claimRes.deviceId;
        deviceIdReassigned = Boolean(claimRes.reassigned);
      }
      await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            "DELETE FROM user_devices WHERE user_id = ? AND stoken_expires_at <= ?"
          ).bind(userRow.id, nowSec).run()
        )
      );
      const stokenTtlMs = effectiveScope === "web" ? cfg.ttl.webStokenMs : cfg.ttl.stokenMs;
      const ltokenTtlMs = effectiveScope === "web" ? cfg.ttl.webLtokenMs : cfg.ttl.ltokenMs;
      const stokenPrefix = effectiveScope === "web" ? "wst_" : "st_";
      const rawStoken = generateToken(`${stokenPrefix}${userRow.id.replace(/-/g, "")}.`, 32);
      const stokenHmac = await hmacHex(keys.authPepperKey, rawStoken);
      const stokenExpiresAt = nowSec + Math.floor(stokenTtlMs / 1e3);
      const devNameEnc = await encryptField(keys.dataAesKey, effectiveDeviceName, userRow.id);
      const ipEnc = await encryptField(keys.dataAesKey, String(ip || "unknown").slice(0, 64), userRow.id);
      const bound = await this._execD1(
        tracker,
        async () => tracker.recordBatch(
          await this.env.DB.batch([
            this.env.DB.prepare(
              `INSERT INTO user_devices (user_id, device_id, device_name_enc, os_version, last_ip_enc, stoken_hmac, stoken_expires_at, token_scope, created_at, last_active_at)
                         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
                         WHERE EXISTS(SELECT 1 FROM user_devices WHERE user_id=? AND device_id=?)
                            OR (SELECT count(*) FROM user_devices WHERE user_id=?) < ?
                         ON CONFLICT(user_id, device_id) DO UPDATE SET
                           device_name_enc = excluded.device_name_enc,
                           os_version = excluded.os_version,
                           last_ip_enc = excluded.last_ip_enc,
                           stoken_hmac = excluded.stoken_hmac,
                           stoken_expires_at = excluded.stoken_expires_at,
                           token_scope = excluded.token_scope,
                           last_active_at = excluded.last_active_at`
            ).bind(userRow.id, normDevId, devNameEnc, effectiveOsVersion, ipEnc, stokenHmac, stokenExpiresAt,
              effectiveScope, nowMs, nowMs, userRow.id, normDevId, userRow.id, MAX_USER_DEVICES),
            this.env.DB.prepare("UPDATE users SET last_accessed_at = ? WHERE id = ?").bind(nowMs, userRow.id)
          ])
        )
      );
      if (!bound[0]?.meta?.changes) return { ok: false, status: 403, code: ERR.DEVICE_LIMIT_EXCEEDED };
      await this._recordLoginHistory(keys, userRow.id, normDevId, effectiveDeviceName, effectiveOsVersion, ip, eventType);
      const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? Boolean(userRow.email_enc) : Boolean(userRow.has_email);
      const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? true : Boolean(userRow.has_password);
      const hasRecoveryEmail = Boolean(userRow.has_recovery_email && userRow.recovery_email_enc && userRow.recovery_email_hmac);
      const email = hasEmail && userRow.email_enc ? await decryptField(keys.dataAesKey, userRow.email_enc, userRow.id) : "";
      const recoveryEmail = hasRecoveryEmail ? await decryptField(keys.dataAesKey, userRow.recovery_email_enc, userRow.id) : "";
      const maskedEmail = hasEmail && email ? maskEmailForDisplay(email) : "";
      const maskedRecoveryEmail = hasRecoveryEmail && recoveryEmail ? maskEmailForDisplay(recoveryEmail) : "";
      const username = await decryptField(keys.dataAesKey, userRow.username_enc, userRow.id);
      const avatar = userRow.avatar_enc ? await decryptField(keys.dataAesKey, userRow.avatar_enc, userRow.id) : null;
      const isLocked = Boolean(userRow.locked);
      const lockedAt = isLocked ? Number(userRow.locked_at || nowMs) : null;
      const ltokenInfo = this._issueLtokenSession(userRow.id, normDevId, ltokenTtlMs, nowMs, {
        locked: isLocked,
        lockedAt: lockedAt || 0
      }, effectiveScope);
      this._upsertSeenUserDevice(userRow.id, {
        deviceId: normDevId,
        rawDeviceName: effectiveDeviceName,
        osVersion: effectiveOsVersion,
        lastIp: ip,
        lastActiveAt: nowMs
      });
      this._invalidateUserDevicesCache(userRow.id);
      this.userProfileCache.set(userRow.id, {
        profile: {
          id: userRow.id,
          emailHmac: String(userRow.email_hmac || ""),
          email,
          maskedEmail,
          recoveryEmailHmac: hasRecoveryEmail ? String(userRow.recovery_email_hmac) : "",
          recoveryEmail,
          maskedRecoveryEmail,
          hasRecoveryEmail,
          recoveryEmailChangedAt: Number(userRow.recovery_email_changed_at || 0),
          username: username || "Osmium User",
          avatar,
          tokenVersion: Number(userRow.token_version),
          locked: isLocked,
          lockedAt,
          hasEmail,
          hasPassword,
          twoFaEnabled: Boolean(userRow.totp_enabled),
          profileComplete: hasEmail && hasPassword,
          usernameChangedAt: Number(userRow.username_changed_at || 0),
          avatarChangedAt: Number(userRow.avatar_changed_at || 0),
          emailChangedAt: Number(userRow.email_changed_at || 0),
          passwordResetAt: Number(userRow.password_reset_at || 0)
        },
        expiresAt: nowMs + DO_CACHE_TTL_MS
      });
      this.ctx.waitUntil(this._broadcastAccountDevicesSync(userRow.id));
      return {
        ok: true,
        data: {
          user_id: userRow.id,
          email: maskedEmail,
          recovery_email: maskedRecoveryEmail,
          has_recovery_email: hasRecoveryEmail,
          username: username || "Osmium User",
          avatar_data: avatar,
          token_scope: effectiveScope,
          stoken: rawStoken,
          stoken_expires_in: Math.floor(stokenTtlMs / 1e3),
          ltoken: ltokenInfo.ltoken,
          ltoken_expires_in: ltokenInfo.expiresInSec,
          expires_in: ltokenInfo.expiresInSec,
          account_status: isLocked ? "locked" : "active",
          locked: isLocked,
          locked_at: lockedAt,
          has_email: hasEmail,
          has_password: hasPassword,
          two_fa_enabled: Boolean(userRow.totp_enabled),
          profile_complete: hasEmail && hasPassword,
          device_id: normDevId,
          device_id_reassigned: deviceIdReassigned
        }
      };
    },

    async _sendOtpEmailAfterCaptcha(cfg, keys, {
      purpose,
      scopeKey,
      toEmail,
      now = Date.now()
    }) {
      if (!isSmtpConfigured(this.env)) {
        throw new AppError(503, ERR.SMTP_NOT_CONFIGURED);
      }
      if (!this.policy.sendEmailCodes) throw new AppError(403, ERR.FORBIDDEN);
      const otp = generateNumericOtp6();
      const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${otp}`);
      const otpRes = this._checkCooldownAndStoreOtp(
        scopeKey,
        codeHash,
        cfg.ttl.otpCooldownMs,
        now + cfg.ttl.otpMs,
        now
      );
      if (!otpRes.ok) {
        return {
          status: 429,
          body: {
            ok: false,
            code: ERR.OTP_COOLDOWN
          }
        };
      }
      const ttlMinutes = Math.round(cfg.ttl.otpMs / 6e4);
      const mail = buildOtpEmailMessage({
        appName: cfg.smtp.fromName,
        purpose,
        email: toEmail,
        otp,
        ttlMinutes
      });
      await sendViaConfiguredSmtp(this.env, cfg.smtp, {
        to: toEmail,
        ...mail
      });
      return {
        status: 200,
        body: {
          ok: true,
          code: ERR.OK,
          data: {
            purpose,
            expires_in: Math.floor(cfg.ttl.otpMs / 1e3)
          }
        }
      };
    },

    async _completeRegistration(cfg, keys, { email, password, username, regDeviceId, rawRegDevName, rawRegOsVer, regScope, regRawDevSecret, clientIp }) {
        validateRegistrationPassword(password, email, username);
        const now = Date.now();
        const emailHmac = await hmacHex(keys.emailHmacKey, email);
        const userId = crypto.randomUUID();
        const pwHash = await hashPassword(password, keys.authPepperKey, cfg.crypto.pbkdf2Iterations);
        const emailEnc = await encryptField(keys.dataAesKey, email, userId);
        const usernameEnc = await encryptField(keys.dataAesKey, username, userId);
        const passwordEnc = await encryptField(keys.dataAesKey, pwHash, userId);
        const tracker = new D1UsageTracker();
        let sessRes;
        try {
          await this._execD1(tracker, async () => {
            const exists = tracker.recordResult(
              await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(emailHmac, emailHmac).first()
            );
            if (exists) throw new AppError(409, ERR.EMAIL_ALREADY_REGISTERED);
            try {
              tracker.recordResult(
                await this.env.DB.prepare(
                  `INSERT INTO users (id, email_hmac, email_enc, username_enc, avatar_enc, password_enc, token_version, locked, locked_at, last_accessed_at, created_at, updated_at)
                               VALUES (?, ?, ?, ?, NULL, ?, 1, 0, 0, ?, ?, ?)`
                ).bind(userId, emailHmac, emailEnc, usernameEnc, passwordEnc, now, now, now).run()
              );
            } catch (e) {
              if (String(e?.message || e).toLowerCase().includes("unique")) {
                throw new AppError(409, ERR.EMAIL_ALREADY_REGISTERED);
              }
              throw e;
            }
          });
          const userRow = {
            id: userId,
            email_hmac: emailHmac,
            email_enc: emailEnc,
            username_enc: usernameEnc,
            avatar_enc: null,
            token_version: 1,
            locked: 0,
            locked_at: 0,
            has_email: 1,
            has_password: 1,
            username_changed_at: 0,
            avatar_changed_at: 0,
            email_changed_at: 0,
            password_reset_at: 0
          };
          const regDevSecretHmac = regRawDevSecret ? await hmacHex(keys.authPepperKey, regRawDevSecret) : "";
          sessRes = await this._issueSessionForDevice(tracker, cfg, keys, userRow, {
            deviceId: regDeviceId,
            deviceName: sanitizeDeviceText(rawRegDevName, "Osmium PC", 64),
            osVersion: sanitizeDeviceText(rawRegOsVer, "Windows", 64),
            ip: clientIp,
            eventType: "register",
            tokenScope: regScope,
            deviceSecretHmac: regDevSecretHmac
          });
        } finally {
          this._recordTracker(tracker, false);
        }
        if (!sessRes.ok) return errJson(sessRes.status, sessRes.code);
        return okJson(ERR.OK, sessRes.data, 201);
    },

    async _challengeOrExecute(origin, cfg, keys, action, payload, ip, now) {
      if (action.endsWith("_send_code") && !this.policy.sendEmailCodes) return errJson(403, ERR.FORBIDDEN);
      if (this.policy.captcha) {
        const challenge = await this._createEncryptedChallenge(origin, cfg, keys, action, payload, ip, now);
        return okJson(ERR.CAPTCHA_REQUIRED, challenge, 202);
      }
      const tracker = new D1UsageTracker();
      try {
        const outcome = await this._executePostCaptchaAction(tracker, cfg, keys, action, payload);
        return jsonResponse(outcome.status, outcome.body);
      } finally {
        this._recordTracker(tracker, false);
      }
    },

    async _executePostCaptchaAction(tracker, cfg, keys, action, payload) {
      if (action === "layout_exchange_submit") {
        const now = Date.now();
        if (!this.env.LAYOUT_EXCHANGE || !this._hasActiveLtokenSession(payload.userId, payload.deviceId, now, payload.scope)) {
          throw new AppError(401, ERR.ACCOUNT_AUTH_REQUIRED);
        }
        if (this._getUserLockState(payload.userId).locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
        this.env.LAYOUT_EXCHANGE.allowSubmission(payload, now);
        return { status: 200, body: { ok: true, code: ERR.OK }, storeTicket: false };
      }
      if (action === "account_storage_read") {
        const now = Date.now();
        if (!this._hasActiveLtokenSession(payload.userId, payload.deviceId, now, payload.scope)) {
          throw new AppError(401, ERR.ACCOUNT_AUTH_REQUIRED);
        }
        this.env.ACCOUNT_STORAGE.allowReads(payload.userId, payload.deviceId, now);
        return { status: 200, body: { ok: true, code: ERR.OK }, storeTicket: false };
      }
      if (action === "register_confirm") {
        if (!this.policy.registration || this.policy.verifyEmail) throw new AppError(403, ERR.FORBIDDEN);
        if (this.env.REGISTRATION_QUOTA?.exhausted) throw new AppError(429, ERR.REGISTRATION_DAILY_LIMIT);
        const response = await this._completeRegistration(cfg, keys, payload);
        return { status: response.status, body: await response.json(), storeTicket: true };
      }
      const now = Date.now();
      if (action === "register_send_code") {
        if (!registrationEnabled(this.env)) throw new AppError(403, ERR.FORBIDDEN);
        if (this.env.REGISTRATION_QUOTA?.exhausted) throw new AppError(429, ERR.REGISTRATION_DAILY_LIMIT);
        const emailHmac = await hmacHex(keys.emailHmacKey, payload.email);
        const existing = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(emailHmac, emailHmac).first()
          )
        );
        if (existing) {
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.EMAIL_ALREADY_REGISTERED
            }
          };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "register",
          scopeKey: `register:${emailHmac}`,
          toEmail: payload.email,
          now
        });
      }
      if (action === "reset_send_code") {
        if (payload.syntheticNotFound) {
          return {
            status: 200,
            body: {
              ok: true,
              code: ERR.OK,
              data: {
                purpose: "reset",
                expires_in: Math.floor(cfg.ttl.otpMs / 1e3)
              }
            }
          };
        }
        const existing = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, password_reset_at, has_email, has_password FROM users WHERE id = ?"
            ).bind(String(payload.userId || "")).first()
          )
        );
        if (!existing) {
          return {
            status: 404,
            body: {
              ok: false,
              code: ERR.ACCOUNT_NOT_FOUND
            }
          };
        }
        const hasEmail = existing.has_email === void 0 || existing.has_email === null ? Boolean(existing.email_enc) : Boolean(existing.has_email);
        const hasPassword = existing.has_password === void 0 || existing.has_password === null ? true : Boolean(existing.has_password);
        if (!hasEmail || !hasPassword) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.ACCOUNT_PROFILE_INCOMPLETE
            }
          };
        }
        const channel = payload.channel === "recovery" ? "recovery" : "primary";
        const hasRecoveryEmail = Boolean(existing.has_recovery_email && existing.recovery_email_hmac && existing.recovery_email_enc);
        if (channel === "recovery" && !hasRecoveryEmail) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.RECOVERY_EMAIL_NOT_SET
            }
          };
        }
        const expectedHmac = channel === "recovery" ? String(existing.recovery_email_hmac) : String(existing.email_hmac);
        if (!timingSafeEqualStr(expectedHmac, String(payload.confirmEmailHmac || ""))) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.EMAIL_MISMATCH
            }
          };
        }
        const primaryHmac = String(existing.email_hmac || "");
        const lastResetAt = Math.max(
          Number(existing.password_reset_at || 0),
          this._getDoActionCooldownAt(`reset_user:${existing.id}`),
          primaryHmac ? this._getDoActionCooldownAt(`reset_email:${primaryHmac}`) : 0
        );
        const resetWaitSec = this._computeCooldownRemainingSec(lastResetAt, PASSWORD_RESET_COOLDOWN_MS, now);
        if (resetWaitSec > 0) {
          this._setDoActionCooldownAt(`reset_user:${existing.id}`, lastResetAt);
          if (primaryHmac) this._setDoActionCooldownAt(`reset_email:${primaryHmac}`, lastResetAt);
          return {
            status: 429,
            body: {
              ok: false,
              code: ERR.PASSWORD_RESET_COOLDOWN,
              data: {
                retry_after: resetWaitSec
              }
            }
          };
        }
        const targetEmail = await decryptField(
          keys.dataAesKey,
          channel === "recovery" ? existing.recovery_email_enc : existing.email_enc,
          existing.id
        );
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "reset",
          scopeKey: `reset_pwd:${existing.id}:${channel}:${expectedHmac}`,
          toEmail: targetEmail,
          now
        });
      }
      if (action === "recovery_login_send_code") {
        if (payload.syntheticNotFound) {
          return {
            status: 200,
            body: {
              ok: true,
              code: ERR.OK,
              data: {
                purpose: "recovery_login",
                expires_in: Math.floor(cfg.ttl.otpMs / 1e3)
              }
            }
          };
        }
        const user = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT id, recovery_email_hmac, recovery_email_enc, has_recovery_email FROM users WHERE id = ?"
            ).bind(String(payload.userId || "")).first()
          )
        );
        if (!user) {
          return {
            status: 404,
            body: {
              ok: false,
              code: ERR.ACCOUNT_NOT_FOUND
            }
          };
        }
        const hasRecoveryEmail = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
        if (!hasRecoveryEmail) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.RECOVERY_EMAIL_NOT_SET
            }
          };
        }
        if (!timingSafeEqualStr(String(user.recovery_email_hmac), String(payload.confirmEmailHmac || ""))) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.EMAIL_MISMATCH
            }
          };
        }
        const targetEmail = await decryptField(keys.dataAesKey, user.recovery_email_enc, user.id);
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "recovery_login",
          scopeKey: `recovery_login:${user.id}:${user.recovery_email_hmac}`,
          toEmail: targetEmail,
          now
        });
      }
      if (action === "login") {
        const emailHmac = await hmacHex(keys.emailHmacKey, payload.email);
        const user = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, password_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, totp_secret_enc, totp_last_step, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE email_hmac = ?"
            ).bind(emailHmac).first()
          )
        );
        if (!user) {
          await verifyPassword(payload.password, DUMMY_PASSWORD_HASH, keys.authPepperKey);
          return {
            status: 401,
            body: {
              ok: false,
              code: ERR.INVALID_CREDENTIALS
            }
          };
        }
        const userHasPassword = user.has_password === void 0 || user.has_password === null ? Boolean(user.password_enc) : Boolean(user.has_password);
        if (!userHasPassword || !user.password_enc) {
          await verifyPassword(payload.password, DUMMY_PASSWORD_HASH, keys.authPepperKey);
          return {
            status: 401,
            body: {
              ok: false,
              code: ERR.INVALID_CREDENTIALS
            }
          };
        }
        let storedPasswordHash;
        try {
          storedPasswordHash = await decryptField(keys.dataAesKey, user.password_enc, user.id);
        } catch {
          return {
            status: 500,
            body: {
              ok: false,
              code: ERR.INTERNAL_ERROR
            }
          };
        }
        const valid = await verifyPassword(payload.password, storedPasswordHash, keys.authPepperKey);
        if (!valid) {
          return {
            status: 401,
            body: {
              ok: false,
              code: ERR.INVALID_CREDENTIALS
            }
          };
        }
        const loginTokenScope = payload.tokenScope === "web" || isWebOsVersion(payload.osVersion) ? "web" : "client";
        const loginDevSecretHmac = String(payload.deviceSecretHmac || "");
        if (Boolean(user.totp_enabled) && user.totp_secret_enc) {
          const twoFaToken = toBase64Url(randomBytes(24));
          const expiresAt = now + TWO_FA_LOGIN_TTL_MS;
          this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE expires_at <= ?", now);
          this.ctx.storage.sql.exec(
            `INSERT INTO two_fa_login_sessions (token, user_id, device_id, device_name, os_version, ip, failed_attempts, captcha_required, token_scope, device_secret_hmac, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
            twoFaToken,
            String(user.id),
            String(payload.deviceId || "000000"),
            String(payload.deviceName || "Osmium PC").slice(0, 64),
            String(payload.osVersion || "Windows").slice(0, 64),
            String(payload.ip || "unknown").slice(0, 64),
            loginTokenScope,
            loginDevSecretHmac,
            now,
            expiresAt
          );
          return {
            status: 202,
            body: {
              ok: true,
              code: ERR.TWO_FA_REQUIRED,
              data: {
                two_fa_token: twoFaToken,
                expires_in: Math.floor(TWO_FA_LOGIN_TTL_MS / 1e3)
              }
            }
          };
        }
        const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, user, {
          deviceId: payload.deviceId,
          deviceName: payload.deviceName,
          osVersion: payload.osVersion,
          ip: payload.ip,
          eventType: "login",
          tokenScope: loginTokenScope,
          deviceSecretHmac: loginDevSecretHmac
        });
        if (!sessRes.ok) {
          return {
            status: sessRes.status,
            body: {
              ok: false,
              code: sessRes.code
            }
          };
        }
        return {
          status: 200,
          body: {
            ok: true,
            code: ERR.OK,
            data: sessRes.data
          }
        };
      }
      if (action === "account_lock_send_code" || action === "account_unlock_send_code") {
        const mode = action === "account_lock_send_code" ? "lock" : "unlock";
        const isLock = mode === "lock";
        const channel = !isLock && payload.channel === "recovery" ? "recovery" : "primary";
        const user = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, locked, locked_at, has_email FROM users WHERE id = ?"
            ).bind(payload.userId).first()
          )
        );
        if (!user) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.FORBIDDEN
            }
          };
        }
        const currentlyLocked = Boolean(user.locked);
        if (isLock && currentlyLocked) {
          this._setUserLockState(user.id, true, Number(user.locked_at || now));
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.ACCOUNT_ALREADY_LOCKED
            }
          };
        }
        if (!isLock && !currentlyLocked) {
          this._setUserLockState(user.id, false, 0);
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.ACCOUNT_NOT_LOCKED
            }
          };
        }
        if (channel === "recovery") {
          const hasRec = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
          if (!hasRec) {
            return {
              status: 403,
              body: {
                ok: false,
                code: ERR.RECOVERY_EMAIL_NOT_SET
              }
            };
          }
          if (!timingSafeEqualStr(String(user.recovery_email_hmac), String(payload.expectedEmailHmac || ""))) {
            return {
              status: 400,
              body: {
                ok: false,
                code: ERR.EMAIL_MISMATCH
              }
            };
          }
          const recEmail = await decryptField(keys.dataAesKey, user.recovery_email_enc, user.id);
          return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
            purpose: mode,
            scopeKey: `unlock_recovery:${user.id}:${user.recovery_email_hmac}`,
            toEmail: recEmail,
            now
          });
        }
        const userHasEmail = user.has_email === void 0 || user.has_email === null ? Boolean(user.email_enc) : Boolean(user.has_email);
        if (!userHasEmail || !user.email_enc) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.ACCOUNT_EMAIL_REQUIRED
            }
          };
        }
        if (!timingSafeEqualStr(String(user.email_hmac), String(payload.expectedEmailHmac || ""))) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.EMAIL_MISMATCH
            }
          };
        }
        const email = await decryptField(keys.dataAesKey, user.email_enc, user.id);
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: mode,
          scopeKey: `${mode}:${user.email_hmac}`,
          toEmail: email,
          now
        });
      }
      if (action === "change_email_send_code") {
        const currentProfile = await this._getCachedUserProfile(tracker, keys, payload.userId, true);
        if (!currentProfile) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.FORBIDDEN
            }
          };
        }
        if (currentProfile.locked) {
          return {
            status: 423,
            body: {
              ok: false,
              code: ERR.ACCOUNT_LOCKED
            }
          };
        }
        if (currentProfile.hasEmail && !currentProfile.hasPassword) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.ACCOUNT_PROFILE_INCOMPLETE
            }
          };
        }
        if (currentProfile.hasEmail) {
          if (!timingSafeEqualStr(currentProfile.emailHmac, String(payload.expectedPrimaryHmac || ""))) {
            return {
              status: 400,
              body: {
                ok: false,
                code: ERR.EMAIL_MISMATCH
              }
            };
          }
          const lastEmailAt = Math.max(
            Number(currentProfile.emailChangedAt || 0),
            this._getDoActionCooldownAt(`email:${payload.userId}`)
          );
          const emailWaitSec = this._computeCooldownRemainingSec(lastEmailAt, EMAIL_CHANGE_COOLDOWN_MS, now);
          if (emailWaitSec > 0) {
            this._setDoActionCooldownAt(`email:${payload.userId}`, lastEmailAt);
            return {
              status: 429,
              body: {
                ok: false,
                code: ERR.EMAIL_CHANGE_COOLDOWN,
                data: {
                  retry_after: emailWaitSec
                }
              }
            };
          }
        }
        const newEmailHmac = await hmacHex(keys.emailHmacKey, payload.newEmail);
        if (currentProfile.hasRecoveryEmail && timingSafeEqualStr(currentProfile.recoveryEmailHmac, newEmailHmac)) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY
            }
          };
        }
        const exists = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(newEmailHmac, newEmailHmac).first()
          )
        );
        if (exists) {
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.EMAIL_ALREADY_REGISTERED
            }
          };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "change_email",
          scopeKey: `change_email:${payload.userId}:${newEmailHmac}`,
          toEmail: payload.newEmail,
          now
        });
      }
      if (action === "set_password_send_code") {
        const currentProfile = await this._getCachedUserProfile(tracker, keys, payload.userId, true);
        if (!currentProfile) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.FORBIDDEN
            }
          };
        }
        if (currentProfile.locked) {
          return {
            status: 423,
            body: {
              ok: false,
              code: ERR.ACCOUNT_LOCKED
            }
          };
        }
        if (!currentProfile.hasEmail || !currentProfile.email) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.ACCOUNT_EMAIL_REQUIRED
            }
          };
        }
        if (currentProfile.hasPassword) {
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.PASSWORD_ALREADY_SET
            }
          };
        }
        if (!timingSafeEqualStr(currentProfile.emailHmac, String(payload.expectedEmailHmac || ""))) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.EMAIL_MISMATCH
            }
          };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "set_password",
          scopeKey: `set_password:${currentProfile.id}:${currentProfile.emailHmac}`,
          toEmail: currentProfile.email,
          now
        });
      }
      if (action === "remote_connect") {
        await this._incrementDailyVerifiedBatch(tracker, payload.userId);
        return {
          status: 200,
          body: {
            ok: true,
            code: ERR.OK
          }
        };
      }
      if (action === "qr_create") {
        const origin = typeof payload.origin === "string" && payload.origin ? payload.origin : "https://osmium.fufu.skin";
        const qrData = await this._createQrLoginSessionData(origin, cfg, keys, {
          deviceId: String(payload.deviceId || "000000"),
          deviceName: String(payload.deviceName || "Osmium PC"),
          osVersion: String(payload.osVersion || "Windows"),
          clientIp: String(payload.clientIp || "unknown"),
          pcGeo: String(payload.pcGeo || ""),
          deviceSecretHmac: String(payload.deviceSecretHmac || "")
        }, now);
        this._resetQrRefreshBurst(String(payload.clientIp || ""), String(payload.deviceId || ""), now);
        return {
          status: 200,
          body: {
            ok: true,
            code: ERR.OK,
            data: qrData
          }
        };
      }
      if (action === "qr_login_verify") {
        const qrId = String(payload.qrId || "");
        const qrRows = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", qrId).toArray();
        if (!qrRows.length) {
          return {
            status: 404,
            body: {
              ok: false,
              code: ERR.QR_NOT_FOUND
            }
          };
        }
        const qr = qrRows[0];
        if (Number(qr.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", qrId);
          return {
            status: 410,
            body: {
              ok: false,
              code: ERR.QR_EXPIRED
            }
          };
        }
        if (String(qr.status) === "cancelled") {
          return {
            status: 410,
            body: {
              ok: false,
              code: ERR.QR_CANCELLED
            }
          };
        }
        if (String(qr.status) !== "captcha_pending" || String(qr.mobile_user_id || "") !== String(payload.userId) || String(qr.mobile_device_id || "") !== String(payload.mobileDeviceId)) {
          return {
            status: 409,
            body: {
              ok: false,
              code: ERR.QR_STATE_INVALID
            }
          };
        }
        const lockState = this._getUserLockState(payload.userId);
        if (lockState.locked) {
          return {
            status: 423,
            body: {
              ok: false,
              code: ERR.ACCOUNT_LOCKED
            }
          };
        }
        const profile = await this._getCachedUserProfile(tracker, keys, payload.userId, false);
        if (!profile) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.FORBIDDEN
            }
          };
        }
        if (profile.locked) {
          this._setUserLockState(profile.id, true, profile.lockedAt || now);
          return {
            status: 423,
            body: {
              ok: false,
              code: ERR.ACCOUNT_LOCKED
            }
          };
        }
        const confirmToken = toBase64Url(randomBytes(24));
        const confirmTokenHash = await hmacHex(keys.authPepperKey, confirmToken);
        const confirmDelayMs = cfg.ttl.qrConfirmDelayMs;
        const confirmUnlockAt = now + confirmDelayMs;
        const avatarEnc = profile.avatar ? await encryptField(keys.dataAesKey, profile.avatar, qrId) : null;
        this.ctx.storage.sql.exec(
          `UPDATE qr_login_sessions
                 SET status = 'awaiting_confirm',
                     mobile_username = ?,
                     mobile_avatar_enc = ?,
                     confirm_token_hash = ?,
                     confirm_unlock_at = ?,
                     updated_at = ?
                 WHERE qr_id = ? AND status = 'captcha_pending'`,
          String(profile.username || "Osmium User").slice(0, 32),
          avatarEnc,
          confirmTokenHash,
          confirmUnlockAt,
          now,
          qrId
        );
        const createdAtMs = Number(qr.created_at);
        return {
          status: 200,
          body: {
            ok: true,
            code: ERR.OK,
            data: {
              qr_id: qrId,
              confirm_token: confirmToken,
              channel: String(qr.channel || payload.channel || "in_app"),
              confirm_delay_sec: Math.max(1, Math.ceil(confirmDelayMs / 1e3)),
              confirm_unlock_at: confirmUnlockAt,
              expires_in: Math.max(1, Math.floor((Number(qr.expires_at) - now) / 1e3)),
              pc_info: {
                device_id: String(qr.pc_device_id || ""),
                device_name: String(qr.pc_device_name || "Osmium PC"),
                os_version: String(qr.pc_os_version || "Windows"),
                ip_masked: maskIpForDisplay(String(qr.pc_ip || "")),
                ip_location: String(qr.pc_geo || "\u672A\u77E5\u4F4D\u7F6E"),
                login_time: createdAtMs,
                login_time_iso: new Date(createdAtMs).toISOString()
              }
            }
          }
        };
      }
      if (action === "login_2fa_verify") {
        return await this._verifyTwoFaLoginCode(tracker, cfg, keys, String(payload.twoFaToken || ""), String(payload.code || ""), now);
      }
      if (action === "login_key") {
        return await this._verifyLoginKeyAndIssueSession(tracker, cfg, keys, {
          loginKey: String(payload.loginKey || ""),
          deviceId: String(payload.deviceId || "000000"),
          deviceName: String(payload.deviceName || "Osmium PC"),
          osVersion: String(payload.osVersion || "Windows"),
          clientIp: String(payload.ip || "unknown"),
          tokenScope: payload.tokenScope === "web" ? "web" : "client",
          deviceSecretHmac: String(payload.deviceSecretHmac || "")
        }, now);
      }
      if (action === "login_key_send_code") {
        const currentProfile = await this._getCachedUserProfile(tracker, keys, payload.userId, true);
        if (!currentProfile) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.FORBIDDEN
            }
          };
        }
        if (currentProfile.locked) {
          return {
            status: 423,
            body: {
              ok: false,
              code: ERR.ACCOUNT_LOCKED
            }
          };
        }
        if (!currentProfile.hasEmail || !currentProfile.email) {
          return {
            status: 403,
            body: {
              ok: false,
              code: ERR.ACCOUNT_EMAIL_REQUIRED
            }
          };
        }
        if (!timingSafeEqualStr(currentProfile.emailHmac, String(payload.expectedEmailHmac || ""))) {
          return {
            status: 400,
            body: {
              ok: false,
              code: ERR.EMAIL_MISMATCH
            }
          };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "login_key",
          scopeKey: `login_key:${currentProfile.id}:${currentProfile.emailHmac}`,
          toEmail: currentProfile.email,
          now
        });
      }
      if (action === "bind_recovery_email_send_code") {
        const currentProfile = await this._getCachedUserProfile(tracker, keys, payload.userId, true);
        if (!currentProfile) {
          return { status: 403, body: { ok: false, code: ERR.FORBIDDEN } };
        }
        if (currentProfile.locked) {
          return { status: 423, body: { ok: false, code: ERR.ACCOUNT_LOCKED } };
        }
        if (!currentProfile.profileComplete || !currentProfile.hasEmail) {
          return { status: 403, body: { ok: false, code: ERR.ACCOUNT_PROFILE_INCOMPLETE } };
        }
        if (!timingSafeEqualStr(currentProfile.emailHmac, String(payload.expectedPrimaryHmac || ""))) {
          return { status: 400, body: { ok: false, code: ERR.EMAIL_MISMATCH } };
        }
        const lastRecAt = Math.max(
          Number(currentProfile.recoveryEmailChangedAt || 0),
          this._getDoActionCooldownAt(`recovery_email:${payload.userId}`)
        );
        if (lastRecAt > 0) {
          const recWaitSec = this._computeCooldownRemainingSec(lastRecAt, RECOVERY_EMAIL_CHANGE_COOLDOWN_MS, now);
          if (recWaitSec > 0) {
            this._setDoActionCooldownAt(`recovery_email:${payload.userId}`, lastRecAt);
            return {
              status: 429,
              body: {
                ok: false,
                code: ERR.RECOVERY_EMAIL_CHANGE_COOLDOWN,
                data: { retry_after: recWaitSec }
              }
            };
          }
        }
        const recEmailHmac = await hmacHex(keys.emailHmacKey, payload.recoveryEmail);
        if (timingSafeEqualStr(recEmailHmac, currentProfile.emailHmac)) {
          return { status: 400, body: { ok: false, code: ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY } };
        }
        const used = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(recEmailHmac, recEmailHmac).first()
          )
        );
        if (used) {
          return { status: 409, body: { ok: false, code: ERR.RECOVERY_EMAIL_ALREADY_USED } };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "bind_recovery_email",
          scopeKey: `bind_recovery:${currentProfile.id}:${recEmailHmac}`,
          toEmail: payload.recoveryEmail,
          now
        });
      }
      if (action === "remove_recovery_email_send_code") {
        const currentProfile = await this._getCachedUserProfile(tracker, keys, payload.userId, true);
        if (!currentProfile) {
          return { status: 403, body: { ok: false, code: ERR.FORBIDDEN } };
        }
        if (currentProfile.locked) {
          return { status: 423, body: { ok: false, code: ERR.ACCOUNT_LOCKED } };
        }
        if (!currentProfile.profileComplete || !currentProfile.hasEmail || !currentProfile.email) {
          return { status: 403, body: { ok: false, code: ERR.ACCOUNT_PROFILE_INCOMPLETE } };
        }
        if (!currentProfile.hasRecoveryEmail) {
          return { status: 409, body: { ok: false, code: ERR.RECOVERY_EMAIL_NOT_SET } };
        }
        if (!timingSafeEqualStr(currentProfile.emailHmac, String(payload.expectedPrimaryHmac || ""))) {
          return { status: 400, body: { ok: false, code: ERR.EMAIL_MISMATCH } };
        }
        return await this._sendOtpEmailAfterCaptcha(cfg, keys, {
          purpose: "remove_recovery_email",
          scopeKey: `remove_recovery:${currentProfile.id}:${currentProfile.emailHmac}`,
          toEmail: currentProfile.email,
          now
        });
      }
      throw new AppError(400, ERR.INVALID_INPUT);
    },

    async _verifyTwoFaLoginCode(tracker, cfg, keys, twoFaToken, rawCode, now = Date.now()) {
      if (!this.inFlightTwoFaTokens) this.inFlightTwoFaTokens =   new Set();
      if (this.inFlightTwoFaTokens.has(twoFaToken)) {
        return { status: 409, body: { ok: false, code: ERR.CONCURRENT_OPERATION } };
      }
      this.inFlightTwoFaTokens.add(twoFaToken);
      try {
        const rows = this.ctx.storage.sql.exec("SELECT * FROM two_fa_login_sessions WHERE token = ?", twoFaToken).toArray();
        if (!rows.length) {
          return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
        }
        const sess = rows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE token = ?", twoFaToken);
          return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
        }
        const user = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare(
              "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, totp_secret_enc, totp_last_step, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
            ).bind(String(sess.user_id)).first()
          )
        );
        if (!user || !user.totp_enabled || !user.totp_secret_enc) {
          this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE token = ?", twoFaToken);
          return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
        }
        let secretBase32;
        try {
          secretBase32 = await decryptField(keys.dataAesKey, user.totp_secret_enc, user.id);
        } catch {
          return { status: 500, body: { ok: false, code: ERR.INTERNAL_ERROR } };
        }
        const verifyRes = await verifyTotpCode(secretBase32, rawCode, now, Number(user.totp_last_step || 0));
        if (!verifyRes.ok) {
          const curRows = this.ctx.storage.sql.exec("SELECT failed_attempts FROM two_fa_login_sessions WHERE token = ?", twoFaToken).toArray();
          if (!curRows.length) {
            return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
          }
          const nextAttempts = Number(curRows[0].failed_attempts || 0) + 1;
          if (nextAttempts >= 12) {
            this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE token = ?", twoFaToken);
            return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
          }
          const needCaptchaNext = nextAttempts >= TWO_FA_CAPTCHA_THRESHOLD ? 1 : 0;
          this.ctx.storage.sql.exec(
            "UPDATE two_fa_login_sessions SET failed_attempts = failed_attempts + 1, captcha_required = CASE WHEN failed_attempts + 1 >= ? THEN 1 ELSE captcha_required END WHERE token = ?",
            TWO_FA_CAPTCHA_THRESHOLD,
            twoFaToken
          );
          return {
            status: 401,
            body: {
              ok: false,
              code: ERR.TWO_FA_INVALID,
              data: {
                captcha_next: needCaptchaNext === 1
              }
            }
          };
        }
        const delCur = this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE token = ?", twoFaToken);
        if (Number(delCur.rowsWritten || 0) === 0) {
          return { status: 410, body: { ok: false, code: ERR.TWO_FA_EXPIRED } };
        }
        const stepUpd = await this._execD1(
          tracker,
          async () => tracker.recordResult(
            await this.env.DB.prepare("UPDATE users SET totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_last_step < ?").bind(verifyRes.matchedStep, now, user.id, verifyRes.matchedStep).run()
          )
        );
        if (!stepUpd?.meta?.changes) {
          return { status: 401, body: { ok: false, code: ERR.TWO_FA_INVALID } };
        }
        const twoFaScope = String(sess.token_scope || "") === "web" || isWebOsVersion(sess.os_version) ? "web" : "client";
        const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, user, {
          deviceId: String(sess.device_id || "000000"),
          deviceName: String(sess.device_name || "Osmium PC"),
          osVersion: String(sess.os_version || "Windows"),
          ip: String(sess.ip || "unknown"),
          eventType: "login_2fa",
          tokenScope: twoFaScope,
          deviceSecretHmac: String(sess.device_secret_hmac || "")
        });
        if (!sessRes.ok) {
          return { status: sessRes.status, body: { ok: false, code: sessRes.code } };
        }
        return {
          status: 200,
          body: {
            ok: true,
            code: ERR.OK,
            data: sessRes.data
          }
        };
      } finally {
        this.inFlightTwoFaTokens.delete(twoFaToken);
      }
    },

    _checkLoginKeyNeedsCaptcha(clientIp, now = Date.now()) {
      if (!this.loginKeyFailMap) this.loginKeyFailMap =   new Map();
      const bucket = clientIp && clientIp !== "unknown" ? clientIp : "unknown";
      const cutoff = now - LOGIN_KEY_FAIL_WINDOW_MS;
      if (this.loginKeyFailMap.size > 4096) {
        for (const [k, arr] of this.loginKeyFailMap) {
          const kept = arr.filter((ts) => ts > cutoff);
          if (kept.length === 0) this.loginKeyFailMap.delete(k);
          else this.loginKeyFailMap.set(k, kept);
        }
        evictOldestEntries(this.loginKeyFailMap, 4096);
      }
      const prev = (this.loginKeyFailMap.get(bucket) || []).filter((ts) => ts > cutoff);
      if (prev.length === 0) this.loginKeyFailMap.delete(bucket);
      else this.loginKeyFailMap.set(bucket, prev);
      return prev.length >= LOGIN_KEY_FAIL_CAPTCHA_THRESHOLD;
    },

    _recordLoginKeyFailure(clientIp, now = Date.now()) {
      if (!this.loginKeyFailMap) this.loginKeyFailMap = new Map();
      const bucket = clientIp && clientIp !== "unknown" ? clientIp : "unknown";
      const cutoff = now - LOGIN_KEY_FAIL_WINDOW_MS;
      const prev = (this.loginKeyFailMap.get(bucket) || []).filter((ts) => ts > cutoff);
      prev.push(now);
      this.loginKeyFailMap.set(bucket, prev.slice(-16));
    },

    async _verifyAccountPasswordWithLimit(userId, password, storedHash, pepperKey, now = Date.now()) {
      const rateKey = `acct_pwd_fail:${userId}`;
      const existing = this.ipRateMap.get(rateKey);
      if (existing && existing.resetAt > now && existing.count >= 10) {
        return {
          ok: false,
          status: 429,
          code: ERR.RATE_LIMITED,
          retryAfterSec: Math.max(1, Math.ceil((existing.resetAt - now) / 1e3))
        };
      }
      const valid = await verifyPassword(password, storedHash, pepperKey);
      if (valid) {
        this.ipRateMap.delete(rateKey);
        return { ok: true };
      }
      const rl = this._checkIpRate(rateKey, 10, 15 * 6e4, now);
      if (!rl.ok) {
        return { ok: false, status: 429, code: ERR.RATE_LIMITED, retryAfterSec: rl.retryAfterSec };
      }
      return { ok: false, status: 401, code: ERR.INVALID_CREDENTIALS, retryAfterSec: 0 };
    },

    _verifyConfirmEmailWithLimit(bucketKey, candidateHmac, expectedHmac, now = Date.now()) {
      if (!this.confirmEmailFailMap) this.confirmEmailFailMap = new Map();
      const cutoff = now - EMAIL_CONFIRM_FAIL_WINDOW_MS;
      if (this.confirmEmailFailMap.size > 4096) {
        for (const [k, arr] of this.confirmEmailFailMap) {
          const kept = arr.filter((ts) => ts > cutoff);
          if (kept.length === 0) this.confirmEmailFailMap.delete(k);
          else this.confirmEmailFailMap.set(k, kept);
        }
        evictOldestEntries(this.confirmEmailFailMap, 4096);
      }
      const prev = (this.confirmEmailFailMap.get(bucketKey) || []).filter((ts) => ts > cutoff);
      if (prev.length >= EMAIL_CONFIRM_MAX_ATTEMPTS) {
        this.confirmEmailFailMap.set(bucketKey, prev);
        return { ok: false, status: 429, code: ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS };
      }
      if (timingSafeEqualStr(String(candidateHmac || ""), String(expectedHmac || ""))) {
        this.confirmEmailFailMap.delete(bucketKey);
        return { ok: true };
      }
      prev.push(now);
      this.confirmEmailFailMap.set(bucketKey, prev.slice(-16));
      if (prev.length >= EMAIL_CONFIRM_MAX_ATTEMPTS) {
        return { ok: false, status: 429, code: ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS };
      }
      return { ok: false, status: 400, code: ERR.EMAIL_MISMATCH };
    },

    async _verifyLoginKeyAndIssueSession(tracker, cfg, keys, { loginKey, deviceId, deviceName, osVersion, clientIp, tokenScope = "client", deviceSecretHmac = "" }, now = Date.now()) {
      const trimmed = String(loginKey || "").trim();
      if (!trimmed.startsWith("osmk_") || trimmed.length < 24 || trimmed.length > 128) {
        this._recordLoginKeyFailure(clientIp, now);
        return { status: 401, body: { ok: false, code: ERR.LOGIN_KEY_INVALID } };
      }
      const keyHmac = await hmacHex(keys.authPepperKey, trimmed);
      const keyRow = await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare("SELECT id, user_id FROM user_login_keys WHERE key_hmac = ?").bind(keyHmac).first()
        )
      );
      if (!keyRow || !keyRow.user_id) {
        this._recordLoginKeyFailure(clientIp, now);
        return { status: 401, body: { ok: false, code: ERR.LOGIN_KEY_INVALID } };
      }
      const user = await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare(
            "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
          ).bind(String(keyRow.user_id)).first()
        )
      );
      if (!user) {
        this._recordLoginKeyFailure(clientIp, now);
        return { status: 401, body: { ok: false, code: ERR.LOGIN_KEY_INVALID } };
      }
      await this._execD1(
        tracker,
        async () => tracker.recordResult(
          await this.env.DB.prepare("UPDATE user_login_keys SET last_used_at = ? WHERE id = ?").bind(now, String(keyRow.id)).run()
        )
      );
      if (this.loginKeyFailMap && clientIp) {
        this.loginKeyFailMap.delete(clientIp);
      }
      const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, user, {
        deviceId,
        deviceName,
        osVersion,
        ip: clientIp,
        eventType: "login_key",
        tokenScope: tokenScope === "web" || isWebOsVersion(osVersion) ? "web" : "client",
        deviceSecretHmac
      });
      if (!sessRes.ok) {
        return { status: sessRes.status, body: { ok: false, code: sessRes.code } };
      }
      return {
        status: 200,
        body: {
          ok: true,
          code: ERR.OK,
          data: sessRes.data
        }
      };
    },

    _checkQrRefreshNeedsCaptcha(clientIp, deviceId, cfg, now = Date.now()) {
      if (!this.qrRefreshHistory) this.qrRefreshHistory =   new Map();
      const windowMs = Number(cfg.ttl.qrRefreshCaptchaWindowMs || 6e4);
      const threshold = Number(cfg.ttl.qrRefreshCaptchaThreshold || 3);
      const cutoff = now - windowMs;
      if (this.qrRefreshHistory.size > 8192) {
        for (const [k, arr] of this.qrRefreshHistory) {
          const kept = arr.filter((ts) => ts > cutoff);
          if (kept.length === 0) this.qrRefreshHistory.delete(k);
          else this.qrRefreshHistory.set(k, kept);
        }
        evictOldestEntries(this.qrRefreshHistory, 8192);
      }
      const scopeKeys = [];
      if (clientIp && clientIp !== "unknown") scopeKeys.push(`ip:${clientIp}`);
      if (deviceId && /^\d{6,12}$/.test(deviceId)) scopeKeys.push(`dev:${deviceId}`);
      let exceeded = false;
      for (const k of scopeKeys) {
        const prev = this.qrRefreshHistory.get(k) || [];
        const recent = prev.filter((ts) => ts > cutoff);
        if (recent.length >= threshold) {
          exceeded = true;
        }
        recent.push(now);
        this.qrRefreshHistory.set(k, recent.slice(-Math.max(threshold + 2, 16)));
      }
      return exceeded;
    },

    _resetQrRefreshBurst(clientIp, deviceId, now = Date.now()) {
      if (!this.qrRefreshHistory) return;
      if (clientIp && clientIp !== "unknown") this.qrRefreshHistory.set(`ip:${clientIp}`, [now]);
      if (deviceId && /^\d{6,12}$/.test(deviceId)) this.qrRefreshHistory.set(`dev:${deviceId}`, [now]);
    },

    async _createQrLoginSessionData(origin, cfg, keys, {
      deviceId,
      deviceName,
      osVersion,
      clientIp,
      pcGeo,
      deviceSecretHmac = ""
    }, now = Date.now()) {
      const qrId = toBase64Url(randomBytes(24));
      const pollSecret = toBase64Url(randomBytes(24));
      const pcSecretHash = await hmacHex(keys.authPepperKey, pollSecret);
      const nonce = toBase64Url(randomBytes(12));
      const tsSec = Math.floor(now / 1e3);
      const ttlMs = cfg.ttl.qrLoginMs;
      const expiresAt = now + ttlMs;
      const expSec = Math.floor(expiresAt / 1e3);
      const sig = await buildQrUrlSignature(keys.qrSignKey, {
        qrId,
        tsSec,
        expSec,
        nonce
      });
      this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE expires_at <= ? OR (status = 'consumed' AND updated_at <= ?)", now, now - 6e4);
      this.ctx.storage.sql.exec(
        `INSERT INTO qr_login_sessions (
                qr_id, pc_secret_hash, nonce, ts_sec, exp_sec,
                pc_device_id, pc_device_name, pc_os_version, pc_ip, pc_geo, pc_device_secret_hmac,
                status, channel, confirm_unlock_at, created_at, expires_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', '', 0, ?, ?, ?)`,
        qrId,
        pcSecretHash,
        nonce,
        tsSec,
        expSec,
        deviceId,
        deviceName,
        osVersion,
        clientIp,
        pcGeo,
        String(deviceSecretHmac || ""),
        now,
        expiresAt,
        now
      );
      const qrUrl = `${origin}/qr/login?v=1&qid=${encodeURIComponent(qrId)}&ts=${tsSec}&exp=${expSec}&nonce=${encodeURIComponent(nonce)}&sig=${encodeURIComponent(sig)}`;
      const pollUrl = `${origin}/api/auth/qr/status?qid=${encodeURIComponent(qrId)}`;
      return {
        qr_id: qrId,
        poll_secret: pollSecret,
        qr_url: qrUrl,
        poll_url: pollUrl,
        expires_in: Math.floor(ttlMs / 1e3),
        expires_at: expiresAt,
        poll_interval_ms: 1800
      };
    },

    async _prepareHttpApi(request, url) {
      const pathname = url.pathname;
      const method = request.method.toUpperCase();
      const clientIp = getClientIp(request);
      const cfg = getConfig(this.env);
      const keys = await getKeyRing(cfg.appSecret);
      const now = Date.now();
      const isPublicBrowserRoute =
        pathname.startsWith("/captcha/") ||
        pathname === "/api/update" ||
        pathname === "/api/auth/result" ||
        (pathname === "/qr/login" && (request.headers.get("X-Osmium-QR-Mode") || "").trim().toLowerCase() !== "app-verify") ||
        pathname === "/api/auth/oauth/launch" ||
        pathname === "/api/auth/oauth/google/callback" ||
        pathname === "/api/auth/oauth/qq/callback" ||
        pathname === "/api/auth/oauth/wechat/callback";
      if (!isPublicBrowserRoute) {
        const reqClientVer = (request.headers.get("X-Client-Version") || "").trim();
        if (!isSupportedClientVersion(reqClientVer, this.env.RELEASE_UPDATES?.limits)) {
          return errJson(426, ERR.VERSION_UNSUPPORTED);
        }
      }
      return { request, url, pathname, method, clientIp, cfg, keys, now };
    },

    async _handleRestrictedHttpApi(context) {
      const { request, url, pathname, method, clientIp, cfg, keys, now } = context;
      if (pathname.startsWith("/captcha/")) {
        const rest = pathname.slice("/captcha/".length);
        if (rest.endsWith("/submit") && method === "POST") {
          const challengeId = validateOpaqueId(rest.slice(0, -"/submit".length));
          this._preFlightCheck(cfg, `captcha_submit:${clientIp}`, 60, 15 * 6e4, now);
          const form = await readFormUrlEncodedBody(request, 16384);
          const csrfToken = form.get("csrf_token") || "";
          if (!csrfToken) throw new AppError(403, ERR.CSRF_INVALID);
          const consumed = this._consumePendingChallenge(challengeId, csrfToken, now);
          if (!consumed.ok) return errJson(consumed.status, consumed.code);
          let outcome;
          const tracker = new D1UsageTracker();
          try {
            await verifyGeetestV4(cfg.geetestId, cfg.geetestKey, {
              lot_number: form.get("lot_number") || "",
              captcha_output: form.get("captcha_output") || "",
              pass_token: form.get("pass_token") || "",
              gen_time: form.get("gen_time") || ""
            });
            const plainJson = await decryptField(keys.dataAesKey, consumed.payloadEnc, challengeId);
            const payload = JSON.parse(plainJson);
            outcome = await this._executePostCaptchaAction(tracker, cfg, keys, consumed.action, payload);
          } catch (err) {
            if (err instanceof AppError) {
              const body = {
                ok: false,
                code: err.code
              };
              if (err.code === ERR.REGISTRATION_DAILY_LIMIT) body.message = REGISTRATION_LIMIT_MESSAGE;
              if (err.retryAfterSec > 0) {
                body.data = {
                  retry_after: Math.max(1, Math.trunc(err.retryAfterSec))
                };
              }
              outcome = {
                status: err.status,
                body
              };
            } else {
              outcome = {
                status: 500,
                body: {
                  ok: false,
                  code: ERR.INTERNAL_ERROR
                }
              };
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          const submitMode = String(form.get("mode") || "").trim().toLowerCase();
          const isWebSubmit = submitMode === "web";
          const ticket = isWebSubmit ? "" : toBase64Url(randomBytes(24));
          
          this._storeChallengeOutcome(
            challengeId,
            consumed.secretHash,
            outcome.status,
            outcome.body,
            ticket
          );
          if (isWebSubmit) {
            return renderWebCaptchaDonePage({
              ok: outcome.status >= 200 && outcome.status < 300,
              challengeId
            });
          }
          const redirectTarget = `/api/auth/result?ticket=${encodeURIComponent(ticket)}`;
          return new Response(null, {
            status: 303,
            headers: {
              Location: redirectTarget,
              "Cache-Control": "no-store, no-cache, must-revalidate, private",
              "Referrer-Policy": "no-referrer",
              "X-Content-Type-Options": "nosniff"
            }
          });
        }
        if (!rest.includes("/") && method === "GET") {
          const challengeId = validateOpaqueId(rest);
          this._preFlightCheck(cfg, `captcha_page:${clientIp}`, 60, 15 * 6e4, now);
          if (!cfg.geetestId || !cfg.geetestKey) {
            return errJson(503, ERR.GEETEST_NOT_CONFIGURED);
          }
          const pending = this._getPendingChallenge(challengeId, now);
          if (!pending) return errJson(410, ERR.CHALLENGE_EXPIRED);
          return renderMinimalGeetestPage({
            challengeId: pending.id,
            csrfToken: pending.csrf_token,
            captchaId: cfg.geetestId,
            mode: (url.searchParams.get("mode") || "").trim().toLowerCase()
          });
        }
      }
      if (pathname === "/api/auth/result" && method === "GET") {
        this._preFlightCheck(cfg, `auth_result:${clientIp}`, 60, 15 * 6e4, now);
        const ticket = validateOpaqueId(url.searchParams.get("ticket") || "");
        const outcome = this._consumeResultTicket(ticket, now);
        if (!outcome) return errJson(410, ERR.TICKET_EXPIRED);
        return new Response(outcome.body_json, {
          status: outcome.status_code,
          headers: API_SECURITY_HEADERS
        });
      }
      if (pathname === "/api/auth/challenge/status" && method === "GET") {
        this._preFlightCheck(cfg, `poll:${clientIp}`, 120, 15 * 6e4, now);
        const challengeId = validateOpaqueId(url.searchParams.get("challenge_id") || "");
        const secret = request.headers.get("X-Challenge-Secret") || "";
        if (!secret) return errJson(403, ERR.FORBIDDEN);
        const secretHash = await hmacHex(keys.authPepperKey, secret);
        let pollRes = this._pollChallengeStatus(challengeId, secretHash, now);
        if (pollRes.ok && pollRes.state !== "completed" && url.searchParams.get("wait") === "1") {
          if (await this._waitForChallengeOutcome(challengeId, request.signal)) {
            pollRes = this._pollChallengeStatus(challengeId, secretHash, Date.now());
          }
        }
        if (!pollRes.ok) return errJson(pollRes.status, pollRes.code);
        if (pollRes.state === "completed") {
          return new Response(pollRes.bodyJson, {
            status: pollRes.statusCode,
            headers: API_SECURITY_HEADERS
          });
        }
        return okJson(ERR.CHALLENGE_PENDING, {
          state: pollRes.state
        });
      }
      if (pathname === "/qr/login" && method === "GET") {
        const qrMode = (request.headers.get("X-Osmium-QR-Mode") || "").trim().toLowerCase();
        if (qrMode === "app-verify") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `qr_verify:${clientIp}`,
            rateMax: 60,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true,
            countDailyOp: true
          });
          const verified2 = await parseAndVerifyQrParams(keys.qrSignKey, url.searchParams, now);
          if (!verified2.ok) return errJson(verified2.status, verified2.code);
          const scanToken = (request.headers.get("X-QR-Scan-Token") || "").trim();
          const scanNonce = (request.headers.get("X-QR-Scan-Nonce") || "").trim();
          const reqChannel = (request.headers.get("X-QR-Channel") || "in_app").trim().toLowerCase();
          if (!scanToken || !scanNonce || reqChannel !== "in_app" && reqChannel !== "external") {
            return errJson(403, ERR.FORBIDDEN);
          }
          const rows2 = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", verified2.qrId).toArray();
          if (!rows2.length) return errJson(404, ERR.QR_NOT_FOUND);
          const qr2 = rows2[0];
          if (Number(qr2.expires_at) <= now) {
            this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", verified2.qrId);
            return errJson(410, ERR.QR_EXPIRED);
          }
          if (String(qr2.status) === "cancelled") return errJson(410, ERR.QR_CANCELLED);
          if (String(qr2.status) !== "registered") return errJson(409, ERR.QR_STATE_INVALID);
          if (!timingSafeEqualStr(String(qr2.nonce), verified2.nonce) || Number(qr2.ts_sec) !== verified2.tsSec || Number(qr2.exp_sec) !== verified2.expSec) {
            return errJson(403, ERR.QR_INVALID_SIGNATURE);
          }
          if (String(qr2.mobile_user_id || "") !== auth.userId || String(qr2.mobile_device_id || "") !== auth.deviceId || String(qr2.channel || "") !== reqChannel) {
            return errJson(403, ERR.FORBIDDEN);
          }
          const actualScanHash = await hmacHex(keys.authPepperKey, scanToken);
          if (!qr2.scan_token_hash || !timingSafeEqualStr(String(qr2.scan_token_hash), actualScanHash) || !timingSafeEqualStr(String(qr2.scan_nonce || ""), scanNonce)) {
            return errJson(403, ERR.FORBIDDEN);
          }
          const updAppVerify = this.ctx.storage.sql.exec(
            "UPDATE qr_login_sessions SET status = 'captcha_pending', scan_token_hash = NULL, scan_nonce = NULL, updated_at = ? WHERE qr_id = ? AND status = 'registered' AND scan_token_hash = ?",
            now,
            verified2.qrId,
            actualScanHash
          );
          if (Number(updAppVerify.rowsWritten || 0) === 0) {
            return errJson(409, ERR.QR_STATE_INVALID);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "qr_login_verify",
            {
              qrId: verified2.qrId,
              userId: auth.userId,
              mobileDeviceId: auth.deviceId,
              channel: reqChannel,
              mobileIp: clientIp
            },
            clientIp,
            now
          );
        }
        this._preFlightCheck(cfg, `qr_landing:${clientIp}`, 60, 15 * 6e4, now);
        const verified = await parseAndVerifyQrParams(keys.qrSignKey, url.searchParams, now);
        if (!verified.ok) {
          return renderQrExternalLandingPage({
            valid: false,
            statusCode: verified.status === 410 ? 410 : 400,
            reason: verified.code === ERR.QR_EXPIRED ? "\u4E8C\u7EF4\u7801\u5DF2\u8FC7\u671F\uFF0C\u8BF7\u5728\u7535\u8111\u7AEF\u5237\u65B0\u540E\u91CD\u65B0\u626B\u63CF\u3002" : "\u4E8C\u7EF4\u7801\u65E0\u6548\uFF0C\u8BF7\u626B\u63CF\u7535\u8111\u7AEFOsmium\u663E\u793A\u7684\u767B\u5F55\u4E8C\u7EF4\u7801\u3002"
          });
        }
        const rows = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", verified.qrId).toArray();
        if (!rows.length) {
          return renderQrExternalLandingPage({
            valid: false,
            statusCode: 410,
            reason: "\u4E8C\u7EF4\u7801\u5DF2\u5931\u6548\uFF0C\u8BF7\u5728\u7535\u8111\u7AEF\u5237\u65B0\u540E\u91CD\u65B0\u626B\u63CF\u3002"
          });
        }
        const qr = rows[0];
        if (Number(qr.expires_at) <= now || String(qr.status) === "consumed" || String(qr.status) === "confirmed" || String(qr.status) === "cancelled") {
          return renderQrExternalLandingPage({
            valid: false,
            statusCode: 410,
            reason: "\u4E8C\u7EF4\u7801\u5DF2\u5931\u6548\u6216\u5DF2\u4F7F\u7528\uFF0C\u8BF7\u5728\u7535\u8111\u7AEF\u91CD\u65B0\u83B7\u53D6\u4E8C\u7EF4\u7801\u3002"
          });
        }
        if (!timingSafeEqualStr(String(qr.nonce), verified.nonce) || Number(qr.ts_sec) !== verified.tsSec || Number(qr.exp_sec) !== verified.expSec) {
          return renderQrExternalLandingPage({
            valid: false,
            statusCode: 403,
            reason: "\u4E8C\u7EF4\u7801\u5DF2\u5931\u6548\uFF0C\u8BF7\u5728\u7535\u8111\u7AEF\u5237\u65B0\u540E\u91CD\u65B0\u626B\u63CF\u3002"
          });
        }
        const extTsSec = Math.floor(now / 1e3);
        const extNonce = toBase64Url(randomBytes(16));
        const extSig = await buildQrExternalSignature(keys.qrSignKey, {
          qrId: verified.qrId,
          extTsSec,
          expSec: verified.expSec,
          extNonce
        });
        const extNonceHash = await hmacHex(keys.authPepperKey, extNonce);
        this.ctx.storage.sql.exec(
          "UPDATE qr_login_sessions SET ext_nonce_hash = ?, updated_at = ? WHERE qr_id = ? AND status IN ('pending', 'registered', 'captcha_pending')",
          extNonceHash,
          now,
          verified.qrId
        );
        const qs = [
          "v=1",
          `qid=${encodeURIComponent(verified.qrId)}`,
          `ts=${verified.tsSec}`,
          `exp=${verified.expSec}`,
          `nonce=${encodeURIComponent(verified.nonce)}`,
          `sig=${encodeURIComponent(verified.sig)}`,
          "channel=external",
          `ext_ts=${extTsSec}`,
          `ext_nonce=${encodeURIComponent(extNonce)}`,
          `ext_sig=${encodeURIComponent(extSig)}`
        ].join("&");
        const appSchemeUrl = `${QR_APP_SCHEME}://qr-login?${qs}`;
        const androidIntentUrl = `intent://qr-login?${qs}#Intent;scheme=${QR_APP_SCHEME};package=${QR_ANDROID_PACKAGE};end`;
        return renderQrExternalLandingPage({
          valid: true,
          statusCode: 200,
          appSchemeUrl,
          androidIntentUrl,
          pcDeviceName: String(qr.pc_device_name || "Osmium PC"),
          pcLocation: String(qr.pc_geo || ""),
          expiresInSec: Math.max(1, Math.floor((Number(qr.expires_at) - now) / 1e3))
        });
      }
      if (pathname === "/api/auth/qr/create" && method === "POST") {
        this._preFlightCheck(cfg, `qr_create:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["device_id", "device_name", "os_version", "device_secret"]);
        const deviceId = requireValidDeviceId(parsed.device_id);
        const rawQrDevName = requireOptionalString(parsed.device_name);
        const rawQrOsVer = requireOptionalString(parsed.os_version);
        const qrCreateScope = resolveRequestTokenScope(request, rawQrOsVer);
        const defaultQrDevName = qrCreateScope === "web" ? "Osmium Web" : "Osmium PC";
        const deviceName = rawQrDevName.trim().replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 64) || defaultQrDevName;
        const osVersion = qrCreateScope === "web" ? "Web" : rawQrOsVer.trim().replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 64) || "Windows";
        const qrRawDevSecret = qrCreateScope === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        const qrDevSecretHmac = qrRawDevSecret ? await hmacHex(keys.authPepperKey, qrRawDevSecret) : "";
        const pcGeo = extractClientGeo(request);
        if (this._checkQrRefreshNeedsCaptcha(clientIp, deviceId, cfg, now)) {
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "qr_create",
            {
              origin: url.origin,
              deviceId,
              deviceName,
              osVersion,
              clientIp,
              pcGeo,
              deviceSecretHmac: qrDevSecretHmac
            },
            clientIp,
            now
          );
        }
        const qrData = await this._createQrLoginSessionData(url.origin, cfg, keys, {
          deviceId,
          deviceName,
          osVersion,
          clientIp,
          pcGeo,
          deviceSecretHmac: qrDevSecretHmac
        }, now);
        return okJson(ERR.OK, qrData);
      }
      if (pathname === "/api/auth/qr/status" && method === "GET") {
        this._preFlightCheck(cfg, `qr_poll:${clientIp}`, 240, 15 * 6e4, now);
        const qrId = validateOpaqueId(url.searchParams.get("qid") || "");
        const secret = (request.headers.get("X-QR-Poll-Secret") || "").trim();
        if (!secret) return errJson(403, ERR.FORBIDDEN);
        const rows = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", qrId).toArray();
        if (!rows.length) return errJson(404, ERR.QR_NOT_FOUND);
        const qr = rows[0];
        const secretHash = await hmacHex(keys.authPepperKey, secret);
        if (!timingSafeEqualStr(String(qr.pc_secret_hash), secretHash)) {
          return errJson(403, ERR.FORBIDDEN);
        }
        const status = String(qr.status);
        if (status === "consumed") {
          return errJson(410, ERR.QR_EXPIRED);
        }
        if (Number(qr.expires_at) <= now && status !== "confirmed") {
          this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", qrId);
          return okJson(ERR.OK, {
            state: "expired",
            expires_in: 0
          });
        }
        if (status === "cancelled") {
          this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", qrId);
          return okJson(ERR.OK, {
            state: "cancelled",
            expires_in: 0
          });
        }
        if (status === "confirmed") {
          const freshRows = this.ctx.storage.sql.exec(
            "SELECT pc_token_payload_enc FROM qr_login_sessions WHERE qr_id = ? AND status = 'confirmed'",
            qrId
          ).toArray();
          const payloadEnc = freshRows.length ? freshRows[0].pc_token_payload_enc : null;
          const consumeCur = this.ctx.storage.sql.exec(
            "UPDATE qr_login_sessions SET status = 'consumed', pc_token_payload_enc = NULL, mobile_avatar_enc = NULL, updated_at = ? WHERE qr_id = ? AND status = 'confirmed'",
            now,
            qrId
          );
          if (Number(consumeCur.rowsWritten || 0) === 0 || !payloadEnc) return errJson(410, ERR.QR_EXPIRED);
          const plain = await decryptField(keys.dataAesKey, String(payloadEnc), qrId);
          const sessionData = JSON.parse(plain);
          return okJson(ERR.OK, {
            state: "confirmed",
            channel: String(qr.channel || "in_app"),
            session: sessionData
          });
        }
        const remSec = Math.max(0, Math.floor((Number(qr.expires_at) - now) / 1e3));
        if (status === "awaiting_confirm") {
          let avatarData = null;
          if (qr.mobile_avatar_enc) {
            try {
              avatarData = await decryptField(keys.dataAesKey, String(qr.mobile_avatar_enc), qrId);
            } catch {
            }
          }
          return okJson(ERR.OK, {
            state: "awaiting_confirm",
            channel: String(qr.channel || "in_app"),
            username: String(qr.mobile_username || ""),
            avatar_data: avatarData,
            expires_in: remSec
          });
        }
        if (status === "registered" || status === "captcha_pending") {
          return okJson(ERR.OK, {
            state: "scanned",
            channel: String(qr.channel || "in_app"),
            expires_in: remSec
          });
        }
        return okJson(ERR.OK, {
          state: "pending",
          expires_in: remSec
        });
      }
      if (pathname === "/api/auth/qr/cancel" && method === "POST") {
        this._preFlightCheck(cfg, `qr_cancel:${clientIp}`, 60, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 4096);
        validateAuthBody(parsed, ["qid"]);
        const qrId = validateOpaqueId(parsed.qid || "");
        const secret = (request.headers.get("X-QR-Poll-Secret") || "").trim();
        if (!secret) return errJson(403, ERR.FORBIDDEN);
        const rows = this.ctx.storage.sql.exec("SELECT pc_secret_hash, status FROM qr_login_sessions WHERE qr_id = ?", qrId).toArray();
        if (!rows.length) {
          return okJson(ERR.OK, {
            state: "cancelled"
          });
        }
        const secretHash = await hmacHex(keys.authPepperKey, secret);
        if (!timingSafeEqualStr(String(rows[0].pc_secret_hash), secretHash)) {
          return errJson(403, ERR.FORBIDDEN);
        }
        this.ctx.storage.sql.exec(
          "UPDATE qr_login_sessions SET status = 'cancelled', scan_token_hash = NULL, confirm_token_hash = NULL, pc_token_payload_enc = NULL, updated_at = ? WHERE qr_id = ? AND status NOT IN ('confirmed', 'consumed')",
          now,
          qrId
        );
        return okJson(ERR.OK, {
          state: "cancelled"
        });
      }
      if (pathname === "/api/auth/qr/mobile/register" && method === "POST") {
        const auth = this._authorizeSecurityOp(request, cfg, {
          rateKey: `qr_m_reg:${clientIp}`,
          rateMax: 60,
          rateWindowMs: 15 * 6e4,
          requireUnlocked: true,
          countDailyOp: true
        });
        const qrAction = (request.headers.get("X-QR-Action") || "").trim().toLowerCase();
        if (qrAction !== "register") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["qr_url", "channel", "ext_ts", "ext_nonce", "ext_sig"]);
        const verified = await parseAndVerifyQrUrl(keys.qrSignKey, parsed.qr_url, url.origin, now);
        if (!verified.ok) return errJson(verified.status, verified.code);
        const rawChannelStr = requireOptionalString(parsed.channel);
        const rawChannel = rawChannelStr.trim() ? rawChannelStr.trim().toLowerCase() : "in_app";
        if (rawChannel !== "in_app" && rawChannel !== "external") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const rows = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", verified.qrId).toArray();
        if (!rows.length) return errJson(404, ERR.QR_NOT_FOUND);
        const qr = rows[0];
        if (Number(qr.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", verified.qrId);
          return errJson(410, ERR.QR_EXPIRED);
        }
        if (!timingSafeEqualStr(String(qr.nonce), verified.nonce) || Number(qr.ts_sec) !== verified.tsSec || Number(qr.exp_sec) !== verified.expSec) {
          return errJson(403, ERR.QR_INVALID_SIGNATURE);
        }
        const curStatus = String(qr.status);
        if (curStatus === "cancelled") return errJson(410, ERR.QR_CANCELLED);
        const sameMobileOwner = String(qr.mobile_user_id || "") === auth.userId && String(qr.mobile_device_id || "") === auth.deviceId;
        if (curStatus !== "pending" && !(sameMobileOwner && (curStatus === "registered" || curStatus === "captcha_pending"))) {
          return errJson(409, ERR.QR_STATE_INVALID);
        }
        if (rawChannel === "external") {
          const extTsRaw = typeof parsed.ext_ts === "string" ? parsed.ext_ts.trim() : (typeof parsed.ext_ts === "number" && Number.isInteger(parsed.ext_ts) ? String(parsed.ext_ts) : "");
          const extNonce = typeof parsed.ext_nonce === "string" ? parsed.ext_nonce.trim() : "";
          const extSig = typeof parsed.ext_sig === "string" ? parsed.ext_sig.trim() : "";
          if (!/^\d{10,13}$/.test(extTsRaw) || !OPAQUE_ID_RE.test(extNonce) || !extSig || extSig.length > 128) {
            return errJson(403, ERR.QR_INVALID_SIGNATURE);
          }
          const extTsSec = Number.parseInt(extTsRaw, 10);
          const expectedExtSig = await buildQrExternalSignature(keys.qrSignKey, {
            qrId: verified.qrId,
            extTsSec,
            expSec: verified.expSec,
            extNonce
          });
          const extNonceHash = await hmacHex(keys.authPepperKey, extNonce);
          if (!timingSafeEqualStr(extSig, expectedExtSig) || !qr.ext_nonce_hash || !timingSafeEqualStr(String(qr.ext_nonce_hash), extNonceHash)) {
            return errJson(403, ERR.QR_INVALID_SIGNATURE);
          }
        }
        const scanToken = toBase64Url(randomBytes(24));
        const scanNonce = toBase64Url(randomBytes(12));
        const scanTokenHash = await hmacHex(keys.authPepperKey, scanToken);
        this.ctx.storage.sql.exec(
          `UPDATE qr_login_sessions
                 SET status = 'registered',
                     channel = ?,
                     mobile_user_id = ?,
                     mobile_device_id = ?,
                     scan_token_hash = ?,
                     scan_nonce = ?,
                     confirm_token_hash = NULL,
                     confirm_unlock_at = 0,
                     updated_at = ?
                 WHERE qr_id = ?`,
          rawChannel,
          auth.userId,
          auth.deviceId,
          scanTokenHash,
          scanNonce,
          now,
          verified.qrId
        );
        return okJson(ERR.OK, {
          qr_id: verified.qrId,
          channel: rawChannel,
          scan_token: scanToken,
          scan_nonce: scanNonce,
          verify_url: verified.canonicalUrl,
          required_headers: {
            "X-Osmium-QR-Mode": "app-verify",
            "X-QR-Scan-Token": scanToken,
            "X-QR-Scan-Nonce": scanNonce,
            "X-QR-Channel": rawChannel
          },
          expires_in: Math.max(1, Math.floor((Number(qr.expires_at) - now) / 1e3))
        });
      }
      if (pathname === "/api/auth/qr/mobile/confirm" && method === "POST") {
        const auth = this._authorizeSecurityOp(request, cfg, {
          rateKey: `qr_m_confirm:${clientIp}`,
          rateMax: 60,
          rateWindowMs: 15 * 6e4,
          requireUnlocked: true,
          countDailyOp: true
        });
        const {
          parsed
        } = await readJsonBody(request, 4096);
        validateAuthBody(parsed, ["qid", "action"]);
        const qrId = validateOpaqueId(parsed.qid || "");
        const rawConfirmAction = requireOptionalString(parsed.action);
        const action = rawConfirmAction.trim() ? rawConfirmAction.trim().toLowerCase() : "confirm";
        if (action !== "confirm" && action !== "cancel") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const confirmToken = (request.headers.get("X-QR-Confirm-Token") || "").trim();
        if (!confirmToken) return errJson(403, ERR.FORBIDDEN);
        const rows = this.ctx.storage.sql.exec("SELECT * FROM qr_login_sessions WHERE qr_id = ?", qrId).toArray();
        if (!rows.length) return errJson(404, ERR.QR_NOT_FOUND);
        const qr = rows[0];
        if (Number(qr.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE qr_id = ?", qrId);
          return errJson(410, ERR.QR_EXPIRED);
        }
        if (String(qr.status) === "cancelled") return errJson(410, ERR.QR_CANCELLED);
        if (String(qr.status) !== "awaiting_confirm") return errJson(409, ERR.QR_STATE_INVALID);
        if (String(qr.mobile_user_id || "") !== auth.userId || String(qr.mobile_device_id || "") !== auth.deviceId) {
          return errJson(403, ERR.FORBIDDEN);
        }
        const actualConfirmHash = await hmacHex(keys.authPepperKey, confirmToken);
        if (!qr.confirm_token_hash || !timingSafeEqualStr(String(qr.confirm_token_hash), actualConfirmHash)) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (action === "cancel") {
          this.ctx.storage.sql.exec(
            "UPDATE qr_login_sessions SET status = 'cancelled', confirm_token_hash = NULL, updated_at = ? WHERE qr_id = ?",
            now,
            qrId
          );
          return okJson(ERR.OK, {
            state: "cancelled"
          });
        }
        const unlockAt = Number(qr.confirm_unlock_at || 0);
        if (unlockAt > 0 && now + 200 < unlockAt) {
          const retryAfter = Math.max(1, Math.ceil((unlockAt - now) / 1e3));
          return errJson(425, ERR.QR_CONFIRM_COOLDOWN, {
            "Retry-After": String(retryAfter)
          });
        }
        const claimCur = this.ctx.storage.sql.exec(
          "UPDATE qr_login_sessions SET status = 'confirming', confirm_token_hash = NULL, updated_at = ? WHERE qr_id = ? AND status = 'awaiting_confirm' AND confirm_token_hash = ?",
          now,
          qrId,
          actualConfirmHash
        );
        if (Number(claimCur.rowsWritten || 0) === 0) {
          return errJson(409, ERR.QR_STATE_INVALID);
        }
        const tracker = new D1UsageTracker();
        try {
          const userRow = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
              ).bind(auth.userId).first()
            )
          );
          if (!userRow) {
            this.ctx.storage.sql.exec("UPDATE qr_login_sessions SET status = 'cancelled', updated_at = ? WHERE qr_id = ?", now, qrId);
            return errJson(403, ERR.FORBIDDEN);
          }
          if (userRow.locked) {
            this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
            this.ctx.storage.sql.exec("UPDATE qr_login_sessions SET status = 'cancelled', updated_at = ? WHERE qr_id = ?", now, qrId);
            return errJson(423, ERR.ACCOUNT_LOCKED);
          }
          const channel = String(qr.channel || "in_app");
          const qrTokenScope = isWebOsVersion(qr.pc_os_version) ? "web" : "client";
          const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, userRow, {
            deviceId: String(qr.pc_device_id || ""),
            deviceName: String(qr.pc_device_name || "Osmium PC"),
            osVersion: String(qr.pc_os_version || "Windows"),
            ip: String(qr.pc_ip || "unknown"),
            eventType: channel === "external" ? "qr_login_external" : "qr_login",
            tokenScope: qrTokenScope,
            deviceSecretHmac: String(qr.pc_device_secret_hmac || "")
          });
          if (!sessRes.ok) {
            this.ctx.storage.sql.exec("UPDATE qr_login_sessions SET status = 'cancelled', updated_at = ? WHERE qr_id = ?", now, qrId);
            return errJson(sessRes.status, sessRes.code);
          }
          const payloadEnc = await encryptField(keys.dataAesKey, JSON.stringify(sessRes.data), qrId);
          const doneCur = this.ctx.storage.sql.exec(
            `UPDATE qr_login_sessions
                     SET status = 'confirmed',
                         confirm_token_hash = NULL,
                         pc_token_payload_enc = ?,
                         updated_at = ?
                     WHERE qr_id = ? AND status = 'confirming'`,
            payloadEnc,
            now,
            qrId
          );
          if (Number(doneCur.rowsWritten || 0) === 0) {
            return errJson(409, ERR.QR_STATE_INVALID);
          }
          return okJson(ERR.OK, {
            state: "confirmed",
            channel
          });
        } catch (err) {
          this.ctx.storage.sql.exec("UPDATE qr_login_sessions SET status = 'cancelled', updated_at = ? WHERE qr_id = ? AND status = 'confirming'", now, qrId);
          throw err;
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/oauth/providers" && method === "GET") {
        this._preFlightCheck(cfg, `oauth_prov:${clientIp}`, 120, 15 * 6e4, now);
        const rawPlatform = (url.searchParams.get("platform") || "windows").trim().toLowerCase();
        const platform = rawPlatform === "android" ? "android" : rawPlatform === "web" ? "web" : "windows";
        const google = getOAuthProviderRuntimeConfig(cfg, "google", url.origin, platform).configured;
        const qq = getOAuthProviderRuntimeConfig(cfg, "qq", url.origin, platform).configured;
        const wechat = getOAuthProviderRuntimeConfig(cfg, "wechat", url.origin, platform).configured;
        const providers = [];
        if (google) providers.push("google");
        if (qq) providers.push("qq");
        if (wechat) providers.push("wechat");
        return okJson(ERR.OK, {
          google,
          qq,
          wechat,
          providers
        });
      }
      if (pathname === "/api/auth/oauth/start" && method === "POST") {
        this._preFlightCheck(cfg, `oauth_start:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["provider", "platform", "device_id", "device_name", "os_version", "device_secret"]);
        const provider = typeof parsed.provider === "string" ? parsed.provider.trim().toLowerCase() : "";
        if (provider !== "google" && provider !== "qq" && provider !== "wechat") {
          return errJson(400, ERR.OAUTH_PROVIDER_INVALID);
        }
        const rawPlatformStr = requireOptionalString(parsed.platform);
        const rawPlatform = rawPlatformStr.trim() ? rawPlatformStr.trim().toLowerCase() : "windows";
        if (rawPlatform !== "windows" && rawPlatform !== "macos" && rawPlatform !== "android" && rawPlatform !== "web") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const rawOAuthDevName = requireOptionalString(parsed.device_name);
        const rawOAuthOsVer = requireOptionalString(parsed.os_version);
        const reqOAuthScope = resolveRequestTokenScope(request, rawOAuthOsVer, rawPlatform);
        const platform = reqOAuthScope === "web" ? "web" : rawPlatform;
        const provCfg = getOAuthProviderRuntimeConfig(cfg, provider, url.origin, platform);
        if (!provCfg.configured) {
          return errJson(503, ERR.OAUTH_NOT_CONFIGURED);
        }
        const deviceId = requireValidDeviceId(parsed.device_id);
        const defaultDevName = platform === "web" ? "Osmium Web" : "Osmium PC";
        const defaultOsVer = { windows: "Windows", macos: "macOS", android: "Android", web: "Web" }[platform];
        const deviceName = rawOAuthDevName.trim().replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 64) || defaultDevName;
        const osVersion = platform === "web" ? "Web" : rawOAuthOsVer.trim().replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 64) || defaultOsVer;
        const oauthRawDevSecret = platform === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        const oauthDevSecretHmac = oauthRawDevSecret ? await hmacHex(keys.authPepperKey, oauthRawDevSecret) : "";
        const state = toBase64Url(randomBytes(24));
        const pollSecret = toBase64Url(randomBytes(24));
        const pollSecretHash = await hmacHex(keys.authPepperKey, pollSecret);
        const launchToken = toBase64Url(randomBytes(24));
        const launchTokenHash = await hmacHex(keys.authPepperKey, launchToken);
        const browserNonce = toBase64Url(randomBytes(24));
        const browserNonceHash = await hmacHex(keys.authPepperKey, browserNonce);
        const pkceVerifier = toBase64Url(randomBytes(32));
        const ttlMs = cfg.ttl.oauthLoginMs;
        const expiresAt = now + ttlMs;
        this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec(
          `INSERT INTO oauth_login_sessions (
                    state, provider, platform, intent, bind_user_id, poll_secret_hash,
                    device_id, device_name, os_version, ip, device_secret_hmac,
                    launch_token_hash, browser_nonce_hash, pkce_verifier, web_finish_code_hash, launched,
                    status, result_enc, error_code, created_at, expires_at
                 ) VALUES (?, ?, ?, 'login', '', ?, ?, ?, ?, ?, ?, ?, ?, ?, '', 0, 'pending', NULL, 0, ?, ?)`,
          state,
          provider,
          platform,
          pollSecretHash,
          deviceId,
          deviceName,
          osVersion,
          clientIp,
          oauthDevSecretHmac,
          launchTokenHash,
          browserNonceHash,
          pkceVerifier,
          now,
          expiresAt
        );
        const authorizeUrl = `${url.origin}/api/auth/oauth/launch?state=${encodeURIComponent(state)}&lt=${encodeURIComponent(launchToken)}`;
        return new Response(JSON.stringify({
          ok: true,
          code: ERR.OK,
          data: {
            provider,
            state,
            poll_secret: pollSecret,
            authorize_url: authorizeUrl,
            poll_url: `${url.origin}/api/auth/oauth/status?state=${encodeURIComponent(state)}`,
            expires_in: Math.floor(ttlMs / 1e3),
            poll_interval_ms: 1200
          }
        }), {
          status: 200,
          headers: {
            ...API_SECURITY_HEADERS,
            "Set-Cookie": formatOAuthBindCookie(state, browserNonce, Math.floor(ttlMs / 1e3))
          }
        });
      }
      if (pathname === "/api/auth/oauth/launch" && method === "GET") {
        this._preFlightCheck(cfg, `oauth_launch:${clientIp}`, 60, 15 * 6e4, now);
        const state = (url.searchParams.get("state") || "").trim();
        const lt = (url.searchParams.get("lt") || "").trim();
        if (!OPAQUE_ID_RE.test(state) || !OPAQUE_ID_RE.test(lt)) {
          return renderOAuthResultPage({
            ok: false,
            message: "\u94FE\u63A5\u5DF2\u5931\u6548\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const rows = this.ctx.storage.sql.exec("SELECT * FROM oauth_login_sessions WHERE state = ?", state).toArray();
        if (!rows.length) {
          return renderOAuthResultPage({
            ok: false,
            message: "\u672C\u6B21\u6388\u6743\u5DF2\u8D85\u65F6\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const sessRow = rows[0];
        const provider = String(sessRow.provider || "");
        const platform = String(sessRow.platform || "windows");
        const intent = String(sessRow.intent || "login");
        if (Number(sessRow.expires_at) <= now || String(sessRow.status) !== "pending" || Number(sessRow.launched || 0) !== 0) {
          return renderOAuthResultPage({
            ok: false,
            provider,
            platform,
            state,
            intent,
            message: "\u94FE\u63A5\u5DF2\u5931\u6548\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const actualLtHash = await hmacHex(keys.authPepperKey, lt);
        if (!sessRow.launch_token_hash || !timingSafeEqualStr(String(sessRow.launch_token_hash), actualLtHash)) {
          return renderOAuthResultPage({
            ok: false,
            provider,
            platform,
            state,
            intent,
            message: "\u6388\u6743\u94FE\u63A5\u6821\u9A8C\u5931\u8D25\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const provCfg = getOAuthProviderRuntimeConfig(cfg, provider, url.origin, platform);
        if (!provCfg.configured) {
          return renderOAuthResultPage({
            ok: false,
            provider,
            platform,
            state,
            intent,
            message: "\u6682\u4E0D\u652F\u6301\u8BE5\u65B9\u5F0F\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const freshBrowserNonce = toBase64Url(randomBytes(24));
        const freshBrowserNonceHash = await hmacHex(keys.authPepperKey, freshBrowserNonce);
        const updLaunch = this.ctx.storage.sql.exec(
          "UPDATE oauth_login_sessions SET launched = 1, launch_token_hash = '', browser_nonce_hash = ? WHERE state = ? AND status = 'pending' AND launched = 0",
          freshBrowserNonceHash,
          state
        );
        if (Number(updLaunch.rowsWritten || 0) === 0) {
          return renderOAuthResultPage({
            ok: false,
            provider,
            platform,
            state,
            intent,
            message: "\u94FE\u63A5\u5DF2\u4F7F\u7528\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const pkceVerifier = String(sessRow.pkce_verifier || "");
        const codeChallenge = provider === "google" && pkceVerifier ? await computePkceChallenge(pkceVerifier) : "";
        const providerAuthUrl = buildOAuthAuthorizeUrl(provider, provCfg, platform, state, codeChallenge);
        const remainingSec = Math.max(60, Math.floor((Number(sessRow.expires_at) - now) / 1e3));
        return new Response(null, {
          status: 302,
          headers: {
            Location: providerAuthUrl,
            "Set-Cookie": formatOAuthBindCookie(state, freshBrowserNonce, remainingSec),
            "Cache-Control": "no-store, no-cache, must-revalidate, private",
            Pragma: "no-cache",
            "Referrer-Policy": "no-referrer",
            "X-Content-Type-Options": "nosniff",
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
          }
        });
      }
      if ((pathname === "/api/auth/oauth/google/callback" || pathname === "/api/auth/oauth/qq/callback" || pathname === "/api/auth/oauth/wechat/callback") && method === "GET") {
        this._preFlightCheck(cfg, `oauth_cb:${clientIp}`, 60, 15 * 6e4, now);
        const cbProvider = pathname.includes("/google/") ? "google" : pathname.includes("/qq/") ? "qq" : "wechat";
        const state = (url.searchParams.get("state") || "").trim();
        const code = (url.searchParams.get("code") || "").trim();
        const oauthErr = (url.searchParams.get("error") || "").trim();
        if (!OPAQUE_ID_RE.test(state) || code.length > 2048) {
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            message: "\u94FE\u63A5\u5DF2\u5931\u6548\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5"
          });
        }
        const rows = this.ctx.storage.sql.exec("SELECT * FROM oauth_login_sessions WHERE state = ?", state).toArray();
        if (!rows.length) {
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            state,
            message: "\u672C\u6B21\u6388\u6743\u5DF2\u8D85\u65F6\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5"
          });
        }
        const sessRow = rows[0];
        const platform = String(sessRow.platform || "windows");
        const intent = String(sessRow.intent || "login");
        const bindUserId = String(sessRow.bind_user_id || "");
        if (String(sessRow.provider) !== cbProvider || Number(sessRow.expires_at) <= now || String(sessRow.status) !== "pending") {
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            message: "\u94FE\u63A5\u5DF2\u5931\u6548\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const cbCookies = parseCookieHeader(request);
        const bindRaw = String(cbCookies[OAUTH_BIND_COOKIE_NAME] || "");
        const bindDot = bindRaw.indexOf(".");
        const bindState = bindDot > 0 ? bindRaw.slice(0, bindDot) : "";
        const bindNonce = bindDot > 0 ? bindRaw.slice(bindDot + 1) : "";
        const bindNonceHash = bindNonce ? await hmacHex(keys.authPepperKey, bindNonce) : "";
        const bindValid = Number(sessRow.launched || 0) === 1 &&
          bindState === state &&
          Boolean(sessRow.browser_nonce_hash) &&
          Boolean(bindNonceHash) &&
          timingSafeEqualStr(String(sessRow.browser_nonce_hash), bindNonceHash);
        if (!bindValid) {
          this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ? AND status = 'pending'", ERR.CSRF_INVALID, state);
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            message: "\u6388\u6743\u4F1A\u8BDD\u6821\u9A8C\u5931\u8D25\uFF0C\u8BF7\u4ECE\u539F\u53D1\u8D77\u6D4F\u89C8\u5668\u91CD\u65B0\u53D1\u8D77\u767B\u5F55",
            clearBindCookie: true
          });
        }
        const claimOAuth = this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'processing' WHERE state = ? AND status = 'pending'", state);
        if (Number(claimOAuth.rowsWritten || 0) === 0) {
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            message: "\u94FE\u63A5\u5DF2\u5931\u6548\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        if (oauthErr || !code) {
          this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ?", ERR.OAUTH_FAILED, state);
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            message: "\u5DF2\u53D6\u6D88\u6388\u6743\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const provCfg = getOAuthProviderRuntimeConfig(cfg, cbProvider, url.origin, platform);
        if (!provCfg.configured) {
          this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ?", ERR.OAUTH_NOT_CONFIGURED, state);
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            message: "\u6682\u4E0D\u652F\u6301\u8BE5\u65B9\u5F0F\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5",
            clearBindCookie: true
          });
        }
        const tracker = new D1UsageTracker();
        try {
          const oauthProfile = await exchangeOAuthCodeForProfile(cbProvider, code, provCfg, String(sessRow.pkce_verifier || ""));
          const providerUid = String(oauthProfile.providerUid || "").trim();
          if (!providerUid) throw new AppError(502, ERR.OAUTH_FAILED);
          if (intent === "bind") {
            if (!bindUserId) throw new AppError(403, ERR.FORBIDDEN);
            let bindFailCode = 0;
            await this._execD1(tracker, async () => {
              const targetUser = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, locked, has_email, has_password FROM users WHERE id = ?"
                ).bind(bindUserId).first()
              );
              if (!targetUser) {
                bindFailCode = ERR.FORBIDDEN;
                return;
              }
              if (targetUser.locked) {
                bindFailCode = ERR.ACCOUNT_LOCKED;
                return;
              }
              const uHasEmail = targetUser.has_email === void 0 || targetUser.has_email === null ? true : Boolean(targetUser.has_email);
              const uHasPassword = targetUser.has_password === void 0 || targetUser.has_password === null ? true : Boolean(targetUser.has_password);
              if (!uHasEmail || !uHasPassword) {
                bindFailCode = ERR.ACCOUNT_PROFILE_INCOMPLETE;
                return;
              }
              const existingOwner = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT user_id FROM user_oauth_identities WHERE provider = ? AND provider_uid = ?"
                ).bind(cbProvider, providerUid).first()
              );
              if (existingOwner?.user_id && String(existingOwner.user_id) !== bindUserId) {
                bindFailCode = ERR.OAUTH_ALREADY_BOUND;
                return;
              }
              const existingForUser = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT provider_uid FROM user_oauth_identities WHERE user_id = ? AND provider = ?"
                ).bind(bindUserId, cbProvider).first()
              );
              if (existingForUser?.provider_uid && String(existingForUser.provider_uid) !== providerUid) {
                bindFailCode = ERR.OAUTH_PROVIDER_ALREADY_BOUND;
                return;
              }
              tracker.recordResult(
                await this.env.DB.prepare(
                  `INSERT INTO user_oauth_identities (provider, provider_uid, user_id, created_at, updated_at)
                                 VALUES (?, ?, ?, ?, ?)
                                 ON CONFLICT(provider, provider_uid) DO UPDATE SET updated_at = excluded.updated_at`
                ).bind(cbProvider, providerUid, bindUserId, now, now).run()
              );
            });
            if (bindFailCode) {
              this.ctx.storage.sql.exec(
                "UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ?",
                bindFailCode,
                state
              );
              const bindErrMsg = bindFailCode === ERR.OAUTH_ALREADY_BOUND ? "\u8BE5\u8D26\u53F7\u5DF2\u7ED1\u5B9A\u5176\u4ED6Osmium\u8D26\u53F7" : bindFailCode === ERR.OAUTH_PROVIDER_ALREADY_BOUND ? "\u5F53\u524D\u8D26\u6237\u5DF2\u7ED1\u5B9A\u8BE5\u5E73\u53F0\u8D26\u53F7" : "\u7ED1\u5B9A\u672A\u80FD\u5B8C\u6210\uFF0C\u8BF7\u8FD4\u56DEOsmium\u91CD\u8BD5";
              return renderOAuthResultPage({
                ok: false,
                provider: cbProvider,
                platform,
                state,
                intent: "bind",
                clearBindCookie: true,
                message: bindErrMsg
              });
            }
            const encBindPayload = await encryptField(
              keys.dataAesKey,
              JSON.stringify({ bound: true, provider: cbProvider }),
              state
            );
            this.ctx.storage.sql.exec(
              "UPDATE oauth_login_sessions SET status = 'completed', result_enc = ?, error_code = 0 WHERE state = ?",
              encBindPayload,
              state
            );
            return renderOAuthResultPage({
              ok: true,
              provider: cbProvider,
              platform,
              state,
              intent: "bind",
              clearBindCookie: true
            });
          }
          const fetchedAvatar = await fetchOAuthAvatarDataUri(oauthProfile.avatarUrl);
          let userRow = null;
          await this._execD1(tracker, async () => {
            const linkRow = tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT user_id FROM user_oauth_identities WHERE provider = ? AND provider_uid = ?"
              ).bind(cbProvider, providerUid).first()
            );
            if (linkRow?.user_id) {
              userRow = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, totp_secret_enc, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
                ).bind(String(linkRow.user_id)).first()
              );
            }
            if (!userRow && cbProvider === "google" && oauthProfile.hasEmail && oauthProfile.email) {
              const gEmailHmac = await hmacHex(keys.emailHmacKey, oauthProfile.email);
              const matched = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, totp_secret_enc, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE email_hmac = ?"
                ).bind(gEmailHmac).first()
              );
              if (matched) {
                if (Boolean(matched.totp_enabled) || Boolean(matched.locked)) {
                  throw new AppError(403, matched.locked ? ERR.ACCOUNT_LOCKED : ERR.TWO_FA_REQUIRED);
                }
                userRow = matched;
                tracker.recordResult(
                  await this.env.DB.prepare(
                    `INSERT INTO user_oauth_identities (provider, provider_uid, user_id, created_at, updated_at)
                                     VALUES (?, ?, ?, ?, ?)
                                     ON CONFLICT(provider, provider_uid) DO UPDATE SET user_id = excluded.user_id, updated_at = excluded.updated_at`
                  ).bind(cbProvider, providerUid, matched.id, now, now).run()
                );
              }
            }
            if (!userRow) {
              if (!this.policy.registration) throw new AppError(403, ERR.FORBIDDEN);
              if (this.env.REGISTRATION_QUOTA?.exhausted) throw new AppError(429, ERR.REGISTRATION_DAILY_LIMIT);
              const newUserId = crypto.randomUUID();
              const hasEmailBool = cbProvider === "google" && oauthProfile.hasEmail && Boolean(oauthProfile.email);
              const emailHmacVal = hasEmailBool ? await hmacHex(keys.emailHmacKey, oauthProfile.email) : `noemail:${newUserId}`;
              if (hasEmailBool) {
                const recConflict = tracker.recordResult(
                  await this.env.DB.prepare("SELECT id FROM users WHERE recovery_email_hmac = ?").bind(emailHmacVal).first()
                );
                if (recConflict) {
                  throw new AppError(409, ERR.EMAIL_ALREADY_REGISTERED);
                }
              }
              const emailEncVal = hasEmailBool ? await encryptField(keys.dataAesKey, oauthProfile.email, newUserId) : "";
              let cleanUsername = sanitizeUsername(oauthProfile.username);
              if (!cleanUsername) cleanUsername = generateDefaultUsername();
              const usernameEncVal = await encryptField(keys.dataAesKey, cleanUsername, newUserId);
              const avatarEncVal = fetchedAvatar ? await encryptField(keys.dataAesKey, fetchedAvatar, newUserId) : null;
              const hasEmailInt = hasEmailBool ? 1 : 0;
              tracker.recordBatch(
                await this.env.DB.batch([
                  this.env.DB.prepare(
                    `INSERT INTO users (id, email_hmac, email_enc, username_enc, avatar_enc, password_enc, token_version, locked, locked_at, has_email, has_password, last_accessed_at, created_at, updated_at)
                                     VALUES (?, ?, ?, ?, ?, '', 1, 0, 0, ?, 0, ?, ?, ?)`
                  ).bind(newUserId, emailHmacVal, emailEncVal, usernameEncVal, avatarEncVal, hasEmailInt, now, now, now),
                  this.env.DB.prepare(
                    `INSERT INTO user_oauth_identities (provider, provider_uid, user_id, created_at, updated_at)
                                     VALUES (?, ?, ?, ?, ?)
                                     ON CONFLICT(provider, provider_uid) DO UPDATE SET user_id = excluded.user_id, updated_at = excluded.updated_at`
                  ).bind(cbProvider, providerUid, newUserId, now, now)
                ])
              );
              userRow = {
                id: newUserId,
                email_hmac: emailHmacVal,
                email_enc: emailEncVal,
                username_enc: usernameEncVal,
                avatar_enc: avatarEncVal,
                token_version: 1,
                locked: 0,
                locked_at: 0,
                has_email: hasEmailInt,
                has_password: 0,
                username_changed_at: 0,
                avatar_changed_at: 0,
                email_changed_at: 0,
                password_reset_at: 0
              };
            }
          });
          const oauthTokenScope = platform === "web" || isWebOsVersion(sessRow.os_version) ? "web" : "client";
          const oauthDevSecretHmac = String(sessRow.device_secret_hmac || "");
          if (Boolean(userRow.totp_enabled) && userRow.totp_secret_enc) {
            const twoFaToken = toBase64Url(randomBytes(24));
            const twoFaExpiresAt = now + TWO_FA_LOGIN_TTL_MS;
            this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE expires_at <= ?", now);
            this.ctx.storage.sql.exec(
              `INSERT INTO two_fa_login_sessions (token, user_id, device_id, device_name, os_version, ip, failed_attempts, captcha_required, token_scope, device_secret_hmac, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
              twoFaToken,
              String(userRow.id),
              String(sessRow.device_id || "000000"),
              sanitizeDeviceText(sessRow.device_name, "Osmium PC", 64),
              sanitizeDeviceText(sessRow.os_version, "Windows", 64),
              String(sessRow.ip || clientIp || "unknown").slice(0, 64),
              oauthTokenScope,
              oauthDevSecretHmac,
              now,
              twoFaExpiresAt
            );
            const encTwoFaPayload = await encryptField(
              keys.dataAesKey,
              JSON.stringify({
                two_fa_token: twoFaToken,
                expires_in: Math.floor(TWO_FA_LOGIN_TTL_MS / 1e3)
              }),
              state
            );
            const webFinishCode = platform === "web" ? toBase64Url(randomBytes(24)) : "";
            const webFinishCodeHash = webFinishCode ? await hmacHex(keys.authPepperKey, webFinishCode) : "";
            this.ctx.storage.sql.exec(
              "UPDATE oauth_login_sessions SET status = 'two_fa_required', result_enc = ?, web_finish_code_hash = ?, error_code = 0 WHERE state = ?",
              encTwoFaPayload,
              webFinishCodeHash,
              state
            );
            if (platform === "web" && webFinishCode) {
              return new Response(null, {
                status: 302,
                headers: {
                  Location: `https://web.osmiumremote.org/web-api/auth/oauth/callback?state=${encodeURIComponent(state)}&fc=${encodeURIComponent(webFinishCode)}`,
                  "Set-Cookie": clearOAuthBindCookie(),
                  "Cache-Control": "no-store, no-cache, must-revalidate, private",
                  "Referrer-Policy": "no-referrer",
                  "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
                }
              });
            }
            return renderOAuthResultPage({
              ok: true,
              provider: cbProvider,
              platform,
              state,
              intent,
              clearBindCookie: true,
              message: "\u6388\u6743\u6210\u529F\uFF0C\u8BF7\u8FD4\u56DEOsmium\u8F93\u5165\u4E24\u6B65\u9A8C\u8BC1\u7801\u5B8C\u6210\u767B\u5F55"
            });
          }
          const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, userRow, {
            deviceId: String(sessRow.device_id || "000000"),
            deviceName: String(sessRow.device_name || "Osmium PC"),
            osVersion: String(sessRow.os_version || "Windows"),
            ip: String(sessRow.ip || clientIp),
            eventType: `oauth_${cbProvider}`,
            tokenScope: oauthTokenScope,
            deviceSecretHmac: oauthDevSecretHmac
          });
          if (!sessRes.ok) {
            this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ?", sessRes.code, state);
            return renderOAuthResultPage({
              ok: false,
              provider: cbProvider,
              platform,
              state,
              intent,
              clearBindCookie: true,
              message: "\u5F53\u524D\u65E0\u6CD5\u5B8C\u6210\u767B\u5F55\uFF0C\u8BF7\u8FD4\u56DEOsmium\u67E5\u770B\u8BE6\u60C5"
            });
          }
          const encPayload = await encryptField(keys.dataAesKey, JSON.stringify(sessRes.data), state);
          const webFinishCode = platform === "web" ? toBase64Url(randomBytes(24)) : "";
          const webFinishCodeHash = webFinishCode ? await hmacHex(keys.authPepperKey, webFinishCode) : "";
          this.ctx.storage.sql.exec(
            "UPDATE oauth_login_sessions SET status = 'completed', result_enc = ?, web_finish_code_hash = ?, error_code = 0 WHERE state = ?",
            encPayload,
            webFinishCodeHash,
            state
          );
          if (platform === "web" && webFinishCode) {
            return new Response(null, {
              status: 302,
              headers: {
                Location: `https://web.osmiumremote.org/web-api/auth/oauth/callback?state=${encodeURIComponent(state)}&fc=${encodeURIComponent(webFinishCode)}`,
                "Set-Cookie": clearOAuthBindCookie(),
                "Cache-Control": "no-store, no-cache, must-revalidate, private",
                "Referrer-Policy": "no-referrer",
                "Strict-Transport-Security": "max-age=31536000; includeSubDomains"
              }
            });
          }
          return renderOAuthResultPage({
            ok: true,
            provider: cbProvider,
            platform,
            state,
            intent,
            clearBindCookie: true
          });
        } catch (err) {
          const errCode = err instanceof AppError ? err.code : ERR.OAUTH_FAILED;
          this.ctx.storage.sql.exec("UPDATE oauth_login_sessions SET status = 'failed', error_code = ? WHERE state = ?", errCode, state);
          const failMsg = errCode === ERR.TWO_FA_REQUIRED
            ? "\u8BE5\u90AE\u7BB1\u8D26\u6237\u5DF2\u5F00\u542F\u4E24\u6B65\u9A8C\u8BC1\uFF0C\u8BF7\u5148\u4F7F\u7528\u5BC6\u7801\u767B\u5F55\u540E\u5728\u8D26\u6237\u8BBE\u7F6E\u4E2D\u7ED1\u5B9A"
            : errCode === ERR.ACCOUNT_LOCKED
            ? "\u8BE5\u90AE\u7BB1\u8D26\u6237\u5DF2\u9501\u5B9A\uFF0C\u65E0\u6CD5\u81EA\u52A8\u5173\u8054"
            : errCode === ERR.REGISTRATION_DAILY_LIMIT ? REGISTRATION_LIMIT_MESSAGE : "";
          return renderOAuthResultPage({
            ok: false,
            provider: cbProvider,
            platform,
            state,
            intent,
            clearBindCookie: true,
            message: failMsg
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/oauth/status" && method === "GET") {
        this._preFlightCheck(cfg, `oauth_poll:${clientIp}`, 240, 15 * 6e4, now);
        const state = validateOpaqueId(url.searchParams.get("state") || "");
        const secret = (request.headers.get("X-OAuth-Secret") || "").trim();
        if (!secret) return errJson(403, ERR.FORBIDDEN);
        const rows = this.ctx.storage.sql.exec("SELECT * FROM oauth_login_sessions WHERE state = ?", state).toArray();
        if (!rows.length) return errJson(410, ERR.OAUTH_EXPIRED);
        const row = rows[0];
        const secretHash = await hmacHex(keys.authPepperKey, secret);
        if (!timingSafeEqualStr(String(row.poll_secret_hash), secretHash)) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (Number(row.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE state = ?", state);
          return errJson(410, ERR.OAUTH_EXPIRED);
        }
        const st = String(row.status || "");
        const intent = String(row.intent || "login");
        if (st === "pending" || st === "processing") {
          return okJson(ERR.OK, {
            state: "pending",
            intent,
            expires_in: Math.max(1, Math.floor((Number(row.expires_at) - now) / 1e3))
          });
        }
        if (st === "two_fa_required" && row.result_enc) {
          if (String(row.platform || "") === "web" && row.web_finish_code_hash) {
            const fc = (request.headers.get("X-OAuth-Finish-Code") || "").trim();
            if (!fc) {
              return okJson(ERR.OK, {
                state: "pending",
                intent,
                expires_in: Math.max(1, Math.floor((Number(row.expires_at) - now) / 1e3))
              });
            }
            const fcHash = await hmacHex(keys.authPepperKey, fc);
            if (!timingSafeEqualStr(String(row.web_finish_code_hash), fcHash)) {
              return errJson(403, ERR.CSRF_INVALID);
            }
          }
          const freshTwoFa = this.ctx.storage.sql.exec(
            "SELECT result_enc FROM oauth_login_sessions WHERE state = ? AND status = 'two_fa_required'",
            state
          ).toArray();
          const resultEnc = freshTwoFa.length ? freshTwoFa[0].result_enc : null;
          const delTwoFa = this.ctx.storage.sql.exec(
            "DELETE FROM oauth_login_sessions WHERE state = ? AND status = 'two_fa_required'",
            state
          );
          if (Number(delTwoFa.rowsWritten || 0) === 0 || !resultEnc) {
            return errJson(410, ERR.OAUTH_EXPIRED);
          }
          const plain = await decryptField(keys.dataAesKey, String(resultEnc), state);
          const parsedData = JSON.parse(plain);
          return okJson(ERR.OK, {
            state: "two_fa_required",
            intent: "login",
            two_fa_token: String(parsedData.two_fa_token || ""),
            expires_in: Number(parsedData.expires_in || Math.floor(TWO_FA_LOGIN_TTL_MS / 1e3))
          });
        }
        if (st === "completed" && row.result_enc) {
          if (String(row.platform || "") === "web" && row.web_finish_code_hash) {
            const fc = (request.headers.get("X-OAuth-Finish-Code") || "").trim();
            if (!fc) {
              return okJson(ERR.OK, {
                state: "pending",
                intent,
                expires_in: Math.max(1, Math.floor((Number(row.expires_at) - now) / 1e3))
              });
            }
            const fcHash = await hmacHex(keys.authPepperKey, fc);
            if (!timingSafeEqualStr(String(row.web_finish_code_hash), fcHash)) {
              return errJson(403, ERR.CSRF_INVALID);
            }
          }
          const freshOAuth = this.ctx.storage.sql.exec(
            "SELECT result_enc FROM oauth_login_sessions WHERE state = ? AND status = 'completed'",
            state
          ).toArray();
          const resultEnc = freshOAuth.length ? freshOAuth[0].result_enc : null;
          const delOAuth = this.ctx.storage.sql.exec(
            "DELETE FROM oauth_login_sessions WHERE state = ? AND status = 'completed'",
            state
          );
          if (Number(delOAuth.rowsWritten || 0) === 0 || !resultEnc) {
            return errJson(410, ERR.OAUTH_EXPIRED);
          }
          const plain = await decryptField(keys.dataAesKey, String(resultEnc), state);
          const parsedData = JSON.parse(plain);
          if (intent === "bind") {
            return okJson(ERR.OK, {
              state: "completed",
              intent: "bind",
              provider: String(row.provider || ""),
              bound: true
            });
          }
          return okJson(ERR.OK, {
            state: "completed",
            intent: "login",
            session: parsedData
          });
        }
        const errCode = Number(row.error_code || ERR.OAUTH_FAILED) || ERR.OAUTH_FAILED;
        this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE state = ?", state);
        const errStatus = errCode === ERR.REGISTRATION_DAILY_LIMIT ? 429
          : errCode === ERR.OAUTH_NOT_CONFIGURED ? 503 : errCode === ERR.OAUTH_ALREADY_BOUND || errCode === ERR.OAUTH_PROVIDER_ALREADY_BOUND ? 409 : 400;
        return errJson(errStatus, errCode);
      }
      if (pathname === "/api/auth/oauth/cancel" && method === "POST") {
        this._preFlightCheck(cfg, `oauth_cancel:${clientIp}`, 60, 15 * 6e4, now);
        const secret = (request.headers.get("X-OAuth-Secret") || "").trim();
        if (!secret) return errJson(403, ERR.FORBIDDEN);
        const {
          parsed
        } = await readJsonBody(request, 4096);
        validateAuthBody(parsed, ["state"]);
        const state = validateOpaqueId(parsed.state || "");
        const rows = this.ctx.storage.sql.exec("SELECT poll_secret_hash FROM oauth_login_sessions WHERE state = ?", state).toArray();
        if (rows.length) {
          const secretHash = await hmacHex(keys.authPepperKey, secret);
          if (!timingSafeEqualStr(String(rows[0].poll_secret_hash), secretHash)) {
            return errJson(403, ERR.FORBIDDEN);
          }
          this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE state = ?", state);
        }
        return okJson(ERR.OK);
      }
      if (pathname === "/api/auth/login" && method === "POST") {
        this._preFlightCheck(cfg, `auth:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 16384);
        validateAuthBody(parsed, ["email", "password", "device_id", "device_name", "os_version", "device_secret"]);
        const email = validateEmail(parsed.email);
        const password = validatePassword(parsed.password);
        const loginDeviceId = requireValidDeviceId(parsed.device_id);
        const rawLoginDevName = requireOptionalString(parsed.device_name);
        const rawLoginOsVer = requireOptionalString(parsed.os_version);
        const loginOsVersion = sanitizeDeviceText(rawLoginOsVer, "Windows", 64);
        const loginScope = resolveRequestTokenScope(request, loginOsVersion);
        const loginRawDevSecret = loginScope === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        const loginDevSecretHmac = loginRawDevSecret ? await hmacHex(keys.authPepperKey, loginRawDevSecret) : "";
        return await this._challengeOrExecute(
          url.origin,
          cfg,
          keys,
          "login",
          {
            email,
            password,
            deviceId: loginDeviceId,
            deviceName: sanitizeDeviceText(rawLoginDevName, loginScope === "web" ? "Osmium Web" : "Osmium PC", 64),
            osVersion: loginScope === "web" ? "Web" : loginOsVersion,
            tokenScope: loginScope,
            deviceSecretHmac: loginDevSecretHmac,
            ip: clientIp
          },
          clientIp,
          now
        );
      }
      if (pathname === "/api/auth/login/2fa/verify" && method === "POST") {
        this._preFlightCheck(cfg, `auth_2fa:${clientIp}`, 60, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["two_fa_token", "code"]);
        const twoFaToken = validateOpaqueId(parsed.two_fa_token);
        if (typeof parsed.code !== "string") {
          return errJson(400, ERR.INVALID_OTP_FORMAT);
        }
        const code = parsed.code.replace(/\s+/g, "");
        if (!/^\d{6}$/.test(code)) {
          return errJson(400, ERR.INVALID_OTP_FORMAT);
        }
        const rows = this.ctx.storage.sql.exec("SELECT failed_attempts, captcha_required, expires_at FROM two_fa_login_sessions WHERE token = ?", twoFaToken).toArray();
        if (!rows.length) {
          return errJson(410, ERR.TWO_FA_EXPIRED);
        }
        const sess = rows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE token = ?", twoFaToken);
          return errJson(410, ERR.TWO_FA_EXPIRED);
        }
        if (Number(sess.failed_attempts || 0) >= TWO_FA_CAPTCHA_THRESHOLD || Number(sess.captcha_required || 0) === 1) {
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "login_2fa_verify",
            {
              twoFaToken,
              code,
              ip: clientIp
            },
            clientIp,
            now
          );
        }
        const tracker = new D1UsageTracker();
        try {
          const outcome = await this._verifyTwoFaLoginCode(tracker, cfg, keys, twoFaToken, code, now);
          return new Response(JSON.stringify(outcome.body), {
            status: outcome.status,
            headers: API_SECURITY_HEADERS
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/login/key" && method === "POST") {
        this._preFlightCheck(cfg, `auth_key:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["login_key", "device_id", "device_name", "os_version", "device_secret"]);
        const loginKey = typeof parsed.login_key === "string" ? parsed.login_key.trim() : "";
        if (!loginKey || loginKey.length > 128) {
          return errJson(401, ERR.LOGIN_KEY_INVALID);
        }
        const deviceId = requireValidDeviceId(parsed.device_id);
        const rawKeyDevName = requireOptionalString(parsed.device_name);
        const rawKeyOsInput = requireOptionalString(parsed.os_version);
        const rawKeyOs = sanitizeDeviceText(rawKeyOsInput, "Windows", 64);
        const keyTokenScope = resolveRequestTokenScope(request, rawKeyOs);
        const deviceName = sanitizeDeviceText(rawKeyDevName, keyTokenScope === "web" ? "Osmium Web" : "Osmium PC", 64);
        const osVersion = keyTokenScope === "web" ? "Web" : rawKeyOs;
        const keyRawDevSecret = keyTokenScope === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        const keyDevSecretHmac = keyRawDevSecret ? await hmacHex(keys.authPepperKey, keyRawDevSecret) : "";
        if (this._checkLoginKeyNeedsCaptcha(clientIp, now)) {
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "login_key",
            {
              loginKey,
              deviceId,
              deviceName,
              osVersion,
              tokenScope: keyTokenScope,
              deviceSecretHmac: keyDevSecretHmac,
              ip: clientIp
            },
            clientIp,
            now
          );
        }
        const tracker = new D1UsageTracker();
        try {
          const outcome = await this._verifyLoginKeyAndIssueSession(tracker, cfg, keys, {
            loginKey,
            deviceId,
            deviceName,
            osVersion,
            clientIp,
            tokenScope: keyTokenScope,
            deviceSecretHmac: keyDevSecretHmac
          }, now);
          return new Response(JSON.stringify(outcome.body), {
            status: outcome.status,
            headers: API_SECURITY_HEADERS
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/registration-config" && method === "GET") {
        return okJson(ERR.OK, { enabled: this.policy.registration && (!this.policy.verifyEmail || this.policy.sendEmailCodes),
          captcha: this.policy.captcha,
          verify_email: this.policy.verifyEmail, send_code: this.policy.sendEmailCodes });
      }
      if (pathname === "/api/auth/register/send-code" && method === "POST") {
        if (!this.policy.registration || !this.policy.sendEmailCodes) return errJson(403, ERR.FORBIDDEN);
        if (this.env.REGISTRATION_QUOTA?.exhausted) return errJson(429, ERR.REGISTRATION_DAILY_LIMIT);
        this._preFlightCheck(cfg, `auth:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["email"]);
        const email = validateEmail(parsed.email);
        const emailHmac = await hmacHex(keys.emailHmacKey, email);
        const cd = this._checkOtpCooldown(`register:${emailHmac}`, cfg.ttl.otpCooldownMs, now);
        if (!cd.ok) {
          return errJson(429, ERR.OTP_COOLDOWN, {
            "Retry-After": String(cd.retryAfter)
          });
        }
        return await this._challengeOrExecute(
          url.origin,
          cfg,
          keys,
          "register_send_code",
          {
            email
          },
          clientIp,
          now
        );
      }
      if (pathname === "/api/auth/register/confirm" && method === "POST") {
        if (!registrationEnabled(this.env)) return errJson(403, ERR.FORBIDDEN);
        if (!this.policy.verifyEmail && this.env.REGISTRATION_QUOTA?.exhausted) return errJson(429, ERR.REGISTRATION_DAILY_LIMIT);
        this._preFlightCheck(cfg, `reg_confirm:${clientIp}`, 20, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 16384);
        validateAuthBody(parsed, ["email", "username", "password", "code", "device_id", "device_name", "os_version", "device_secret"]);
        const email = validateEmail(parsed.email);
        const password = validatePassword(parsed.password);
        const regDeviceId = requireValidDeviceId(parsed.device_id);
        const rawRegDevName = requireOptionalString(parsed.device_name);
        const rawRegOsVer = requireOptionalString(parsed.os_version);
        const regScope = resolveRequestTokenScope(request, rawRegOsVer);
        const regRawDevSecret = regScope === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        let username = sanitizeUsername(requireOptionalString(parsed.username));
        if (!username) username = generateDefaultUsername();
        validateRegistrationPassword(password, email, username);
        const registration = { email, password, username, regDeviceId, rawRegDevName, rawRegOsVer, regScope, regRawDevSecret, clientIp };
        if (!this.policy.verifyEmail) {
          return await this._challengeOrExecute(url.origin, cfg, keys, "register_confirm", registration, clientIp, now);
        }
        const code = validateOtpCode(parsed.code);
        const emailHmac = await hmacHex(keys.emailHmacKey, email);
        const scopeKey = `register:${emailHmac}`;
        const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
        const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
        if (otpCheck.code === ERR.OTP_EXPIRED && this.env.REGISTRATION_QUOTA?.exhausted) {
          return errJson(429, ERR.REGISTRATION_DAILY_LIMIT);
        }
        if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
        return await this._completeRegistration(cfg, keys, registration);
      }
      if (pathname === "/api/auth/recovery/lookup" && method === "POST") {
        this._preFlightCheck(cfg, `recovery_lookup_ip:${clientIp}`, 10, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["email"]);
        const email = validateEmail(parsed.email);
        const emailHmac = await hmacHex(keys.emailHmacKey, email);
        this._preFlightCheck(cfg, `recovery_lookup_em:${emailHmac}`, 6, 15 * 6e4, now);
        const tracker = new D1UsageTracker();
        let matchedUser = null;
        let lookupKind = "synthetic";
        const channels = [];
        try {
          const byPrimary = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT id, email_hmac, email_enc, has_email, has_password, recovery_email_hmac, recovery_email_enc, has_recovery_email FROM users WHERE email_hmac = ?"
              ).bind(emailHmac).first()
            )
          );
          if (byPrimary) {
            matchedUser = byPrimary;
            lookupKind = "primary";
          } else {
            const byRecovery = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_hmac, email_enc, has_email, has_password, recovery_email_hmac, recovery_email_enc, has_recovery_email FROM users WHERE recovery_email_hmac = ?"
                ).bind(emailHmac).first()
              )
            );
            if (byRecovery && Boolean(byRecovery.has_recovery_email && byRecovery.recovery_email_enc)) {
              matchedUser = byRecovery;
              lookupKind = "recovery";
            }
          }
          if (!matchedUser) {
            channels.push({
              channel: "primary",
              masked: maskEmailForDisplay(email)
            });
          } else if (lookupKind === "recovery") {
            const decRec = await decryptField(keys.dataAesKey, matchedUser.recovery_email_enc, matchedUser.id);
            channels.push({
              channel: "recovery",
              masked: maskEmailForDisplay(decRec)
            });
          } else {
            const hasEmail = matchedUser.has_email === void 0 || matchedUser.has_email === null ? Boolean(matchedUser.email_enc) : Boolean(matchedUser.has_email);
            if (hasEmail && matchedUser.email_enc) {
              const decPrimary = await decryptField(keys.dataAesKey, matchedUser.email_enc, matchedUser.id);
              channels.push({
                channel: "primary",
                masked: maskEmailForDisplay(decPrimary)
              });
            } else {
              channels.push({
                channel: "primary",
                masked: maskEmailForDisplay(email)
              });
            }
            if (Boolean(matchedUser.has_recovery_email && matchedUser.recovery_email_enc && matchedUser.recovery_email_hmac)) {
              const decRec = await decryptField(keys.dataAesKey, matchedUser.recovery_email_enc, matchedUser.id);
              channels.push({
                channel: "recovery",
                masked: maskEmailForDisplay(decRec)
              });
            }
          }
        } finally {
          this._recordTracker(tracker, false);
        }
        const recoveryToken = toBase64Url(randomBytes(24));
        const expiresAt = now + RECOVERY_LOOKUP_TTL_MS;
        this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE expires_at <= ?", now);
        this.ctx.storage.sql.exec(
          "INSERT INTO recovery_lookup_sessions (token, user_id, client_ip, lookup_kind, failed_attempts, created_at, expires_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
          recoveryToken,
          matchedUser ? String(matchedUser.id) : "",
          String(clientIp || "unknown").slice(0, 64),
          matchedUser ? lookupKind : `decoy:${emailHmac}`,
          now,
          expiresAt
        );
        return okJson(ERR.OK, {
          recovery_token: recoveryToken,
          expires_in: Math.floor(RECOVERY_LOOKUP_TTL_MS / 1e3),
          channels
        });
      }
      if (pathname === "/api/auth/reset-password/send-code" && method === "POST") {
        this._preFlightCheck(cfg, `auth:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["recovery_token", "channel", "confirm_email"]);
        const recoveryToken = validateOpaqueId(parsed.recovery_token);
        const rawChannel = typeof parsed.channel === "string" ? parsed.channel.trim().toLowerCase() : "";
        if (rawChannel !== "primary" && rawChannel !== "recovery") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const confirmEmail = validateEmail(parsed.confirm_email);
        const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
        const sessRows = this.ctx.storage.sql.exec("SELECT * FROM recovery_lookup_sessions WHERE token = ?", recoveryToken).toArray();
        if (!sessRows.length) {
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        const sess = sessRows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        if (!timingSafeEqualStr(String(sess.client_ip || ""), String(clientIp || "unknown").slice(0, 64))) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (String(sess.lookup_kind || "") === "recovery" && rawChannel !== "recovery") {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (!sess.user_id) {
          if (rawChannel === "recovery") {
            return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
          }
          const decoyHmac = String(sess.lookup_kind || "").startsWith("decoy:") ? String(sess.lookup_kind).slice(6) : "";
          const decoyCheck = this._verifyConfirmEmailWithLimit(`rec:decoy:${recoveryToken}:${clientIp}`, confirmEmailHmac, decoyHmac, now);
          if (!decoyCheck.ok) {
            const nextFail = Number(sess.failed_attempts || 0) + 1;
            if (nextFail >= EMAIL_CONFIRM_MAX_ATTEMPTS || decoyCheck.code === ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS) {
              this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
              return errJson(429, ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS);
            }
            this.ctx.storage.sql.exec("UPDATE recovery_lookup_sessions SET failed_attempts = failed_attempts + 1 WHERE token = ?", recoveryToken);
            return errJson(decoyCheck.status, decoyCheck.code);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "reset_send_code",
            {
              syntheticNotFound: true
            },
            clientIp,
            now
          );
        }
        const tracker = new D1UsageTracker();
        try {
          const user = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, password_reset_at, has_email, has_password FROM users WHERE id = ?"
              ).bind(String(sess.user_id)).first()
            )
          );
          if (!user) {
            this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
            return errJson(404, ERR.ACCOUNT_NOT_FOUND);
          }
          const hasEmail = user.has_email === void 0 || user.has_email === null ? Boolean(user.email_enc) : Boolean(user.has_email);
          const hasPassword = user.has_password === void 0 || user.has_password === null ? true : Boolean(user.has_password);
          if (!hasEmail || !hasPassword) {
            return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
          }
          const hasRecovery = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
          if (rawChannel === "recovery" && !hasRecovery) {
            return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
          }
          const expectedHmac = rawChannel === "recovery" ? String(user.recovery_email_hmac) : String(user.email_hmac);
          const limitCheck = this._verifyConfirmEmailWithLimit(`rec:${user.id}:${clientIp}`, confirmEmailHmac, expectedHmac, now);
          if (!limitCheck.ok) {
            const nextFail = Number(sess.failed_attempts || 0) + 1;
            if (nextFail >= EMAIL_CONFIRM_MAX_ATTEMPTS || limitCheck.code === ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS) {
              this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
              return errJson(429, ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS);
            }
            this.ctx.storage.sql.exec("UPDATE recovery_lookup_sessions SET failed_attempts = failed_attempts + 1 WHERE token = ?", recoveryToken);
            return errJson(limitCheck.status, limitCheck.code);
          }
          const primaryHmac = String(user.email_hmac || "");
          const lastResetAt = Math.max(
            Number(user.password_reset_at || 0),
            this._getDoActionCooldownAt(`reset_user:${user.id}`),
            primaryHmac ? this._getDoActionCooldownAt(`reset_email:${primaryHmac}`) : 0
          );
          const resetWaitSec = this._computeCooldownRemainingSec(lastResetAt, PASSWORD_RESET_COOLDOWN_MS, now);
          if (resetWaitSec > 0) {
            this._setDoActionCooldownAt(`reset_user:${user.id}`, lastResetAt);
            if (primaryHmac) this._setDoActionCooldownAt(`reset_email:${primaryHmac}`, lastResetAt);
            return this._cooldownErrorResponse(ERR.PASSWORD_RESET_COOLDOWN, resetWaitSec);
          }
          const cd = this._checkOtpCooldown(`reset_pwd:${user.id}:${rawChannel}:${expectedHmac}`, cfg.ttl.otpCooldownMs, now);
          if (!cd.ok) {
            return errJson(429, ERR.OTP_COOLDOWN, {
              "Retry-After": String(cd.retryAfter)
            });
          }
        } finally {
          this._recordTracker(tracker, false);
        }
        return await this._challengeOrExecute(
          url.origin,
          cfg,
          keys,
          "reset_send_code",
          {
            userId: String(sess.user_id),
            channel: rawChannel,
            confirmEmailHmac
          },
          clientIp,
          now
        );
      }
      if (pathname === "/api/auth/reset-password/confirm" && method === "POST") {
        this._preFlightCheck(cfg, `reset_confirm:${clientIp}`, 20, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 16384);
        validateAuthBody(parsed, ["recovery_token", "channel", "confirm_email", "code", "new_password"]);
        const recoveryToken = validateOpaqueId(parsed.recovery_token);
        const rawChannel = typeof parsed.channel === "string" ? parsed.channel.trim().toLowerCase() : "";
        if (rawChannel !== "primary" && rawChannel !== "recovery") {
          return errJson(400, ERR.INVALID_INPUT);
        }
        const confirmEmail = validateEmail(parsed.confirm_email);
        const code = validateOtpCode(parsed.code);
        const newPassword = validatePassword(parsed.new_password);
        const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
        const sessRows = this.ctx.storage.sql.exec("SELECT * FROM recovery_lookup_sessions WHERE token = ?", recoveryToken).toArray();
        if (!sessRows.length) {
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        const sess = sessRows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        if (!timingSafeEqualStr(String(sess.client_ip || ""), String(clientIp || "unknown").slice(0, 64))) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (!sess.user_id) {
          if (rawChannel === "recovery") {
            return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
          }
          const decoyHmac = String(sess.lookup_kind || "").startsWith("decoy:") ? String(sess.lookup_kind).slice(6) : "";
          if (!timingSafeEqualStr(decoyHmac, confirmEmailHmac)) {
            return errJson(400, ERR.EMAIL_MISMATCH);
          }
          return errJson(400, ERR.OTP_INVALID);
        }
        if (String(sess.lookup_kind || "") === "recovery" && rawChannel !== "recovery") {
          return errJson(403, ERR.FORBIDDEN);
        }
        const targetUserId = String(sess.user_id);
        const tracker = new D1UsageTracker();
        let primaryEmailHmac = "";
        try {
          primaryEmailHmac = await this._execD1(tracker, async () => {
            return await this._withUserWriteLock(targetUserId, async () => {
              const freshUser = tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, password_reset_at, has_email, has_password FROM users WHERE id = ?"
                ).bind(targetUserId).first()
              );
              if (!freshUser) throw new AppError(404, ERR.ACCOUNT_NOT_FOUND);
              const hasEmail = freshUser.has_email === void 0 || freshUser.has_email === null ? Boolean(freshUser.email_enc) : Boolean(freshUser.has_email);
              const hasPassword = freshUser.has_password === void 0 || freshUser.has_password === null ? true : Boolean(freshUser.has_password);
              if (!hasEmail || !hasPassword) throw new AppError(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              const hasRecovery = Boolean(freshUser.has_recovery_email && freshUser.recovery_email_hmac && freshUser.recovery_email_enc);
              if (rawChannel === "recovery" && !hasRecovery) throw new AppError(403, ERR.RECOVERY_EMAIL_NOT_SET);
              const expectedHmac = rawChannel === "recovery" ? String(freshUser.recovery_email_hmac) : String(freshUser.email_hmac);
              if (!timingSafeEqualStr(expectedHmac, confirmEmailHmac)) {
                throw new AppError(400, ERR.EMAIL_MISMATCH);
              }
              const pHmac = String(freshUser.email_hmac || "");
              const lastResetAt = Math.max(
                Number(freshUser.password_reset_at || 0),
                this._getDoActionCooldownAt(`reset_user:${freshUser.id}`),
                pHmac ? this._getDoActionCooldownAt(`reset_email:${pHmac}`) : 0
              );
              const waitSec = this._computeCooldownRemainingSec(lastResetAt, PASSWORD_RESET_COOLDOWN_MS, now);
              if (waitSec > 0) {
                this._setDoActionCooldownAt(`reset_user:${freshUser.id}`, lastResetAt);
                if (pHmac) this._setDoActionCooldownAt(`reset_email:${pHmac}`, lastResetAt);
                throw new AppError(429, ERR.PASSWORD_RESET_COOLDOWN, waitSec);
              }
              const scopeKey = `reset_pwd:${freshUser.id}:${rawChannel}:${expectedHmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) throw new AppError(otpCheck.status, otpCheck.code);
              const pwHash = await hashPassword(newPassword, keys.authPepperKey, cfg.crypto.pbkdf2Iterations);
              const passwordEnc = await encryptField(keys.dataAesKey, pwHash, freshUser.id);
              tracker.recordBatch(
                await this.env.DB.batch([
                  this.env.DB.prepare(
                    "UPDATE users SET password_enc = ?, has_password = 1, token_version = token_version + 1, password_reset_at = ?, updated_at = ? WHERE id = ?"
                  ).bind(passwordEnc, now, now, freshUser.id),
                  this.env.DB.prepare("DELETE FROM user_devices WHERE user_id = ?").bind(freshUser.id),
                  this.env.DB.prepare("DELETE FROM user_login_keys WHERE user_id = ?").bind(freshUser.id)
                ])
              );
              return pHmac;
            });
          });
        } finally {
          this._recordTracker(tracker, false);
        }
        this._setDoActionCooldownAt(`reset_user:${targetUserId}`, now);
        if (primaryEmailHmac) this._setDoActionCooldownAt(`reset_email:${primaryEmailHmac}`, now);
        this._revokeAllUserLtokens(targetUserId);
        this._deleteAllSeenUserDevices(targetUserId);
        this._invalidateUserDevicesCache(targetUserId);
        this._invalidateUserProfileCache(targetUserId);
        this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ? OR user_id = ?", recoveryToken, targetUserId);
        this.ctx.storage.sql.exec("DELETE FROM otp_codes WHERE scope_key LIKE ? OR scope_key LIKE ?", `reset_pwd:${targetUserId}:%`, `recovery_login:${targetUserId}:%`);
        this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE user_id = ?", targetUserId);
        this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE user_id = ?", targetUserId);
        this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE mobile_user_id = ?", targetUserId);
        this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE bind_user_id = ?", targetUserId);
        await this._terminateSessionsForUser(targetUserId, { includeHost: true, now });
        this._detachAllUserSockets(targetUserId);
        return okJson(ERR.OK);
      }
      if (pathname === "/api/auth/recovery-login/send-code" && method === "POST") {
        this._preFlightCheck(cfg, `auth:${clientIp}`, 30, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 8192);
        validateAuthBody(parsed, ["recovery_token", "confirm_email"]);
        const recoveryToken = validateOpaqueId(parsed.recovery_token);
        const confirmEmail = validateEmail(parsed.confirm_email);
        const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
        const sessRows = this.ctx.storage.sql.exec("SELECT * FROM recovery_lookup_sessions WHERE token = ?", recoveryToken).toArray();
        if (!sessRows.length) {
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        const sess = sessRows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        if (!timingSafeEqualStr(String(sess.client_ip || ""), String(clientIp || "unknown").slice(0, 64))) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (!sess.user_id) {
          return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
        }
        const tracker = new D1UsageTracker();
        try {
          const user = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT id, recovery_email_hmac, recovery_email_enc, has_recovery_email FROM users WHERE id = ?"
              ).bind(String(sess.user_id)).first()
            )
          );
          if (!user) {
            this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
            return errJson(404, ERR.ACCOUNT_NOT_FOUND);
          }
          const hasRecovery = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
          if (!hasRecovery) {
            return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
          }
          const limitCheck = this._verifyConfirmEmailWithLimit(`rec:${user.id}:${clientIp}`, confirmEmailHmac, String(user.recovery_email_hmac), now);
          if (!limitCheck.ok) {
            const nextFail = Number(sess.failed_attempts || 0) + 1;
            if (nextFail >= EMAIL_CONFIRM_MAX_ATTEMPTS || limitCheck.code === ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS) {
              this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
              return errJson(429, ERR.EMAIL_CONFIRM_TOO_MANY_ATTEMPTS);
            }
            this.ctx.storage.sql.exec("UPDATE recovery_lookup_sessions SET failed_attempts = failed_attempts + 1 WHERE token = ?", recoveryToken);
            return errJson(limitCheck.status, limitCheck.code);
          }
          const cd = this._checkOtpCooldown(`recovery_login:${user.id}:${user.recovery_email_hmac}`, cfg.ttl.otpCooldownMs, now);
          if (!cd.ok) {
            return errJson(429, ERR.OTP_COOLDOWN, {
              "Retry-After": String(cd.retryAfter)
            });
          }
        } finally {
          this._recordTracker(tracker, false);
        }
        return await this._challengeOrExecute(
          url.origin,
          cfg,
          keys,
          "recovery_login_send_code",
          {
            userId: String(sess.user_id),
            confirmEmailHmac
          },
          clientIp,
          now
        );
      }
      if (pathname === "/api/auth/recovery-login/confirm" && method === "POST") {
        this._preFlightCheck(cfg, `rec_login_cfm:${clientIp}`, 20, 15 * 6e4, now);
        const {
          parsed
        } = await readJsonBody(request, 16384);
        validateAuthBody(parsed, ["recovery_token", "confirm_email", "code", "device_id", "device_name", "os_version", "device_secret"]);
        const recoveryToken = validateOpaqueId(parsed.recovery_token);
        const confirmEmail = validateEmail(parsed.confirm_email);
        const code = validateOtpCode(parsed.code);
        const devId = requireValidDeviceId(parsed.device_id);
        const rawDevName = requireOptionalString(parsed.device_name);
        const rawOsVer = requireOptionalString(parsed.os_version);
        const tokenScope = resolveRequestTokenScope(request, rawOsVer);
        const rawDevSecret = tokenScope === "web" ? "" : requireOptionalDeviceSecret(parsed.device_secret);
        const devSecretHmac = rawDevSecret ? await hmacHex(keys.authPepperKey, rawDevSecret) : "";
        const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
        const sessRows = this.ctx.storage.sql.exec("SELECT * FROM recovery_lookup_sessions WHERE token = ?", recoveryToken).toArray();
        if (!sessRows.length) {
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        const sess = sessRows[0];
        if (Number(sess.expires_at) <= now) {
          this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
          return errJson(410, ERR.RECOVERY_SESSION_EXPIRED);
        }
        if (!timingSafeEqualStr(String(sess.client_ip || ""), String(clientIp || "unknown").slice(0, 64))) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (!sess.user_id) {
          return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
        }
        const tracker = new D1UsageTracker();
        try {
          const user = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, recovery_email_changed_at, username_enc, avatar_enc, token_version, locked, locked_at, has_email, has_password, totp_enabled, totp_secret_enc, totp_last_step, username_changed_at, avatar_changed_at, email_changed_at, password_reset_at FROM users WHERE id = ?"
              ).bind(String(sess.user_id)).first()
            )
          );
          if (!user) {
            this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
            return errJson(404, ERR.ACCOUNT_NOT_FOUND);
          }
          const hasRecovery = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
          if (!hasRecovery) {
            return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
          }
          if (!timingSafeEqualStr(String(user.recovery_email_hmac), confirmEmailHmac)) {
            return errJson(400, ERR.EMAIL_MISMATCH);
          }
          const scopeKey = `recovery_login:${user.id}:${user.recovery_email_hmac}`;
          const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
          const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
          if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
          this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE token = ?", recoveryToken);
          const effDeviceName = sanitizeDeviceText(rawDevName, tokenScope === "web" ? "Osmium Web" : "Osmium PC", 64);
          const effOsVersion = tokenScope === "web" ? "Web" : sanitizeDeviceText(rawOsVer, "Windows", 64);
          if (Boolean(user.totp_enabled) && user.totp_secret_enc) {
            const twoFaToken = toBase64Url(randomBytes(24));
            const twoFaExpiresAt = now + TWO_FA_LOGIN_TTL_MS;
            this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE expires_at <= ?", now);
            this.ctx.storage.sql.exec(
              `INSERT INTO two_fa_login_sessions (token, user_id, device_id, device_name, os_version, ip, failed_attempts, captcha_required, token_scope, device_secret_hmac, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, 0, 0, ?, ?, ?, ?)`,
              twoFaToken,
              String(user.id),
              devId,
              effDeviceName,
              effOsVersion,
              String(clientIp || "unknown").slice(0, 64),
              tokenScope,
              devSecretHmac,
              now,
              twoFaExpiresAt
            );
            return okJson(ERR.TWO_FA_REQUIRED, {
              two_fa_token: twoFaToken,
              expires_in: Math.floor(TWO_FA_LOGIN_TTL_MS / 1e3)
            }, 202);
          }
          const sessRes = await this._issueSessionForDevice(tracker, cfg, keys, user, {
            deviceId: devId,
            deviceName: effDeviceName,
            osVersion: effOsVersion,
            ip: clientIp,
            eventType: "recovery_login",
            tokenScope,
            deviceSecretHmac: devSecretHmac
          });
          if (!sessRes.ok) return errJson(sessRes.status, sessRes.code);
          return okJson(ERR.OK, sessRes.data, 200);
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/ltoken" && method === "POST") {
        this._preFlightCheck(cfg, `ltoken:${clientIp}`, 60, 15 * 6e4, now);
        let rawStoken = extractBearerOrHeader(request, "X-SToken");
        const optBody = await readOptionalJsonBody(request, 8192);
        if (optBody !== null) {
          validateAuthBody(optBody, ["stoken"]);
          if (optBody.stoken !== void 0 && optBody.stoken !== null && typeof optBody.stoken !== "string") {
            return errJson(400, ERR.INVALID_INPUT);
          }
          if (!rawStoken && typeof optBody.stoken === "string") {
            rawStoken = optBody.stoken.trim();
          }
        }
        if (!rawStoken || rawStoken.length < 44 || rawStoken.length > 160) {
          return errJson(403, ERR.FORBIDDEN);
        }
        const isWebStoken = rawStoken.startsWith("wst_");
        const isClientStoken = rawStoken.startsWith("st_");
        if (!isWebStoken && !isClientStoken) {
          return errJson(403, ERR.FORBIDDEN);
        }
        const reqScopeHdr = (request.headers.get("X-Osmium-Client-Scope") || "").trim().toLowerCase();
        if (reqScopeHdr === "web" && !isWebStoken) {
          return errJson(403, ERR.FORBIDDEN);
        }
        const reqStokenScope = isWebStoken ? "web" : "client";
        const prefixLen = isWebStoken ? 4 : 3;
        const dotIdx = rawStoken.indexOf(".");
        if (dotIdx !== prefixLen + 32) return errJson(403, ERR.FORBIDDEN);
        const hexId = rawStoken.slice(prefixLen, dotIdx);
        if (!/^[a-f0-9]{32}$/.test(hexId)) return errJson(403, ERR.FORBIDDEN);
        const userId = `${hexId.slice(0, 8)}-${hexId.slice(8, 12)}-${hexId.slice(12, 16)}-${hexId.slice(16, 20)}-${hexId.slice(20)}`;
        const actualDigest = await hmacHex(keys.authPepperKey, rawStoken);
        const nowSec = Math.floor(now / 1e3);
        const tracker = new D1UsageTracker();
        try {
          const devRow = await this._execD1(
            tracker,
            async () => tracker.recordResult(
              await this.env.DB.prepare(
                "SELECT user_id, device_id, stoken_hmac, stoken_expires_at, token_scope FROM user_devices WHERE user_id = ? AND stoken_hmac = ?"
              ).bind(userId, actualDigest).first()
            )
          );
          if (!devRow || Number(devRow.stoken_expires_at) <= nowSec || !timingSafeEqualStr(String(devRow.stoken_hmac), actualDigest)) {
            return errJson(403, ERR.FORBIDDEN);
          }
          const rowScope = String(devRow.token_scope || "client") === "web" ? "web" : "client";
          if (rowScope !== reqStokenScope) {
            return errJson(403, ERR.FORBIDDEN);
          }
          const profile = await this._getCachedUserProfile(tracker, keys, userId, true);
          if (!profile) return errJson(403, ERR.FORBIDDEN);
          const q = this._consumeUserDailyOp(getUtcDateKey(now), userId, cfg.quotas.userDailyMaxOps);
          if (!q.ok) return errJson(q.status, q.code);
          const ipEnc = await encryptField(keys.dataAesKey, clientIp, userId);
          await this._execD1(
            tracker,
            async () => tracker.recordBatch(
              await this.env.DB.batch([
                this.env.DB.prepare(
                  "UPDATE user_devices SET last_active_at = ?, last_ip_enc = ? WHERE user_id = ? AND device_id = ?"
                ).bind(now, ipEnc, userId, devRow.device_id),
                this.env.DB.prepare("UPDATE users SET last_accessed_at = ? WHERE id = ?").bind(now, userId)
              ])
            )
          );
          this._upsertSeenUserDevice(userId, {
            deviceId: String(devRow.device_id),
            lastIp: clientIp,
            lastActiveAt: now
          });
          this._invalidateUserDevicesCache(userId);
          const ltokenTtlMs = rowScope === "web" ? cfg.ttl.webLtokenMs : cfg.ttl.ltokenMs;
          const ltokenInfo = this._issueLtokenSession(userId, String(devRow.device_id), ltokenTtlMs, now, {
            locked: profile.locked,
            lockedAt: profile.lockedAt || 0
          }, rowScope);
          return okJson(ERR.OK, {
            user_id: profile.id,
            device_id: String(devRow.device_id),
            email: profile.maskedEmail,
            recovery_email: profile.maskedRecoveryEmail,
            has_recovery_email: profile.hasRecoveryEmail,
            username: profile.username,
            avatar_data: profile.avatar,
            token_scope: rowScope,
            ltoken: ltokenInfo.ltoken,
            expires_in: ltokenInfo.expiresInSec,
            account_status: profile.locked ? "locked" : "active",
            locked: profile.locked,
            locked_at: profile.lockedAt,
            has_email: profile.hasEmail,
            has_password: profile.hasPassword,
            two_fa_enabled: Boolean(profile.twoFaEnabled),
            profile_complete: profile.profileComplete
          });
        } finally {
          this._recordTracker(tracker, false);
        }
      }
      if (pathname === "/api/auth/logout" && method === "POST") {
        const auth = this._authorizeSecurityOp(request, cfg, {
          rateKey: `logout:${clientIp}`,
          rateMax: 60,
          rateWindowMs: 15 * 6e4,
          requireUnlocked: false,
          allowWebScope: true
        });
        let revokeAll = false;
        let deviceId = auth.deviceId;
        const optBody = await readOptionalJsonBody(request, 4096);
        if (optBody !== null) {
          validateAuthBody(optBody, ["revoke_stoken", "device_id"]);
          if (optBody.revoke_stoken !== void 0 && typeof optBody.revoke_stoken !== "boolean") {
            return errJson(400, ERR.INVALID_INPUT);
          }
          revokeAll = optBody.revoke_stoken === true;
          if (auth.scope === "web" && revokeAll) {
            return errJson(403, ERR.FORBIDDEN);
          }
          if (optBody.device_id !== void 0 && optBody.device_id !== null && optBody.device_id !== "") {
            const reqDevId = requireValidDeviceId(optBody.device_id);
            if (auth.scope !== "web" && (!auth.deviceId || auth.deviceId === "000000")) {
              if (!auth.lockState.locked) {
                deviceId = reqDevId;
              }
            }
          }
        }
        const tracker = new D1UsageTracker();
        try {
          if (revokeAll) {
            this._revokeAllUserLtokens(auth.userId);
            this._deleteAllSeenUserDevices(auth.userId);
            await this._execD1(
              tracker,
              async () => tracker.recordBatch(
                await this.env.DB.batch([
                  this.env.DB.prepare("UPDATE users SET token_version = token_version + 1, updated_at = ? WHERE id = ?").bind(now, auth.userId),
                  this.env.DB.prepare("DELETE FROM user_devices WHERE user_id = ?").bind(auth.userId)
                ])
              )
            );
            this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE mobile_user_id = ?", auth.userId);
            await this._terminateSessionsForUser(auth.userId, { includeHost: true, now });
            this._detachAllUserSockets(auth.userId);
          } else {
            this._revokeDeviceLtoken(auth.userId, deviceId);
            this._deleteSeenUserDevice(auth.userId, deviceId);
            await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("DELETE FROM user_devices WHERE user_id = ? AND device_id = ?").bind(auth.userId, deviceId).run()
              )
            );
            await this._terminateSessionsForUser(auth.userId, { includeHost: false, deviceId, now });
            this._detachUserDeviceSocket(auth.userId, deviceId, false);
          }
        } finally {
          this._recordTracker(tracker, false);
        }
        this._invalidateUserDevicesCache(auth.userId);
        this.ctx.waitUntil(this._broadcastAccountDevicesSync(auth.userId));
        return okJson(ERR.OK);
      }
      if (pathname === "/api/account" || pathname.startsWith("/api/account/")) {
        const rawLtoken = extractBearerOrHeader(request, "X-LToken");
        if (!rawLtoken || !rawLtoken.startsWith("lt_") && !rawLtoken.startsWith("wlt_")) {
          return errJson(403, ERR.FORBIDDEN);
        }
        if (pathname === "/api/account/email/send-code" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `email_send:${clientIp}`,
            rateMax: 15,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "current_email", "new_email"]);
          const newEmail = validateEmail(parsed.new_email);
          let expectedPrimaryHmac = "";
          const tracker = new D1UsageTracker();
          try {
            const userRow = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id, email_hmac, recovery_email_hmac, has_recovery_email, password_enc, locked, locked_at, has_email, has_password, email_changed_at FROM users WHERE id = ?").bind(auth.userId).first()
              )
            );
            if (!userRow) return errJson(403, ERR.FORBIDDEN);
            if (userRow.locked) {
              this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
              throw new AppError(423, ERR.ACCOUNT_LOCKED);
            }
            const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
            const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
            if (hasEmail && !hasPassword) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            if (hasPassword) {
              const password = validatePassword(parsed.password);
              const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
              const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
              if (!pwCheck.ok) {
                return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
              }
            }
            if (hasEmail) {
              const currentEmail = validateEmail(parsed.current_email);
              const currentEmailHmac = await hmacHex(keys.emailHmacKey, currentEmail);
              const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, currentEmailHmac, String(userRow.email_hmac || ""), now);
              if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
              expectedPrimaryHmac = String(userRow.email_hmac || "");
              const lastEmailAt = Math.max(
                Number(userRow.email_changed_at || 0),
                this._getDoActionCooldownAt(`email:${auth.userId}`)
              );
              const emailWaitSec = this._computeCooldownRemainingSec(lastEmailAt, EMAIL_CHANGE_COOLDOWN_MS, now);
              if (emailWaitSec > 0) {
                this._setDoActionCooldownAt(`email:${auth.userId}`, lastEmailAt);
                return this._cooldownErrorResponse(ERR.EMAIL_CHANGE_COOLDOWN, emailWaitSec);
              }
            }
            const newEmailHmac = await hmacHex(keys.emailHmacKey, newEmail);
            if (Boolean(userRow.has_recovery_email && userRow.recovery_email_hmac) && timingSafeEqualStr(String(userRow.recovery_email_hmac), newEmailHmac)) {
              return errJson(400, ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY);
            }
            const exists = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(newEmailHmac, newEmailHmac).first()
              )
            );
            if (exists) return errJson(409, ERR.EMAIL_ALREADY_REGISTERED);
            const cd = this._checkOtpCooldown(`change_email:${auth.userId}:${newEmailHmac}`, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "change_email_send_code",
            {
              userId: auth.userId,
              newEmail,
              expectedPrimaryHmac
            },
            clientIp,
            now
          );
        }
        if (pathname === "/api/account/email/confirm" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `email_cfm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "new_email", "code"]);
          const newEmail = validateEmail(parsed.new_email);
          const code = validateOtpCode(parsed.code);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const userRow = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id, email_hmac, recovery_email_hmac, has_recovery_email, password_enc, locked, locked_at, has_email, has_password, email_changed_at, password_reset_at FROM users WHERE id = ?").bind(auth.userId).first()
                )
              );
              if (!userRow) return errJson(403, ERR.FORBIDDEN);
              if (userRow.locked) {
                this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
              const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
              if (hasEmail && !hasPassword) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              if (hasPassword) {
                const password = validatePassword(parsed.password);
                const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
                const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
                if (!pwCheck.ok) {
                  return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
                }
              }
              if (hasEmail) {
                const lastEmailAt = Math.max(
                  Number(userRow.email_changed_at || 0),
                  this._getDoActionCooldownAt(`email:${auth.userId}`)
                );
                const emailWaitSec = this._computeCooldownRemainingSec(lastEmailAt, EMAIL_CHANGE_COOLDOWN_MS, now);
                if (emailWaitSec > 0) {
                  this._setDoActionCooldownAt(`email:${auth.userId}`, lastEmailAt);
                  return this._cooldownErrorResponse(ERR.EMAIL_CHANGE_COOLDOWN, emailWaitSec);
                }
              }
              const newEmailHmac = await hmacHex(keys.emailHmacKey, newEmail);
              if (Boolean(userRow.has_recovery_email && userRow.recovery_email_hmac) && timingSafeEqualStr(String(userRow.recovery_email_hmac), newEmailHmac)) {
                return errJson(400, ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY);
              }
              const scopeKey = `change_email:${auth.userId}:${newEmailHmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              const exists = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(newEmailHmac, newEmailHmac).first()
                )
              );
              if (exists) return errJson(409, ERR.EMAIL_ALREADY_REGISTERED);
              const newEmailEnc = await encryptField(keys.dataAesKey, newEmail, auth.userId);
              const nextEmailChangedAt = hasEmail ? now : 0;
              try {
                await this._execD1(
                  tracker,
                  async () => tracker.recordResult(
                    await this.env.DB.prepare(
                      "UPDATE users SET email_hmac = ?, email_enc = ?, has_email = 1, email_changed_at = ?, updated_at = ? WHERE id = ?"
                    ).bind(newEmailHmac, newEmailEnc, nextEmailChangedAt, now, auth.userId).run()
                  )
                );
              } catch (e) {
                if (String(e?.message || e).toLowerCase().includes("unique")) {
                  return errJson(409, ERR.EMAIL_ALREADY_REGISTERED);
                }
                throw e;
              }
              if (hasEmail) {
                this._setDoActionCooldownAt(`email:${auth.userId}`, now);
              }
              const oldEmailHmac = String(userRow.email_hmac || "");
              if (oldEmailHmac && oldEmailHmac !== newEmailHmac) {
                this.ctx.storage.sql.exec(
                  "DELETE FROM otp_codes WHERE scope_key IN (?, ?, ?, ?, ?) OR scope_key LIKE ? OR scope_key LIKE ?",
                  `lock:${oldEmailHmac}`,
                  `unlock:${oldEmailHmac}`,
                  `reset:${oldEmailHmac}`,
                  `set_password:${auth.userId}:${oldEmailHmac}`,
                  `login_key:${auth.userId}:${oldEmailHmac}`,
                  `reset_pwd:${auth.userId}:primary:%`,
                  `remove_recovery:${auth.userId}:%`
                );
                this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE user_id = ?", auth.userId);
              }
              const activeResetAt = Math.max(
                Number(userRow.password_reset_at || 0),
                this._getDoActionCooldownAt(`reset_user:${auth.userId}`),
                oldEmailHmac ? this._getDoActionCooldownAt(`reset_email:${oldEmailHmac}`) : 0
              );
              if (oldEmailHmac && oldEmailHmac !== newEmailHmac) {
                this._deleteDoActionCooldown(`reset_email:${oldEmailHmac}`);
              }
              if (this._computeCooldownRemainingSec(activeResetAt, PASSWORD_RESET_COOLDOWN_MS, now) > 0) {
                this._setDoActionCooldownAt(`reset_user:${auth.userId}`, activeResetAt);
                this._setDoActionCooldownAt(`reset_email:${newEmailHmac}`, activeResetAt);
              }
              this._invalidateUserProfileCache(auth.userId);
              return okJson(ERR.OK, {
                email: maskEmailForDisplay(newEmail),
                has_email: true,
                has_password: hasPassword,
                profile_complete: hasPassword
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/recovery-email/send-code" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `rec_email_send:${clientIp}`,
            rateMax: 15,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "current_email", "recovery_email"]);
          const password = validatePassword(parsed.password);
          const currentEmail = validateEmail(parsed.current_email);
          const recoveryEmail = validateEmail(parsed.recovery_email);
          let expectedPrimaryHmac = "";
          const tracker = new D1UsageTracker();
          try {
            const userRow = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id, email_hmac, password_enc, locked, locked_at, has_email, has_password, has_recovery_email, recovery_email_changed_at FROM users WHERE id = ?").bind(auth.userId).first()
              )
            );
            if (!userRow) return errJson(403, ERR.FORBIDDEN);
            if (userRow.locked) {
              this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
              throw new AppError(423, ERR.ACCOUNT_LOCKED);
            }
            const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
            const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
            if (!hasEmail || !hasPassword || !userRow.password_enc) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
            const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
            if (!pwCheck.ok) {
              return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
            }
            const currentEmailHmac = await hmacHex(keys.emailHmacKey, currentEmail);
            const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, currentEmailHmac, String(userRow.email_hmac || ""), now);
            if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
            expectedPrimaryHmac = String(userRow.email_hmac || "");
            const lastRecAt = Math.max(
              Number(userRow.recovery_email_changed_at || 0),
              this._getDoActionCooldownAt(`recovery_email:${auth.userId}`)
            );
            if (lastRecAt > 0) {
              const recWaitSec = this._computeCooldownRemainingSec(lastRecAt, RECOVERY_EMAIL_CHANGE_COOLDOWN_MS, now);
              if (recWaitSec > 0) {
                this._setDoActionCooldownAt(`recovery_email:${auth.userId}`, lastRecAt);
                return this._cooldownErrorResponse(ERR.RECOVERY_EMAIL_CHANGE_COOLDOWN, recWaitSec);
              }
            }
            const recEmailHmac = await hmacHex(keys.emailHmacKey, recoveryEmail);
            if (timingSafeEqualStr(recEmailHmac, expectedPrimaryHmac)) {
              return errJson(400, ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY);
            }
            const exists = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(recEmailHmac, recEmailHmac).first()
              )
            );
            if (exists) return errJson(409, ERR.RECOVERY_EMAIL_ALREADY_USED);
            const cd = this._checkOtpCooldown(`bind_recovery:${auth.userId}:${recEmailHmac}`, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "bind_recovery_email_send_code",
            {
              userId: auth.userId,
              recoveryEmail,
              expectedPrimaryHmac
            },
            clientIp,
            now
          );
        }
        if (pathname === "/api/account/recovery-email/confirm" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `rec_email_cfm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "recovery_email", "code"]);
          const password = validatePassword(parsed.password);
          const recoveryEmail = validateEmail(parsed.recovery_email);
          const code = validateOtpCode(parsed.code);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const userRow = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id, email_hmac, password_enc, locked, locked_at, has_email, has_password, has_recovery_email, recovery_email_changed_at FROM users WHERE id = ?").bind(auth.userId).first()
                )
              );
              if (!userRow) return errJson(403, ERR.FORBIDDEN);
              if (userRow.locked) {
                this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
              const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
              if (!hasEmail || !hasPassword || !userRow.password_enc) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
              const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
              if (!pwCheck.ok) {
                return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
              }
              const lastRecAt = Math.max(
                Number(userRow.recovery_email_changed_at || 0),
                this._getDoActionCooldownAt(`recovery_email:${auth.userId}`)
              );
              if (lastRecAt > 0) {
                const recWaitSec = this._computeCooldownRemainingSec(lastRecAt, RECOVERY_EMAIL_CHANGE_COOLDOWN_MS, now);
                if (recWaitSec > 0) {
                  this._setDoActionCooldownAt(`recovery_email:${auth.userId}`, lastRecAt);
                  return this._cooldownErrorResponse(ERR.RECOVERY_EMAIL_CHANGE_COOLDOWN, recWaitSec);
                }
              }
              const recEmailHmac = await hmacHex(keys.emailHmacKey, recoveryEmail);
              if (timingSafeEqualStr(recEmailHmac, String(userRow.email_hmac || ""))) {
                return errJson(400, ERR.RECOVERY_EMAIL_SAME_AS_PRIMARY);
              }
              const scopeKey = `bind_recovery:${auth.userId}:${recEmailHmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              const exists = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id FROM users WHERE email_hmac = ? OR recovery_email_hmac = ?").bind(recEmailHmac, recEmailHmac).first()
                )
              );
              if (exists) return errJson(409, ERR.RECOVERY_EMAIL_ALREADY_USED);
              const recEmailEnc = await encryptField(keys.dataAesKey, recoveryEmail, auth.userId);
              try {
                await this._execD1(
                  tracker,
                  async () => tracker.recordResult(
                    await this.env.DB.prepare(
                      "UPDATE users SET recovery_email_hmac = ?, recovery_email_enc = ?, has_recovery_email = 1, recovery_email_changed_at = ?, updated_at = ? WHERE id = ?"
                    ).bind(recEmailHmac, recEmailEnc, now, now, auth.userId).run()
                  )
                );
              } catch (e) {
                if (String(e?.message || e).toLowerCase().includes("unique")) {
                  return errJson(409, ERR.RECOVERY_EMAIL_ALREADY_USED);
                }
                throw e;
              }
              this._setDoActionCooldownAt(`recovery_email:${auth.userId}`, now);
              this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE user_id = ?", auth.userId);
              this.ctx.storage.sql.exec(
                "DELETE FROM otp_codes WHERE scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ?",
                `recovery_login:${auth.userId}:%`,
                `reset_pwd:${auth.userId}:recovery:%`,
                `unlock_recovery:${auth.userId}:%`
              );
              this._invalidateUserProfileCache(auth.userId);
              return okJson(ERR.OK, {
                recovery_email: maskEmailForDisplay(recoveryEmail),
                has_recovery_email: true
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/recovery-email/remove/send-code" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `rec_email_rm_send:${clientIp}`,
            rateMax: 15,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "confirm_email"]);
          const password = validatePassword(parsed.password);
          const confirmEmail = validateEmail(parsed.confirm_email);
          let expectedPrimaryHmac = "";
          const tracker = new D1UsageTracker();
          try {
            const userRow = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id, email_hmac, password_enc, locked, locked_at, has_email, has_password, has_recovery_email FROM users WHERE id = ?").bind(auth.userId).first()
              )
            );
            if (!userRow) return errJson(403, ERR.FORBIDDEN);
            if (userRow.locked) {
              this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
              throw new AppError(423, ERR.ACCOUNT_LOCKED);
            }
            const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
            const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
            if (!hasEmail || !hasPassword || !userRow.password_enc) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            if (!Boolean(userRow.has_recovery_email)) {
              return errJson(409, ERR.RECOVERY_EMAIL_NOT_SET);
            }
            const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
            const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
            if (!pwCheck.ok) {
              return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
            }
            const confirmHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
            const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, confirmHmac, String(userRow.email_hmac || ""), now);
            if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
            expectedPrimaryHmac = String(userRow.email_hmac || "");
            const cd = this._checkOtpCooldown(`remove_recovery:${auth.userId}:${expectedPrimaryHmac}`, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "remove_recovery_email_send_code",
            {
              userId: auth.userId,
              expectedPrimaryHmac
            },
            clientIp,
            now
          );
        }
        if (pathname === "/api/account/recovery-email/remove/confirm" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `rec_email_rm_cfm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "code"]);
          const password = validatePassword(parsed.password);
          const code = validateOtpCode(parsed.code);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const userRow = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id, email_hmac, password_enc, locked, locked_at, has_email, has_password, has_recovery_email FROM users WHERE id = ?").bind(auth.userId).first()
                )
              );
              if (!userRow) return errJson(403, ERR.FORBIDDEN);
              if (userRow.locked) {
                this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? true : Boolean(userRow.has_email);
              const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? Boolean(userRow.password_enc) : Boolean(userRow.has_password);
              if (!hasEmail || !hasPassword || !userRow.password_enc) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              if (!Boolean(userRow.has_recovery_email)) {
                return errJson(409, ERR.RECOVERY_EMAIL_NOT_SET);
              }
              const storedHash = await decryptField(keys.dataAesKey, userRow.password_enc, userRow.id);
              const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
              if (!pwCheck.ok) {
                return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
              }
              const scopeKey = `remove_recovery:${auth.userId}:${userRow.email_hmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "UPDATE users SET recovery_email_hmac = NULL, recovery_email_enc = NULL, has_recovery_email = 0, recovery_email_changed_at = ?, updated_at = ? WHERE id = ?"
                  ).bind(now, now, auth.userId).run()
                )
              );
              this._setDoActionCooldownAt(`recovery_email:${auth.userId}`, now);
              this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE user_id = ?", auth.userId);
              this.ctx.storage.sql.exec(
                "DELETE FROM otp_codes WHERE scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ?",
                `recovery_login:${auth.userId}:%`,
                `reset_pwd:${auth.userId}:recovery:%`,
                `unlock_recovery:${auth.userId}:%`,
                `bind_recovery:${auth.userId}:%`
              );
              this._invalidateUserProfileCache(auth.userId);
              return okJson(ERR.OK, {
                recovery_email: "",
                has_recovery_email: false
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/password/send-code" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `pwd_set_send:${clientIp}`,
            rateMax: 15,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["confirm_email"]);
          const confirmEmail = validateEmail(parsed.confirm_email);
          const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
          let expectedEmailHmac = "";
          const tracker = new D1UsageTracker();
          try {
            const userRow = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("SELECT id, email_hmac, email_enc, locked, locked_at, has_email, has_password FROM users WHERE id = ?").bind(auth.userId).first()
              )
            );
            if (!userRow) return errJson(403, ERR.FORBIDDEN);
            if (userRow.locked) {
              this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
              throw new AppError(423, ERR.ACCOUNT_LOCKED);
            }
            const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? Boolean(userRow.email_enc) : Boolean(userRow.has_email);
            const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? true : Boolean(userRow.has_password);
            if (!hasEmail || !userRow.email_enc) {
              return errJson(403, ERR.ACCOUNT_EMAIL_REQUIRED);
            }
            if (hasPassword) {
              return errJson(409, ERR.PASSWORD_ALREADY_SET);
            }
            const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, confirmEmailHmac, String(userRow.email_hmac || ""), now);
            if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
            expectedEmailHmac = String(userRow.email_hmac || "");
            const cd = this._checkOtpCooldown(`set_password:${userRow.id}:${userRow.email_hmac}`, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            "set_password_send_code",
            {
              userId: auth.userId,
              expectedEmailHmac
            },
            clientIp,
            now
          );
        }
        if (pathname === "/api/account/password/confirm" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `pwd_set_cfm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["code", "new_password"]);
          const code = validateOtpCode(parsed.code);
          const newPassword = validatePassword(parsed.new_password);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const userRow = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id, email_hmac, email_enc, locked, locked_at, has_email, has_password FROM users WHERE id = ?").bind(auth.userId).first()
                )
              );
              if (!userRow) return errJson(403, ERR.FORBIDDEN);
              if (userRow.locked) {
                this._setUserLockState(userRow.id, true, Number(userRow.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const hasEmail = userRow.has_email === void 0 || userRow.has_email === null ? Boolean(userRow.email_enc) : Boolean(userRow.has_email);
              const hasPassword = userRow.has_password === void 0 || userRow.has_password === null ? true : Boolean(userRow.has_password);
              if (!hasEmail || !userRow.email_enc) {
                return errJson(403, ERR.ACCOUNT_EMAIL_REQUIRED);
              }
              if (hasPassword) {
                return errJson(409, ERR.PASSWORD_ALREADY_SET);
              }
              const scopeKey = `set_password:${userRow.id}:${userRow.email_hmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              const pwHash = await hashPassword(newPassword, keys.authPepperKey, cfg.crypto.pbkdf2Iterations);
              const passwordEnc = await encryptField(keys.dataAesKey, pwHash, userRow.id);
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "UPDATE users SET password_enc = ?, has_password = 1, updated_at = ? WHERE id = ?"
                  ).bind(passwordEnc, now, userRow.id).run()
                )
              );
              this._invalidateUserProfileCache(auth.userId);
              this.ctx.waitUntil(this._broadcastAccountDevicesSync(auth.userId));
              return okJson(ERR.OK, {
                has_email: true,
                has_password: true,
                profile_complete: true
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/oauth/bindings" && method === "GET") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_oauth_list:${clientIp}`,
            rateMax: 120,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: false,
            countDailyOp: false
          });
          const rawPlatform = (url.searchParams.get("platform") || "windows").trim().toLowerCase();
          const platform = rawPlatform === "android" ? "android" : "windows";
          const available = {
            google: getOAuthProviderRuntimeConfig(cfg, "google", url.origin, platform).configured,
            qq: getOAuthProviderRuntimeConfig(cfg, "qq", url.origin, platform).configured,
            wechat: getOAuthProviderRuntimeConfig(cfg, "wechat", url.origin, platform).configured
          };
          const tracker = new D1UsageTracker();
          try {
            const res = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT provider, created_at FROM user_oauth_identities WHERE user_id = ?"
                ).bind(auth.userId).all()
              )
            );
            const rows = Array.isArray(res?.results) ? res.results : [];
            const bound = {
              google: false,
              qq: false,
              wechat: false
            };
            const bindings = [];
            for (const r of rows) {
              const p = String(r.provider || "").trim().toLowerCase();
              if (p === "google" || p === "qq" || p === "wechat") {
                bound[p] = true;
                bindings.push({
                  provider: p,
                  bound_at: Number(r.created_at || 0)
                });
              }
            }
            return okJson(ERR.OK, {
              available,
              bound,
              bindings
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        }
        if (pathname === "/api/account/oauth/bind/start" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_oauth_bind:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 4096);
          validateAuthBody(parsed, ["provider", "platform"]);
          const provider = typeof parsed.provider === "string" ? parsed.provider.trim().toLowerCase() : "";
          if (provider !== "google" && provider !== "qq" && provider !== "wechat") {
            return errJson(400, ERR.OAUTH_PROVIDER_INVALID);
          }
          const rawBindPlatStr = requireOptionalString(parsed.platform);
          const rawPlatform = rawBindPlatStr.trim() ? rawBindPlatStr.trim().toLowerCase() : "windows";
          if (rawPlatform !== "windows" && rawPlatform !== "macos" && rawPlatform !== "android") {
            return errJson(400, ERR.INVALID_INPUT);
          }
          const platform = rawPlatform;
          const provCfg = getOAuthProviderRuntimeConfig(cfg, provider, url.origin, platform);
          if (!provCfg.configured) {
            return errJson(503, ERR.OAUTH_NOT_CONFIGURED);
          }
          const tracker = new D1UsageTracker();
          try {
            const ownerProfile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
            if (!ownerProfile) return errJson(403, ERR.FORBIDDEN);
            if (ownerProfile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
            if (!ownerProfile.hasEmail || !ownerProfile.hasPassword) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            const existing = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT provider_uid FROM user_oauth_identities WHERE user_id = ? AND provider = ?"
                ).bind(auth.userId, provider).first()
              )
            );
            if (existing?.provider_uid) {
              return errJson(409, ERR.OAUTH_PROVIDER_ALREADY_BOUND);
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          const state = toBase64Url(randomBytes(24));
          const pollSecret = toBase64Url(randomBytes(24));
          const pollSecretHash = await hmacHex(keys.authPepperKey, pollSecret);
          const launchToken = toBase64Url(randomBytes(24));
          const launchTokenHash = await hmacHex(keys.authPepperKey, launchToken);
          const browserNonce = toBase64Url(randomBytes(24));
          const browserNonceHash = await hmacHex(keys.authPepperKey, browserNonce);
          const pkceVerifier = toBase64Url(randomBytes(32));
          const ttlMs = cfg.ttl.oauthLoginMs;
          const expiresAt = now + ttlMs;
          this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE expires_at <= ?", now);
          this.ctx.storage.sql.exec(
            `INSERT INTO oauth_login_sessions (
                        state, provider, platform, intent, bind_user_id, poll_secret_hash,
                        device_id, device_name, os_version, ip,
                        launch_token_hash, browser_nonce_hash, pkce_verifier, web_finish_code_hash, launched,
                        status, result_enc, error_code, created_at, expires_at
                     ) VALUES (?, ?, ?, 'bind', ?, ?, '', '', '', ?, ?, ?, ?, '', 0, 'pending', NULL, 0, ?, ?)`,
            state,
            provider,
            platform,
            auth.userId,
            pollSecretHash,
            clientIp,
            launchTokenHash,
            browserNonceHash,
            pkceVerifier,
            now,
            expiresAt
          );
          const authorizeUrl = `${url.origin}/api/auth/oauth/launch?state=${encodeURIComponent(state)}&lt=${encodeURIComponent(launchToken)}`;
          return new Response(JSON.stringify({
            ok: true,
            code: ERR.OK,
            data: {
              provider,
              state,
              poll_secret: pollSecret,
              authorize_url: authorizeUrl,
              poll_url: `${url.origin}/api/auth/oauth/status?state=${encodeURIComponent(state)}`,
              expires_in: Math.floor(ttlMs / 1e3),
              poll_interval_ms: 1200
            }
          }), {
            status: 200,
            headers: {
              ...API_SECURITY_HEADERS,
              "Set-Cookie": formatOAuthBindCookie(state, browserNonce, Math.floor(ttlMs / 1e3))
            }
          });
        }
        if (pathname === "/api/account/oauth/unbind" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_oauth_unbind:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 4096);
          validateAuthBody(parsed, ["provider"]);
          const provider = typeof parsed.provider === "string" ? parsed.provider.trim().toLowerCase() : "";
          if (provider !== "google" && provider !== "qq" && provider !== "wechat") {
            return errJson(400, ERR.OAUTH_PROVIDER_INVALID);
          }
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const ownerProfile = await this._getCachedUserProfile(tracker, keys, auth.userId, false);
              if (!ownerProfile) return errJson(403, ERR.FORBIDDEN);
              if (ownerProfile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
              if (!ownerProfile.hasEmail || !ownerProfile.hasPassword) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "DELETE FROM user_oauth_identities WHERE user_id = ? AND provider = ?"
                  ).bind(auth.userId, provider).run()
                )
              );
              return okJson(ERR.OK, {
                provider,
                unbound: true
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if ((pathname === "/api/account/lock/send-code" || pathname === "/api/account/unlock/send-code") && method === "POST") {
          const isLock = pathname === "/api/account/lock/send-code";
          const mode = isLock ? "lock" : "unlock";
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `${mode}_send:${clientIp}`,
            rateMax: 15,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: isLock
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, isLock ? ["confirm_email"] : ["confirm_email", "channel"]);
          const confirmEmail = validateEmail(parsed.confirm_email);
          const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
          let channel = "primary";
          if (!isLock && parsed.channel !== void 0 && parsed.channel !== null && parsed.channel !== "") {
            const rawCh = typeof parsed.channel === "string" ? parsed.channel.trim().toLowerCase() : "";
            if (rawCh !== "primary" && rawCh !== "recovery") {
              return errJson(400, ERR.INVALID_INPUT);
            }
            channel = rawCh;
          }
          let expectedEmailHmac = "";
          const tracker = new D1UsageTracker();
          try {
            const user = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_hmac, email_enc, recovery_email_hmac, recovery_email_enc, has_recovery_email, locked, locked_at, has_email FROM users WHERE id = ?"
                ).bind(auth.userId).first()
              )
            );
            if (!user) return errJson(403, ERR.FORBIDDEN);
            const currentlyLocked = Boolean(user.locked);
            if (isLock && currentlyLocked) {
              this._setUserLockState(user.id, true, Number(user.locked_at || now));
              return errJson(409, ERR.ACCOUNT_ALREADY_LOCKED);
            }
            if (!isLock && !currentlyLocked) {
              this._setUserLockState(user.id, false, 0);
              return errJson(409, ERR.ACCOUNT_NOT_LOCKED);
            }
            if (channel === "recovery") {
              const hasRec = Boolean(user.has_recovery_email && user.recovery_email_hmac && user.recovery_email_enc);
              if (!hasRec) return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
              expectedEmailHmac = String(user.recovery_email_hmac);
            } else {
              const userHasEmail = user.has_email === void 0 || user.has_email === null ? Boolean(user.email_enc) : Boolean(user.has_email);
              if (!userHasEmail || !user.email_enc) {
                return errJson(403, ERR.ACCOUNT_EMAIL_REQUIRED);
              }
              expectedEmailHmac = String(user.email_hmac || "");
            }
            const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, confirmEmailHmac, expectedEmailHmac, now);
            if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
            const otpScopeKey = channel === "recovery" ? `unlock_recovery:${user.id}:${expectedEmailHmac}` : `${mode}:${expectedEmailHmac}`;
            const cd = this._checkOtpCooldown(otpScopeKey, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
          } finally {
            this._recordTracker(tracker, false);
          }
          return await this._challengeOrExecute(
            url.origin,
            cfg,
            keys,
            isLock ? "account_lock_send_code" : "account_unlock_send_code",
            {
              userId: auth.userId,
              channel,
              expectedEmailHmac
            },
            clientIp,
            now
          );
        }
        if ((pathname === "/api/account/lock/confirm" || pathname === "/api/account/unlock/confirm") && method === "POST") {
          const isLock = pathname === "/api/account/lock/confirm";
          const mode = isLock ? "lock" : "unlock";
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `${mode}_cfm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: isLock
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, isLock ? ["code"] : ["code", "channel"]);
          const code = validateOtpCode(parsed.code);
          let channel = "primary";
          if (!isLock && parsed.channel !== void 0 && parsed.channel !== null && parsed.channel !== "") {
            const rawCh = typeof parsed.channel === "string" ? parsed.channel.trim().toLowerCase() : "";
            if (rawCh !== "primary" && rawCh !== "recovery") {
              return errJson(400, ERR.INVALID_INPUT);
            }
            channel = rawCh;
          }
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const user = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT id, email_hmac, recovery_email_hmac, has_recovery_email, locked, locked_at FROM users WHERE id = ?").bind(auth.userId).first()
                )
              );
              if (!user) return errJson(403, ERR.FORBIDDEN);
              const currentlyLocked = Boolean(user.locked);
              if (isLock && currentlyLocked) {
                this._setUserLockState(user.id, true, Number(user.locked_at || now));
                return errJson(409, ERR.ACCOUNT_ALREADY_LOCKED);
              }
              if (!isLock && !currentlyLocked) {
                this._setUserLockState(user.id, false, 0);
                return errJson(409, ERR.ACCOUNT_NOT_LOCKED);
              }
              if (channel === "recovery" && !Boolean(user.has_recovery_email && user.recovery_email_hmac)) {
                return errJson(403, ERR.RECOVERY_EMAIL_NOT_SET);
              }
              const scopeKey = channel === "recovery" ? `unlock_recovery:${user.id}:${user.recovery_email_hmac}` : `${mode}:${user.email_hmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              const nextLockedInt = isLock ? 1 : 0;
              const nextLockedAt = isLock ? now : 0;
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("UPDATE users SET locked = ?, locked_at = ?, updated_at = ? WHERE id = ?").bind(nextLockedInt, nextLockedAt, now, user.id).run()
                )
              );
              this._setUserLockState(user.id, isLock, nextLockedAt);
              this._invalidateUserProfileCache(user.id);
              const onlineIds = this.userOnlineDevices.get(user.id);
              if (onlineIds) {
                for (const devId of onlineIds) {
                  const entry = this.devices.get(devId);
                  if (entry && entry.info.userId === user.id) {
                    entry.info.accountLocked = isLock;
                    entry.ws.serializeAttachment(entry.info);
                  }
                }
              }
              for (const entry of this.offlineDevices.values()) {
                if (entry.info.userId === user.id) {
                  entry.info.accountLocked = isLock;
                  try {
                    entry.ws.serializeAttachment(entry.info);
                  } catch {
                  }
                }
              }
              if (isLock) {
                this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE mobile_user_id = ?", user.id);
                this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE bind_user_id = ?", user.id);
                this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE user_id = ?", user.id);
                await this._terminateSessionsForUser(user.id, { includeHost: false, now });
              }
              return okJson(ERR.OK, {
                account_status: isLock ? "locked" : "active",
                locked: isLock,
                locked_at: isLock ? nextLockedAt : null
              });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/delete" && method === "POST" || pathname === "/api/account" && method === "DELETE") {
          if (!this.policy.deleteAccount) return errJson(403, ERR.FORBIDDEN);
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_del:${clientIp}`,
            rateMax: 10,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password", "confirm"]);
          if (parsed.confirm !== void 0 && typeof parsed.confirm !== "boolean") {
            throw new AppError(400, ERR.INVALID_INPUT);
          }
          if (parsed.confirm === false) {
            throw new AppError(400, ERR.ACCOUNT_DELETE_NOT_CONFIRMED);
          }
          const password = validatePassword(parsed.password);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const user = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "SELECT id, email_hmac, password_enc, locked, locked_at, has_password FROM users WHERE id = ?"
                  ).bind(auth.userId).first()
                )
              );
              if (!user) return errJson(403, ERR.FORBIDDEN);
              if (user.locked) {
                this._setUserLockState(user.id, true, Number(user.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const userHasPassword = user.has_password === void 0 || user.has_password === null ? Boolean(user.password_enc) : Boolean(user.has_password);
              if (!userHasPassword || !user.password_enc) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              const storedHash = await decryptField(keys.dataAesKey, user.password_enc, user.id);
              const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
              if (!pwCheck.ok) {
                return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
              }
              await this._execD1(
                tracker,
                async () => tracker.recordBatch(
                  await this.env.DB.batch([
                    this.env.DB.prepare("DELETE FROM user_oauth_identities WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM user_devices WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM login_history WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM remote_history WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM quick_launch_apps WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM user_login_keys WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM user_blacklist WHERE user_id = ? OR blocked_user_id = ?").bind(user.id, user.id),
                    this.env.DB.prepare("DELETE FROM remote_daily_usage WHERE user_id = ?").bind(user.id),
                    this.env.DB.prepare("DELETE FROM users WHERE id = ?").bind(user.id)
                  ])
                )
              );
              await this._clearDeviceClaimOwner(tracker, user.id, null, now);
              await this._terminateSessionsForUser(user.id, { includeHost: true, now });
              this._purgeDeletedAccountInDo(user.id, String(user.email_hmac));
              this._detachAllUserSockets(user.id);
              return okJson(ERR.OK);
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/2fa/setup/start" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_2fa_start:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password"]);
          const password = validatePassword(parsed.password);
          const tracker = new D1UsageTracker();
          try {
            const user = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, email_enc, username_enc, password_enc, locked, locked_at, has_email, has_password, totp_enabled FROM users WHERE id = ?"
                ).bind(auth.userId).first()
              )
            );
            if (!user) return errJson(403, ERR.FORBIDDEN);
            if (user.locked) {
              this._setUserLockState(user.id, true, Number(user.locked_at || now));
              throw new AppError(423, ERR.ACCOUNT_LOCKED);
            }
            const userHasPassword = user.has_password === void 0 || user.has_password === null ? Boolean(user.password_enc) : Boolean(user.has_password);
            if (!userHasPassword || !user.password_enc) {
              return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
            }
            const storedHash = await decryptField(keys.dataAesKey, user.password_enc, user.id);
            const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
            if (!pwCheck.ok) {
              return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
            }
            if (Boolean(user.totp_enabled)) {
              return errJson(409, ERR.TWO_FA_ALREADY_ENABLED);
            }
            const secret = base32Encode(randomBytes(20));
            const secretEnc = await encryptField(keys.dataAesKey, secret, auth.userId);
            const setupToken = toBase64Url(randomBytes(24));
            const expiresAt = now + TOTP_SETUP_TTL_MS;
            this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE expires_at <= ? OR user_id = ?", now, auth.userId);
            this.ctx.storage.sql.exec(
              "INSERT INTO totp_setup_sessions (setup_token, user_id, secret_enc, attempts, expires_at) VALUES (?, ?, ?, 0, ?)",
              setupToken,
              auth.userId,
              secretEnc,
              expiresAt
            );
            const hasEmail = user.has_email === void 0 || user.has_email === null ? Boolean(user.email_enc) : Boolean(user.has_email);
            let label = "Osmium";
            try {
              if (hasEmail && user.email_enc) {
                const rawEmail = await decryptField(keys.dataAesKey, user.email_enc, user.id);
                label = maskEmailForDisplay(rawEmail) || "Osmium";
              } else if (user.username_enc) {
                label = await decryptField(keys.dataAesKey, user.username_enc, user.id);
              }
            } catch {}
            return okJson(ERR.OK, {
              setup_token: setupToken,
              secret,
              otpauth_uri: buildOtpAuthUri(label, secret),
              expires_in: Math.floor(TOTP_SETUP_TTL_MS / 1e3)
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        }
        if (pathname === "/api/account/2fa/setup/confirm" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_2fa_confirm:${clientIp}`,
            rateMax: 30,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["setup_token", "code"]);
          const setupToken = validateOpaqueId(parsed.setup_token);
          if (typeof parsed.code !== "string") {
            return errJson(400, ERR.INVALID_OTP_FORMAT);
          }
          const code = parsed.code.replace(/\s+/g, "");
          if (!/^\d{6}$/.test(code)) {
            return errJson(400, ERR.INVALID_OTP_FORMAT);
          }
          return await this._withUserWriteLock(auth.userId, async () => {
            const rows = this.ctx.storage.sql.exec(
              "SELECT * FROM totp_setup_sessions WHERE setup_token = ? AND user_id = ?",
              setupToken,
              auth.userId
            ).toArray();
            if (!rows.length) return errJson(410, ERR.TWO_FA_EXPIRED);
            const setup = rows[0];
            if (Number(setup.expires_at) <= now) {
              this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE setup_token = ?", setupToken);
              return errJson(410, ERR.TWO_FA_EXPIRED);
            }
            let secret;
            try {
              secret = await decryptField(keys.dataAesKey, String(setup.secret_enc), auth.userId);
            } catch {
              return errJson(500, ERR.INTERNAL_ERROR);
            }
            const verifyRes = await verifyTotpCode(secret, code, now, 0);
            if (!verifyRes.ok) {
              const nextAttempts = Number(setup.attempts || 0) + 1;
              if (nextAttempts >= 8) {
                this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE setup_token = ?", setupToken);
                return errJson(410, ERR.TWO_FA_EXPIRED);
              }
              this.ctx.storage.sql.exec("UPDATE totp_setup_sessions SET attempts = ? WHERE setup_token = ?", nextAttempts, setupToken);
              return errJson(400, ERR.TWO_FA_INVALID);
            }
            const tracker = new D1UsageTracker();
            try {
              const ownerProfile = await this._getCachedUserProfile(tracker, keys, auth.userId, true);
              if (!ownerProfile) return errJson(403, ERR.FORBIDDEN);
              if (ownerProfile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
              if (ownerProfile.twoFaEnabled) return errJson(409, ERR.TWO_FA_ALREADY_ENABLED);
              const dbSecretEnc = await encryptField(keys.dataAesKey, secret, auth.userId);
              const upd2fa = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "UPDATE users SET totp_enabled = 1, totp_secret_enc = ?, totp_last_step = ?, updated_at = ? WHERE id = ? AND totp_enabled = 0"
                  ).bind(dbSecretEnc, verifyRes.matchedStep, now, auth.userId).run()
                )
              );
              if (!upd2fa?.meta?.changes) {
                return errJson(409, ERR.TWO_FA_ALREADY_ENABLED);
              }
              this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE user_id = ?", auth.userId);
              this._invalidateUserProfileCache(auth.userId);
              return okJson(ERR.OK, { two_fa_enabled: true });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/2fa/remove" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_2fa_rm:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["password"]);
          const password = validatePassword(parsed.password);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const user = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "SELECT id, password_enc, locked, locked_at, has_password, totp_enabled FROM users WHERE id = ?"
                  ).bind(auth.userId).first()
                )
              );
              if (!user) return errJson(403, ERR.FORBIDDEN);
              if (user.locked) {
                this._setUserLockState(user.id, true, Number(user.locked_at || now));
                throw new AppError(423, ERR.ACCOUNT_LOCKED);
              }
              const userHasPassword = user.has_password === void 0 || user.has_password === null ? Boolean(user.password_enc) : Boolean(user.has_password);
              if (!userHasPassword || !user.password_enc) {
                return errJson(403, ERR.ACCOUNT_PROFILE_INCOMPLETE);
              }
              const storedHash = await decryptField(keys.dataAesKey, user.password_enc, user.id);
              const pwCheck = await this._verifyAccountPasswordWithLimit(auth.userId, password, storedHash, keys.authPepperKey, now);
              if (!pwCheck.ok) {
                return errJson(pwCheck.status, pwCheck.code, pwCheck.retryAfterSec ? { "Retry-After": String(pwCheck.retryAfterSec) } : {});
              }
              if (!Boolean(user.totp_enabled)) {
                return errJson(409, ERR.TWO_FA_NOT_ENABLED);
              }
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, totp_last_step = 0, updated_at = ? WHERE id = ?"
                  ).bind(now, auth.userId).run()
                )
              );
              this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE user_id = ?", auth.userId);
              this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE user_id = ?", auth.userId);
              this._invalidateUserProfileCache(auth.userId);
              return okJson(ERR.OK, { two_fa_enabled: false });
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/login-keys" && method === "GET") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_keys_list:${clientIp}`,
            rateMax: 120,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: false,
            countDailyOp: false
          });
          const tracker = new D1UsageTracker();
          try {
            const rows = await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare(
                  "SELECT id, name_enc, key_prefix, created_at, last_used_at FROM user_login_keys WHERE user_id = ? ORDER BY created_at DESC"
                ).bind(auth.userId).all()
              )
            );
            const list = [];
            for (const r of rows?.results || []) {
              let name = "\u767B\u5F55\u5BC6\u94A5";
              try {
                name = await decryptField(keys.dataAesKey, r.name_enc, auth.userId);
              } catch {}
              list.push({
                id: String(r.id),
                name,
                key_prefix: String(r.key_prefix || ""),
                created_at: Number(r.created_at || 0),
                last_used_at: Number(r.last_used_at || 0)
              });
            }
            return okJson(ERR.OK, {
              keys: list,
              max_keys: LOGIN_KEY_MAX_COUNT
            });
          } finally {
            this._recordTracker(tracker, false);
          }
        }
        if (pathname === "/api/account/login-keys/send-code" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_keys_code:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["confirm_email"]);
          const confirmEmail = validateEmail(parsed.confirm_email);
          const confirmEmailHmac = await hmacHex(keys.emailHmacKey, confirmEmail);
          const tracker = new D1UsageTracker();
          try {
            const profile = await this._getCachedUserProfile(tracker, keys, auth.userId, true);
            if (!profile) return errJson(403, ERR.FORBIDDEN);
            if (profile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
            if (!profile.hasEmail || !profile.email) {
              return errJson(403, ERR.ACCOUNT_EMAIL_REQUIRED);
            }
            const checkRes = this._verifyConfirmEmailWithLimit(`auth:${auth.userId}`, confirmEmailHmac, profile.emailHmac, now);
            if (!checkRes.ok) return errJson(checkRes.status, checkRes.code);
            const scopeKey = `login_key:${profile.id}:${profile.emailHmac}`;
            const cd = this._checkOtpCooldown(scopeKey, cfg.ttl.otpCooldownMs, now);
            if (!cd.ok) {
              return errJson(429, ERR.OTP_COOLDOWN, {
                "Retry-After": String(cd.retryAfter)
              });
            }
            return await this._challengeOrExecute(
              url.origin,
              cfg,
              keys,
              "login_key_send_code",
              { userId: auth.userId, expectedEmailHmac: profile.emailHmac },
              clientIp,
              now
            );
          } finally {
            this._recordTracker(tracker, false);
          }
        }
        if (pathname === "/api/account/login-keys/create" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_keys_create:${clientIp}`,
            rateMax: 20,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 8192);
          validateAuthBody(parsed, ["code", "name"]);
          const code = validateOtpCode(parsed.code);
          const keyName = sanitizeLoginKeyName(parsed.name);
          return await this._withUserWriteLock(auth.userId, async () => {
            const tracker = new D1UsageTracker();
            try {
              const profile = await this._getCachedUserProfile(tracker, keys, auth.userId, true);
              if (!profile) return errJson(403, ERR.FORBIDDEN);
              if (profile.locked) throw new AppError(423, ERR.ACCOUNT_LOCKED);
              if (!profile.hasEmail || !profile.email) {
                return errJson(403, ERR.ACCOUNT_EMAIL_REQUIRED);
              }
              const scopeKey = `login_key:${profile.id}:${profile.emailHmac}`;
              const codeHash = await hmacHex(keys.authPepperKey, `${scopeKey}:${code}`);
              const otpCheck = this._verifyAndConsumeOtp(scopeKey, codeHash, now);
              if (!otpCheck.ok) return errJson(otpCheck.status, otpCheck.code);
              const cntRow = await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare("SELECT COUNT(*) AS cnt FROM user_login_keys WHERE user_id = ?").bind(auth.userId).first()
                )
              );
              if (Number(cntRow?.cnt || 0) >= LOGIN_KEY_MAX_COUNT) {
                return errJson(403, ERR.LOGIN_KEY_LIMIT_EXCEEDED);
              }
              const id = crypto.randomUUID();
              const rawLoginKey = `osmk_${toBase64Url(randomBytes(32))}`;
              const keyHmac = await hmacHex(keys.authPepperKey, rawLoginKey);
              const keyPrefix = `${rawLoginKey.slice(0, 11)}...${rawLoginKey.slice(-4)}`;
              const nameEnc = await encryptField(keys.dataAesKey, keyName, auth.userId);
              await this._execD1(
                tracker,
                async () => tracker.recordResult(
                  await this.env.DB.prepare(
                    "INSERT INTO user_login_keys (id, user_id, name_enc, key_hmac, key_prefix, created_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, 0)"
                  ).bind(id, auth.userId, nameEnc, keyHmac, keyPrefix, now).run()
                )
              );
              return okJson(ERR.OK, {
                id,
                name: keyName,
                key_prefix: keyPrefix,
                login_key: rawLoginKey,
                created_at: now,
                last_used_at: 0
              }, 201);
            } finally {
              this._recordTracker(tracker, false);
            }
          });
        }
        if (pathname === "/api/account/login-keys/delete" && method === "POST") {
          const auth = this._authorizeSecurityOp(request, cfg, {
            rateKey: `acct_keys_del:${clientIp}`,
            rateMax: 60,
            rateWindowMs: 15 * 6e4,
            requireUnlocked: true
          });
          const {
            parsed
          } = await readJsonBody(request, 4096);
          validateAuthBody(parsed, ["id"]);
          const keyId = typeof parsed.id === "string" ? parsed.id.trim() : "";
          if (!keyId || keyId.length > 64) {
            return errJson(400, ERR.INVALID_INPUT);
          }
          const tracker = new D1UsageTracker();
          try {
            await this._execD1(
              tracker,
              async () => tracker.recordResult(
                await this.env.DB.prepare("DELETE FROM user_login_keys WHERE id = ? AND user_id = ?").bind(keyId, auth.userId).run()
              )
            );
            return okJson(ERR.OK, { deleted: true });
          } finally {
            this._recordTracker(tracker, false);
          }
        }
      }
      return null;
    },

    _purgeDeletedAccountInDo(userId, emailHmac) {
      this._revokeAllUserLtokens(userId);
      this._deleteAllSeenUserDevices(userId);
      this.userWriteLockMap.delete(userId);
      this._setUserLockState(userId, false, 0);
      this._invalidateUserDevicesCache(userId);
      this._invalidateUserProfileCache(userId);
      this.ctx.storage.sql.exec("DELETE FROM user_daily_quotas WHERE user_id = ?", userId);
      this.ctx.storage.sql.exec("DELETE FROM totp_setup_sessions WHERE user_id = ?", userId);
      this.ctx.storage.sql.exec("DELETE FROM two_fa_login_sessions WHERE user_id = ?", userId);
      this.ctx.storage.sql.exec("DELETE FROM recovery_lookup_sessions WHERE user_id = ?", userId);
      this.ctx.storage.sql.exec("DELETE FROM qr_login_sessions WHERE mobile_user_id = ?", userId);
      this.ctx.storage.sql.exec("DELETE FROM oauth_login_sessions WHERE bind_user_id = ?", userId);
      this.ctx.storage.sql.exec(
        "DELETE FROM otp_codes WHERE scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ? OR scope_key LIKE ?",
        `change_email:${userId}:%`,
        `set_password:${userId}:%`,
        `login_key:${userId}:%`,
        `bind_recovery:${userId}:%`,
        `remove_recovery:${userId}:%`,
        `reset_pwd:${userId}:%`,
        `recovery_login:${userId}:%`,
        `unlock_recovery:${userId}:%`
      );
      this.ctx.storage.sql.exec(
        "DELETE FROM account_action_cooldowns WHERE scope_key IN (?, ?, ?, ?, ?)",
        `username:${userId}`,
        `avatar:${userId}`,
        `email:${userId}`,
        `recovery_email:${userId}`,
        `reset_user:${userId}`
      );
      if (this.confirmEmailFailMap) {
        this.confirmEmailFailMap.delete(`auth:${userId}`);
        const recPrefix = `rec:${userId}:`;
        for (const k of Array.from(this.confirmEmailFailMap.keys())) {
          if (k.startsWith(recPrefix)) this.confirmEmailFailMap.delete(k);
        }
      }
      if (emailHmac) {
        this.ctx.storage.sql.exec(
          "DELETE FROM otp_codes WHERE scope_key IN (?, ?, ?, ?, ?)",
          `lock:${emailHmac}`,
          `unlock:${emailHmac}`,
          `reset:${emailHmac}`,
          `register:${emailHmac}`,
          `login_key:${userId}:${emailHmac}`
        );
        this._deleteDoActionCooldown(`reset_email:${emailHmac}`);
      }
    },

    async _resolveWsAuthenticatedUser(tracker, ltoken, fallbackUserId, fallbackDeviceId) {
      const now = Date.now();
      let userId = null;
      let tokenScope = "client";
      const explicitToken = typeof ltoken === "string" ? ltoken.trim() : "";
      if (explicitToken) {
        const sess = this._validateLtokenSession(explicitToken, now);
        if (sess.ok && (!fallbackDeviceId || sess.deviceId === "000000" || sess.deviceId === fallbackDeviceId)) {
          userId = sess.userId;
          tokenScope = sess.scope;
        } else {
          return null;
        }
      }
      if (!userId && !explicitToken && fallbackUserId && fallbackDeviceId) {
        const key = `${fallbackUserId}:${fallbackDeviceId}`;
        const cachedTok = this.userDeviceLtokenMap.get(key);
        if (cachedTok) {
          const sess = this._validateLtokenSession(cachedTok, now);
          if (sess.ok) {
            userId = sess.userId;
            tokenScope = sess.scope;
          }
        } else {
          const rows = this.ctx.storage.sql.exec(
            "SELECT ltoken, expires_at, token_scope FROM ltoken_sessions WHERE user_id = ? AND device_id = ? AND expires_at > ?",
            fallbackUserId,
            fallbackDeviceId,
            now
          ).toArray();
          if (rows.length) {
            userId = fallbackUserId;
            tokenScope = String(rows[0].token_scope || "client") === "web" || String(rows[0].ltoken || "").startsWith("wlt_") ? "web" : "client";
          }
        }
      }
      if (!userId) return null;
      let cfg;
      try {
        cfg = getConfig(this.env);
      } catch {
        return null;
      }
      const keys = await getKeyRing(cfg.appSecret);
      const profile = await this._getCachedUserProfile(tracker, keys, userId, false);
      if (!profile) return null;
      const lockState = this._getUserLockState(userId);
      return {
        id: profile.id,
        username: profile.username,
        locked: lockState.locked || profile.locked,
        tokenScope
      };
    }
  };
  return { helpers: { DEFAULT_DAILY_CAPTCHA_STEP, base32Encode, buildOtpAuthUri, decryptField, encryptField, generateRandomToken, generateToken, getConfig, getKeyRing, hmacHex, maskEmailForDisplay, maskIpForDisplay, normalizeDeviceSecret, provisionAppAccount, randomBytes, registrationEnabled, sendCommunityOfflineNotice, sendCommunityVerification, sendLayoutShareEmail, sendReleaseEmail, timingSafeEqualStr, validateAuthBody, validateEmail, verifyGeetestV4, verifyTotpCode }, methods };
}
