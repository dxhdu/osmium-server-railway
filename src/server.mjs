import "dotenv/config";
import http from "node:http";
import https from "node:https";
import { readFileSync } from "node:fs";
import { Readable } from "node:stream";
import { WebSocketServer } from "ws";
import { openSqliteDatabase, SqliteD1Adapter } from "./db-sqlite.mjs";
import { initSqliteSchema } from "./sqlite-schema.mjs";
import { createRedisClient, HybridStateStore } from "./hybrid-state-store.mjs";
import { NodeDurableObjectCtx } from "./cf-compat.mjs";
import workerDefault, { OsmiumSignalingHub, sendCommunityOfflineNotice, sendLayoutShareEmail } from "./core.mjs";
import { CommunityRelay, ipv4 } from "./community-relay.mjs";
import { openContributorPortal, portalStyles } from "./contributor.mjs";
import { createProxyTrust } from "./security/proxy-trust.mjs";
import { openAdminPortal } from "./security/admin-portal.mjs";
import { createRuntimeSettings } from "./runtime-settings.mjs";
import { createSmtpUpstreamRouter, readSmtpUpstreams } from "./smtp-upstreams.mjs";
import { monitorRegistrationQuota } from "./registration-quota.mjs";
import { createAnnouncementStore } from "./announcements.mjs";
import { openAccountStorage } from "./account-storage.mjs";
import { startAccountBackups } from "./account-storage-backup.mjs";
import { MainStorageLink } from "./storage-link.mjs";
import { isReleasePath, openReleasePortal } from "./release/portal.mjs";
import { isWindowsUpdateRequest } from "./release/windows-updates.mjs";
import { openLayoutExchange, submissionBodyLimit } from "./layout-exchange/store.mjs";
import { openLayoutReview } from "./layout-exchange/review.mjs";

const HOST = (process.env.HOST || "127.0.0.1").trim();
const PORT = Number.parseInt(process.env.PORT || "8787", 10) || 8787;
const PUBLIC_ORIGIN = (process.env.PUBLIC_ORIGIN || "https://api.osmiumremote.org").replace(/\/+$/, "");
const proxyTrust = createProxyTrust(process.env, ipv4);
const extractVerifiedIp = proxyTrust.verifiedIp;

const HOST_HEADER_RE = /^(?:[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*|\[[0-9a-fA-F:]+\])(?::\d{1,5})?$/;
const PUBLIC_HOST = new URL(PUBLIC_ORIGIN).host;

function sanitizeHostHeader(raw) {
    if (typeof raw !== "string") return "";
    const candidate = raw.split(",")[0].trim();
    if (!candidate || candidate.length > 255 || !HOST_HEADER_RE.test(candidate)) return "";
    return candidate;
}

function buildWebRequest(req, bodyBuffer = null, signal = undefined) {
    const rawUrl = typeof req.url === "string" && req.url.length > 0 ? req.url : "/";
    if (rawUrl.length > 4096 || !rawUrl.startsWith("/") || rawUrl.startsWith("//") || /[\r\n\0]/.test(rawUrl)) {
        throw Object.assign(new Error("Invalid request target"), { statusCode: 400 });
    }
    const proxied = proxyTrust.forwardsRequest(req);
    const protoHeader = proxied ? String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase() : "";
    const hostHeader = (proxied && sanitizeHostHeader(req.headers["x-forwarded-host"]))
        || sanitizeHostHeader(req.headers.host)
        || PUBLIC_HOST;
    const scheme = req.socket.encrypted ? "https" : protoHeader === "http" || protoHeader === "https"
        ? protoHeader
        : (PUBLIC_ORIGIN.startsWith("http://") ? "http" : "https");
    const url = `${scheme}://${hostHeader}${rawUrl}`;

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        const lower = k.toLowerCase();
        if (["x-helper", "x-osmium-peer-ip", "x-real-ip", "x-forwarded-for", "cf-connecting-ip"].includes(lower)) continue;
        if (lower === "x-osmium-geo-country" || lower === "x-osmium-geo-region" || lower === "x-osmium-geo-city") continue;
        if (!proxied && (lower === "cf-ipcountry" || lower === "x-geo-region" || lower === "x-geo-city")) {
            continue;
        }
        if (Array.isArray(v)) {
            for (const item of v) headers.append(k, item);
        } else {
            headers.set(k, v);
        }
    }
    headers.set("CF-Connecting-IP", extractVerifiedIp(req));

    const method = (req.method || "GET").toUpperCase();
    const init = { method, headers, signal };
    if (bodyBuffer !== null && method !== "GET" && method !== "HEAD") {
        init.body = bodyBuffer;
    }
    const webReq = new Request(url, init);
    const tlsVersion = req.socket.encrypted
        ? (typeof req.socket.getProtocol === "function" ? (req.socket.getProtocol() || "TLSv1.3") : "TLSv1.3")
        : (proxied && protoHeader === "https" ? "TLSv1.3" : "");
    Object.defineProperty(webReq, "cf", {
        value: {
            tlsVersion,
            country: proxied ? String(req.headers["cf-ipcountry"] || "").slice(0, 16) : "",
            region: proxied ? String(req.headers["x-geo-region"] || "").slice(0, 64) : "",
            city: proxied ? String(req.headers["x-geo-city"] || "").slice(0, 64) : ""
        },
        enumerable: false
    });
    return webReq;
}

function readNodeRequestBody(req, maxBytes = 2 * 1024 * 1024, respondOnLimit = false) {
    return new Promise((resolve, reject) => {
        function tooLarge() {
            reject(Object.assign(new Error("Payload too large"), { statusCode: 413 }));
            if (respondOnLimit) req.pause();
            else req.destroy();
        }
        const method = (req.method || "GET").toUpperCase();
        if (method === "GET" || method === "HEAD") {
            resolve(null);
            return;
        }
        const cl = req.headers["content-length"];
        if (cl !== undefined) {
            const declared = Number(cl);
            if (!Number.isFinite(declared) || declared < 0) {
                reject(Object.assign(new Error("Invalid Content-Length"), { statusCode: 400 }));
                return;
            }
            if (declared > maxBytes) {
                tooLarge();
                return;
            }
        }
        const chunks = [];
        let total = 0;
        let settled = false;
        req.on("data", (chunk) => {
            if (settled) return;
            total += chunk.length;
            if (total > maxBytes) {
                settled = true;
                tooLarge();
                return;
            }
            chunks.push(chunk);
        });
        req.on("end", () => {
            if (settled) return;
            settled = true;
            resolve(chunks.length > 0 ? Buffer.concat(chunks) : Buffer.alloc(0));
        });
        req.on("aborted", () => {
            if (settled) return;
            settled = true;
            reject(Object.assign(new Error("Request aborted"), { statusCode: 400 }));
        });
        req.on("error", (err) => {
            if (settled) return;
            settled = true;
            reject(err);
        });
    });
}

async function sendWebResponse(res, webResp) {
    const outHeaders = {};
    const setCookies = typeof webResp.headers.getSetCookie === "function"
        ? webResp.headers.getSetCookie()
        : [];
    for (const [k, v] of webResp.headers.entries()) {
        if (k.toLowerCase() === "set-cookie") continue;
        outHeaders[k] = v;
    }
    if (setCookies.length > 0) {
        outHeaders["set-cookie"] = setCookies;
    }

    res.writeHead(webResp.status, outHeaders);
    if (!webResp.body) {
        res.end();
        return;
    }
    const nodeStream = Readable.fromWeb(webResp.body);
    nodeStream.on("error", () => {
        if (!res.writableEnded) res.end();
    });
    nodeStream.pipe(res);
}

async function bootstrap() {
    const appSecret = (process.env.APP_SECRET || "").trim();
    if (appSecret.length < 32) {
        console.warn("[OsmiumServer] WARNING: APP_SECRET is empty or <32 chars. Account APIs will return 500 until configured in .env!");
    }

    
    const { db, dbPath, driver } = await openSqliteDatabase(process.env);
    initSqliteSchema(db);
    const storageLink = process.env.ACCOUNT_STORAGE_LINK_ENABLED === "true"
        ? new MainStorageLink(WebSocketServer, process.env.ACCOUNT_STORAGE_KEY?.trim(), db)
        : null;
    const accountStorage = openAccountStorage(db, process.env, storageLink);
    const accountBackups = startAccountBackups(accountStorage, dbPath, process.env);
    const dbAdapter = new SqliteD1Adapter(db, dbPath, driver);
    dbAdapter._schemaReady = true;
    const communityRelay = await CommunityRelay.open(db, process.env);
    console.log(`[OsmiumServer] SQLite ready (${driver}, WAL): ${dbPath}`);

    
    const redisClient = createRedisClient(process.env);
    if (redisClient) {
        const pong = await redisClient.ping();
        console.log(`[OsmiumServer] Redis connected (${pong}).`);
    } else {
        console.log("[OsmiumServer] Redis disabled (REDIS_ENABLED=false); ephemeral cache in memory only.");
    }

    const stateStore = new HybridStateStore(db, redisClient);
    await stateStore.hydrate();
    console.log("[OsmiumServer] State hydrated from SQLite + Redis.");

    
    const doCtx = new NodeDurableObjectCtx(stateStore);
    const registrationQuota = monitorRegistrationQuota(process.env.SMTP_REGISTRATION_QUOTA_URL, { db });
    await registrationQuota?.refresh();
    const announcements = createAnnouncementStore(db);
    let hub;
    const env = {
        ...process.env,
        DB: dbAdapter,
        ACCOUNT_STORAGE: accountStorage,
        ANNOUNCEMENTS: announcements,
        BROADCAST_ANNOUNCEMENTS: () => hub?.broadcastActiveAnnouncements?.() ?? 0,
        SMTP_UPSTREAM_ROUTER: createSmtpUpstreamRouter(db, readSmtpUpstreams(process.env.SMTP_UPSTREAMS_JSON)),
        REGISTRATION_QUOTA: registrationQuota,
        COMMUNITY_RELAY: communityRelay,
        REDIS: redisClient,
        SIGNALING_HUB: null
    };
    const layoutExchange = appSecret.length >= 32
        ? openLayoutExchange(db, accountStorage, appSecret, (uid, address) => sendLayoutShareEmail(env, uid, address))
        : null;
    env.LAYOUT_EXCHANGE = layoutExchange;
    env.RUNTIME_SETTINGS = createRuntimeSettings(env, { changed: (previous, next) => hub?.applyLivePolicy(previous, next) });
    const releaseOrigin = env.OSMIUM_RELEASE_ORIGIN || PUBLIC_ORIGIN;
    const releasePort = env.OSMIUM_RELEASE_PORT ? Number(env.OSMIUM_RELEASE_PORT) : null;
    const cdnIngress = req => req.headers["x-forwarded-proto"] === "https" && proxyTrust.isRelayCdnIngress(req);
    const release = env.OSMIUM_RELEASE_ENABLED === "true" ? openReleasePortal(db, env, {
        origin: releaseOrigin,
        secure: req => proxyTrust.secureRelayTraffic(req) &&
            (env.OSMIUM_RELEASE_CDN_AUTH_REQUIRED !== "true" || req.socket.encrypted || proxyTrust.isRelayCdnIngress(req)),
        peerIp: extractVerifiedIp,
        host: req => (proxyTrust.forwardsRequest(req) && sanitizeHostHeader(req.headers["x-forwarded-host"])) || sanitizeHostHeader(req.headers.host)
    }) : null;
    communityRelay.sendOfflineNotice = (address, name, offlineSince) =>
        sendCommunityOfflineNotice(env, address, name, offlineSince);
    const admin = openAdminPortal(communityRelay, env, portalStyles);
    if (admin.port === PORT || admin.port === 49382) throw new Error("Admin portal requires a separate port");
    const reviewPort = Number(env.OSMIUM_LAYOUT_REVIEW_PORT || 49386);
    const reviewNeedsCdn = env.OSMIUM_LAYOUT_REVIEW_CDN_AUTH_REQUIRED === "true";
    const validPortalPort = port => Number.isInteger(port) && port >= 1024 && port <= 65535 &&
        ![PORT, admin.port, 49382].includes(port);
    if (release && releasePort !== null && !validPortalPort(releasePort)) throw new Error("Invalid release portal port");
    if (env.OSMIUM_LAYOUT_REVIEW_ORIGIN && (!layoutExchange || !validPortalPort(reviewPort) || reviewPort === releasePort)) {
        throw new Error("Invalid layout review configuration");
    }
    const releaseNeedsCdn = env.OSMIUM_RELEASE_CDN_AUTH_REQUIRED === "true";
    if ((env.OSMIUM_LAYOUT_REVIEW_ORIGIN && reviewNeedsCdn || release && releasePort && releaseNeedsCdn) &&
        env.OSMIUM_CDN_ORIGIN_AUTH !== "true") throw new Error("CDN origin authentication is required");
    const review = env.OSMIUM_LAYOUT_REVIEW_ORIGIN ? openLayoutReview(db, env, layoutExchange, {
        secure: reviewNeedsCdn ? cdnIngress : undefined,
        peerIp: reviewNeedsCdn ? extractVerifiedIp : undefined
    }) : null;
    const releaseHost = release && new URL(releaseOrigin).host;
    const releaseServer = release && releasePort !== null ? http.createServer({
        requestTimeout: 30_000, headersTimeout: 10_000, maxHeaderSize: 16_384
    }, (req, res) => {
        if (req.headers.host?.toLowerCase() !== releaseHost ||
            !(releaseNeedsCdn ? cdnIngress(req) : proxyTrust.secureRelayTraffic(req))) {
            res.writeHead(403, { "Cache-Control": "no-store", "Content-Type": "application/json; charset=utf-8" });
            return res.end(JSON.stringify({ ok: false, code: "RP-403" }));
        }
        if (req.url === "/" && (req.method === "GET" || req.method === "HEAD")) {
            res.writeHead(303, { Location: "/release/", "Cache-Control": "no-store" });
            return res.end();
        }
        return release.handle(req, res);
    }) : null;
    const contributor = openContributorPortal(communityRelay, env, extractVerifiedIp);
    hub = new OsmiumSignalingHub(doCtx, env);
    doCtx.attachHub(hub);
    await doCtx.ready();

    env.SIGNALING_HUB = {
        idFromName(name) {
            return String(name || "global");
        },
        get() {
            return hub;
        }
    };

    const execCtx = {
        waitUntil(p) {
            doCtx.waitUntil(p);
        }
    };

    
    const wss = new WebSocketServer({
        noServer: true,
        maxPayload: 256 * 1024,
        perMessageDeflate: false
    });

    const { MAIN_TLS_CERT, MAIN_TLS_KEY } = process.env;
    if (Boolean(MAIN_TLS_CERT) !== Boolean(MAIN_TLS_KEY)) throw new Error("MAIN_TLS_CERT and MAIN_TLS_KEY must be set together");
    const tls = MAIN_TLS_CERT ? { cert: readFileSync(MAIN_TLS_CERT), key: readFileSync(MAIN_TLS_KEY), minVersion: "TLSv1.2" } : null;
    const handleHttp = async (req, res) => {
        const abort = new AbortController();
        res.once("close", () => abort.abort());
        try {
            if (release && isReleasePath(req.url)) {
                if (!releaseServer) return await release.handle(req, res);
                const read = req.method === "GET" || req.method === "HEAD";
                const path = req.url.split("?", 1)[0];
                if (read && ["/release", "/release/", "/release/workspace"].includes(path)) {
                    res.writeHead(302, { Location: releaseOrigin + path, "Cache-Control": "no-store" });
                } else {
                    res.writeHead(404, { "Cache-Control": "no-store" });
                }
                return res.end();
            }
            if (release && isWindowsUpdateRequest(req.url)) return release.serveWindowsUpdate(req, res);
            if (req.url === "/api/community-relay/origin") {
                const relayIp = proxyTrust.secureRelayTraffic(req) ? extractVerifiedIp(req) : "";
                return await communityRelay.serveControlOrigin(req, res, relayIp);
            }
            const path = req.url?.split("?", 1)[0];
            const bodyLimit = path === "/api/account/layout-exchange/submit" ? submissionBodyLimit
                : path === "/api/account/layout-exchange/import" || path === "/api/account/layout-exchange/delete" ||
                    path === "/api/account/layout-exchange/engagement" ||
                    path === "/api/account/devices/update" ? 512 : undefined;
            const body = await readNodeRequestBody(req, bodyLimit, bodyLimit !== undefined);
            const webReq = buildWebRequest(req, body, abort.signal);
            const webResp = await workerDefault.fetch(webReq, env, execCtx);
            if (!res.destroyed) await sendWebResponse(res, webResp);
        } catch (err) {
            if (abort.signal.aborted) return;
            if (err?.statusCode === 400) {
                if (!res.headersSent) res.writeHead(400, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
                if (!res.writableEnded) res.end(JSON.stringify({ ok: false, code: 1001 }));
                return;
            }
            if (err?.statusCode === 413) {
                if (!res.headersSent) res.writeHead(413, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", Connection: "close" });
                if (!res.writableEnded) res.end(JSON.stringify({ ok: false, code: 1003 }));
                return;
            }
            console.error("[OsmiumServer] HTTP request error:", err?.message || err);
            if (!res.headersSent) {
                res.writeHead(500, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
            }
            if (!res.writableEnded) {
                res.end(JSON.stringify({ ok: false, code: 5001 }));
            }
        }
    };
    const server = tls ? https.createServer(tls, handleHttp) : http.createServer(handleHttp);
    server.headersTimeout = 10_000;
    server.requestTimeout = 30_000;
    server.keepAliveTimeout = 15_000;
    server.maxHeadersCount = 64;
    server.maxConnections = 4_000;

    server.on("upgrade", async (req, socket, head) => {
        socket.on("error", () => {});
        try {
            if (release && (isReleasePath(req.url) || isWindowsUpdateRequest(req.url))) return socket.end("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
            if (storageLink?.accept(req, socket, head)) return;
            const relayIp = proxyTrust.secureRelayTraffic(req) ? extractVerifiedIp(req) : "";
            if (await communityRelay.handleUpgrade(req, socket, head, relayIp, proxyTrust.isRelayCdnIngress(req))) return;
            const webReq = buildWebRequest(req, null);
            const webResp = await workerDefault.fetch(webReq, env, execCtx);

            if (webResp.status === 101 && webResp.webSocket) {
                const adapter = webResp.webSocket;
                if (socket.destroyed || !socket.writable) {
                    adapter._abortBeforeBind(hub, doCtx);
                    return;
                }
                wss.handleUpgrade(req, socket, head, (rawWs) => {
                    adapter._bindRawSocket(rawWs, hub, doCtx);
                });
                return;
            }

            if (socket.destroyed || !socket.writable) return;
            const bodyText = await webResp.text().catch(() => "");
            const statusText = http.STATUS_CODES[webResp.status] || "Error";
            const rawLines = [`HTTP/1.1 ${webResp.status} ${statusText}`];
            for (const [k, v] of webResp.headers.entries()) {
                const safeK = String(k).replace(/[\r\n:]/g, "");
                const safeV = String(v).replace(/[\r\n]/g, "");
                if (safeK) rawLines.push(`${safeK}: ${safeV}`);
            }
            rawLines.push(`Content-Length: ${Buffer.byteLength(bodyText)}`);
            rawLines.push("Connection: close", "", bodyText);
            socket.write(rawLines.join("\r\n"));
            socket.destroy();
        } catch (err) {
            if (err?.statusCode === 400) {
                try {
                    if (!socket.destroyed && socket.writable) {
                        socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                    }
                    socket.destroy();
                } catch {}
                return;
            }
            console.error("[OsmiumServer] WS upgrade error:", err?.message || err);
            try {
                if (!socket.destroyed && socket.writable) {
                    socket.write("HTTP/1.1 500 Internal Server Error\r\nConnection: close\r\n\r\n");
                }
                socket.destroy();
            } catch {}
        }
    });

    server.listen(PORT, HOST, () => console.log(`[OsmiumServer] Listening on ${tls ? "https" : "http"}://${HOST}:${PORT} (public: ${PUBLIC_ORIGIN})`));
    contributor.listen(49382, process.env.CONTRIBUTOR_HOST || "127.0.0.1", () => {
        console.log("[OsmiumServer] Contributor portal listening on port 49382");
    });
    admin.server.listen(admin.port, admin.host);
    review?.server.listen(reviewPort, "127.0.0.1", () => console.log(`[OsmiumServer] Layout review listening on port ${reviewPort}`));
    releaseServer?.listen(releasePort, "127.0.0.1", () => console.log(`[OsmiumServer] Release platform listening on port ${releasePort}`));
    layoutExchange?.start();

    let shuttingDown = false;
    async function shutdown(signal) {
        if (shuttingDown) return;
        shuttingDown = true;
        console.log(`[OsmiumServer] Received ${signal}, shutting down gracefully...`);
        server.close();
        contributor.close();
        admin.server.close();
        review?.close();
        releaseServer?.close();
        await release?.close();
        await layoutExchange?.close();
        registrationQuota?.close();
        communityRelay.shutdown();
        doCtx.shutdown();
        await accountBackups?.close();
        storageLink?.close();
        await accountStorage.close();
        await stateStore.flush();
        if (redisClient) {
            try { await redisClient.quit(); } catch {}
        }
        try { await dbAdapter.close(); } catch {}
        process.exit(0);
    }

    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));
}

bootstrap().catch((err) => {
    console.error("[OsmiumServer] Fatal startup error:", err);
    process.exit(1);
});
