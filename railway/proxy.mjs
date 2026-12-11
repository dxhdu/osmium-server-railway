// Single-port reverse proxy for the Railway deployment.
// Railway terminates TLS at its edge and forwards plain HTTP to $PORT.
// Relay data-plane paths go to the internal relay listener; everything
// else goes to the main server. The main server only trusts
// x-osmium-peer-ip from a loopback peer (see src/security/proxy-trust.mjs),
// so this proxy overwrites that header with the first X-Forwarded-For
// entry supplied by Railway's edge (never a client-supplied value).
import http from "node:http";
import net from "node:net";
import { isIP } from "node:net";

const listenPort = Number(process.env.PROXY_PORT || process.env.PORT || 8080);
const mainPort = Number(process.env.MAIN_PORT || 18787);
const relayPort = Number(process.env.RELAY_LISTEN_PORT || 49383);

function isRelayPath(url) {
  const path = String(url || "/").split("?", 1)[0];
  return path === "/relay" || path === "/relay-audio" || path === "/relay-ping" ||
    path.startsWith("/community-probe/");
}

function peerIp(req) {
  const forwarded = String(req.headers["x-forwarded-for"] ?? "").split(",")[0].trim()
    .replace(/^::ffff:/i, "");
  if (isIP(forwarded)) return forwarded;
  return String(req.socket.remoteAddress ?? "").replace(/^::ffff:/i, "");
}

function upstreamHeaders(req) {
  const headers = { ...req.headers };
  delete headers["x-osmium-peer-ip"];
  delete headers["x-helper"];
  const ip = peerIp(req);
  headers["x-osmium-peer-ip"] = ip;
  headers["x-forwarded-for"] = ip;
  headers["x-forwarded-proto"] = "https";
  if (req.headers.host) headers["x-forwarded-host"] = req.headers.host;
  return headers;
}

const server = http.createServer((req, res) => {
  const port = isRelayPath(req.url) ? relayPort : mainPort;
  const upstream = http.request({
    host: "127.0.0.1", port, method: req.method, path: req.url,
    headers: upstreamHeaders(req)
  }, upRes => {
    res.writeHead(upRes.statusCode || 502, upRes.headers);
    upRes.pipe(res);
  });
  upstream.on("error", () => {
    if (!res.headersSent) res.writeHead(502, { "Content-Type": "text/plain" });
    res.end("Bad Gateway");
  });
  req.pipe(upstream);
});

server.on("upgrade", (req, socket, head) => {
  socket.on("error", () => {});
  const port = isRelayPath(req.url) ? relayPort : mainPort;
  const upstream = net.connect(port, "127.0.0.1", () => {
    const headers = upstreamHeaders(req);
    let raw = `${req.method} ${req.url} HTTP/${req.httpVersion}\r\n`;
    for (const [name, value] of Object.entries(headers)) {
      if (value === undefined) continue;
      for (const item of Array.isArray(value) ? value : [value]) {
        raw += `${name}: ${item}\r\n`;
      }
    }
    raw += "\r\n";
    upstream.write(raw);
    if (head?.length) upstream.write(head);
    upstream.pipe(socket);
    socket.pipe(upstream);
  });
  upstream.on("error", () => socket.destroy());
  socket.on("close", () => upstream.destroy());
});

server.headersTimeout = 15_000;
server.requestTimeout = 0;
server.listen(listenPort, "0.0.0.0", () => {
  console.log(`[proxy] Listening on 0.0.0.0:${listenPort} (main=127.0.0.1:${mainPort}, relay=127.0.0.1:${relayPort})`);
});
