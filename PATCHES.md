# Patches vs upstream OsmiumServer

Upstream: https://github.com/OsmiumRemote/OsmiumServer (Apache-2.0, see
LICENSE), commit `a7fbd2ee855680df879a6a2e1d644e26d7405192`.
Goal: main server + relay in one Railway service behind one public HTTPS
port. Railway terminates TLS at its edge; the container only sees plain
HTTP on `$PORT`, and the relay's egress IP differs from the public
hostname's A record. All behaviour changes are gated on
`OSMIUM_RAILWAY_RELAY=1` (set by the Dockerfile / start script); with the
switch off, upstream behaviour is preserved except the dependency fix.

## Dependency fix (always on)

- `package.json`: add `@aws-sdk/client-s3` and `yauzl`. Upstream imports
  both (`src/release/objects.mjs`, `src/release/windows-archive-worker.mjs`)
  but does not declare them, so a clean install crashes on startup.

## Main server

- `src/security/relay-security.mjs` (`handleUpgrade`):
  - Allow relay control connections when no speed probes are configured
    (upstream rejects when `probes` is empty; Railway deployment ships
    without GeoIP databases / probe endpoints).
  - Do not require the relay's source IP to equal the hostname's A record
    (Railway egress IP != edge IP). Node credential + hostname header +
    DNS record existence are still required.
  - Keep `node.ip` as the hostname's A record instead of overwriting it
    with the source IP, so the reachability probe
    (`https://<A-record>:<userPort>/community-probe/<nonce>`, SNI = hostname)
    goes through the Railway edge back into this container, and periodic
    DNS refresh keeps matching.
- `src/relay-dns.mjs`: in Railway mode, accept the first public A record
  and ignore AAAA records (upstream requires exactly one A and no AAAA).
  `OSMIUM_RELAY_DNS_OVERRIDE_IP` is a test-only override; do not set it in
  production.

## Relay (`OsmiumRelay/src/node.mjs`)

- `readProbes`: accept an empty probe list in Railway mode; `speedTest`
  becomes a no-op. Node availability does not depend on speed results.
- Data-plane listener: plain HTTP on `127.0.0.1:$RELAY_LISTEN_PORT`
  (default 49383) instead of HTTPS on the advertised user port. TLS is
  terminated by Railway's edge; the internal proxy routes `/relay`,
  `/relay-audio`, `/relay-ping`, `/community-probe/*` here. The advertised
  `userPort` in `node.json` stays the public port (443), so clients are
  told `wss://<hostname>:443/relay`. TLS cert reload timer is disabled in
  plain mode; per-IP connection cap is skipped (all sockets arrive from
  the local proxy) and failed-upgrade rate limiting keys on the
  proxy-supplied `x-forwarded-for`.
- Origin discovery: when `RELAY_EDGE_IP` is set (bootstrap resolves the
  public hostname and passes it), the discovery POST pins that IP while
  keeping SNI/Host as the public hostname, so Railway routes it back to
  this service. The control WebSocket already pins the address from
  `control-origin.json` the same way upstream.

## New files (`railway/`)

- `railway/proxy.mjs` — single-port reverse proxy on `$PORT`. Relay paths
  go to the internal relay listener, everything else to the main server
  (loopback). Overwrites `x-osmium-peer-ip` with the first
  `X-Forwarded-For` entry from Railway's edge (the main server only
  trusts that header from a loopback peer) and sets
  `x-forwarded-proto: https`.
- `railway/seed.mjs` — runs before the main server opens SQLite. Resolves
  the public hostname, writes `control-origin.json`
  (`{address: <edge IP>, port: <public port>, ca: ""}`), and on first boot
  creates a contributor account + relay node
  (`hostname = public hostname`, `ddns = true`, `userPort = public port`,
  `managementPort = 49385`) storing `node.json` (0600) in the data volume.
  Later boots reuse the node.
- `railway/start.mjs` — supervisor: seed, then main server (loopback
  `MAIN_PORT`, default 18787) + proxy, then relay once `/health`
  responds. Any child exit stops the container for a clean restart.
- `Dockerfile` — node:24, installs deps, copies patched sources,
  `CMD node railway/start.mjs`.

## Security notes

- The source-IP-equals-DNS check is the main upstream safeguard being
  relaxed. It is compensated by: node credential (64-hex, stored only in
  the volume), hostname header match, DNS record must exist, and the
  reachability probe must still succeed through the public hostname
  (proof header round-trip) before the node is marked verified/online.
- Contributor portal (49382), admin (49384) and relay management (49385)
  stay on loopback and are not routed by the proxy.
- `APP_SECRET` must remain stable across deploys: it seals the relay
  origin key in the database. Changing it breaks relay discovery until
  the node is recreated.
