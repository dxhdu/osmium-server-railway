# Deploying on Railway (single service, single port)

This repo deploys the Osmium main server **and** relay as one Railway
service. Clients use one address for both signaling and relay:
`wss://<your-domain>` (relay routes are issued as
`wss://<your-domain>:443/relay`).

## Steps

1. Push this directory to a GitHub repository (public is fine; it contains
   no secrets) and create a Railway service from it. Railway detects the
   `Dockerfile` automatically.
2. Attach a **volume mounted at `/app/data`** (SQLite DB, `node.json`,
   relay state). Without it, accounts and the relay node are recreated on
   every deploy.
3. Generate a public domain for the service (Networking -> Generate
   Domain, target port = the `PORT` Railway injects).
4. Set variables (see below), then deploy / redeploy once so
   `PUBLIC_ORIGIN` matches the generated domain.
5. Verify: `https://<domain>/health` returns `{"ok":true,"code":0}` and
   logs show `[relay] [community-relay] Public endpoint verified`.

If you already run the main-server-only deployment, point the existing
service at this repo instead of creating a new one, keep the same volume
and the same `APP_SECRET`, and set `PUBLIC_ORIGIN` to the existing
domain. Existing accounts/devices in SQLite are preserved; the relay node
is seeded on first boot of the new image.

## Variables

Required:

| Variable | Value |
|---|---|
| `APP_SECRET` | Long random secret (>= 32 chars). **Keep stable across deploys.** |
| `PUBLIC_ORIGIN` | `https://<your-domain>` (or omit and rely on `RAILWAY_PUBLIC_DOMAIN`) |

Recommended (matches the current main-server deployment):

| Variable | Value |
|---|---|
| `OSMIUM_REGISTRATION_ENABLED` | `true` |
| `OSMIUM_EMAIL_VERIFICATION_ENABLED` | `false` |
| `OSMIUM_CAPTCHA_ENABLED` | `false` |

Optional: `RELAY_BANDWIDTH_MBPS` (default 100), `CONTRIBUTOR_ORIGIN`
(defaults to `PUBLIC_ORIGIN`). Everything else (ports, paths, relay env)
is defaulted by `railway/start.mjs`; do not set
`OSMIUM_RELAY_DNS_OVERRIDE_IP` in production (test-only).

## Notes

- Registration is open to anyone who knows the domain while
  `OSMIUM_REGISTRATION_ENABLED=true` with captcha/email verification off.
  Register your own account first, then consider turning registration off.
- The relay shares the service's bandwidth/CPU; relay traffic counts
  against Railway usage like any other egress.
- See `PATCHES.md` for what was changed vs upstream and why.
