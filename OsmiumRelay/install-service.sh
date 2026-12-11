#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)
node=${NODE_BIN:-$(command -v node || true)}
account=${OSMIUM_RELAY_USER:-${SUDO_USER:-$(id -un)}}
unit=/etc/systemd/system/osmium-relay.service

[ "$(id -u)" = 0 ] || { echo 'Run this script with sudo.' >&2; exit 1; }
command -v systemctl >/dev/null || { echo 'systemd is required.' >&2; exit 1; }
case "$root$node" in *[!a-zA-Z0-9_./\ -]*) echo 'Use a path without shell or systemd metacharacters.' >&2; exit 1;; esac
case "$account" in ''|*[!a-zA-Z0-9_.-]*) echo 'Invalid service account.' >&2; exit 1;; esac
id "$account" >/dev/null
case "$node" in /*) ;; *) echo 'Set NODE_BIN to the absolute Node.js executable path.' >&2; exit 1;; esac
[ -x "$node" ] && "$node" -e 'if (Number(process.versions.node.split(".")[0]) < 24) process.exit(1)' ||
  { echo 'Install Node.js 24 or later.' >&2; exit 1; }
[ -f "$root/src/node.mjs" ] && [ -d "$root/node_modules/ws" ] ||
  { echo 'Run npm ci --omit=dev --ignore-scripts in the deployment directory first.' >&2; exit 1; }
if [ -f "$unit" ] && ! grep -Fx -e "WorkingDirectory=$root" -e "WorkingDirectory=\"$root\"" "$unit" >/dev/null; then
  echo 'The existing osmium-relay service points to another directory.' >&2
  exit 1
fi

temporary=$(mktemp /etc/systemd/system/.osmium-relay.XXXXXXXX)
trap 'rm -f -- "$temporary"' EXIT
cat >"$temporary" <<EOF
[Unit]
Description=Osmium Community Relay
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
WorkingDirectory="$root"
ExecStart="$node" --env-file-if-exists=.env src/node.mjs
User=$account
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "$temporary"
mv -f -- "$temporary" "$unit"
systemctl daemon-reload
systemctl enable osmium-relay.service
systemctl restart osmium-relay.service
