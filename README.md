<div align="center">
  <img src="https://raw.githubusercontent.com/OsmiumRemote/Osmium/master/assets/osmium_logo.svg" alt="Osmium Logo" width="128" />
  <h1><a href="https://github.com/OsmiumRemote/Osmium">OsmiumRemote</a> <a href="https://github.com/OsmiumRemote/OsmiumServer">OsmiumServer</a></h1>
</div>

![License](https://img.shields.io/badge/License-Apache%202.0-orange)
![Node](https://img.shields.io/badge/Node.js-24%2B-brightgreen)

The signaling server and community relay backend for [Osmium](https://github.com/OsmiumRemote/Osmium), the open-source, permanently free low-latency remote desktop software.

- [简体中文](./README-CN.md)
- [Deployment guide](./deploy/README.md)
- [Official community relay guide](https://contrib.osmiumremote.org/deploy)

---

## About

OsmiumServer is the backend of the Osmium remote desktop ecosystem:

- **Account & device sync** — sign-in, device lists, and multi-device management
- **Session signaling** — session routing, P2P punch-through, and relay route issuing
- **Community relay nodes** — the contributor program: node registration, quota, and public endpoint verification
- **Contributor portal** — a built-in web portal for creating and managing relay nodes

## Repository Structure

| Path | Description |
|---|---|
| `src/` | Main server (Node.js ≥ 24, SQLite, WebSocket) |
| `OsmiumRelay/` | Community relay node |
| `deploy/` | Docker Compose deployment |

## Quick Start

See the [deployment guide](./deploy/README.md) — two ways to deploy, pick one:

| Mode | Description |
|---|---|
| Full private deployment | Self-host the main server **and** a relay with your own domain and certificates |
| Official community relay | Deploy only a relay node and join the official Osmium community |

## Related Projects

- [Osmium](https://github.com/OsmiumRemote/Osmium) — Windows / Android / HarmonyOS NEXT clients
- [OsmiumWeb](https://github.com/OsmiumRemote/OsmiumWeb) — zero-install web client
