<div align="center">
  <img src="https://raw.githubusercontent.com/OsmiumRemote/Osmium/master/assets/osmium_logo.svg" alt="Osmium Logo" width="128" />
  <h1><a href="https://github.com/OsmiumRemote/Osmium">OsmiumRemote</a> <a href="https://github.com/OsmiumRemote/OsmiumServer">OsmiumServer</a></h1>
</div>

![License](https://img.shields.io/badge/License-Apache%202.0-orange)
![Node](https://img.shields.io/badge/Node.js-24%2B-brightgreen)

[Osmium](https://github.com/OsmiumRemote/Osmium) —— 开源、永久免费的低延迟远程桌面软件的服务端:负责信令转发与社区中继节点管理。

- [English](./README.md)
- [部署指南](./deploy/README.md)
- [官方社区中继部署文档](https://contrib.osmiumremote.org/deploy)

---

## 项目简介

OsmiumServer 是 Osmium 远程桌面生态的服务端,包含:

- **账户与设备同步** — 登录、设备列表与多设备管理
- **会话信令** — 会话路由、P2P 打洞与中继路由签发
- **社区中继节点** — 贡献者计划:节点注册、配额管理与公网端点验证
- **贡献者门户** — 内置网页门户,用于创建与管理中继节点

## 仓库结构

| 路径 | 说明 |
|---|---|
| `src/` | 主服务端(Node.js ≥ 24、SQLite、WebSocket) |
| `OsmiumRelay/` | 社区中继节点 |
| `deploy/` | Docker Compose 部署 |

## 快速开始

见[部署指南](./deploy/README.md),两种部署方式按需二选一:

| 方式 | 说明 |
|---|---|
| 完整私有部署 | 使用自有域名与证书,自建主服务端 + 中继节点 |
| 官方社区中继 | 仅部署中继节点,加入官方 Osmium 社区 |

## 相关项目

- [Osmium](https://github.com/OsmiumRemote/Osmium) — Windows / Android / HarmonyOS NEXT 客户端
- [OsmiumWeb](https://github.com/OsmiumRemote/OsmiumWeb) — 免安装网页客户端
