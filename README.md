<div align="center">

# SingPlane

**A self-hosted control plane for sing-box nodes and Mihomo subscriptions.**

用一份分流策略维护多种会员订阅，用一个 Go 服务管理节点、用量与可用性。

<p>
  <a href="CHANGELOG.md"><img alt="Release v1.2.0" src="https://img.shields.io/badge/release-v1.2.0-1F6FEB?style=flat-square"></a>
  <img alt="Go 1.26" src="https://img.shields.io/badge/Go-1.26-077D9B?style=flat-square">
  <img alt="Rust musl" src="https://img.shields.io/badge/Rust-musl-925233?style=flat-square">
  <img alt="Vue 3" src="https://img.shields.io/badge/Vue-3-167858?style=flat-square">
  <img alt="sing-box" src="https://img.shields.io/badge/runtime-sing--box-365989?style=flat-square">
  <img alt="Mihomo MRS" src="https://img.shields.io/badge/Mihomo-MRS-6754A3?style=flat-square">
  <img alt="WebAuthn Passkey" src="https://img.shields.io/badge/WebAuthn-Passkey-345D6E?style=flat-square">
  <img alt="Linux amd64 / arm64" src="https://img.shields.io/badge/linux-amd64%20%7C%20arm64-3B4A59?style=flat-square">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-455569?style=flat-square"></a>
</p>

<img src="docs/assets/architecture-zh.png" width="100%" alt="SingPlane 架构。私有面板与公开订阅入口共用 Go 控制面。节点主动向公开入口拉取配置，并在本机读取 sing-box 统计。">

[快速部署](#快速部署) · [发行产物](#发行产物与校验) · [部署手册](docs/DEPLOYMENT.md) · [系统架构](docs/ARCHITECTURE.md) · [MRS 订阅指南](docs/MRS_GUIDE.md) · [更新日志](CHANGELOG.md)

</div>

## 核心能力

| 部署与接入 | 订阅与运维 |
| --- | --- |
| **单文件控制面与原生中转** · `singplane-server` 将 HTTP API、调度器和 Vue 3 Liquid Glass 界面编入同一 Go 二进制，SQLite 启用 WAL，支持 VLESS/REALITY、Hysteria2、**AnyTLS**、**sing-box 原生托管 TCP/UDP 中转转发**与**两阶段节点下线**（`linux/amd64` & `arm64`）。 | **标准订阅 & MRS 双工作台** · 普通订阅与 MRS 各自拥有完整可视化配置工作台（全局基线、按用户覆盖、完整 Mihomo DNS 字段与自动模板加载）；普通订阅支持 Mihomo YAML、`?format=singbox`、`?format=uri`、`?format=base64` 与浏览器本地二维码，双令牌严格隔离。 |
| **轻量 Agent 与双域 OTA** · `singplane-agent` 是静态 musl Rust 程序（约 2.5–3 MB），主动 HTTPS 同步且节点零入站管理口；支持本机 gRPC 计流、**TCP/UDP 活跃连接遥测**、**流媒体/AI 解锁探测矩阵**，以及独立签名域的内核 / Agent 自升级 OTA。 | **节点拓扑工作台与双门户** · 成员在 `/` 查看多格式订阅、额度与 60 小时／30 天可用性条；管理员在 `/admin` 使用**双画布交互式节点拓扑工作台（Node Workbench）**、四步端点向导、流量多维分析与可靠性状态页。 |
| **私有面板与主动防御** · 公开的 `sub.example.com` 仅放行订阅、同步与下载，访问后台路径一律 `404`；管理台内置**主动防御中心**（疑似共享账号识别、IP/成员封禁、中文 Telegram 告警）与**订阅访问审计（`sub-audit`）**。 | **快照与加密备份** · 支持手动、定时和恢复前快照，可导出 `.json.gz` 或以 `scrypt + AES-256-GCM` 封装的 `.enc.json`。恢复在事务内生效，保留本机已注册的 Passkey。 |

## 请求如何流动

箭头表示请求发起方向。节点的业务流量由 `sing-box` 处理，控制面只负责配置编排、订阅渲染与流量统计。

```mermaid
flowchart TB
    browser["成员与管理员"] --> private["私有 HTTPS · dash.example.com"]
    client["Mihomo 客户端"] --> publicHost["公开 HTTPS · sub.example.com"]
    agent["singplane-agent"] -->|"默认每 60 秒同步"| publicHost
    agent -->|"本地 gRPC 统计"| core["sing-box"]
    private -->|"门户与管理 API"| server["singplane-server · Go + Vue 3"]
    publicHost -->|"订阅与 Agent API"| server
    server --> database[("SQLite · WAL")]
```

## 快速部署

SingPlane 提供三种标准部署路径，详见完整 [部署与运维手册](docs/DEPLOYMENT.md)：

| 方案 | 适用场景 | 核心配置 |
| --- | --- | --- |
| **A · Docker Compose + Caddy** | 最快开箱，自动申请 HTTPS 并内置公私域隔离 | [docker-compose.yml](docker-compose.yml) · [docker-compose.caddy.yml](docker-compose.caddy.yml) · [deploy/README.md](deploy/README.md) |
| **B · 一键脚本 + systemd / OpenRC** | 生产 VPS，支持校验安装、热升级与失败自动回滚 | [install-server.sh](scripts/install-server.sh) · [nginx.conf.example](scripts/nginx.conf.example) |
| **C · 源码编译 / 本机试用** | 二次开发或离线构建双架构发行产物 | [build-release.sh](scripts/build-release.sh) · [发布流程](docs/RELEASE_PROCESS.md) |

### 方式 A：Docker Compose + Caddy（推荐）

检出发行标签（如 `v1.2.0`），准备环境与 Caddy 隐身隔离配置后一键启动：

```sh
cp .env.example .env
cp deploy/caddy/Caddyfile.example deploy/caddy/Caddyfile
mkdir -p downloads
# 按需编辑 .env 中的 SINGPLANE_PUBLIC_DOMAIN / SINGPLANE_ADMIN_DOMAIN / SINGPLANE_RP_ID / SINGPLANE_ADMIN_CIDRS
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d --build
```

> 仅在本机试用时，保留默认 `localhost` 配置并直接运行 `docker compose up -d --build`，随后访问 `http://127.0.0.1:3002/admin`。

### 方式 B：一键脚本部署控制面（VPS + Nginx）

在目标 Linux 主机（Debian / Ubuntu / Alpine，`amd64` / `arm64` 自动识别）执行安装脚本，脚本会自动校验 `SHA256SUMS`、创建低权限系统账号 `singplane`、安装加固服务并检查 `/healthz`：

```sh
# 首次安装（在线发行源或配合 --binary 离线安装）
sudo sh scripts/install-server.sh \
  --release-base https://sub.example.com/downloads \
  --rp-id dash.example.com \
  --rp-origins https://dash.example.com \
  --install-script-url https://sub.example.com/install-agent.sh

# 后续无损热升级（保留配置与数据库，健康检查失败自动回滚）
sudo sh scripts/install-server.sh --upgrade --release-base https://sub.example.com/downloads
```

配合 [nginx.conf.example](scripts/nginx.conf.example) 完成公私域反代后，验证隐身边界：

```sh
curl -fsS https://sub.example.com/healthz                 # 应返回 OK
curl -s -o /dev/null -w '%{http_code}\n' https://sub.example.com/admin  # 应返回 404
```

### 方式 C：源码构建与本机试用

控制面需要 Go 1.26.x 与 Node.js 22.12+；构建 Rust Agent 另需 Rust stable、musl 工具链与 `protoc`。一键打包全部双架构发行产物：

```sh
# 生成 dist/release-v1.2.0/ 及 SHA256SUMS（可加 --skip-agent 仅构建控制面）
bash scripts/build-release.sh
```

本机快速试跑控制面（独立数据目录 + `localhost` Passkey）：

```sh
mkdir -p -m 700 dist/local-data
SINGPLANE_DB_PATH="$PWD/dist/local-data/singplane.db" \
SINGPLANE_RP_ID=localhost SINGPLANE_RP_ORIGINS=http://localhost:3002 \
./dist/release-v1.2.0/singplane-server-linux-amd64
```

### 初始化管理台并接入首个节点

1. **绑定管理员 Passkey**：首次启动后在数据目录读取 `.initial_recovery_token`（如 `sudo cat /var/lib/singplane/.initial_recovery_token`），打开私有域名 `/admin` 使用账号 `admin` 完成首次 Passkey 注册。
2. **配置订阅与下载源**：在 **设置** 中填入 `panel_base_url`（如 `https://sub.example.com`）、订阅域名与 MRS 域名；将发行版中的节点程序、`sing-box` 与 `SHA256SUMS` 放入公开下载目录。
3. **一键接入节点**：在 **节点 → 安装命令** 复制该节点的专属安装命令，在目标节点以 `root` 执行（通过 `SINGPLANE_NODE_TOKEN` 或 `--token-file` 注入凭据）。待节点上线并显示内核状态后，添加端点并勾选套餐池，成员即可在 `/` 门户获取订阅链接。

## 发行产物与校验

每个正式标签（如 `v1.2.0`）通过自动化流水线产出静态双架构文件并附带 `SHA256SUMS`，版本规范见 [发行流程](docs/RELEASE_PROCESS.md) 与 [更新日志](CHANGELOG.md)：

| 产物文件 | 说明 |
| --- | --- |
| `singplane-server-linux-{amd64,arm64}` | 嵌入前端的 Go 单文件控制面，支持 `--version` |
| `singplane-agent-linux-{amd64,arm64}` | 静态链接 musl Rust 节点 Agent，零动态库依赖，支持 `--version` |
| `sing-box-v1.14.3-linux-{amd64,arm64}` | 含 `with_v2ray_api,with_utls,with_quic` 编译标签的静态内核 |
| `install-server.sh` · `install-agent.sh` | 预注入发行源地址的一键安装与升级脚本 |
| `SHA256SUMS` | 全量发行产物 SHA-256 严格校验清单 |

下载后校验示例：

```sh
sha256sum --check --strict --ignore-missing SHA256SUMS
./singplane-server-linux-amd64 --version
./singplane-agent-linux-amd64 --version
```

## 安全模型

- **身份与会话** · 日常登录仅使用 WebAuthn / FIDO2 Passkey；管理员与成员会话 Cookie 严格隔离，写请求校验 `Origin` / `Referer` 防御 CSRF。
- **隐身边界** · 公开入口仅放行订阅、Agent 同步、健康检查与下载路径；访问后台路径一律 `404` 并关闭敏感路径访问日志。
- **并发与输入防御** · MRS 保存携带预期版本号（冲突返回 HTTP `409`）；YAML 解码前限制大小、深度、节点数与别名展开预算。
- **供应链与 OTA** · 内核 OTA（`singplane-ota-v1`）与 Agent 自升级 OTA（`singplane-agent-ota-v1`）采用独立 Ed25519 签名域、同源禁用重定向下载与 SHA-256 校验；CI 内置 [脱敏与版本一致性门禁](scripts/check-sanitization.sh)。
- **主动防御与审计** · 节点实时上报 TCP/UDP 活跃连接，服务端识别疑似共享账号（自动排除中转与内网前缀），支持 IPv4 / IPv6 `/64` 自动封禁、Nginx `429` 限流、中文 Telegram 告警与订阅访问审计。
- **漏洞反馈** · 安全策略与私密披露流程见 [SECURITY.md](SECURITY.md)。

## 仓库与文档

| 路径 | 内容 |
| --- | --- |
| [server/](server/) | Go 控制面、WebAuthn、SQLite、订阅渲染与计费引擎 |
| [agent/](agent/) · [proto/](proto/) | Rust 静态 musl Agent 与本地 gRPC 统计协议 |
| [web/](web/) | Vue 3 成员门户、管理控制台与 MRS Studio |
| [scripts/](scripts/) | 控制面/节点安装脚本、发行构建、脱敏门禁与 Nginx/systemd 模板 |
| [deploy/](deploy/) | Docker Compose 与 Caddy 隐身隔离配置 |
| [部署与运维手册](docs/DEPLOYMENT.md) | Docker / 脚本 / 源码三路径部署、初始化、升级与排错 FAQ |
| [系统架构](docs/ARCHITECTURE.md) | 组件边界、数据模型、API 概览与备份恢复 |
| [MRS 订阅指南](docs/MRS_GUIDE.md) | 双令牌、套餐节点池、`inherit` 继承与 `custom` 独立模板 |
| [发行流程](docs/RELEASE_PROCESS.md) | 语义化版本规范、多处版本号同步与发版检查表 |
| [更新日志](CHANGELOG.md) · [贡献指南](CONTRIBUTING.md) · [安全策略](SECURITY.md) | 版本演进、本地开发规范与漏洞响应 |

## 许可证

SingPlane 采用 MIT 许可证，详见 [LICENSE](LICENSE)。
