<div align="center">

# SingPlane

**A self-hosted control plane for sing-box nodes and Mihomo subscriptions.**

用一份分流策略维护多种会员订阅，用一个 Go 服务管理节点、用量与可用性。

<p>
  <img alt="Go 1.26" src="https://img.shields.io/badge/Go-1.26-077D9B?style=flat-square">
  <img alt="Rust musl" src="https://img.shields.io/badge/Rust-musl-925233?style=flat-square">
  <img alt="Vue 3" src="https://img.shields.io/badge/Vue-3-167858?style=flat-square">
  <img alt="sing-box" src="https://img.shields.io/badge/runtime-sing--box-365989?style=flat-square">
  <img alt="Mihomo MRS" src="https://img.shields.io/badge/Mihomo-MRS-6754A3?style=flat-square">
  <img alt="WebAuthn Passkey" src="https://img.shields.io/badge/WebAuthn-Passkey-345D6E?style=flat-square">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-455569?style=flat-square"></a>
</p>

<img src="docs/assets/architecture-zh.png" width="100%" alt="SingPlane 架构。私有面板与公开订阅入口共用 Go 控制面。节点主动向公开入口拉取配置，并在本机读取 sing-box 统计。">

[快速开始](#快速开始) · [系统架构](docs/ARCHITECTURE.md) · [MRS 订阅指南](docs/MRS_GUIDE.md)

</div>

## 核心能力

| 部署与接入 | 订阅与运维 |
| --- | --- |
| **单文件控制面** · `singplane-server` 将 HTTP API、任务调度器和 Vue 3 Liquid Glass 界面编入同一 Go 二进制。SQLite 使用 WAL 模式。 | **MRS 聚合订阅** · 全局基线统一分流规则，用 `inherit` 保存个人差异，或用 `custom` 维护完整模板。Studio 支持实时脱敏预览、按区块复制用户配置，两种订阅令牌可独立轮换。 |
| **轻量节点 Agent** · `singplane-agent` 是静态 musl Rust 程序，发布构建参考体积约 2.5–3 MB，随架构和工具链变化。默认每 60 秒通过 HTTPS 同步，无需开放管理入站端口。本地 gRPC 采集 sing-box 流量，并支持内核 OTA。 | **Passkey 双门户** · 成员在 `/` 查看订阅、额度和 DeepSeek 状态页风格的近 60 小时／30 天可用性条。管理员在 `/admin` 分析成员与线路用量、拖拽排序节点、查看可靠性状态页。 |
| **私有面板（Stealth Panel）** · 私有入口承载双门户。公开的 `sub.example.com` 仅放行订阅、Agent 同步及配套安装、下载和健康检查。访问管理页面或管理 API 返回 404。 | **快照与加密备份** · 支持手动、定时和恢复前快照，可导出本地 `.json.gz` 或以 scrypt + AES-256-GCM 封装的 `.enc.json`。导入前可检查范围与摘要，恢复在事务内生效，保留本机已注册的 Passkey。 |

## 请求如何流动

箭头表示请求发起方向。节点的业务流量由 sing-box 处理，控制面负责配置、订阅和统计。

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

## 快速开始

以下命令在 Linux 的仓库根目录执行。控制面需要 Go 1.26.x、Node.js 22.12+ 和 npm。构建 Agent 另需 Rust stable、musl 工具链和 `protoc`。

### 1. 编译 Web 与 Server

先生成静态页面，再将页面和安装脚本放进 Go 的嵌入目录。Go 构建结束后即可独立运行。

```sh
npm --prefix web ci
npm --prefix web run build
mkdir -p server/webdist/dist dist
cp -a web/dist/. server/webdist/dist/
cp scripts/install-agent.sh server/webdist/dist/
(cd server && CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags='-s -w' -o ../dist/singplane-server ./cmd/singplane-server)
```

在本机试用时，为 `localhost` 单独创建数据库并设置 WebAuthn 的 RP ID。在浏览器打开 `http://localhost:3002/admin`，首次使用账号 `admin` 和数据目录内的 `.initial_recovery_token` 注册 Passkey。成员由管理员签发限时初始口令后绑定自己的 Passkey。

```sh
mkdir -p -m 700 dist/local-data
SINGPLANE_DB_PATH="$PWD/dist/local-data/singplane.db" \
SINGPLANE_RP_ID=localhost SINGPLANE_RP_ORIGINS=http://localhost:3002 \
./dist/singplane-server
```

### 2. 编译 Linux Agent

以下示例面向原生 x86-64 Linux。原生 ARM64 主机将目标换成 `aarch64-unknown-linux-musl`，发布文件名后缀换成 `arm64`。

```sh
rustup target add x86_64-unknown-linux-musl
(cd agent && cargo build --locked --release --target x86_64-unknown-linux-musl)
install -m 755 agent/target/x86_64-unknown-linux-musl/release/singplane-agent dist/singplane-agent-linux-amd64
```

### 3. 部署 systemd 与 Nginx

1. 创建系统账号和同名组 `singplane`，将 Server 安装到 `/usr/local/bin/singplane-server`。将环境样例复制到 `/etc/singplane/server.env`。服务单元以该账号运行，自动创建 `/var/lib/singplane`。[环境配置样例](.env.example) · [systemd 单元](scripts/singplane-server.service.example)
2. 将浏览器实际访问的私有域名填入 `SINGPLANE_RP_ID`，完整来源填入 `SINGPLANE_RP_ORIGINS`。例如浏览器地址是 `https://dash.example.com`，RP ID 就是 `dash.example.com`。浏览器若使用非默认端口，来源也要带端口。通过私有网络或隧道接入示例中的回环监听器。
3. 将 Nginx 样例放入其 `http` 配置目录，替换域名并配置对应的 TLS 证书。将单元安装到 `/etc/systemd/system/singplane-server.service` 后，执行以下检查。[Nginx 配置样例](scripts/nginx.conf.example)

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now singplane-server
sudo nginx -t && sudo systemctl reload nginx
curl -fsS https://sub.example.com/healthz
curl -s -o /dev/null -w '%{http_code}\n' https://sub.example.com/admin
```

前一条请求应得到 `OK`，后一条应得到 `404`。在私有域名完成管理员注册。生产域名与本地试用使用各自的数据库和 Passkey。

### 4. 接入第一个节点

在 **设置** 中将 Agent 可达的 `panel_base_url` 设为 `https://sub.example.com`，订阅域名和 MRS 域名设为 `sub.example.com`。在 `/var/www/singplane-downloads/` 放入安装脚本、适配节点架构的 Agent、带 `with_v2ray_api` 的 sing-box 和对应的 `SHA256SUMS`。例如 amd64 的清单应包含 `singplane-agent-linux-amd64` 与 `sing-box-v<版本>-linux-amd64`。[节点安装脚本](scripts/install-agent.sh)

在 **节点 → 安装命令** 复制该节点的专属命令，在节点上以 root 执行。脚本通过 `SINGPLANE_NODE_TOKEN` 接收节点凭据。自动化部署也可用 `--token-file`。待控制台显示第一次同步和内核状态后，添加端点并选择可见套餐，即可在成员门户取得订阅链接。

## 安全模型

- **身份与会话** · 日常登录只使用 WebAuthn / FIDO2 Passkey。管理员和成员使用各自的会话 Cookie，写请求校验 Origin 或 Referer 以防 CSRF。
- **并发编辑** · MRS 保存携带预期版本，敏感成员操作可校验稳定 UID。遇到 HTTP 409，重新加载并合并本地修改。
- **配置输入** · YAML 在解码前检查大小、深度、节点数、别名及展开预算，限制恶意输入造成的资源消耗。
- **出站访问** · Agent 的 OTA 下载限定面板同源并禁用重定向，缩小 SSRF 风险。MRS 预览由服务端渲染配置，外部 provider 由客户端获取。
- **日志脱敏** · 首次启动只输出恢复文件路径。公开入口关闭访问日志，避免含 token 的订阅路径落盘。自建代理也应省略完整请求目标和 Authorization 头。

## 仓库与文档

| 路径 | 内容 |
| --- | --- |
| [server/](server/) | Go HTTP 服务、WebAuthn、SQLite、订阅和计量 |
| [agent/](agent/) · [proto/](proto/) | Rust 节点程序与本地统计协议 |
| [web/](web/) | Vue 3 成员门户、管理控制台及 MRS Studio |
| [scripts/](scripts/) | 节点安装、发行构建与部署样例 |
| [系统架构](docs/ARCHITECTURE.md) | 组件边界、数据关系、API 与备份恢复 |
| [MRS 订阅指南](docs/MRS_GUIDE.md) | 双令牌、套餐节点池、继承策略与独立模板 |

## 许可证

SingPlane 采用 MIT 许可证。[许可证全文](LICENSE)
