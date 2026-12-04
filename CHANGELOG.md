# 更新日志

本文件记录影响部署者、成员和客户端的变更。条目按版本倒序排列，日期采用年-月-日。[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) · [Semantic Versioning 2.0.0](https://semver.org/lang/zh-CN/spec/v2.0.0.html)

## [Unreleased]

**路线图**（待实现，发行时间未定）

- 为普通订阅增加 `?format=singbox` 和 `?format=base64` 导出选项。
- 扩展入站端点的协议支持，候选包括 AnyTLS 和 TUIC。

## [1.0.0] - 2026-12-04

### 新增（Added）

- **核心架构** · Go 控制面 `singplane-server` 将 Vue 3 双门户嵌入单个二进制，使用启用 WAL 的 SQLite 持久化。静态 musl Rust 程序 `singplane-agent` 主动同步，节点无需开放管理入站端口。Agent 通过本机 gRPC 采集 sing-box 用量并执行内核 OTA。Server 与 Agent 均发布 `linux/amd64` 和 `linux/arm64` 产物。
- **订阅与分流** · MRS 以全局模板为基线，成员可用 `inherit` 叠加个人规则，或用 `custom` 维护完整模板。普通订阅与 MRS 各用独立令牌，可分别轮换。Studio 支持实时脱敏预览、跨成员按区块复制，以及为支持的公开规则集改写 CDN 镜像地址。端点分别授权给标准版、进阶版和旗舰版节点池。
- **控制面与观测** · 成员从 `/`、管理员从 `/admin` 使用 Passkey（WebAuthn/FIDO2）登录。Stealth Panel 将双门户与公开订阅主机隔离。状态页采用 DeepSeek 风格的可用性条，展示近 60 小时和 30 天的采样。流量分析支持近 24 小时、7 天和 30 天，可按成员和线路查看用量。中转与落地节点分别累计计费用量。控制台支持拖拽节点并保存顺序。
- **安全与容灾** · 配置快照支持 gzip JSON（`.json.gz`）和 scrypt 派生密钥、AES-256-GCM 认证加密的 `.enc.json`。恢复前自动保存安全快照并保护目标机已有 Passkey。MRS 并发保存冲突返回 HTTP 409。服务端限制 YAML 解码规模与别名展开，并对会话写请求校验 Origin 或 Referer。内核 OTA 限定同源下载、禁用重定向并验证签名与摘要。CI 运行仓库脱敏检查。
- **部署与发行** · `install-server.sh` 支持安装、升级失败自动回滚和卸载，`install-agent.sh` 负责接入节点。多阶段 Dockerfile、Compose 基础配置和 Caddy 叠加配置支持双域部署。CI 检查 Go、Rust 与 Web，发行流水线生成双架构产物及 `SHA256SUMS`。[控制面安装脚本](scripts/install-server.sh) · [节点安装脚本](scripts/install-agent.sh) · [部署手册](docs/DEPLOYMENT.md) · [发行流程](docs/RELEASE_PROCESS.md)
