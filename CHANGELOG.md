# 更新日志

本文件记录影响部署者、成员和客户端的变更。条目按版本倒序排列，日期采用年-月-日。[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/) · [Semantic Versioning 2.0.0](https://semver.org/lang/zh-CN/spec/v2.0.0.html)

## [Unreleased]

**路线图**（待实现，发行时间未定）

- 继续扩展入站协议，候选包括 TUIC。

## [1.2.0] - 2026-12-06

### 新增（Added）

- **标准订阅工作台（Standard Subscription Studio）** · 在 `/admin` 的 MRS Studio 上方新增“标准订阅”视图。管理员可通过工作台或 `/api/v1/admin/sub-config` 下的接口维护普通订阅的全局基线和成员覆写。首次配置时自动载入已有的 `clash_template_yaml`，sing-box 订阅支持面板路由规则。标准订阅配置可单独创建和恢复快照，也包含在全量快照中。

### 改进（Changed）

- **Mihomo DNS** · 标准订阅与 MRS 工作台补齐 Mihomo DNS 配置字段，可分别指定节点域名与直连域名的解析服务器，并配置 Hosts、Fake-IP 和解析策略。修复工作台右侧表单和操作按钮被裁切的问题。
- **两阶段节点下线（Two-Phase Node Retirement）** · 解除端点引用后，删除已上报过的节点会进入可撤销的宽限期。控制面将其从订阅中摘除，拒绝新的端点分配，重置流量时也会保留下线状态。Agent 确认空配置后才会自动删除节点，此前可通过 `POST /api/v1/admin/nodes/{id}/cancel-retire` 撤销。

### 安全（Security）

- **IPv6 暴力破解自动封禁** · `rateLimitIP` 按 IPv6 `/64` 分桶，`clientIP` 向安全事件提供可解析的客户端源地址。系统可正确记录脱敏告警，并在达到策略阈值时封禁对应的 `/64`。
- **安全审计与回归测试** · 加固认证会话、Passkey 登录与恢复、成员门户、加密备份及恢复校验，并补充订阅隔离和节点资源边界的回归测试。Nginx 示例启用 `limit_req_status 429;`，订阅请求触发限流时返回 `429 Too Many Requests`。[Nginx 配置示例](scripts/nginx.conf.example)

## [1.1.0] - 2026-12-05

### 新增（Added）

- **多格式订阅与门户** · 普通订阅默认输出 Mihomo YAML，也可用 `?format=singbox` 获取 sing-box JSON、`?format=uri` 获取节点链接列表、`?format=base64` 获取其 Base64 编码。普通订阅和 MRS 继续使用各自的令牌。成员门户在浏览器本地生成订阅二维码并弹窗显示，订阅地址无需发送给第三方。
- **协议与中转** · 端点支持 AnyTLS 入站。中转节点可由 sing-box 原生托管 TCP 或 UDP 转发，控制台按线路列出中转、落地节点的防火墙放行端口和 NAT 映射。
- **Agent 自升级与解锁探测** · `singplane-agent` 支持 Ed25519 签名自升级。Agent 使用独立签名域 `singplane-agent-ota-v1`，sing-box 内核使用 `singplane-ota-v1`。控制台新增按节点和服务展示的流媒体／AI 解锁矩阵，支持手动探测和默认每 6 小时一次的巡检，周期随心跳动态下发。YouTube 和 Claude 探测的判定逻辑已调优。

### 改进（Changed）

- **节点拓扑工作台（Node Workbench）** · 管理员可在中转、直连两张画布上无限平移、缩放，从节点素材库拖入独立卡片，用可视分组框整理线路，通过四步向导创建端点。画布保护已绑定线路的卡片，自动补回缺失卡片。布局调整支持撤销、重做和显式保存。从卡片或连线标签删除线路时需再次确认。端点列表也支持拖拽排序。
- **MRS Studio** · 在 `inherit` 模式中，全局与成员自定义的策略组合并排序，静态代理也可分别在合并后的列表中排序。策略组可在客户端面板隐藏。管理员可为单个成员独立启停继承的外部代理集合（Provider）和规则集（Rule-Provider）。

### 安全（Security）

- **主动防御与订阅审计** · `/admin` 新增安全防御中心。Agent 实时采集节点 TCP/UDP 活跃连接数并随心跳上报。控制面按活跃来源网段识别疑似共享账号，自动排除中转与内网前缀。管理员可查看活跃设备、管理 IP 和成员封禁、接收中文 Telegram 安全告警，并通过 `sub-audit` 按成员核查订阅访问。
- **审计加固** · 加强认证会话校验，补齐备份与恢复的配置字段，收紧 YAML 解析、安全策略参数、通知配置和中转目标地址校验。

## [1.0.0] - 2026-12-04

### 新增（Added）

- **核心架构** · Go 控制面 `singplane-server` 将 Vue 3 双门户嵌入单个二进制，使用启用 WAL 的 SQLite 持久化。静态 musl Rust 程序 `singplane-agent` 主动同步，节点无需开放管理入站端口。Agent 通过本机 gRPC 采集 sing-box 用量并执行内核 OTA。Server 与 Agent 均发布 `linux/amd64` 和 `linux/arm64` 产物。
- **订阅与分流** · MRS 以全局模板为基线，成员可用 `inherit` 叠加个人规则，或用 `custom` 维护完整模板。普通订阅与 MRS 各用独立令牌，可分别轮换。Studio 支持实时脱敏预览、跨成员按区块复制，以及为支持的公开规则集改写 CDN 镜像地址。端点分别授权给标准版、进阶版和旗舰版节点池。
- **控制面与观测** · 成员从 `/`、管理员从 `/admin` 使用 Passkey（WebAuthn/FIDO2）登录。Stealth Panel 将双门户与公开订阅主机隔离。状态页采用 DeepSeek 风格的可用性条，展示近 60 小时和 30 天的采样。流量分析支持近 24 小时、7 天和 30 天，可按成员和线路查看用量。中转与落地节点分别累计计费用量。控制台支持拖拽节点并保存顺序。
- **安全与容灾** · 配置快照支持 gzip JSON（`.json.gz`）和 scrypt 派生密钥、AES-256-GCM 认证加密的 `.enc.json`。恢复前自动保存安全快照并保护目标机已有 Passkey。MRS 并发保存冲突返回 HTTP 409。服务端限制 YAML 解码规模与别名展开，并对会话写请求校验 Origin 或 Referer。内核 OTA 限定同源下载、禁用重定向并验证签名与摘要。CI 运行仓库脱敏检查。
- **部署与发行** · `install-server.sh` 支持安装、升级失败自动回滚和卸载，`install-agent.sh` 负责接入节点。多阶段 Dockerfile、Compose 基础配置和 Caddy 叠加配置支持双域部署。CI 检查 Go、Rust 与 Web，发行流水线生成双架构产物及 `SHA256SUMS`。[控制面安装脚本](scripts/install-server.sh) · [节点安装脚本](scripts/install-agent.sh) · [部署手册](docs/DEPLOYMENT.md) · [发行流程](docs/RELEASE_PROCESS.md)
