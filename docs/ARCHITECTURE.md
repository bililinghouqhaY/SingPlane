# SingPlane 系统架构

SingPlane 将管理状态集中在一个 Go 进程和一个 SQLite 数据库中。成员客户端通过 HTTPS 获取订阅，节点 Agent 主动同步配置和用量，代理流量由相应节点上的 sing-box 处理。

![私有面板与公开订阅入口连接控制面，Rust Agent 主动同步并读取本地 sing-box 统计](assets/architecture-zh.png)

## 运行时边界

| 组件 | 输入与输出 | 实现入口 |
| --- | --- | --- |
| **控制面** | chi 路由处理 WebAuthn、资源管理、节点同步和订阅请求。服务层计算期望配置、累计流量、渲染 Mihomo YAML 并调度快照与可用性采样。 | [进程启动](../server/cmd/singplane-server/main.go) · [路由注册](../server/internal/handler/api.go) · [业务服务](../server/internal/service/) |
| **节点 Agent** | Rust 静态 musl 二进制。读取本机 sing-box 的 gRPC 计数器，持久化待确认的流量批次，通过 HTTPS 上报并拉取变更。节点本地执行配置检查和内核升级。 | [主循环](../agent/src/main.rs) · [同步客户端](../agent/src/client.rs) · [统计协议](../proto/v2ray_stats.proto) |
| **双门户** | 同一个 Vue 3 入口按路径切换成员门户和管理控制台。构建结果由 Go 的 `embed.FS` 提供，两种身份分别建立认证会话。 | [Vue 应用](../web/src/App.vue) · [页面](../web/src/views/) · [资源嵌入](../server/webdist/embed.go) |

### 一个同步周期

1. Agent 从本机统计接口取回流量增量，以节点令牌认证，提交 `report_id`、当前配置哈希、内核健康状态和流量批次。
2. 控制面使用报告 ID 去重，并按成员和端点更新小时流量。即使上一次响应丢失，重传同一批次也只计量一次。
3. 控制面用配置哈希判断是否返回 `desired_state`，随心跳下发解锁巡检设置，并可分别返回内核或 Agent 的更新描述。Agent 在本机校验配置或升级包，再激活变更。默认同步间隔为 60 秒。
4. 可用性采样按小时记录在线与失败次数，门户据此展示 60 小时／30 天窗口。健康判定结合最近心跳、内核存活和 Agent 错误状态。经中转的线路还会结合两端节点的采样估算可用性。

## SQLite 数据关系

数据库开启 WAL，服务启动时初始化并迁移结构。下图列出有外键连接的主要实体。一个端点有一个承载节点，也可以指定一个中转节点。

```mermaid
erDiagram
    admins ||--o{ passkey_credentials : registers
    users ||--o{ user_passkey_credentials : registers
    users ||--o| user_mrs_configs : customizes
    users ||--o| user_sub_configs : customizes
    nodes ||--o{ endpoints : hosts
    nodes |o--o{ endpoints : relays
    nodes ||--o{ agent_reports : submits
    nodes ||--o{ node_uptime_buckets : samples
    users ||--o{ traffic_hourly : consumes
    endpoints ||--o{ traffic_hourly : meters
    users {
        INTEGER id PK
        TEXT uid UK
        TEXT tier
    }
    endpoints {
        INTEGER id PK
        INTEGER physical_node_id FK
        INTEGER relay_node_id FK
    }
    user_mrs_configs {
        INTEGER user_id PK,FK
        TEXT mode
        TEXT node_prefix
        TEXT config_json
    }
    traffic_hourly {
        INTEGER hour_ts PK
        INTEGER user_id PK,FK
        INTEGER endpoint_id PK,FK
        INTEGER up_bytes
        INTEGER down_bytes
    }
```

`system_settings` 保存全局 MRS 基线和面板设置，`singbox_releases` 按版本及架构保存内核发布信息，`config_snapshots` 保存压缩负载、范围、摘要与创建时间。成员数值主键用于本地关联，稳定的 `uid` 用于恢复和跨请求身份校验。[SQLite 定义](../server/internal/db/schema.sql) · [初始化与迁移](../server/internal/db/db.go)

## HTTP 接口与访问边界

下表按部署样例列出入口。两个主机名可指向同一个 Go 进程，公网可访问的路径由 Nginx 白名单限定。[反向代理配置](../scripts/nginx.conf.example)

| 入口 | 代表性请求 | 调用者与凭据 |
| --- | --- | --- |
| 公开订阅入口 | `GET /sub/{sub_token}`、`GET /mrs/{mrs_token}` | Mihomo 等客户端，各自使用对应的成员令牌 |
| 公开节点入口 | `POST /api/v1/agent/sync` | Agent，使用专属节点 Bearer 令牌 |
| 公开配套路径 | `GET /healthz`、`GET /install-agent.sh`、`GET /downloads/…` | 健康检查和节点安装，发行文件由 Nginx 静态提供 |
| 私有双门户 | `/`、`/admin`、`/api/v1/auth/…`、`/api/v1/user-auth/…` | 浏览器发起 Passkey 注册或登录，管理员和成员使用不同的挑战及会话 Cookie |
| 私有成员 API | `GET /api/v1/portal/me`、`POST /api/v1/portal/rotate-token` | 成员会话，仅处理当前成员 |
| 私有管理 API | `/api/v1/admin/nodes`、`/api/v1/admin/analytics/…`、`/api/v1/admin/status`、`/api/v1/admin/mrs/…`、`/api/v1/admin/backups/…` | 管理员会话，涵盖资源、统计、预览与恢复 |

在示例部署中，Go 监听回环地址。公开主机 `sub.example.com` 对 `/admin` 和认证 API 返回 404，私有监听器 `dash.example.com` 承载双门户。配置 WebAuthn 时使用浏览器实际访问的 RP ID 和 Origin。

### 订阅、节点与安全服务

下表中的管理路径均以 `/api/v1/admin` 为前缀，要求管理员会话。节点通过既有的同步接口接收指令和上报结果。

| 子系统 | 数据与职责 | 管理路径（相对前缀） |
| --- | --- | --- |
| 标准订阅工作台 | `/admin` 的“标准订阅”视图通过 `/api/v1/admin/sub-config` 下的接口读取、预览和保存配置。全局基线存于 `system_settings` 表的 `sub_global_config` 键，成员覆写存于 `user_sub_configs`。 | `GET`／`PUT /sub-config/global`、`GET`／`PUT /sub-config/users/{id}`、`POST /sub-config/preview` |
| 订阅渲染与访问审计 | `sub_formats` 按普通订阅的 `format` 生成 Mihomo YAML、sing-box JSON、URI 或 Base64 列表。`/mrs/{mrs_token}` 单独渲染 MRS。`sub_audit` 按成员记录订阅类型、格式、客户端及脱敏来源。 | `GET /sub-audit`、`GET /users/{id}/sub-audit` |
| 端点与中转 | 控制面为落地节点生成 AnyTLS 等协议的入站配置。`relay` 校验中转目标，托管模式将 TCP 或 UDP 转发写入中转节点的 sing-box 配置。端点卡片排序单独保存。 | `POST /endpoints/reorder` |
| 主动防御 | Agent 采集 TCP/UDP 套接字数量，Rust `activity.rs` 从 sing-box 连接日志提取成员、端点与脱敏来源。`active_clients` 按时间窗口统计活跃网段，`security_policy` 读取风控策略，`security_defense` 记录安全事件并处理封禁。 | `GET /security/overview`、`GET /security/active-devices`、`GET`／`POST /security/bans`、`DELETE /security/bans/{id}` |
| 解锁探测 | Rust `probe.rs` 从节点出口探测流媒体与 AI 服务。控制面的 `probe` 模块保存各节点最近的探测结果，并通过心跳分发巡检周期或手动探测请求。 | `GET /probes`、`POST /probes/run-all`、`POST /nodes/{id}/probe` |
| Agent 自升级 | `agent_update` 按节点架构和目标版本提供更新描述。Rust `agent_ota.rs` 校验签名、摘要及候选程序的版本后替换可执行文件。 | `GET /agent-releases`、`POST /nodes/{id}/upgrade-agent` |

### 两阶段节点下线

`DELETE /api/v1/admin/nodes/{id}` 先检查落地和中转端点引用，有引用时返回 HTTP 409。对已解除引用且曾经上报的节点，控制面将状态设为 `disabled`，用 `retiring_at` 记录下线开始时间。订阅和新端点分配会排除该节点，流量重置也不会将它重新启用。Agent 上报已应用的空配置哈希后，控制面自动删除节点。

在收到确认前，`POST /api/v1/admin/nodes/{id}/cancel-retire` 可清除 `retiring_at`。节点仍处于停用状态，管理员可按需重新启用。从未上报且没有端点引用的节点可直接删除。

## 快照与恢复语义

**快照范围。** `sub` 保存普通订阅的全局基线、`clash_template_yaml` 和按成员 UID 关联的覆写。`mrs` 保存 MRS 的全局设置和成员覆写。`full` 包含两套配置以及节点、端点、用户、发布记录和系统设置。还原缺少 `user_sub_configs` 的旧快照时，会保留已有的普通订阅覆写。小时流量历史、可用性采样和 WebAuthn 凭据表仅保存在本机数据库中。

**导出与检查。** 手动或定时快照可导出为 gzip JSON。加密导出使用 scrypt 派生密钥和 AES-256-GCM 认证加密。导入前可调用 `inspect` 检查格式、范围、SHA-256 和记录数量。全量明文导出包含节点与成员的凭据，应按密钥材料保管。[备份编解码](../server/internal/service/backup_codec.go)

**原子恢复。** 服务先记录 `auto_pre_restore` 全量快照，再在保存点后应用变更。已有成员以 UID 对齐，保留其本地关联和 Passkey。若全量恢复会移除已注册 Passkey 的成员，服务拒绝该操作，回滚业务变更并保留恢复前快照。新机器需单独安排 Passkey 注册。[恢复实现](../server/internal/service/backup.go)

## 安全边界

- **限流与自动封禁** · `rateLimitIP` 用 IPv6 `/64` 作为限流桶键。`clientIP` 提供可解析的源地址，安全服务据此生成脱敏事件，并在暴力破解达到阈值时封禁该前缀。入口层的 Nginx 通过 `limit_req_status 429;` 对超限的订阅请求返回 HTTP 429。
- **会话与写操作** · HTTPS 使用 `__Host-` 前缀 Cookie，并启用 `HttpOnly`、`Secure` 和 `SameSite=Strict`。携带会话的写请求校验 Origin 或 Referer。MRS 编辑传入 `expected_updated_at`，版本冲突返回 HTTP 409。
- **输入与预览** · 服务端对请求体和 YAML 展开预算设限。MRS 预览复用发布渲染逻辑，遮盖 provider URL、令牌和已识别的代理密钥字段。[YAML 处理](../server/internal/service/mrs_yaml.go)
- **安装与升级** · Agent 校验更新地址与面板同源，HTTP 客户端禁用重定向。OTA 使用 SHA-256 和预置公钥验证 Ed25519 签名。Agent 自升级使用签名域 `singplane-agent-ota-v1`，内核升级使用 `singplane-ota-v1`。gRPC 统计服务限制在本地回环接口。[内核 OTA 校验](../agent/src/ota.rs) · [内核管理](../agent/src/singbox.rs)
- **日志与密钥** · 公开入口关闭访问日志，初始恢复凭据存入私有文件。生产代理或监控采集器应过滤订阅路径、Cookie、Authorization 和带节点令牌的安装命令。

[返回项目首页](../README.md) · [阅读 MRS 订阅指南](MRS_GUIDE.md) · [部署与运维](DEPLOYMENT.md) · [发行流程](RELEASE_PROCESS.md)
