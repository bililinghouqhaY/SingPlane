# 部署与运维

## 选择部署方式

| 方案 | 适用场景 | 控制面和入口 |
| --- | --- | --- |
| A · Docker Compose + Caddy | 新机器，希望一次配好 HTTPS 与公私域隔离 | 从发行标签构建镜像，数据写入命名卷，Caddy 自动申请和续签证书 |
| B · 安装脚本 + Nginx | 生产 VPS，已有证书、反向代理或主机运维流程 | 安装发行二进制，由 systemd 或 OpenRC 托管，Nginx 控制入口 |
| C · 源码构建 | 二次开发，或在联网构建机为离线主机准备二进制 | 先编译 Vue，再编译嵌入前端的 Go 程序，可沿用 B 的服务和代理配置 |

## 准备域名与数据目录

以下示例使用保留域名。部署前将两个名称替换为自己的域名。

| 入口 | 使用者与允许的请求 |
| --- | --- |
| `dash.example.com` | 管理员访问 `/admin`，成员访问 `/`。让两类使用者都能通过获准的网络、VPN 或隧道到达私有入口。 |
| `sub.example.com` | 客户端获取 `/sub/…`、`/mrs/…`，节点访问 `/api/v1/agent/sync`、安装脚本与下载目录。另放行 `/healthz`。 |
| `localhost` | 仅限本机试用。使用单独的数据目录和本地 RP ID，浏览器打开 `http://localhost:3002/admin`。 |

两个生产域名可以指向同一台机器。反向代理按主机与路径隔离流量，Go 服务端口只对回环或容器网络开放。这样可以公开分发订阅，同时限制双门户的访问来源。WebAuthn 将凭据绑定到 RP ID，应在注册第一把 Passkey **之前**确定长期使用的私有域名。RP ID 填主机名，Origin 填浏览器地址中的协议、主机及非默认端口。

数据目录应位于支持 SQLite 文件锁的本地持久磁盘。保留容纳数据库、WAL 和本地快照的空间。另备一个只有管理员可读的位置保存离机备份。

## 方案 A · Docker Compose 与 Caddy

准备含 Compose 插件、支持多阶段构建的 Docker 环境。检出目标发行标签，在仓库根目录执行以下命令。基础配置也可独立用于本机试用。[Compose 基础配置](../docker-compose.yml) · [Caddy 叠加配置](../docker-compose.caddy.yml) · [Caddyfile 样例](../deploy/caddy/Caddyfile.example) · [环境变量样例](../.env.example)

```sh
cp .env.example .env
cp deploy/caddy/Caddyfile.example deploy/caddy/Caddyfile
mkdir -p downloads
```

编辑 `.env`，将下列赋值与现有同名项合并。设置 `SINGPLANE_ADMIN_CIDRS` 为获准访问**双门户**的客户端或 VPN 出口网段，以 Caddy 实际看到的直连来源为准。若多个客户端共用一个网关，请在网关处也限制访问。将两个域名解析到入口，并确保公网 TCP 80、443 可供 Caddy 完成证书验证。保留 Caddy 的证书数据卷。

```dotenv
SINGPLANE_VERSION=1.2.0
SINGPLANE_PUBLIC_DOMAIN=sub.example.com
SINGPLANE_ADMIN_DOMAIN=dash.example.com
SINGPLANE_RP_ID=dash.example.com
SINGPLANE_RP_ORIGINS=https://dash.example.com
SINGPLANE_INSTALL_SCRIPT_URL=https://sub.example.com/install-agent.sh
```

```sh
dc() { docker compose -f docker-compose.yml -f docker-compose.caddy.yml "$@"; }
dc config --quiet
dc up -d --build
dc ps
```

后文的 `dc` 沿用此 shell 函数。默认服务名为 `singplane`，数据卷挂载到 `/var/lib/singplane`。Caddy 把本机 `./downloads/` 只读挂载为公开下载目录，根路径上的 `/install-agent.sh` 由控制面提供。本机单域试用可保留样例中的 localhost 设置，只启动基础配置中的服务。

## 方案 B · 安装脚本、系统服务与 Nginx

在目标 Linux 主机准备当前架构的 Server 发行文件、同一版本的安装脚本和 `SHA256SUMS`，放在专用目录，按发行清单核对文件。从该目录执行以下命令。示例使用 amd64，ARM64 主机将文件名后缀改为 `arm64`。脚本会创建专用账号，安装对应的系统服务，并检查启动后的健康状态。[Server 安装脚本](../scripts/install-server.sh) · [systemd 单元](../scripts/singplane-server.service.example) · [Nginx 配置](../scripts/nginx.conf.example)

```sh
sh ./install-server.sh --help
sudo sh ./install-server.sh --binary ./singplane-server-linux-amd64 \
  --rp-id dash.example.com --rp-origins https://dash.example.com:18443 \
  --install-script-url https://sub.example.com/install-agent.sh
```

安装后编辑 `/etc/singplane/server.env`，保留回环监听，设置 `SINGPLANE_RP_ID=dash.example.com`、`SINGPLANE_RP_ORIGINS` 和 `SINGPLANE_INSTALL_SCRIPT_URL=https://sub.example.com/install-agent.sh`。示例中私有 Nginx 监听回环端口 18443。若浏览器通过隧道访问 `https://dash.example.com:18443`，Origin 也要包含 `:18443`。若在浏览器一端映射为标准 HTTPS 端口，则使用 `https://dash.example.com`。

将 Nginx 样例放入 `http` 配置上下文，为两个主机配置匹配的证书与私钥。保留公开主机的路径白名单，确认只有受限网络可到达私有监听器。样例对 `/sub/` 和 `/mrs/` 使用共享的限流区，`limit_req_status 429;` 使超限请求返回 `429 Too Many Requests`。客户端收到 429 时应降低刷新频率，稍后重试。按系统选择一组命令。

```sh
# systemd
sudo systemctl restart singplane-server
sudo systemctl status singplane-server
sudo nginx -t && sudo systemctl reload nginx
```

```sh
# OpenRC
sudo rc-service singplane-server restart
sudo rc-service singplane-server status
sudo nginx -t && sudo rc-service nginx reload
```

## 方案 C · 源码构建与本机试用

准备 Go 1.26.x、Node.js 22.12+（22 系列）和 npm。在 Linux 仓库根目录构建以下文件。离线环境可从联网构建机转入与目标架构匹配的产物及其校验清单。已嵌入前端的 Server 运行时无需 Node.js。[开发环境与测试](../CONTRIBUTING.md) · [多阶段 Dockerfile](../Dockerfile)

```sh
set -e
npm --prefix web ci
npm --prefix web run build
mkdir -p server/webdist/dist dist
cp -a web/dist/. server/webdist/dist/
cp scripts/install-agent.sh server/webdist/dist/
version=$(cat VERSION)
(cd server && CGO_ENABLED=0 go build -mod=readonly -trimpath \
  -ldflags="-X singplane/server/internal/version.Version=$version" \
  -o ../dist/singplane-server ./cmd/singplane-server)
mkdir -p -m 700 dist/local-data
SINGPLANE_DB_PATH="$PWD/dist/local-data/singplane.db" \
SINGPLANE_RP_ID=localhost SINGPLANE_RP_ORIGINS=http://localhost:3002 \
./dist/singplane-server
```

另开本机终端，在 `dist/local-data/` 读取首次注册文件。生产部署应使用专用服务账号与持久数据目录，按方案 B 配置反向代理。

## 首次初始化

1. **验收入口。** 在公开主机执行下列两项检查。在获准网络的浏览器打开私有域的 `/admin` 和 `/`，应分别显示管理员与成员的登录页。使用 Caddy 时，也从未获准的网络确认私有门户返回 404。

   ```sh
   curl -fsS https://sub.example.com/healthz
   curl -sS -o /dev/null -w '%{http_code}\n' https://sub.example.com/admin
   ```

   前一项应得到 `OK`，后一项应得到 `404`。

2. **绑定管理员。** 在受信任的本机终端读取数据库同目录的 `.initial_recovery_token`。Compose 使用 `dc exec singplane cat /var/lib/singplane/.initial_recovery_token`，方案 B 默认使用 `sudo cat /var/lib/singplane/.initial_recovery_token`。在私有 `/admin` 选择恢复令牌，以初始账号 `admin` 登录，按提示在系统设置中注册 Passkey。验证能用新 Passkey 重新登录，再绑定备用设备。
3. **设置公开地址。** 在系统设置将“控台基础地址” `panel_base_url` 和“订阅基础地址” `sub_base_url` 均设为 `https://sub.example.com`。前者写入 Agent 安装命令，因此必须从节点可达。订阅域 `sub_domain`、MRS 域 `mrs_domain` 均填 `sub.example.com`，隐身面板域 `panel_domain` 填 `dash.example.com`。
4. **准备下载目录。** 从可信发行页下载同一版本的产物与 `SHA256SUMS`，在包含完整清单所列文件的目录运行 `sha256sum --check --strict SHA256SUMS`。将所需架构的 `singplane-agent-linux-amd64` 或 `singplane-agent-linux-arm64`、对应的 `sing-box-v<内核版本>-linux-<架构>`、清单及 `install-agent.sh` 放到方案 A 的 `./downloads/` 或方案 B 的 `/var/www/singplane-downloads/`。从节点确认 `/install-agent.sh` 和 `/downloads/SHA256SUMS` 可直接通过 HTTPS 读取。下载目录只存公开发行文件。
5. **接入物理节点。** 在“物理节点”新建节点。到该节点以 root 执行专属“安装命令”。该命令含节点令牌，应私下传递。用自托管下载目录时，可在运行安装命令的 root shell 先设置 `export SINGPLANE_RELEASE_BASE=https://sub.example.com/downloads`。自动化也可向脚本传入 `--panel-url`、`--release-base` 与指向只读密钥文件的 `--token-file`。等待控制台出现首次心跳及内核版本。[Agent 安装脚本](../scripts/install-agent.sh)
6. **配置线路与成员。** 添加一个入站端点，关联落地节点，填写实际服务地址、端口和协议参数，启用端点并勾选允许的套餐。在用户管理中创建成员，选择匹配套餐、流量额度与有效期，私下交付账号与限时初始口令。
7. **验收订阅。** 成员从私有域的 `/` 首次登录并绑定自己的 Passkey。在门户取得普通订阅或 MRS 地址，在客户端刷新配置和内置节点源，确认显示授权端点。产生少量测试流量，再查控制台的线路用量。[MRS 订阅指南](MRS_GUIDE.md)

## 配置托管中转、主动防御与巡检

- **托管中转** · 在中转画布的端点向导中选择中转与落地节点，启用 sing-box 原生转发，填写中转监听端口及中转机可达的落地地址、端口。在“端口放行预览”中核对协议（TCP 或 UDP），按清单在相应主机放行入站端口。若经过 NAT，按清单设置外网端口到本机端口的映射。保存端点后等待节点同步，再从客户端测试线路。
- **主动防御与告警** · 在系统设置的“节点出站防护与主动风控”勾选“观测节点活跃源 IP 与并发设备”，按需选择出站拦截项，并设置并发检测窗口和单用户活跃网段上限。在“Telegram 通知”填写 Bot Token、Chat ID，启用并保存后发送测试消息。中文安全告警可与 `/admin` 安全视图中的事件、活跃设备及封禁记录对照。
- **解锁巡检** · 在系统设置的“AI 与流媒体解锁巡检”启用全网巡检，默认间隔为 360 分钟（6 小时）。保存后的间隔和超时设置会随下一次节点心跳下发。需要立即复核某个节点时，可手动触发探测，再检查矩阵中的服务状态及检测时间。

## 物理节点下线与撤销

1. 在端点列表迁移或移除引用该节点的落地和中转线路。有引用时，删除请求会返回 HTTP 409。
2. 在“物理节点”删除节点。曾经上报的节点会显示“退役中 · 等待清空配置”。宽限期内，节点退出订阅和新分配，重置流量也会保留停用状态。保持 Agent 运行，待它同步并确认已应用空配置后，节点记录会自动删除。未上报过的无引用节点会直接删除。
3. 若需撤销，在节点记录仍存在时选择“取消退役”，检查节点后按需重新启用。已失联的节点会继续等待确认。若确定主机已停用，可选择“强制退役”，由管理员自行确认主机上的旧配置已停止提供服务。

## 日常升级、备份与回滚

**升级前。** 记下当前发行标签、环境变量和镜像标识，在“备份与快照”创建 `full` 快照并加密导出。需要保留历史流量、可用性和 Passkey 时，还应使用 SQLite 在线备份，或停服后备份整个数据目录，并单独保存服务配置。运行中只复制主数据库文件可能遗漏 WAL 中已提交的事务。

| 操作 | 步骤与验收 |
| --- | --- |
| 脚本升级与回滚 | 从目标发行目录运行 `sudo sh ./install-server.sh --upgrade --binary ./singplane-server-linux-amd64`（按主机替换架构）。脚本备份旧二进制，重启或健康检查失败时自动回滚。若上线后需主动退回，先核对旧版与现有数据库的兼容性，再用旧发行的二进制与原始清单执行相同升级命令。有不兼容迁移时，停服并一并恢复升级前的数据库和程序。卸载使用 `--uninstall`，默认保留配置和数据。 |
| Docker 镜像升级 | 在同一 Compose 项目更新到目标标签的源码及配置，同步 `.env` 的 `SINGPLANE_VERSION`，运行 `dc up -d --build`。查看 `dc ps`，用 `dc exec singplane singplane-server --version` 核对镜像里的实际版本。回滚时取回前一标签的源码与设置，在同一项目重建并保留原数据卷。 |
| Agent 自升级 | 在支持自升级的节点上预置 `ota_public_key`。在与面板同源的下载目录，将校验过的安装文件另存为 `singplane-agent-<版本>-linux-<架构>`（版本不含 `v`）。例如 AMD64 版 1.2.0 在该目录执行 `cp singplane-agent-linux-amd64 singplane-agent-1.2.0-linux-amd64`。保留各节点仍需下载的版本，在控制面登记 SHA-256 及以 `singplane-agent-ota-v1` 为签名域的 Ed25519 签名。向单个节点下发目标版本，确认新版本心跳后再扩大范围。旧 Agent 可重新运行经校验的安装脚本，以 `--skip-singbox` 仅更新 Agent。 |
| sing-box 内核 OTA | 将带 `with_v2ray_api` 的内核放在与 Agent 面板 URL 同源的 `/downloads/`。节点预先配置 `ota_public_key`。发布方为每个架构提供对应版本、SHA-256 和以 `singplane-ota-v1` 为签名域的 Ed25519 签名，通过管理升级接口提交。先在单个节点推送，核对内核版本、配置检查、健康和用量后再推送全网。签名或校验失败时查看节点错误，保留旧内核运行。 |

**异机恢复。** 在“备份与快照”按需选择标准订阅（`sub`）、MRS（`mrs`）或全量配置（`full`）。使用强口令导出 `.enc.json`，文件和口令分开保存。普通 `.json.gz` 只做压缩，全量文件含节点和订阅凭据。先在新机器按相同 RP 设置部署并注册本机管理员 Passkey，再上传备份、输入口令，检查范围、摘要与记录数后确认恢复。服务会先创建 `auto_pre_restore` 安全快照，按 UID 对齐成员，并保护目标机已绑定的 Passkey。配置快照不含凭据表、小时流量或可用性历史。迁到空数据库后，为成员重新签发注册口令。核对域名、证书、下载源和首个节点同步后再切换入口。[快照与恢复语义](ARCHITECTURE.md)

## 常见问题排错

| 现象 | 检查与处理 |
| --- | --- |
| WebAuthn 报 RP ID 或 Origin 错误 | 在浏览器地址栏核对私有域名、HTTPS 和端口。RP ID 只填主机名，Origin 填完整来源。代理保留浏览器使用的 Host。修改环境后重启 Server，Compose 使用 `dc up -d` 重建服务。既有 Passkey 仍绑定注册时的 RP ID。 |
| 从公开域访问 `/admin` 返回 404 | 这是入口隔离的预期结果。改用获准网络访问私有域。私有域也返回 404 时，检查 Caddy 的来源网段或 Nginx 私有监听器与隧道。 |
| 节点长期未同步 | 从节点测试公开 `/healthz`，再检查节点配置中的 `panel_url`、令牌、TLS 信任链及代理是否放行 `POST /api/v1/agent/sync`。用 `systemctl status singplane-agent` 或 `rc-service singplane-agent status` 查看服务。 |
| 有心跳但没有流量 | 在节点执行 `sing-box version` 核对编译标签 `with_v2ray_api`，确认内核运行且本机 gRPC 地址与 Agent 的 `singbox_stats_addr` 一致。用有效成员通过已启用、匹配套餐的端点产生流量，再等一个同步周期。 |
| SQLite 报只读、无法打开或数据库锁定 | 核对运行账号对数据库及父目录有读写权限，磁盘有空间创建 WAL 和共享内存文件。确认只有预期的控制面实例写入，排查长事务与网络文件系统。先备份再维护，运行中保留 `-wal` 和 `-shm` 文件。 |
| MRS 保存返回 HTTP 409 | 草稿的 `expected_updated_at` 已过期。先保留本地修改，重新载入最新模板，对照差异合并并预览，再次保存。 |
