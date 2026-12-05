# 用 Docker Compose 部署 SingPlane

以下命令在项目根目录的 Linux shell 中运行，需要 Docker Engine 和 Compose v2。部署 v1.2.0 时先检出对应发行标签。Compose 默认以 `1.2.0` 构建并标记镜像，已有 `.env` 中的 `SINGPLANE_VERSION` 会覆盖此默认值。容器以 UID/GID 10001 运行，SQLite 数据库和初始恢复令牌保存在命名卷 `singplane_data`。

## 单机启动或接入已有 Nginx

```sh
cp .env.example .env
docker compose up -d
docker compose ps
curl -fsS http://127.0.0.1:3002/healthz
```

健康时返回 `OK`。默认只发布到宿主机的 `127.0.0.1:3002`。Compose 固定容器内的监听地址和数据库路径；需要调整宿主机端口时，在 `.env` 设置 `SINGPLANE_PORT`。

生产环境中，将 `.env` 的 `SINGPLANE_RP_ID` 设为浏览器访问管理面时使用的域名，将 `SINGPLANE_RP_ORIGINS` 设为对应的 HTTPS 来源（含非默认端口）。仅在本机试用时，可分别设为 `localhost` 和 `http://localhost:3002`，用浏览器打开 `http://localhost:3002/admin`。修改后运行 `docker compose up -d`。

宿主机已有 Nginx 时，使用 [Nginx 配置示例](../scripts/nginx.conf.example)，填入域名和证书路径。公开站点从 `/var/www/singplane-downloads/` 读取安装脚本、发布文件和 `SHA256SUMS`；将 `scripts/install-agent.sh` 一并放入该目录。管理站点保留示例中的回环监听，通过 VPN 或受限代理访问。WebAuthn 的来源须与浏览器地址一致。

## 使用 Caddy 自动签发 HTTPS 证书

将两个域名的 DNS 记录指向 Caddy，开放 TCP 80 和 443 供证书验证及续期。在 `.env` 中填写实际值，替换已有的同名配置。以下地址仅作示例。

```dotenv
SINGPLANE_PUBLIC_DOMAIN=sub.example.com
SINGPLANE_ADMIN_DOMAIN=dash.example.com
SINGPLANE_RP_ID=dash.example.com
SINGPLANE_RP_ORIGINS=https://dash.example.com
SINGPLANE_RP_NAME=SingPlane
SINGPLANE_INSTALL_SCRIPT_URL=https://sub.example.com/install-agent.sh
SINGPLANE_ADMIN_CIDRS=192.0.2.10/32
```

`SINGPLANE_ADMIN_CIDRS` 按 Caddy 实际看到的直连来源地址授权，默认只接受 IPv4 回环。填写管理员固定 IP 或获准的 Tailscale、WireGuard 客户端地址，多个 CIDR 用空格分隔。若前置代理或 NAT 将多个客户端显示为同一来源，应先在该入口用防火墙或 VPN 限制管理域名的访问，再授权该来源。

```sh
cp deploy/caddy/Caddyfile.example deploy/caddy/Caddyfile
mkdir -p downloads
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d
```

公开域名仅代理 `/healthz`、镜像内置的 `/install-agent.sh`、`/sub/*`、`/mrs/*` 和精确的 `/api/v1/agent/sync`，并从 `downloads/` 提供 `/downloads/*`。供节点安装时，将所需架构的发布文件和对应的 `SHA256SUMS` 放入该目录。其他 HTTPS 路径返回 404，包括 `/`、`/admin` 和账户 API。订阅 URL 含令牌，配置已关闭请求日志。容器桥接网络下，服务端会按代理 IP 共享订阅限流额度。

## 首次登录

在可信终端读取恢复令牌，然后从管理域名的 `/admin` 页面以 `admin` 登录并登记通行密钥。

```sh
docker compose exec singplane cat /var/lib/singplane/.initial_recovery_token
```

将恢复令牌保存到密码管理器。生成订阅链接和节点安装命令前，在面板设置中将订阅域名、订阅基础地址和节点连接的面板地址分别设为实际的公开域名和对应的 HTTPS 地址，例如 `sub.example.com` 和 `https://sub.example.com`。节点通过这个公开入口同步。

## 备份与升级

升级前先停写并备份整个数据卷，包括可能存在的 SQLite WAL 文件和恢复令牌。以下命令生成仅当前用户可读写的备份，并在退出时重新启动服务。

```sh
(
  set -eu
  umask 077
  mkdir -p backups
  archive=$(mktemp backups/singplane-XXXXXXXX.tar.gz)
  docker compose stop -t 30 singplane
  trap 'docker compose start singplane' EXIT
  docker compose run --rm -T --no-deps --entrypoint tar singplane \
    -czf - -C /var/lib/singplane . > "$archive"
  tar -tzf "$archive" >/dev/null
  echo "$archive"
)
```

将校验成功的归档转存到受保护的位置。更新到目标版本源码，在 `.env` 中同步设置 `SINGPLANE_VERSION` 作为镜像标签，保留原项目目录和卷名，然后运行以下命令。使用 Caddy 时，保留启动时的两个 `-f` 参数。

```sh
docker compose build --pull singplane
docker compose up -d --no-build
docker compose ps
```

升级时保留 `singplane_data`。Caddy 的证书保存在 `caddy_data`，运行配置保存在 `caddy_config`；`docker compose down -v` 会删除当前项目的命名卷。
