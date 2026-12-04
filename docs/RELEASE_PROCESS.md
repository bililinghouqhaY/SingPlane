# 版本策略与发行流程

## 选择版本号

`v1.0.0` 是首个正式版（GA）。兼容性以部署者与客户端依赖的接口为准，包括订阅 URL 和输出、节点同步协议、已公开的配置项及备份导入格式。升级需要人工操作时，发行说明应列出操作顺序和恢复条件。[Semantic Versioning 2.0.0](https://semver.org/lang/zh-CN/spec/v2.0.0.html)

| 标签示例 | 何时使用 |
| --- | --- |
| `v1.0.1` | `v1.0.x` 补丁。修复错误或安全问题，保持公开接口兼容。 |
| `v1.1.0` | `v1.x.0` 次版本。增加向后兼容的功能，或宣布某项公开接口即将弃用。 |
| `v2.0.0` | 主版本。不兼容地变更公开接口，例如移除仍受支持的订阅格式。 |
| `v1.1.0-rc.1` | `v1.x.0-rc.N` 候选版。需要修改时递增 `N`，验证完成后发布不带后缀的正式版。 |

标签使用小写 `v`。一旦公开发行，已有标签与其资产应保持不可变。后续修正使用新版本号。sing-box 使用自身的版本号，例如控制面与内核的标签可以不同。

## 版本来源与构建信息

| 文件 | 发行契约 |
| --- | --- |
| [VERSION](../VERSION) | 项目版本基准，单行 SemVer，无 `v` 前缀。标签名称等于 `v` 加此值。 |
| [agent/Cargo.toml](../agent/Cargo.toml) | `[package].version` 与根版本一致。Agent 的版本输出与节点上报取自 Cargo 包版本。 |
| [web/package.json](../web/package.json) | 顶层 `version` 与根版本一致。修改包版本时同步 npm 和 Cargo 锁文件内的本项目版本条目，并检查锁文件差异。 |

Go Server 在链接时写入版本。包路径为 `singplane/server/internal/version`。发行构建用 `-ldflags` 的三个 `-X` 参数分别写入 `Version`（无前缀版本号）、`Commit`（源提交哈希）和 `Date`（UTC 时间）。本地发行脚本默认用提交时间构造日期，也可显式给定 `SOURCE_DATE_EPOCH`。通过 `singplane-server --version` 检查实际构建信息。未注入元数据的开发构建显示 `dev`。[版本实现](../server/internal/version/) · [构建脚本](../scripts/build-release.sh)

## 发行清单

1. **同步版本与日志。** 更新上述三个版本文件和对应锁文件。在 `[Unreleased]` 下保留仍未发布的条目，将已完成的变更移到 `## [X.Y.Z] - YYYY-MM-DD`，使用实际发行日期。标题中的版本号不含 `v`，并单独占一行，供自动化截取发行说明。[更新日志](../CHANGELOG.md)
2. **核对版本与脱敏。** 从仓库根目录运行以下命令。脚本依赖 Python 3.11+。若维护者有私有禁用词表，可经 `SINGPLANE_SANITIZE_DENYLIST` 传入仓库外的文件路径。[脱敏检查](../scripts/check-sanitization.sh)

   ```sh
   set -e
   sh scripts/check-sanitization.sh --check-version
   sh scripts/check-sanitization.sh
   tag="v$(cat VERSION)"
   notes=$(bash scripts/build-release.sh --print-notes "$tag")
   test -n "$notes"
   printf '%s\n' "$notes"
   ```

3. **执行完整测试。** 在 Linux 上安装 Go 1.26.x、C 编译器、Rust stable、`protoc` 和 Node.js 22.12+（22 系列），构建 Web 并运行全部组件检查。若改动影响持久化，使用上一稳定版的测试数据库或备份验证升级与恢复。[贡献指南](../CONTRIBUTING.md) · [CI 配置](../.github/workflows/ci.yml)

   ```sh
   set -e
   (cd web && npm ci && npm run type-check && node tests/security.test.mjs && npm run build)
   mkdir -p server/webdist/dist
   cp -a web/dist/. server/webdist/dist/
   cp scripts/install-agent.sh server/webdist/dist/
   (cd server && go vet ./... && go test -race -count=1 ./...)
   (cd agent && cargo +stable test --locked)
   ```

4. **构建或触发发行。** 本地构建完整资产时，安装两种架构的 musl target，并准备原生或交叉链接工具链（跨架构可用 Zig 与 cargo-zigbuild）。从干净的发行版本运行以下命令。脚本默认生成双架构 Server 与 Agent，`--with-singbox` 加入两个架构的内核。也可由维护者在已通过 CI 的发行提交上创建并推送 `vX.Y.Z` 标签，触发托管流水线。候选版使用带 `-rc.N` 的标签。[发行工作流](../.github/workflows/release-singplane.yml)

   ```sh
   rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
   bash scripts/build-release.sh --with-singbox
   ```

5. **验收资产。** 下载同一标签的完整发行资产到空目录，运行 `sha256sum --check --strict SHA256SUMS`。本地构建可在 `dist/release-v$(cat VERSION)` 中验证。对照下表检查文件是否齐全，再抽查发行说明是否对应本次版本。

   | 产物 | 验收项 |
   | --- | --- |
   | `singplane-server-linux-{amd64,arm64}` | 两个架构各有一个二进制。在对应架构运行 `--version` 核对标签和提交，启动后查看 `/healthz` 与双门户。 |
   | `singplane-agent-linux-{amd64,arm64}` | 在对应架构运行 `--version` 与根版本比对，用 `readelf` 检查无动态加载器或共享库依赖。 |
   | `sing-box-v<内核版本>-linux-{amd64,arm64}` | 两个文件名中的版本均与固定的内核版本匹配。在对应架构运行 `version`，确认 `with_v2ray_api`。 |
   | `install-server.sh`、`install-agent.sh`、`SHA256SUMS` | 两个安装脚本可显示 `--help`，同目录清单包含所有分发的二进制和安装脚本，每个文件名只出现一次。 |

6. **核对发布结果。** 在发行页确认标签、说明、预发行标记和资产可见性。从发行页重新下载清单与资产，按上一步复核。要推送 sing-box OTA，还需为每个架构准备节点信任的 Ed25519 签名。发行清单用于验证文件摘要。[部署与运维](DEPLOYMENT.md) · [安全政策](../SECURITY.md)
