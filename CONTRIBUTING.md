# 参与贡献

普通缺陷可在 Issue 中附版本、脱敏后的最小示例、预期与实际结果。涉及越权、凭据暴露或其他安全问题时，请使用私下报告渠道。[安全政策](SECURITY.md)

## 本地开发

以下命令从仓库根目录在 Linux 上执行。准备 Go 1.26.x、Rust stable 与 Cargo、Node.js 22.12+（22 系列）和 npm。Agent 的构建脚本调用 `protoc` 读取共享统计协议。Go 竞态测试需启用 cgo 并提供 C 编译器。Debian 或 Ubuntu 可用以下命令补齐系统工具。

```sh
sudo apt-get install build-essential protobuf-compiler musl-tools
go version
rustc +stable --version
node --version
protoc --version
```

Web 资源由 Go 嵌入。修改界面后先构建并复制资源，再启动 Server。首次本地试用的 RP ID、数据库位置和启动命令见部署手册。[源码部署](docs/DEPLOYMENT.md)

```sh
npm --prefix web ci
npm --prefix web run build
mkdir -p server/webdist/dist
cp -a web/dist/. server/webdist/dist/
cp scripts/install-agent.sh server/webdist/dist/
```

## 运行检查

下列命令覆盖前端类型与安全测试、Go 静态检查与竞态测试，以及 Rust 测试。Rust 的部分用例仅在 Linux 上运行。发行前按相同顺序准备嵌入资源并执行全套检查。[CI 配置](.github/workflows/ci.yml)

```sh
set -e
(cd web && npm run type-check && node tests/security.test.mjs && npm run build)
(cd server && go vet ./... && go test -race -count=1 ./...)
(cd agent && cargo +stable test --locked)
bash scripts/check-sanitization.sh
```

## 提交与 Pull Request

提交标题建议使用 `类型(范围): 变更摘要`，例如 `fix(mrs): 保留继承规则的顺序`。常用类型为 `feat`、`fix`、`docs`、`test` 和 `chore`。一项独立行为变更对应一个提交。破坏兼容性的改动在正文说明升级影响。

- [ ] 说明要解决的问题、涉及的组件和验证步骤。修复缺陷时加入能区分修复前后行为的回归用例。
- [ ] 核对既有订阅、节点、数据库或备份的兼容性。对部署者可见的行为变更记入更新日志的 `[Unreleased]`。
- [ ] 运行相关组件的测试，列出实际通过的命令与尚待验证的平台。界面变更可附使用虚构数据的截图。
- [ ] 检查差异及新增文件，运行脱敏脚本。真实部署信息、恢复文件或凭据不得进入提交及 PR 附件。

[脱敏检查](scripts/check-sanitization.sh) · [更新日志](CHANGELOG.md) · [发行流程](docs/RELEASE_PROCESS.md)
