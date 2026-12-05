# MRS 聚合订阅指南

在 SingPlane 中，管理员可以给所有成员维护同一条分流规则，同时让每个人只看到自己套餐允许的节点。Mihomo 先用 `mrs_token` 取回完整 YAML 配置，再按配置里的 `singplane_nodes` 地址，用 `sub_token` 拉取成员自己的节点。MRS 格式的规则集由 YAML 中的 `rule-providers` 引用。

```mermaid
sequenceDiagram
    participant C as Mihomo 客户端
    participant S as sub.example.com
    participant R as 规则集来源
    C->>S: GET /mrs/{mrs_token}
    S-->>C: YAML（DNS、策略组、规则、provider 地址）
    C->>S: GET /sub/{sub_token}
    S-->>C: 含套餐可见节点的 YAML
    C->>R: 按 rule-providers 配置刷新规则集
    R-->>C: 规则集文件
```

普通订阅的格式参数只用于 `/sub/{sub_token}`。例如在该地址后加 `?format=singbox` 可下载 sing-box JSON，加 `?format=base64` 可下载 Base64 编码的节点链接列表。MRS 客户端始终用独立的 `/mrs/{mrs_token}` 获取 Mihomo 配置。两个令牌只能用于各自的入口。

## 在哪个工作台编辑

私有 `/admin` 中，“标准订阅”和 MRS Studio 分别管理普通订阅和 MRS 配置。打开任一工作台都会加载该工作台的当前全局模板。两处都可导入 YAML、编辑完整的 Mihomo DNS 字段，并为成员选择继承基线后局部覆写，或使用独立模板。DNS 编辑器可分别设置引导、常规、节点域名和直连域名解析服务器，以及 Hosts、Fake-IP 过滤和域名解析策略。

| 工作台 | 首次载入与保存 | 客户端入口 |
| --- | --- | --- |
| 标准订阅工作台（Standard Subscription Studio） | 尚未保存基线时，自动读取现有的 `clash_template_yaml`。保存后使用标准订阅自己的基线与成员覆写，也可为 sing-box 配置面板路由。 | 普通订阅使用 `/sub/{sub_token}` |
| MRS Studio | 载入已保存的 MRS 基线，首次使用时提供 MRS 默认模板。若要沿用现有 YAML，可在全局模板选择“导入 YAML”，预览后保存。 | MRS 配置使用 `/mrs/{mrs_token}`，其内置节点源再以该成员的 `sub_token` 请求普通订阅 |

两个入口分别校验令牌。将令牌放入另一条路径或修改 `format` 参数，都无法切换到另一类订阅。

## 四层差异如何生效

| 层 | 管理员设置什么 | 成员端看到什么 |
| --- | --- | --- |
| 1 · 双令牌 | 每人独立的 `mrs_token` 与 `sub_token`，按用途轮换 | 模板相同的两个人仍有各自的配置地址和内置节点源地址 |
| 2 · 套餐节点池 | 在端点上分别勾选标准版、进阶版、旗舰版，决定该端点对哪些套餐开放 | 客户端更新内置 provider 时，收到已启用、节点状态允许且匹配本套餐的端点 |
| 3 · 稀疏继承 | 在 `inherit` 模式只存成员需要增加、替换或禁用的项目 | 全局更新自动进入下一次订阅刷新，个人例外继续生效 |
| 4 · 独立模板 | 在 `custom` 模式维护该成员完整的 `custom_config` | DNS、组和分流规则由成员模板决定。启用内置 provider 时仍使用本人的节点订阅 |

后两层是二选一的配置模式。套餐由端点显式授权，例如只勾选进阶版的端点只对进阶版可见。数据库值 `normal`、`silver`、`gold` 分别对应标准版、进阶版、旗舰版。

```mermaid
flowchart TB
    scope{"该成员使用哪种模式？"}
    scope -->|"inherit"| base["读取当前全局基线"]
    base --> delta["合并个人覆写并排序规则"]
    scope -->|"custom"| custom["读取个人完整模板"]
    delta --> render["应用 node_prefix 与面板路由设置"]
    custom --> render
    render --> output["生成该成员的 Mihomo YAML"]
    output -->|"启用 builtin_provider 时"| feed["singplane_nodes 指向该成员的节点订阅"]
```

## 建立可继承的全局基线

打开 **MRS Studio → 全局模板**，配置 DNS、`proxy-groups`、`rule-providers` 和有序的 `rules`。在内置节点源设置中，`builtin_provider.name` 默认为 `singplane_nodes`，`builtin_provider.prefix` 默认为 `SingPlane`。前者供策略组通过 `use` 引用，后者加在节点显示名称前。成员级 `node_prefix` 可以覆盖显示前缀。

例如给文档站加入直连规则，将其放在兜底规则之前。下面的生成结果片段将其余流量交给引用内置节点源的策略组。

```yaml
proxy-groups:
  - name: 默认出口
    type: select
    use: [singplane_nodes]
rules:
  - DOMAIN,docs.example.com,DIRECT
  - MATCH,默认出口
```

两个使用 `inherit` 且没有个人规则覆写的成员，会从同一全局基线读取这两条规则，顺序也相同。假设“共享线路”勾选了三个套餐，“低延迟线路”只勾选进阶版与旗舰版，标准版成员从内置 provider 得到前者，进阶版成员得到两者。更改全局文档站规则时，两人会在下次刷新配置时同时收到改动。

## 给一位成员添加例外

在 Studio 中选择成员，保留 **继承**，添加一条前置规则，使 `build.example.com` 走直连。对应的用户覆写片段如下。

```json
{
  "extra_rules": [
    { "enabled": true, "category": "custom", "rule": "DOMAIN,build.example.com,DIRECT" }
  ]
}
```

引擎先处理禁用项，将个人规则放在继承规则之前，去掉重复规则并把 `MATCH` 留在末尾。订阅源、静态节点和策略组按名称合并。DNS 可以按域名或策略键覆写，也可以追加 Fake-IP 过滤项。若希望单独维护整套 DNS、策略组及规则，切换 **独立** 并保存完整模板。之后修改全局模板只会影响继承该模板的成员。

### 调整成员看到的组、代理和规则集

- **排序** · 在 `inherit` 模式的策略组列表中，可将成员新增的组移到继承组之前或之间。静态代理在自己的合并列表中同样可以排序。保存后，`group_order` 与 `custom_proxy_order` 分别决定该成员配置中的两种顺序。
- **策略组可见性** · 在策略组上勾选“隐藏”会输出 `hidden: true`。支持此字段的客户端会从面板列表隐藏该组，分流规则仍可引用它。要从某位成员的继承配置中移除全局组，可取消该组的“启用”并在预览中检查引用。
- **成员级来源开关** · 在该成员的外部代理集合（Provider）或规则集（Rule-Provider）列表中，取消勾选相应的继承项即可仅对该成员关闭来源。关闭规则集时，引用它的 `RULE-SET` 规则也会从该成员的输出中省略。重新勾选可恢复继承，全局模板与其他成员继续使用原设置。

## 预览、复制与发布

1. 选择全局或成员草稿，打开 **实时预览**。检查渲染后的 YAML、节点源名称、策略组引用和第一条匹配规则。预览会遮盖订阅令牌、外部 provider 地址和受识别的凭据字段。
2. 给另一位成员复用设置时，在目标成员的继承草稿选择 **从其他用户复制**，选择来源、区块和“追加合并”或“替换”。替换时，来源的空区块也会清空目标对应区块。身份、套餐和订阅令牌由目标成员保留。
3. 保存后，让客户端刷新 **MRS 配置**。若保存返回 HTTP 409，重新加载最新版本，对照草稿后再保存。调整端点或套餐后，刷新 **内置节点源** 可更新节点列表。启用了面板专线时，也刷新主配置以同步线路选择。

## 令牌轮换后要更新哪里

| 轮换范围 | 客户端操作 |
| --- | --- |
| 仅 `mrs_token` | 替换客户端保存的 MRS 配置地址。原有普通订阅地址继续有效。 |
| 仅 `sub_token` | 普通订阅用户替换订阅地址。MRS 用户刷新原 MRS 配置，取得新的内置 provider 地址，再刷新节点源。 |
| 两者 | 替换 MRS 地址并重新载入配置，同时替换单独保存的普通订阅地址。 |

真实 MRS 文件可包含能读取成员节点的地址，以及自定义代理凭据。对外展示配置时使用 Studio 的脱敏预览。若完整文件已外泄，按其中实际包含的凭据分别轮换。

[返回项目首页](../README.md) · [查看系统架构](ARCHITECTURE.md) · [部署与运维](DEPLOYMENT.md) · [更新日志](../CHANGELOG.md)
