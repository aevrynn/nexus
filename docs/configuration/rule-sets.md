# KDL 与 BEVE 规则集说明及互转

Nexus 谓词规则集统一使用 `schema-version 2`，支持 KDL 2.0 文本格式与 BEVE 二进制格式（`NXRULES`）的双向语义转换、零拷贝只读映射格式 `NXMM` 以及外部 SRS 二进制规则集导入。主配置可通过 `routing { rulesets { ... } }` 与 `dns { rulesets { ... } }` 直接加载本地或远程规则集。底层容器布局见[规则集二进制格式](../architecture/rule-set-format.md)与[决策 0006](../decisions/0006-rule-set-formats.md)。

## 1. 规则集结构与支持谓词

规则集文件须包含恰好一次 `schema-version 2`、一次 `kind "predicate"`，以及零个或多个有序 `rule` 节点：

```kdl
schema-version 2
kind "predicate"
rule type="domain-suffix" value="example.com"
rule type="ip-cidr" value="192.0.2.0/24"
```

叶子规则通过 `type` 与 `value` 属性声明；逻辑组合节点 `and`、`or`（至少 1 个子 `rule`）与 `not`（恰好 1 个子 `rule`）不带 `value` 属性：

```kdl
schema-version 2
kind "predicate"
rule type="and" {
    rule type="domain-suffix" value="example.com"
    rule type="port-range" value="443-445"
    rule type="network" value="tcp"
}
```

### 谓词语义与硬性上限

- **容量限额**（见 `src/net/rules/rules.cppm`）：单文件输入/输出上限 **256 MiB**，单集合最多 **4,000,000** 条规则节点，最大嵌套深度 **32** 层，单个 BEVE 字符串上限 **255** 字节。未知版本、未知节点/类型、重复 BEVE 键或缺失字段均直接拒绝。
- **三态顺序求值**：顶层规则按序求值（任一命中即匹配该规则集）。缺失上下文字段为 `unknown`：`AND(false, unknown) = false`、`OR(true, unknown) = true`、`NOT(unknown) = unknown`；仅最终结果为 `true` 时命中。
- **域名与 IP 谓词**：
  - `domain`、`domain-suffix`（标签边界匹配，忽略 ASCII 大小写，不做隐式 IDNA 转换）、`domain-keyword`（不区分大小写子串，上限 253B）、`domain-wildcard`（`*.example.com` 严格匹配单级子域）、`domain-regex`（加载期线性时间有限自动机编译，单模式上限 255B / 16 组 / 192 状态，禁止回溯特性）。
  - `ip-cidr`、`ip-version`（`"4"` / `"6"`）、`ip-is-private`（`"true"`，含 RFC 1918 / ULA / 环回 / 链路本地 / 组播 / 未指定，取反用 `not`）、`source-ip-cidr`、`source-ip-is-private`。
- **端口、网络、身份与主机上下文**：
  - `port`、`port-range`（闭区间）、`source-port`、`source-port-range`、`network`（`tcp` / `udp`）、`query-type`（1..65535 DNS 问题类型）。
  - `inbound`（入站名称，区分大小写）、`auth-user`（认证用户名，区分大小写）。
  - 宿主与报文上下文：`source-uid`（回环 TCP socket UID）、`process-path` / `process-name` / `process-path-regex`（同 UID/挂载命名空间可见进程，单次扫描限 4096 目录 / 32768 FD / 20 ms 预算）、`source-interface`（TPROXY / routed TUN 接口名）、`dscp`（0..63）、`source-mac` 与 `gateway-mac`（Linux Netlink、macOS/iOS `PF_ROUTE`/`sysctl` 与 Windows `GetIpNetTable2` 实时邻接表与默认下一跳查询）。不可用或存在歧义时保持 `unknown`。
- **编译索引**：`RouteProgram` 自动对大型规则集的域名/后缀与 IPv4/IPv6 CIDR 区间构建 $O(\log N)$ 零堆分配索引，并在保持原始规则顺序与三态逻辑的前提下执行匹配。

## 2. SRS 二进制规则集导入

启用 `--features srs` 构建后，可在 `routing` 或 `dns` 的 `rulesets` 块中加载 `format="srs"` 规则集，或使用 `nexus rule convert srs kdl <in> <out>` / `nexus rule convert srs beve <in> <out>` 离线转换为 Nexus 格式（不提供 SRS 写出）。

- **校验与上限**：校验 SRS v1–v5 容器头、单一 zlib 流、校验和与规范变长整数；输入与解压输出均受 256 MiB 与解压膨胀比上限约束，兼容宽松域名跳过与 `:N` 开放起始端口范围，拒绝不支持的字段与非法正则。
- **语义映射**：保留单条默认规则的源/目的地址与端口分组语义及逻辑 `and`/`or`/`invert`，并映射到 Nexus 三态求值模型。引用时可配置 `ip-cidr-match-source=#true` 将目的 IP CIDR 转为匹配来源地址；在 DNS 响应规则中可配置 `match-response=#true` 按 `evaluate` 答复地址匹配。

## 3. 离线转换与规则诊断 CLI

所有转换命令统一经 `nexus rule` 提供（详见[CLI 参考](../reference/cli.md)）：

```sh
nexus rule convert kdl beve input.kdl output.beve
nexus rule convert beve kdl output.beve restored.kdl
nexus rule convert srs beve input.srs output.beve
nexus rule convert kdl nxmm input.kdl output.nxmm
nexus rule explain config.kdl mixed-in tcp api.example.com:443
```

- 转换命令校验并重读验证输出后，在目标目录内私有临时目录写入并通过同文件系统原子发布；默认拒绝覆盖已有文件或符号链接以保护源文件，权限不高于 `0600`。
- `nexus rule explain` 支持注入 `source-uid`、`process-path`、`source-interface`、`dscp`、`source-mac`、`gateway-mac` 等字段重放完整 DNS 与流量路由判定。

## 4. 单一语义模型与双向转换约束

```mermaid
flowchart LR
    K[KDL 2.0 规则集] <-->|读取或写出| A[KDL 适配器]
    A <--> R[类型化规则模型与语义校验]
    R <--> B[BEVE 适配与 NXRULES 封装]
    B <-->|读取或写出| F[BEVE 二进制规则集]
    R --> C[编译索引: RouteProgram / NXMM]
```

| 方向 | 流程与保证 |
| --- | --- |
| KDL → BEVE | 解析 KDL → 校验版本、字段与谓词 → 归一化语义模型 → 编码 BEVE 并加 `NXRULES` 封装 → 重读验证 |
| BEVE → KDL | 校验容器头与 BEVE profile → 解码 → 相同语义校验 → 写出规范化 KDL 2.0 |

- **语义等价与排版边界**：双向转换保证规则语义、顺序、逻辑嵌套与匹配行为完全等价；不保留原始注释、空白缩进或非规范数字拼写。
- **可逆源与索引分离**：BEVE 保存完整可逆谓词树，`NXMM` 保存只读编译索引；升级 `3rdparty/mcpp-index` 中固定的 `hiykhello/glaze-kdl` 提交时须复跑黄金样本往返、匹配等价性与畸形输入负例测试。
- **独立主配置 schema**：规则集 `schema-version 2` 与主配置 `schema-version 1` 独立版本化；可运行示例见[配置示例目录](examples/README.md)与[配置规范](spec.md)。
