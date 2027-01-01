# Nexus 运行与管理命令

本文示例使用 Linux 发行包的命令名。macOS、Windows 的独立命令行版及默认开发构建将管理命令合并在 `nxd` 中，执行管理示例时将 `nxc` 换为 `nxd`。

| Linux 程序 | 可用命令 |
| --- | --- |
| `nxd`（`nexus` 包） | `run`、`check`、`version`。独立服务保留全协议能力，systemd 单元为 `nxd.service`。 |
| `nxc`（可选） | `rule`、`provider`、`workspace`、`convert-config`、`control`、`state`、`generate`、`service`、`system-proxy`、`tools`、`dashboard`、`acme` 和 `version`。 |

管理工具 `nxc` 由可选的 `nexus-tools` 包提供。桌面程序 `nxui` 直接调用配置库处理工作区和导入，默认启动随包的 `nxd`，无需安装管理工具。各命令行程序的 `--help` 会列出实际支持的命令。详见[构建特性](../build/mcpp-workspace.md)。

> **相关参考**：[KDL 2.0 配置参考](../configuration/spec.md) · [顶层 `endpoints` 参考](../configuration/endpoints.md) · [HTTP 控制面与 `/metrics` 参考](control-api.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [跨平台路径与隔离边界](../platform/cross-platform-os-boundaries.md) · [Linux Systemd 部署指南](../operations/linux-service.md)

## 目录

- [1. 全局参数与调用规范](#1-全局参数与调用规范)
- [2. 运行、校验与版本 (`run` / `check` / `version`)](#2-运行校验与版本-run--check--version)
- [3. 规则集工具 (`rule`)](#3-规则集工具-rule)
- [4. 节点提供源 (`provider`)](#4-节点提供源-provider)
- [5. 工作区与配置同步 (`workspace`)](#5-工作区与配置同步-workspace)
- [6. 配置导入转换 (`convert-config`)](#6-配置导入转换-convert-config)
- [7. 本地控制面客户端 (`control`)](#7-本地控制面客户端-control)
- [8. 状态与缓存维护 (`state`)](#8-状态与缓存维护-state)
- [9. 密钥与证书生成 (`generate`)](#9-密钥与证书生成-generate)
- [10. 系统服务与系统代理 (`service` / `system-proxy`)](#10-系统服务与系统代理-service--system-proxy)
- [11. 网络诊断工具 (`tools`)](#11-网络诊断工具-tools)
- [12. 环境变量](#12-环境变量)
- [13. 信号处理与进程生命周期](#13-信号处理与进程生命周期)
- [14. 退出码](#14-退出码)

---

## 1. 全局参数与调用规范

```sh
nxd [-D <dir> | --directory <dir>]... <command> [args...]
nxc [-D <dir> | --directory <dir>]... <command> [args...]
nxd --version [--json]
nxd --help
nxc --help
```

| 全局参数 | 说明 |
| --- | --- |
| `-D <dir>`, `--directory <dir>` | 指定配置加载的工作目录。目录必须存在，重复指定时使用最后一个目录。该参数不改变进程的当前目录。 |
| `-V`, `--version` | 查询当前程序的版本，可附加 `--json`。 |
| `--help` | 输出顶层子命令帮助摘要。 |

---

## 2. 运行、校验与版本 (`run` / `check` / `version`)

### `nxd run`

加载原生 KDL 2.0 配置文件或配置目录，启动独立代理内核。含 `proxy-providers` 或策略组 `use` 的管理清单需先经过 [`provider sync` 或 `provider watch`](#4-节点提供源-provider) 展开。直接交给 `run`、`check` 或重载会报错。

```sh
nxd run [--traffic-stats] [--host-override <file>] (--config <file> | -c <file> | --config-dir <dir> | -C <dir>)
```

运行时须用 `-c` 或 `-C` 指定配置，两者互斥。

| 选项 | 说明 |
| --- | --- |
| `-c <file>`, `--config <file>` | 指定单个主配置文件（KDL 2.0）。 |
| `-C <dir>`, `--config-dir <dir>` | 指定配置目录，按文件名词典序加载目录下所有 `*.kdl` 片段并执行确定性合并。 |
| `--host-override <file>` | 叠加宿主覆盖配置片段（KDL，常用于多设备共享主配置时的单机差异化覆写，例如工作区 `compose` / 宿主级绑定与目录覆盖）。 |
| `--traffic-stats` | 启用本机 `SIGUSR1` 流量快照输出（向运行中的进程发送 `SIGUSR1` 可将各监听器与活动连接统计输出至 `stderr`）。 |

**示例：**

```sh
# 运行单个配置
nxd run -c /etc/nexus/config.kdl

# 配合工作目录与配置片段目录运行
nxd -D /var/lib/nexus run -C /etc/nexus/conf.d

# 叠加宿主覆盖文件
nxd run -c config.kdl --host-override host-local.kdl
```

### `nxd check`

离线解析、脱糖、合并并校验配置文件或配置目录，不打开监听端口，也不发起网络 I/O。

```sh
nxd check [--config <file> | -c <file> | --config-dir <dir> | -C <dir> | <config.kdl>] [--host-override <file>] [--print-merged]
```

| 选项 | 说明 |
| --- | --- |
| `-c <file>`, `--config <file>` | 待校验的单个配置文件（也可直接作为位置参数 `<config.kdl>` 传入）。 |
| `-C <dir>`, `--config-dir <dir>` | 待校验的配置目录（加载全部 `*.kdl` 并合并）。 |
| `--host-override <file>` | 叠加宿主覆盖配置片段后联合校验。 |
| `--print-merged` | 校验通过后，将合并目录片段和宿主覆盖后的原生 KDL 写到标准输出。需要展开订阅时用 `provider sync --print-merged`。 |

### `nxd version`

显示二进制版本、目标架构、运行时 I/O 后端、C++ 标准与编译启用的特性开关。

```sh
nxd version [--json]
nxc version [--json]
```

`nxc version --json` 返回 `name`、`version` 和 `features: ["management"]`。用 `nxd version --json` 查看内核的平台与 I/O 信息。Linux 桌面包中的私有内核可用完整路径 `/usr/lib/nexus-desktop/nxd version --json` 查询。

- `version`：语义化版本号（如 `"0.1.0"`）
- `os` / `arch`：目标操作系统与 CPU 架构（如 `"linux"` / `"x86_64"`）
- `backend`：当前进程实际选定的异步 I/O 后端（由运行时探测决定，例如 Linux 下为 `"io_uring"` 或 `"epoll"`，macOS 为 `"kqueue"`，Windows 为 `"iocp"`）
- `cpp_standard` / `cplusplus` / `compiler`：C++ 标准与编译器信息
- `features`：已编译启用的特性开关字符串数组（例如 `control-http`、`dns-fakeip`、`vless`、`io-uring` 等）

---

## 3. 规则集工具 (`rule`)

```sh
nxc rule <convert | merge | explain | fetch | watch> ...
```

### `nxc rule convert`

在 KDL、BEVE、SRS、NXMM 及常见文本规则列表格式之间执行离线转换与语义校验。

```sh
nxc rule convert [--overwrite] [--lenient] <in-format> <out-format> <input | -> <output | ->
```

- **支持的 `<in-format>`**：`kdl`、`beve`、`srs`（需启用 `srs` 编译特性）、`nxmm`、`json`、`domain-list`、`ipcidr-list`、`classical`、`adguard`
- **支持的 `<out-format>`**：`beve`、`kdl`、`nxmm`
- **`-` 路径**：输入或输出为 `-` 时分别读写 `stdin` / `stdout`。
- **`--overwrite`**：允许原子覆盖已存在的目标文件（默认拒绝覆盖已有文件以防误伤）。
- **`--lenient`**：在解析第三方文本格式时跳过无法识别的非致命行并输出告警，而不是立即失败。

### `nxc rule merge`

将多个不同来源、不同格式的规则集按顺序合并输出为单个规则集文件。

```sh
nxc rule merge [--overwrite] [--lenient] <out-format: beve|kdl|nxmm> <output | -> <format:path>...
```

示例：

```sh
nxc rule merge --overwrite beve merged.beve domain-list:direct-domains.txt ipcidr-list:cn-ip.txt kdl:custom.kdl
```

### `nxc rule explain`

基于主配置对单个流量请求和可选的 DNS 问题推演路由，支持 CI 断言。需要完全离线时传入已展开的原生配置。若传入含 HTTPS 订阅的管理清单，工具在推演前可能联网读取订阅。详细谓词语义见 [KDL 与 BEVE 规则集说明](../configuration/rule-sets.md)。

```sh
nxc rule explain <config.kdl> <inbound> <tcp|udp|icmp> <host[:port]> [options...] [key=value...]
```

| 选项 / 上下文键值 | 说明 |
| --- | --- |
| `--oneline` | 单行紧凑输出，便于脚本批量测试。 |
| `--expect-outbound=<tag>` | 断言最终命中的出站或策略组标签；不符时退出码为 `1`。 |
| `--expect-action=<action>` | 断言命中的路由动作（`route`/`bypass`/`reject`/`hijack-dns` 等）。 |
| `--expect-dns=<result>` | 断言 DNS 路由决策结果。 |
| `dns-qtype=<TYPE>` | 同步推演 DNS 规则，支持符号名（`A`、`AAAA`、`HTTPS`、`SVCB`、`TXT`、`MX`、`NS`、`CNAME`、`SOA`、`PTR`、`SRV`、`ANY`）或数字类型（如 `257` 表示 `CAA`）。 |
| `source-ip=<ip>` / `source-port=<port>` | 指定模拟源端点 IP 与端口元数据。 |
| `resolved-ip=<ip>` | 模拟已完成 DNS 解析得到的目标 IP。 |
| `auth-user=<name>` | 模拟入站已认证用户名。 |
| `source-uid=<uid>` / `source-gid=<gid>` / `source-user=<name>` | 模拟本机回环调用方 UID、GID 或用户名。 |
| `process-path=<abs-path>` / `process-name=<name>` / `package-name=<pkg>` | 模拟客户端进程可执行路径、文件名或 Android 应用包名。 |
| `source-interface=<ifname>` / `default-interface-address=<ip>` | 模拟入接口名称（如 `tun0`）或默认出口地址。 |
| `network-type=<type>` / `network-is-expensive=<bool>` / `network-is-constrained=<bool>` / `wifi-ssid=<ssid>` / `wifi-bssid=<mac>` | 模拟宿主网络类型、计费/受限标记与 Wi-Fi SSID/BSSID 元数据。 |
| `dscp=<0..63>` | 模拟 IP DSCP 标记。 |
| `source-mac=<xx:xx:xx:xx:xx:xx>` / `gateway-mac=<...>` | 模拟源 MAC 或默认网关 MAC。 |
| `protocol=<tls\|http\|quic\|bittorrent\|wireguard\|tailscale-disco\|...>` / `sniffed-domain=<host\|->` / `client=<name>` / `tls-ech=<bool>` | 模拟协议嗅探结果、嗅探域名、客户端类型与 TLS ECH 标记。 |
| `fakeip-domain=<host>` / `reverse-domain=<host>` | 模拟 FakeIP 权威反查域名或被动 DNS 反查域名。 |
| `route-mode=<rule\|global\|direct>` | 默认为 `rule`。直连和全局模式覆盖一般路由，仍保留适用的 DNS 劫持规则。全局出站按配置选择。 |

域名和默认路由已能确定出站时，无需额外提供 `resolved-ip`。遇到需要解析的动作会输出 `needs-resolve`。离线推演不会发出 DNS 请求。多次指定 `resolved-ip` 或 `default-interface-address` 可提供多个地址。

示例：

```sh
nxc rule explain config.kdl mixed-in tcp api.example.com:443 \
  dns-qtype=AAAA source-ip=127.0.0.1 process-name=curl \
  --expect-outbound=proxy-auto
```

### `nxc rule fetch`

使用主配置中声明的具名 `http-clients` 通过 HTTPS 拉取远程规则集，支持 SHA-256 校验、ETag 条件请求缓存与离线缓存回退。

```sh
nxc rule fetch <config.kdl> <http-client-name> <https-url> <format: kdl|beve|srs|nxmm> <output> \
  [--sha256 <64-hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]

nxc rule fetch --clear-cache <abs-cache-dir>
```

### `nxc rule watch`

以固定间隔持续轮询拉取远程规则集，内容变更后通过校验并原子替换目标文件。

```sh
nxc rule watch <interval-ms: 100..86400000> <config.kdl> <http-client-name> <https-url> <format: kdl|beve|srs|nxmm> <output> \
  [--sha256 <64-hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]
```

---

## 4. 节点提供源 (`provider`)

管理清单在完整的原生配置基础上增加 [`proxy-providers` 和策略组 `use`](../configuration/outbounds.md#52-proxy-providers-节点提供源)。管理工具读取本地文件或通过具名 HTTP 客户端拉取 HTTPS 订阅，筛选节点并生成具体出站、端点和组成员。内核只加载生成的原生配置和它引用的资源。

```sh
nxc provider inspect (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache]
nxc provider sync    (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache] [-o <out.kdl|-> | --print-merged] [--reload]
nxc provider watch   (-c <file> | -C <dir>) [--host-override <file>] [--offline-cache] -o <out.kdl> [--reload]
```

| 子命令 / 选项 | 说明 |
| --- | --- |
| `inspect` | 读取并展开订阅，打印来源名称、类型、节点数量和可用的 ETag、流量及到期信息。警告写到标准错误。不会发布配置或写出凭据。 |
| `sync` | 同步一次，校验展开后的完整配置并保存凭据。省略输出参数时只显示摘要，`-o -` 或 `--print-merged` 将原生 KDL 写到标准输出。 |
| `watch` | 需要至少一个提供源和文件输出。启动时读取一次清单与宿主覆盖，先发布一份配置，再按各源的 `update-interval-ms` 轮询本地文件或 HTTPS 订阅。修改清单或覆盖文件后需重启此命令。 |
| `-c` / `--config`、`-C` / `--config-dir` | 读取一个清单文件，或按文件名顺序合并目录内的 KDL 片段。 |
| `-o` / `--output` | 按输出位置校验相对规则路径，再原子替换文件。请事先创建输出目录。输出不得覆盖清单、宿主覆盖、本地订阅或托管文件，也不要把输出 KDL 放入 `-C` 的输入目录。读取订阅前获取 `<输出文件>.lock` 独占锁，直到命令退出。 |
| `--offline-cache` | 初次加载仍会尝试 HTTPS 请求。遇到允许回退的网络错误，可使用与来源匹配、能解析的本地缓存。后续定时刷新失败时保留该源上次可用的内容。 |
| `--reload` | 仅 Linux 的 `sync` 和 `watch` 支持。工具须与本机运行中的服务使用同一有效 UID。源清单中应声明该服务的本地 `control socket`，`-o` 必须指向服务正在读取的已有普通文件。 |

首次部署先输出配置并启动服务。示例假设清单已声明本地控制套接字，执行账号可写入当前目录并读取所需凭据。

```sh
nxc provider sync -c manifest.kdl -o active.kdl
nxd check -c active.kdl
nxd run -c active.kdl
```

在同一目录的另一终端执行 `nxc provider watch -c manifest.kdl -o active.kdl --reload` 即可持续刷新并请求应用。只需更新一次时使用 `sync`。省略 `--reload` 时，发布文件不会主动通知服务。

本地订阅按文件身份、长度和时间戳检测变化。保留修改时间的原子替换也会触发刷新。读取期间文件变化时，本轮沿用旧内容，下一周期重读。

同一输出的发布者使用同一把锁互斥。工具在替换前、写入后和收到重载结果时核对输出。若发现其他程序改写，`watch` 会停止，避免下一次刷新覆盖外部修改。未参与加锁的编辑器仍可能在最终检查与重命名之间写入，编辑前请先停止监视。

**Linux 重载的结果处理**

工具先用 `reload prepare` 确认服务可重载并取得实例 ID 和控制代次。发布后，工具携带内容指纹和实例 ID 请求重载。服务读取自身配置并核对有效 KDL 的字节指纹。重载及后续查询共用 30 秒，工具只向同一实例查询已入队的操作，收到 `succeeded` 才确认生效。请在生成阶段合并宿主覆盖，避免服务端再次叠加使内容不一致。

- 服务确认没有应用候选配置且实例和控制代次均未变化时，工具会尝试恢复旧输出。若文件已被他人改写或无法核实，工具保留现场并报告原因。检查错误信息确认是否恢复成功。
- 超时、连接中断或应答无法确认时，工具报告 `reload unconfirmed`，保留当前文件。`watch` 会停止并返回非零退出码。请先核对服务状态、日志和磁盘配置，再决定是否重试。

---

## 5. 工作区与配置同步 (`workspace`)

`workspace` 命令为脚本和无界面部署提供配置合成、订阅刷新、分享与加密同步。图形客户端直接调用相同的配置库，调用路径见[配置边界与数据流](../architecture/config-boundary.md)。

```sh
nxc workspace <compose | refresh-subscription | export-share | import-share | seal-sync | open-sync> [args...]
```

| 子命令 | 作用与核心用法 |
| --- | --- |
| `compose` | 将规范 Workspace v2 工作区（`outbounds` / `groups` / `routing_schemes` / `dns` / `rule_sets` 等）与 `HostConfig` 组合编译为内核可直接运行的完整 KDL 2.0 配置文件；支持 `--raw-kdl` 沙盒模式对原生 KDL 叠加宿主覆写。 |
| `refresh-subscription` | 从本地文件或标准输入读取已拉取的订阅负载（必填 `--workspace <ws.json> --subscription-id <id> --payload <file\|->`，可选 `--format auto\|uri\|base64\|clash\|sing-box\|sip008\|ovpn`、`--now-ms <ms>`、`--out-workspace <out.json>`、`--json-result`；该命令本身**不**发起网络抓取），规范化为工作区节点/端点集合并保留本地自定义元数据与 `display-name`（`--format ovpn` 可将 `.ovpn` 直接导入为结构化 `openvpn-client` 端点节点）。 |
| `export-share` | 将工作区中选定的出站或策略组导出为 `nexus://share/v1/...` 结构化分享包。仅省略与协议字段默认值相同的配置，保留显式覆盖值、根 ID、策略组成员和前置出站。分享链接可能包含凭据。 |
| `import-share` | 解析并校验 `nexus://share/v1/...` 结构化分享包（支持 `--uri <nexus://...>` 或互斥的 `--uri-file <file>`），将其中的出站与策略组导入工作区（支持绑定 `--subscription-id` 并自动重映射冲突 ID；导入沙箱严格拒绝 `ts_state_dir`、`endpoint_system`、`endpoint_interface_name`）。 |
| `seal-sync` | 使用强口令派生密钥对 Workspace v2 快照执行认证加密（AEAD）封装，生成 `nexus-workspace-v2.enc` 密文同步包。 |
| `open-sync` | 校验并解密 `seal-sync` 生成的 Workspace v2 同步密文包，还原为本地工作区快照。 |

`seal-sync` 与 `open-sync` 使用 `--passphrase-file` 或 `--passphrase-env` 取得口令。直接传入 `--passphrase` 会返回退出码 2，避免口令出现在进程参数中。

同步包一律使用 `sync_bundle_version=1`，包含 Workspace v2 和随包文件表。没有随包文件时表为空。旧版直接加密的裸工作区快照无法打开，升级前请用原版 `open-sync` 导出工作区，再用新版 `seal-sync` 重新封装。已经存在的本地 `workspace.json` 仍可直接使用。

### 跨设备恢复托管文件

- 封装时用 `--secrets-dir` 指定源目录。同步工具查找 `outbounds` 中 `kind="custom_kdl"` 的出站，处理 KDL 里以 `-file` 结尾的节点和属性。目录内以绝对路径引用的 `.secret`、`.pem` 和 `.ech` 文件随快照打包，相同内容和扩展名复用同一条目。
- 打开包含托管文件的同步包时，用 `--secrets-dir` 指定目标目录。恢复过程按内容生成文件名并改写出站引用。在 POSIX 系统上文件权限为 `0600`。`--json-result` 返回的 `restored_secret_files` 列出实际路径。
- `raw_configs` 中的原始配置文本和源目录外的路径不会自动迁移。换设备时需另外准备这些文件，检查配置后再连接。完整示例见[工作区同步测试](../../tests/workspace_share_sync_cli_e2e.py)。

---

## 6. 配置导入转换 (`convert-config`)

将常见代理订阅链接或第三方导出配置离线转换为规范的 Nexus KDL 2.0 配置（或节点 JSON 列表）。

```sh
nxc convert-config [options...] <input-file | ->
```

| 选项 | 说明 |
| --- | --- |
| `--from <fmt>` | 输入格式：`auto`（默认自动探测，含 `.ovpn` 自动识别）、`uri`、`base64`、`sip008`、`ovpn` 及主流第三方 YAML / JSON 导入格式（完整格式标识可通过 `nxc convert-config --help` 查询）。 |
| `-o <file>`, `--output <file>` | 输出路径（省略或 `-` 输出至 `stdout`）。 |
| `--emit-nodes-json` | 输出 JSON 对象封包 `{"nodes":[...]}`（而非完整 KDL 配置；转换告警仍输出到 `stderr`），供上层客户端或 `workspace` 消费；每个节点对象含 `tag`、`display_name`、`kind`（`"protocol"` 或 `"custom_kdl"`）、`protocol`、`host`、`port`、`secret_file`、`secret_files`（字符串数组）、`kdl`（独立出站或 `endpoint "<tag>" type="openvpn-client"` KDL 片段），以及仅在 `kind == "protocol"` 时附带的结构化 `node` 对象（当节点可无损映射为结构化 `WorkspaceNode` 且未使用外部路径、显式回退 `--ca-file` 或仅限 KDL 的高级特性时输出，此时不向 `--secrets-dir` 写出重复凭据文件）。**安全提示**：结构化 `node` 对象可包含明文密码、UUID、私钥与内联 PEM 密钥，必须将 `--emit-nodes-json` 输出视为敏感凭据载体妥善保护，切勿记录到日志或写入全局可读文件。 |
| `--secrets-dir <dir>` | 将提取出的密码、UUID、私钥及 `.ovpn` 内联块（`<ca>` / `<cert>` / `<key>` / `<tls-auth>` / `<tls-crypt>` / `<tls-crypt-v2>` / `<auth-user-pass>`）按独立受限 `0600` 文件原子写入指定目录，并在 KDL 中生成对应的 `*-file` 引用。 |
| `--inline-placeholders` | 在生成的 KDL 中为敏感字段写入占位符路径提示，而非内联明文。 |
| `--inbound-listen <host:port>` | 生成配置时的默认本地入站监听地址（例如 `127.0.0.1:7890`）。 |
| `--inbound-type <type>` | 生成的本地入站类型：`mixed`、`socks5` 或 `http`。 |
| `--default-group <name>` | 自动生成的默认 `selector` 策略组名称。 |
| `--ca-file <path>` | 为生成的 TLS 出站附带指定 CA 证书路径。 |
| `--include <regex>` / `--exclude <regex>` | 按有界正则筛选或排除导入的节点名称。 |
| `--tag-prefix <prefix>` | 为所有导入节点的 `tag` 添加统一前缀。 |

Shadowsocks URI 使用 `ss://<userinfo>@<host>:<port>`。可单独对用户信息进行 URL-safe Base64 编码，服务器和端口保留在 `@` 后。整条订阅仍可使用 Base64 封装，不再解析单条 URI 将用户信息、主机和端口整体编码的旧格式。

gRPC 分享链接可省略 `mode` 或使用 `mode=gun`。服务名区分大小写，最多 255 个 ASCII 字母、数字、点、下划线或连字符。分享链接与 Clash 的 `grpc-opts.grpc-service-name` 也可填写完整的 `/服务名/Tun` 路径，例如 `/edge/Tun` 会导入为 `edge`。Clash 省略服务名时采用 `GunService`。sing-box JSON 的 `transport.service_name` 按字面服务名处理，不能含斜杠。

Clash 的 `ping-interval` 按秒转换为 `idle-timeout-ms`。sing-box 的 `idle_timeout`、`ping_timeout` 和 `permit_without_stream` 会保留。转换器会报告 `mode=multi`、`multiMode=true`、互相冲突的服务名或路径、无法保留的自定义方法，以及 Clash 显式指定的自定义 User-Agent 或非零连接池参数。混合订阅中的其他有效节点仍可导入。分享链接出错时，诊断用行号定位，避免输出链接中的凭据。

**sing-box JSON 迁移**

- Snell 出站需要数字 `version`（4 或 6）和非空的 `psk`。可提供 `userkey` 和布尔值 `reuse`。不要用 `password`、`user` 或 `user_key` 代替。v4 用 `obfs_mode` 选择 `none`、`http` 或 `tls`，后两种可指定 `obfs_host`。v6 用 `mode` 选择 `default`、`unshaped` 或 `unsafe-raw`。转换时拒绝混用两种版本的选项。Clash 和分享链接中的 Snell v5 客户端按 v4 出站处理。
- Snell 的 `network` 可填字符串或数组。默认允许 TCP 和 UDP，`"tcp"` 会生成 `udp #false`。仅 UDP 的出站无法转换。订阅刷新和工作区编辑会保留用户密钥、连接复用及 UDP 设置。
- Hysteria 2 支持 Salamander 混淆。转换器会报告无法表示的混淆方式和启用的 Mimic 设置。混合订阅可以跳过这些节点并继续导入其余节点。请核对警告和最终选中的出站。
- WireGuard 使用顶层 `endpoints`。字符串出站名选择第一个对端。使用 `{"tag":"wg","peer":"east"}` 选取带 `tag` 的额外对端。导入器只为实际引用的额外对端生成目标，拒绝重复标签、旧 `allowed_ips` 和无法拆分的共享监听端口或系统接口。需要保留来源前缀限制时直接使用[原生 WireGuard 配置](../configuration/endpoints.md)。
- Naive 使用 `quic: true` 开启 HTTP/3。需要设置接收窗口时同时提供 `stream_receive_window` 和 `connection_receive_window`，范围为 64 KiB 到 64 MiB，流窗口不大于连接窗口。可使用整数字节数或带单位的字符串，如 `"128KB"`、`"2MB"`。移除 `network` 和 `quic_session_receive_window`。
- 省略 `route.final` 或留空时，完整导入和转换采用首个声明的出站。首个出站被过滤或无法转换时会报错。仅包含 `direct` 和 `block` 的配置也可转换。默认出站指向 `block` 时，转换器在路由末尾添加无条件拦截规则。
- 远程规则集使用 `http_client` 或 `route.default_http_client`。移除 `download_detour`。
- `dns.final` 对应 Nexus 的 `dns { final "…" }`，决定一般查询的默认服务器。`route.default_domain_resolver` 对应 `dns { default "…" }`，决定拨号时的默认解析器，单独设置的 `domain_resolver` 优先。声明多台 DNS 服务器且代理通过域名直接拨号时，需要指定其中一个拨号解析器。使用域名地址的 DNS 服务器自身也需要指定 `domain_resolver`，防止意外使用本机解析。未命名的 DNS 服务器按原始下标引用，从 `"0"` 开始。解析器名称按原始标签精确匹配，重复或未定义的引用会报错。
- 导入器校验 `dns.rules` 的字段冲突并提示手动迁移。要按反向域名中的地址匹配，可在 [DNS 规则](../configuration/dns-and-routing.md)中使用 `ip-match-ptr=#true` 和对应的地址条件。
- 导入 sing-box JSON 时，支持 TCP 分片的出站可将 `tls.fragment` 设为 `"segment"`（TCP 分段）或 `"record"`（TLS 记录分片）。路由规则的 `tls_fragment` 仅支持 `"record"`。两个字段都可省略或设为空字符串来关闭分片。导入器拒绝旧布尔值、`tls.record_fragment`、`tls_record_fragment`、`"disorder"` 和自定义分片回退延迟。Nexus 原生 KDL 的分片配置保持不变。

**`.ovpn` 直接导入示例：**

```sh
# 转换 .ovpn 为含顶层 endpoints { openvpn-client ... } 的完整主配置，并原子写出 0600 凭据文件
nxc convert-config --from ovpn --secrets-dir /etc/nexus/secrets -o corp-vpn.kdl corp.ovpn

# 导出规范节点 JSON（--from auto 同样自动识别 .ovpn）
nxc convert-config --from auto --emit-nodes-json --secrets-dir /etc/nexus/secrets corp.ovpn
```

---

## 7. 本地控制面客户端 (`control`)

通过 OS 原生本地 IPC（Linux/macOS Unix Domain Socket 或 Windows Named Pipe）直接操控运行中的 Nexus 进程，无需 Bearer Token。完整线规与安全模型见 [本地 IPC (`NEXUS/1`) 参考](ipc.md)。

```sh
nxc control <socket-path | pipe-name> [--server-uid <uid>] <subcommand> [args...]
```

- `--server-uid <uid>`（仅 POSIX）：显式校验服务端进程的内核对端 UID（在配置了 `read-uid` 的多账户只读场景中必用）。

| 子命令 | 说明 |
| --- | --- |
| `status` | 查看实例 ID、控制代次、监听器状态、活动连接数、累计上下行字节、组当前选择及网络代次。 |
| `mode [<rule\|global\|direct> [<outbound>]]` | 查询或切换全局路由模式（`global` 模式可同时指定目标出站标签；跨切换/重启保留显式 `global-outbound`，变更模式或全局出站时自动清空活动 DNS 缓存）。 |
| `connections <listener-idx> [after-id]` | 分页列出指定监听器的活动连接（每页最多 96 条）。 |
| `connection show <id>` | 查询单个活动连接的全链路详情（对应 IPC 线规命令 `connection <id>`）。 |
| `close <listener-idx> <id> [gen [instance]]` | 关闭指定监听器下的单个会话；附带 `gen`/`instance` 可防跨代误杀。 |
| `close-any <id>` | 按全局连接 ID 关闭单个活动连接。 |
| `close-all` | 关闭全部允许关闭的活动连接。 |
| `select <group> <member \| --auto> [gen [instance]]` | 切换 `selector` 手动选择或对 `url-test` 组做临时手动覆盖，传 `--auto` 清除 `url-test` 组的手动覆盖（`fallback` / `load-balance` 返回 `group-is-automatic`）。 |
| `probe <group>` | 异步触发指定自动策略组的成员健康探测。 |
| `probe-outbound <tag> [url \| - [timeout-ms \| - [http \| http-reuse \| h2-ping]]]` | 对单个具名出站发起实时探测并返回查询 ID。 |
| `probe-batch <tag>...` | 由 `nxc` 调度，最多同时探测四个出站，按完成顺序输出结果。有出站不可用或请求失败时返回 1。 |
| `dns-query <name> <qtype> [server]` | 从当前转发实例查询 DNS，类型使用数字，例如 A 为 1。 |
| `dns-query-result <id>` | 读取 DNS 查询结果，记录中保留各自的 TTL。 |
| `probe-result <id>` | 查询 `probe-outbound` 的异步结果。 |
| `group-health <group>` | 查看策略组类型、成员状态（`up`/`down`/`stale`/`unknown`/`not-probed`）与最近延迟样本。 |
| `user-usage <listener-idx>` | 查看指定监听器各认证用户的连接/流与流量配额使用情况。 |
| `reload` | 请求重载原配置，入队成功后返回操作 ID 和 `state=pending`。订阅发布使用 `reload prepare` 和 `reload <source-id> <instance>`，详见[本地 IPC](ipc.md)。 |
| `operation <id> [<instance>]` | 查询操作状态及需要重启的原因。提供实例 ID 可避免误查服务重启后复用的操作编号。 |
| `events [after-id [instance]]` | 按游标读取最近 128 条控制面审计事件。 |
| `diagnostics` | 返回鉴权、请求超时、回包失败、DNS 代理超时阶段与本机用户态 TUN 的 TCP 重置计数。 |
| `log-level [global \| <domain> <level>]` | 查询当前各域日志级别与队列统计，或在线动态调整全局/单域日志级别。 |
| `logs [-f \| --follow] [--level <lvl>] [--domain <dom>] [--search <text>] [--limit <1..2048>] [--since <seq>]` | 读取或实时跟踪常驻内存环形日志缓冲（`log-ring`；POSIX CLI 支持上述选项及 `-f` 轮询，Windows CLI 透传原生线规参数 `since=`/`level=`/`domain=`/`search=`/`limit=`）。 |
| `clear-cache [all \| dns \| rulesets \| fakeip]` | 清理运行中内存与持久化缓存。 |
| `flush-fakeip` | 立即清空运行中的 FakeIP 映射表。 |
| `dns-query <name> <qtype-num> [server]` | 通过运行中内核 DNS 引擎发起实时查询，返回查询 ID。 |
| `dns-query-result <id>` | 获取 `dns-query` 的查询结果 JSON。 |
| `network-change [generation]` | 通知内核宿主网络已切换，触发网络状态刷新与探测重算。 |

### 排查网页等待和连接重置

连接仍在等待时，用 `connections <listener-idx>` 找到连接 ID，再用 `connection show <id>` 查看详情。TUN 和透明 TCP 的 `upload-only=1` 表示已选择出站，只有上行字节。结合持续时间判断是否值得跟踪。正常连接在收到首包前也会短暂处于这个状态。

若日志环允许 `debug`，使用 `logs --domain tun` 查看路由或建连失败（事件 124）及关闭时仍无下行字节的连接（事件 126）。用 `logs --domain dns` 查看代理 DNS 超时阶段（事件 125）。[各字段的含义与统计范围](control-api.md)适用于本地控制和 HTTP 接口。累计计数只能作为时间线的补充。

---

## 8. 状态与缓存维护 (`state`)

对主配置 `state` 块声明的持久化状态目录与缓存目录进行离线检查与维护。

```sh
nxc state inspect     --config <file.kdl>
nxc state clear-cache --config <file.kdl> [--dns] [--rulesets]
nxc state reset       --config <file.kdl> --target <fakeip | selectors> --confirm
```

| 子命令 | 说明 |
| --- | --- |
| `inspect` | 检查状态目录、FakeIP 映射状态、策略组持久化文件与 DNS/规则集缓存占用。 |
| `clear-cache` | 清理持久化缓存；不带 `--dns`/`--rulesets` 时清理全部缓存。 |
| `reset` | 重置不可逆状态（FakeIP 池分配记录或已保存的策略组选择），必须显式附加 `--confirm`。 |

---

## 9. 密钥与证书生成 (`generate`)

使用内核内置加密原语（OS CSPRNG）离线生成各类协议所需的密钥、UUID 与自签证书。

```sh
nxc generate uuid
nxc generate reality-keypair
nxc generate mldsa65
nxc generate vless-enc
nxc generate wg-keypair
nxc generate ss2022-key [16 | 32]
nxc generate tls-selfsigned [--cn <common-name>] [--days <days>]
nxc generate ech-keypair [--public-name <hostname>]
```

| 子命令 | 输出内容 |
| --- | --- |
| `uuid` | 随机 RFC 4122 UUIDv4（供 VLESS 使用）。 |
| `reality-keypair` | X25519 私钥与公钥（Base64URL，供 VLESS REALITY 使用）。 |
| `mldsa65`（别名 `mldsa65-keypair`） | REALITY 后量子 ML-DSA-65 `Seed` 与 `Verify`（Base64URL，对应 `mldsa65-seed-file` 与 `mldsa65-verify`）。 |
| `vless-enc` | VLESS Encryption（`mlkem768x25519plus`）X25519 + ML-KEM-768 服务端 `decryption` 与客户端 `encryption` 密钥串。 |
| `wg-keypair` | WireGuard Curve25519 私钥与公钥（标准 Base64）。 |
| `ss2022-key [16\|32]` | Shadowsocks 2022 密钥（16 字节供 `2022-blake3-aes-128-gcm`；默认 32 字节供 `aes-256-gcm` / `chacha20-poly1305`）。 |
| `tls-selfsigned` | 自签名 ECDSA P-256 证书与私钥 PEM（默认 `--cn localhost`、`--days 365`；显式 `--days` 严格校验范围为 `1..36500`，非法输入返回退出码 `2`）。 |
| `ech-keypair` | TLS Encrypted Client Hello（ECH）服务端 HPKE 私钥与客户端 ECHConfigList（Base64）。 |

---

## 10. 系统服务与系统代理 (`service` / `system-proxy`)

### `nxc service`

为独立内核生成、安装或管理操作系统守护服务（Linux `systemd`、macOS `launchd`、Windows Service）。默认服务名为 `nxd`。macOS 的默认 `launchd` 标签为 `org.nexus.core.daemon`。

```sh
nxc service install   (--config <path> | -c <path>) [--name <svc>] [--binary <path>] [--workdir <dir>] \
                        [--log <path>] [--description <text>] [--user] [--output-dir <dir>] \
                        [--render-target systemd|launchd|windows|native] [--dry-run]
nxc service uninstall [--name <svc>] [--user] [--dry-run]
nxc service <start | stop | restart> [--name <svc>] [--user]
nxc service status [--name <svc>] [--user] [--json]
```

Linux 的 `nexus` 包附带 `nxd.service`、`nxd@.service` 和 `/usr/lib/sysusers.d/nexus.conf`。自行安装服务时，`nxc service install` 默认用同目录的 `nxd` 运行服务，也可用 `--binary` 指定内核绝对路径。管理工具包和桌面包都不安装 systemd 单元。详见 [Linux 系统服务](../operations/linux-service.md)和[跨平台路径](../platform/cross-platform-os-boundaries.md)。

### `nxc system-proxy`

查询或切换当前操作系统的桌面/环境级 HTTP/SOCKS 系统代理设置。

```sh
nxc system-proxy status [--json]
nxc system-proxy on  [--host <ip>] [--port <p> | --http-port <p>] [--socks-port <p>] \
                       [--bypass <csv>] [--pac-url <url>] [--dry-run] [--shell-env]
nxc system-proxy off [--dry-run] [--shell-env]
```

- `--shell-env`：不修改 OS 图形设置，改为向 `stdout` 输出可直接 `eval` 的 `export http_proxy=...` / `unset ...` Shell 指令。
- `--dry-run`：仅打印将要执行的变更计划，不实际写入系统配置。

---

## 11. 网络诊断工具 (`tools`)

无需启动完整代理服务器即可执行连通性探测、NAT 类型检测、经由指定出站的 HTTP/1.1/2/3 请求测试与 UDP 连通性诊断。

### `nxc tools connect`

测试到目标主机与端口的原始 TCP 建连耗时。

```sh
nxc tools connect <host:port> [--timeout-ms <ms>]
```

### `nxc tools stun`

向 STUN 服务器查询公网映射地址与端口（附加 `--full` 执行 RFC 5780 NAT 映射/过滤行为探测）。

```sh
nxc tools stun [--server <host:port>] [--timeout-ms <ms>] [--full] [--json]
```

### `nxc tools fetch`

发起 HTTP/1.1、HTTP/2 或 HTTP/3 请求，并可选通过指定主配置中的某个具名出站（`-c` + `-o`）经代理链路执行实测。

```sh
nxc tools fetch <url> [-c <config.kdl> | --config <config.kdl>] [-o <outbound> | --outbound <outbound>] \
  [-X <GET|HEAD|POST> | --method <...>] [-d <body> | --body <body>] [-H "Header: Value" | --header "..."] \
  [--http <auto|1.1|2|3>] [--timeout-ms <ms>] [--max-body-preview <bytes>] [--ca-file <path>] [--json]
```

### `nxc tools udp-probe`

验证直连或经由本地 SOCKS5 UDP ASSOCIATE 转发的 UDP 双向连通性（支持 NTP、DNS、STUN 三类探针；使用 `--socks5` 时 `--target` 必须为数值 IP `<ip:port>`，拒绝域名目标）。

```sh
nxc tools udp-probe --kind <ntp|dns|stun> [--target <host:port|ip:port>] [--socks5 <host:port>] \
  [--timeout-ms <ms: 默认 3000>] [--attempts <n: 默认 2>] [--json]
```

---

## 12. 环境变量

| 环境变量 | 适用范围 | 默认值与行为说明 |
| --- | --- | --- |
| `NEXUS_IO_BACKEND` | Linux（编译启用 `io-uring` 特性时） | 可选值：`auto`（默认）、`io_uring`（或 `uring`）、`epoll`。设为 `auto` 或未设置时，内核在启动阶段执行一次轻量内核探测（`io_uring_setup`）：内核支持且未被 seccomp 拦截时自动启用 `io_uring`；遇到 `ENOSYS`/`EPERM`/`EACCES`/`EINVAL`（如 Docker 默认 seccomp 配置或旧内核）时**无缝静默回退至 `epoll`**，无需切换二进制或重新编译。可通过 `nxd version --json` 中的 `backend` 字段确认实际生效值。 |
| `NEXUS_NO_WORKER_AFFINITY` | Linux（TCP 多 worker 模式，以及单/多 worker QUIC 宿主） | 默认未设置（混合架构 CPU 自动启用 P-Core 优先亲和性调度；注意 TUIC 和 Hysteria 2 共用的 `relay::quic_app::Host` 即使在 `workers 1` 下也会启动独立 worker 线程并调用亲和性绑定）。设为 `1` 或 `true` 时禁用 Linux 混合架构（Intel P-Core / ARM big.LITTLE）自动 worker 亲和性约束，保留操作系统默认调度策略。详见[并发与多线程架构](../architecture/concurrency.md#3-linux-混合架构-cpu-p-core-优先亲和性调度)。 |
| `NEXUS_WORKER_PIN_STRICT` | Linux（TCP 多 worker 模式，以及单/多 worker QUIC 宿主） | 默认未设置（默认将 worker 线程掩码限定至全部可用 P-Core 与继承亲和性的交集，避免多实例单核冲突；TUIC 和 Hysteria 2 共用的 `relay::quic_app::Host` 在 `workers 1` 下同样生效）。设为 `1` 时启用严格 1 对 1 单核绑定：按物理核首线程优先顺序（先全部物理核首线程、再 SMT 兄弟线程）结合进程 PID 加盐轮转分配核心；当 `NEXUS_NO_WORKER_AFFINITY` 生效、非异构拓扑或 `workers` 超出可用 P-Core 数时自动跳过。 |
| `SSL_CERT_FILE` / `SSL_CERT_DIR` | 全局 TLS 客户端 | 指定自定义系统根证书 PEM 文件或证书目录（`SSL_CERT_DIR` 仅 Unix）的**绝对路径**，供内置证书信任缓存加载。 |
| `HOME` | POSIX 上的 `service install --user` | 用于解析用户态服务单元安装路径（如 `~/.config/systemd/user` 或 `~/Library/LaunchAgents`）。 |
| `NEXUS_TUN_FD_SOCK` | 平台集成（内部） | 供上层宿主（如移动端/沙箱桥接）向内核传递预创建 TUN 文件描述符的内部控制 socket 路径。 |
| `<自定义变量名>` | `workspace seal-sync` / `open-sync` | 配合 `--passphrase-env <VAR>` 从环境变量读取同步加密口令，避免口令出现在进程命令行参数中。 |

---

## 13. 信号处理与进程生命周期

| 信号 / 事件 | 适用命令 | 行为 |
| --- | --- | --- |
| `SIGINT` / `SIGTERM`（Windows 使用 `Ctrl+C` 或命名事件 `Local\nexus-stop-<PID>`） | `run` | 停止接入新连接，在 `shutdown-grace-ms`（默认 `0`）内排空存量活跃会话，刷新日志与持久化状态并删除自建本地 socket 后退出。 |
| `SIGINT` / `SIGTERM` | `rule watch`、`provider watch` | 取消等待和正在进行的刷新。停止监视不会停止转发服务。 |
| `SIGHUP`（仅 POSIX） | `run` | 异步触发主配置热重载与日志文件重开（与控制面 `reload` 共用同一重载边界：可热切换变更零中断生效，涉及需重启边界的变更会记录 `restart_required` 与 `restart_reasons` 而保留旧运行时）。 |
| `SIGUSR1`（仅 POSIX） | `run --traffic-stats` | 立即向 `stderr` 打印所有监听器与活动连接的实时流量统计快照。 |
| `SIGPIPE`（仅 POSIX） | `run` | 进程运行期忽略，防止对端意外关闭连接或 splice 管道时终止进程。 |

---

## 14. 退出码

| 退出码 | 含义 | 典型场景 |
| --- | --- | --- |
| `0` | 成功或优雅退出 | `check` 校验通过、子命令执行成功、`run` 收到 `SIGINT`/`SIGTERM` 正常关闭。 |
| `1` | 运行时、配置、I/O 或断言失败 | 配置文件语法/语义错误、端口被占用、证书加载失败、控制面请求报错、`rule explain --expect-*` 断言失败。 |
| `2` | CLI 参数与用法错误 | 未知子命令或未知选项、互斥参数冲突（如同时指定 `-c` 与 `-C`）、缺少必填参数、在 `workspace seal-sync`/`open-sync` 中传入被禁止的 `--passphrase`。 |


### `nxc dashboard export`

```sh
nxc dashboard export /srv/nexus-dashboard
```

把 Web 控制台导出到新目录。让服务账号能读取文件，设置 `control` 的 `dashboard-root="/srv/nexus-dashboard"`。更新页面时先导出新目录，核对内容后再切换配置。转发内核继续提供控制接口与指标。

### `nxc acme`

```sh
nxc acme renew -c /etc/nexus/config.kdl
nxc acme watch -c /etc/nexus/config.kdl
```

在启用 ACME 的构建中，`renew` 检查证书是否到期并按需续签，`watch` 按配置持续运行。两者也可用 `-C` 指定配置目录。请让管理任务和内核使用同一份证书状态目录。首次签发成功前，使用该证书的监听器无法完成 TLS 握手。无人值守部署参见[打包与服务说明](../../packaging/README.md)。
