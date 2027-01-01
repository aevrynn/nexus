# Nexus 运行与管理命令

Linux 发行版的 `nxd` 提供运行、校验、管理和诊断命令。systemd 单元为 `nxd.service`。桌面程序 `nxui` 调用配置库处理工作区和导入，并用所选 `nxd` 执行完整配置检查。各平台的 `nxd --help` 列出当前构建提供的命令。详见[构建特性](../build/mcpp-workspace.md)。

> **相关参考**：[KDL 2.0 配置参考](../configuration/spec.md) · [顶层 `endpoints` 参考](../configuration/endpoints.md) · [HTTP 控制面与 `/metrics` 参考](control-api.md) · [本地 IPC (`NEXUS/1`) 参考](ipc.md) · [跨平台路径与隔离边界](../platform/cross-platform-os-boundaries.md) · [Linux Systemd 部署指南](../operations/linux-service.md)

## 目录

- [1. 全局参数与调用规范](#1-全局参数与调用规范)
- [2. 运行、校验与版本 (`run` / `check` / `version`)](#2-运行校验与版本-run--check--version)
- [3. 规则集工具 (`rule`)](#3-规则集工具-rule)
- [4. 本地控制面客户端 (`control`)](#4-本地控制面客户端-control)
- [5. 状态与缓存维护 (`state`)](#5-状态与缓存维护-state)
- [6. 密钥与证书生成 (`generate`)](#6-密钥与证书生成-generate)
- [7. 系统服务 (`service`)](#7-系统服务-service)
- [8. 网络诊断工具 (`tools`)](#8-网络诊断工具-tools)
- [9. 环境变量](#9-环境变量)
- [10. 信号处理与进程生命周期](#10-信号处理与进程生命周期)
- [11. 退出码](#11-退出码)

---

## 1. 全局参数与调用规范

```sh
nxd [-D <dir> | --directory <dir>]... <command> [args...]
nxd --version [--json]
nxd --help
```

| 全局参数 | 说明 |
| --- | --- |
| `-D <dir>`, `--directory <dir>` | 指定配置加载的工作目录。目录必须存在，重复指定时使用最后一个目录。该参数不改变进程的当前目录。 |
| `-V`, `--version` | 查询当前程序的版本，可附加 `--json`。 |
| `--help` | 输出顶层子命令帮助摘要。 |

---

## 2. 运行、校验与版本 (`run` / `check` / `version`)

### `nxd run`

加载原生 KDL 2.0 配置文件或配置目录，启动独立代理内核。策略组以 `member` 或 `members` 引用已经定义的出站。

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
| `--print-merged` | 校验通过后，将合并目录片段和宿主覆盖后的原生 KDL 写到标准输出。 |

### `nxd version`

显示二进制版本、目标架构、运行时 I/O 后端、C++ 标准与编译启用的特性开关。

```sh
nxd version [--json]
```

`nxd version --json` 返回版本、平台、I/O 后端及特性。Linux 桌面包中的私有内核可用完整路径 `/usr/lib/nexus-desktop/nxd version --json` 查询。

- `version`：语义化版本号（如 `"0.1.0"`）
- `os` / `arch`：目标操作系统与 CPU 架构（如 `"linux"` / `"x86_64"`）
- `backend`：当前进程实际选定的异步 I/O 后端（由运行时探测决定，例如 Linux 下为 `"io_uring"` 或 `"epoll"`，macOS 为 `"kqueue"`，Windows 为 `"iocp"`）
- `cpp_standard` / `cplusplus` / `compiler`：C++ 标准与编译器信息
- `features`：已编译启用的特性开关字符串数组（例如 `control-http`、`dns-fakeip`、`vless`、`io-uring` 等）

---

## 3. 规则集工具 (`rule`)

```sh
nxd rule <convert | merge | explain | fetch | watch> ...
```

### `nxd rule convert`

在 KDL、BEVE、SRS、NXMM 及常见文本规则列表格式之间执行离线转换与语义校验。

```sh
nxd rule convert [--overwrite] [--lenient] <in-format> <out-format> <input | -> <output | ->
```

- **支持的 `<in-format>`**：`kdl`、`beve`、`srs`（需启用 `srs` 编译特性）、`nxmm`、`json`、`domain-list`、`ipcidr-list`、`classical`、`adguard`
- **支持的 `<out-format>`**：`beve`、`kdl`、`nxmm`
- **`-` 路径**：输入或输出为 `-` 时分别读写 `stdin` / `stdout`。
- **`--overwrite`**：允许原子覆盖已存在的目标文件（默认拒绝覆盖已有文件以防误伤）。
- **`--lenient`**：在解析第三方文本格式时跳过无法识别的非致命行并输出告警，而不是立即失败。

### `nxd rule merge`

将多个不同来源、不同格式的规则集按顺序合并输出为单个规则集文件。

```sh
nxd rule merge [--overwrite] [--lenient] <out-format: beve|kdl|nxmm> <output | -> <format:path>...
```

示例：

```sh
nxd rule merge --overwrite beve merged.beve domain-list:direct-domains.txt ipcidr-list:cn-ip.txt kdl:custom.kdl
```

### `nxd rule explain`

基于主配置对单个流量请求和可选的 DNS 问题推演路由，支持 CI 断言。需要完全离线时传入已展开的原生配置。若传入含 HTTPS 订阅的管理清单，工具在推演前可能联网读取订阅。详细谓词语义见 [KDL 与 BEVE 规则集说明](../configuration/rule-sets.md)。

```sh
nxd rule explain <config.kdl> <inbound> <tcp|udp|icmp> <host[:port]> [options...] [key=value...]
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
nxd rule explain config.kdl mixed-in tcp api.example.com:443 \
  dns-qtype=AAAA source-ip=127.0.0.1 process-name=curl \
  --expect-outbound=proxy-auto
```

### `nxd rule fetch`

使用主配置中声明的具名 `http-clients` 通过 HTTPS 拉取远程规则集，支持 SHA-256 校验、ETag 条件请求缓存与离线缓存回退。

```sh
nxd rule fetch <config.kdl> <http-client-name> <https-url> <format: kdl|beve|srs|nxmm> <output> \
  [--sha256 <64-hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]

nxd rule fetch --clear-cache <abs-cache-dir>
```

### `nxd rule watch`

以固定间隔持续轮询拉取远程规则集，内容变更后通过校验并原子替换目标文件。

```sh
nxd rule watch <interval-ms: 100..86400000> <config.kdl> <http-client-name> <https-url> <format: kdl|beve|srs|nxmm> <output> \
  [--sha256 <64-hex>] [--cache-dir <dir>] [--ruleset-cache-max-bytes <bytes>] [--offline-cache]
```

---

## 4. 本地控制面客户端 (`control`)

通过 OS 原生本地 IPC（Linux/macOS Unix Domain Socket 或 Windows Named Pipe）直接操控运行中的 Nexus 进程，无需 Bearer Token。完整线规与安全模型见 [本地 IPC (`NEXUS/1`) 参考](ipc.md)。

```sh
nxd control <socket-path | pipe-name> [--server-uid <uid>] <subcommand> [args...]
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
| `probe-batch <tag>...` | 由 `nxd` 调度，最多同时探测四个出站，按完成顺序输出结果。有出站不可用或请求失败时返回 1。 |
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

## 5. 状态与缓存维护 (`state`)

对主配置 `state` 块声明的持久化状态目录与缓存目录进行离线检查与维护。

```sh
nxd state inspect     --config <file.kdl>
nxd state clear-cache --config <file.kdl> [--dns] [--rulesets]
nxd state reset       --config <file.kdl> --target <fakeip | selectors> --confirm
```

| 子命令 | 说明 |
| --- | --- |
| `inspect` | 检查状态目录、FakeIP 映射状态、策略组持久化文件与 DNS/规则集缓存占用。 |
| `clear-cache` | 清理持久化缓存；不带 `--dns`/`--rulesets` 时清理全部缓存。 |
| `reset` | 重置不可逆状态（FakeIP 池分配记录或已保存的策略组选择），必须显式附加 `--confirm`。 |

---

## 6. 密钥与证书生成 (`generate`)

使用内核内置加密原语（OS CSPRNG）离线生成各类协议所需的密钥、UUID 与自签证书。

```sh
nxd generate uuid
nxd generate reality-keypair
nxd generate mldsa65
nxd generate vless-enc
nxd generate wg-keypair
nxd generate ss2022-key [16 | 32]
nxd generate tls-selfsigned [--cn <common-name>] [--days <days>]
nxd generate ech-keypair [--public-name <hostname>]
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

## 7. 系统服务 (`service`)

### `nxd service`

为独立内核生成、安装或管理操作系统守护服务（Linux `systemd`、macOS `launchd`、Windows Service）。默认服务名为 `nxd`。macOS 的默认 `launchd` 标签为 `org.nexus.core.daemon`。

```sh
nxd service install   (--config <path> | -c <path>) [--name <svc>] [--binary <path>] [--workdir <dir>] \
                        [--log <path>] [--description <text>] [--user] [--output-dir <dir>] \
                        [--render-target systemd|launchd|windows|native] [--dry-run]
nxd service uninstall [--name <svc>] [--user] [--dry-run]
nxd service <start | stop | restart> [--name <svc>] [--user]
nxd service status [--name <svc>] [--user] [--json]
```

Linux 的 `nexus` 包附带 `nxd.service`、`nxd@.service` 和 `/usr/lib/sysusers.d/nexus.conf`。自行安装服务时，`nxd service install` 默认用同目录的 `nxd` 运行服务，也可用 `--binary` 指定内核绝对路径。管理工具包和桌面包都不安装 systemd 单元。详见 [Linux 系统服务](../operations/linux-service.md)和[跨平台路径](../platform/cross-platform-os-boundaries.md)。

---

## 8. 网络诊断工具 (`tools`)

工具支持 TCP 建连计时和指定出站的 HTTP/1.1、HTTP/2、HTTP/3 请求。图形客户端提供 UDP 连通性诊断和系统代理设置。

### `nxd tools connect`

测试到目标主机与端口的原始 TCP 建连耗时。

```sh
nxd tools connect <host:port> [--timeout-ms <ms>]
```

### `nxd tools fetch`

发起 HTTP/1.1、HTTP/2 或 HTTP/3 请求，并可选通过指定主配置中的某个具名出站（`-c` + `-o`）经代理链路执行实测。

```sh
nxd tools fetch <url> [-c <config.kdl> | --config <config.kdl>] [-o <outbound> | --outbound <outbound>] \
  [-X <GET|HEAD|POST> | --method <...>] [-d <body> | --body <body>] [-H "Header: Value" | --header "..."] \
  [--http <auto|1.1|2|3>] [--timeout-ms <ms>] [--max-body-preview <bytes>] [--ca-file <path>] [--json]
```

---

## 9. 环境变量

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

## 10. 信号处理与进程生命周期

| 信号 / 事件 | 适用命令 | 行为 |
| --- | --- | --- |
| `SIGINT` / `SIGTERM`（Windows 使用 `Ctrl+C` 或命名事件 `Local\nexus-stop-<PID>`） | `run` | 停止接入新连接，在 `shutdown-grace-ms`（默认 `0`）内排空存量活跃会话，刷新日志与持久化状态并删除自建本地 socket 后退出。 |
| `SIGINT` / `SIGTERM` | `rule watch` | 取消等待和正在进行的刷新。停止监视不会停止转发服务。 |
| `SIGHUP`（仅 POSIX） | `run` | 异步触发主配置热重载与日志文件重开（与控制面 `reload` 共用同一重载边界：可热切换变更零中断生效，涉及需重启边界的变更会记录 `restart_required` 与 `restart_reasons` 而保留旧运行时）。 |
| `SIGUSR1`（仅 POSIX） | `run --traffic-stats` | 立即向 `stderr` 打印所有监听器与活动连接的实时流量统计快照。 |
| `SIGPIPE`（仅 POSIX） | `run` | 进程运行期忽略，防止对端意外关闭连接或 splice 管道时终止进程。 |

---

## 11. 退出码

| 退出码 | 含义 | 典型场景 |
| --- | --- | --- |
| `0` | 成功或优雅退出 | `check` 校验通过、子命令执行成功、`run` 收到 `SIGINT`/`SIGTERM` 正常关闭。 |
| `1` | 运行时、配置、I/O 或断言失败 | 配置文件语法/语义错误、端口被占用、证书加载失败、控制面请求报错、`rule explain --expect-*` 断言失败。 |
| `2` | CLI 参数与用法错误 | 未知子命令或未知选项、互斥参数冲突（如同时指定 `-c` 与 `-C`）、缺少必填参数、在 `workspace seal-sync`/`open-sync` 中传入被禁止的 `--passphrase`。 |


### `nxd dashboard export`

```sh
nxd dashboard export /srv/nexus-dashboard
```

把 Web 控制台导出到新目录。让服务账号能读取文件，设置 `control` 的 `dashboard-root="/srv/nexus-dashboard"`。更新页面时先导出新目录，核对内容后再切换配置。转发内核继续提供控制接口与指标。
