# Nexus 独立内核 KDL 2.0 主配置权威规范

本文档为 Nexus 独立内核（`nexus`）主配置（`schema-version 1`）的权威总纲规范，与 `src/app/config/` 当前解析器源码 100% 一一对应。为便于逐字段查阅，完整配置手册按配置域拆分为 7 份互链规范：

| 配置手册 | 覆盖范围 |
| --- | --- |
| **[主配置总纲（本文档）](spec.md)** | KDL 2.0 语法基线、原始类型校验、多文件合并、容量策略、顶层全部节点、9 条自动脱糖规则、跨块 DAG 约束、热重载/重启边界矩阵与完整示例 |
| **[`inbounds` 18 类入站与 TUN 参考](inbounds.md)** | 共享 `ListenOptions`、`user-limits`、服务端 `tls` / REALITY、17 类代理/透明入站与用户态 `tun`（35+ 字段）逐字段详表与示例 |
| **[`outbounds`、传输层、策略组与 `proxy-providers` 参考](outbounds.md)** | 共享 `DialOptions`、客户端 `tls`/uTLS/ECH/REALITY/VLESS 加密、`websocket`/`httpupgrade`/`grpc`/`xhttp`/`multiplex`/`finalmask`、15 类叶出站、4 类策略组与节点提供源 |
| **[`dns`、`fake-ip` 与 `routing` 参考](dns-and-routing.md)** | 13 类 DNS 服务器、FakeIP、乐观缓存、DNS 规则/响应匹配/预定义记录、路由嗅探默认项、`sub-rule`、7 种路由动作与全部谓词 |
| **[顶层 `endpoints` 与 `certificate-providers` 参考](endpoints.md)** | 7 类 L3 端点（`wireguard`/`tailscale`/`openvpn-client`/`openvpn-server`/`openconnect`/`masque-client`/`masque-server`）、系统态 TUN 与 VPN DNS |
| **[`services`、`http-clients`、`log`、`state` 与 `control` 参考](services.md)** | 8 类常驻服务（`memory-watchdog`/`ssmapi`/`sni-demux`/`acme`/`reverse-tunnel`/`bridge`/`tor`/`derp-server`）及日志/状态/控制面/HTTP 客户端/证书/NTP 全字段详表 |
| **[规则集规范](rule-sets.md)** · **[配置示例目录](examples/README.md)** | `schema-version 2` 谓词规则集（9 种外部格式 + `inline`）、全部 40+ 谓词、BEVE/NXMM/SRS 离线互转与可校验 `.kdl` 示例 |

> **相关参考**：[CLI 参考](../reference/cli.md) · [HTTP 控制面参考](../reference/control-api.md) · [流式观测与 `/metrics`](../reference/control-api-streams.md) · [本地 IPC (`NEXUS/1`) 参考](../reference/ipc.md)

---

## 1. KDL 2.0 语法基线、原始类型校验与多文件加载

### 1.1 语法与严格校验
- **解析器**：固定采用 `glaze-kdl`（KDL 2.0）。布尔与空值必须使用 `#true` / `#false` / `#null`；支持 `//`、`/* ... */` 嵌套块注释及 `/-` 节点注释。
- **零类型注解与严格拒绝**：所有节点、参数与属性均**禁止** KDL 类型注解 `(tag)`；同一节点上的重复属性在 KDL 2.0 层以后者为准，但语义层严格拒绝未知节点、未知属性、重复标签、悬空引用、重复出现的单值子节点及已移除的历史字段。
- **加载管线**：读取文件或目录合并（`-C <dir>` 按文件名词典序拼接所有 `.kdl` + 可选 `--host-override <file>`）→ 语法脱糖（`normalize_groups`）→ 结构解析 → 跨块语义与 DAG 校验 → 原子装配。可通过 `nexus check -c config.kdl [--print-merged]` 离线校验并打印合并结果。
- **敏感凭据与基准目录**：所有密码、密钥、UUID、Bearer Token、私钥均通过 `*-file` 引用 `0600` 私有文件（Linux/macOS 校验属主权限与符号链接，Windows 校验显式 Owner/User SID DACL 与重解析点）。CLI `-D <dir>` 决定配置加载与运行期工作目录基准，配置字段要求绝对路径时必须提供规范绝对路径。

### 1.2 原始类型校验规则（`src/app/config/kdl_common.cpp`）

| 抽象类型 | 精确校验规则 |
| --- | --- |
| **标识名称（`valid_name`）** | `1..255` 字节，禁止包含 `\0`。 |
| **端点/主机名（`endpoint_name`）** | `1..253` 字节，仅允许可见 ASCII（`0x21..0x7e`）。 |
| **绝对路径（`absolute_path`）** | POSIX：以 `/` 开头且不含 `\0`；Windows：盘符 `C:\` / `C:/`、UNC `\\server\share` 或 `\\?\...`。 |
| **连接超时（`connect-timeout-ms`）** | 整数 `1..3600000` ms，所有出站/端点默认值均为 `10000`（10s）。 |
| **时长字符串（`parse_duration_ms`）** | `1..32` 字节，由 `<整数>[.<小数>](ms\|s\|m\|h)` 拼接（如 `"300ms"`、`"1.5s"`、`"1m30s"`），总值 `1..360000000` ms；用于 `route-options` 的 `fallback-delay` 时额外限制 `<= 60s`。 |
| **数值 IP（`numeric_ip`）** | 合法 IPv4 或无括号、无 zone ID（不含 `%`）的 IPv6 字面量。 |

### 1.3 容量策略（默认对齐 `sing-box`，保留 `0 = 无上限`）
- **配置实体与运行期容器无硬上限**：主配置与 `-C` 目录合并体积、`inbounds`、`outbounds`、`endpoints`、策略组、各协议 `users`、路由/DNS 规则与规则集引用、`dns.servers` / `dns.view`、`http-clients`、REALITY `server-name` / `short-id`、WireGuard `peer`，以及 QUIC / XUDP / SS-2022 UDP / Hysteria 2 UDP / AnyTLS / gRPC / WireGuard 多 peer 运行期会话容器均**不设人为硬编码数量上限**（仅受宿主内存与 OS 句柄约束）。
- **默认值对齐 `sing-box`**：如 `sessions-per-listener` 默认 `0`（不限）、`sniff-max-packets=16`、`sniff-max-bytes=65535`、`sniff-max-flows=0`（三者均支持设为 `0` 解除上限）、连接池 `max-sessions=0`、gRPC `max-concurrent-streams=0`、REALITY `max-time-difference=0`、Hysteria 2 默认 `congestion-control "bbr"`、DNS 保留上游 TTL。
- **规则容量**按输入来源和处理阶段计算。独立的路由与 DNS 规则不共享条数或正则状态配额。外部文件解压、单次子规则展开和单条正则仍有[防放大边界](rule-sets.md#13-防放大与解析安全边界srcnetrulesvalidatecpp)。

---

## 2. 顶层结构与进程级选项

主配置**必须**包含：`schema-version 1`、`role`、（`inbounds` 或 `endpoints` 至少声明其一）、`outbounds`（必须含且仅含一个 `direct`）与 `routing`（必须含 `final`）。顶层直接书写单数 `inbound` / `outbound` / `endpoint` 会被明确拒绝。

| 顶层节点 | 必填 | 次数 | 语法、默认值与约束 | 详细文档 |
| --- | --- | --- | --- | --- |
| `schema-version` | **是** | 恰好 1 | 固定整数 `1`（无属性、无子节点；独立于规则集 `schema-version 2`）。 | 本文 §2 |
| `role` | **是** | 恰好 1 | 字符串 `"client"` 或 `"server"`（仅校验存在性与枚举值，不限制启用组件组合）。 | 本文 §2 |
| `workers` | 否 | `0..1` | 默认 `1`。详见 [§2.1 `workers` 解析规则](#21-workers-解析规则srcappconfigworkerscpp)；含 `tailscale` 端点时上限为 `16`。 | 本文 §2.1 |
| `shutdown-grace-ms` | 否 | `0..1` | 整数 `0..30000`（未设置时常规停机默认 `0`，热换代监听器内部默认 `5000` ms）。 | 本文 §2 |
| `sessions-per-listener` | 否 | `0..1` | 无符号整数 `0..4294967295`（默认 `0` = 不限；低内存环境可按需设置每监听器活跃会话预算）。 | 本文 §2 |
| `tcp-splice-pipes` | 否 | `0..1` | 整数 `0..65535`（Linux `splice(2)` 管道池大小；Linux 运行期默认 `64`，`0` 禁用）。 | 本文 §2 |
| `certificate` | 否 | `0..1` | 全局回退 TLS 根证书库：`ca-file` / `store "system"\|"custom"`。 | [services.md](services.md#2-certificate-与-ntp) |
| `ntp` | 否 | `0..1` | 内置 SNTPv4 时钟偏移校准：`server` / `interval-ms` / `timeout-ms`。 | [services.md](services.md#2-certificate-与-ntp) |
| `log` | 否 | `0..1` | 结构化日志级别、格式、隐私脱敏、环形缓冲、分域级别与 `sink`（最多 4 路）。 | [services.md](services.md#3-log-结构化日志与环形缓冲) |
| `state` | 否 | `0..1` | 持久状态目录 `directory`、可清理缓存目录 `cache-directory`、FakeIP 落盘模式与缓存字节预算。 | [services.md](services.md#4-state-持久化状态与缓存预算) |
| `control` | 否 | `0..1` | 本地 IPC `socket` + `read-uid`、策略组状态目录、HTTP 控制面 `http-listen`、Bearer Token、`/metrics`、嵌入式 Web 控制台与流控上限。 | [services.md](services.md#5-control-本地-ipc-与-http-控制面) |
| `http-clients` | 否 | `0..1` | 具名出站 HTTP/1.1/H2/H3 客户端池与 `default "<name>"`。 | [services.md](services.md#6-http-clients-具名-http-客户端) |
| `proxy-providers` | 否 | `0..1` | 本地文件与远程 HTTPS 节点提供源（供策略组 `use` 引用）。 | [outbounds.md](outbounds.md#52-proxy-providers-节点提供源) |
| `certificate-providers` | 否 | `0..1` | 托管 TLS 证书提供者（`tailscale`，保留名 `acme` 对应 `services.acme`）。 | [endpoints.md](endpoints.md#3-配套-certificate-providers-与-vpn-dns) |
| `services` | 否 | `0..1` | 8 类常驻运维与基础设施服务。 | [services.md](services.md#1-services8-类常驻运维服务) |
| `dns` | 否 | `0..1` | 13 类 DNS 服务器、策略视图、FakeIP、乐观缓存与 DNS 规则/响应匹配。 | [dns-and-routing.md](dns-and-routing.md#1-dns-域名解析与-fakeip) |
| `inbounds` | 与 `endpoints` 二选一或共用 | `0..1` | 18 类入站监听器（含 `tun`）。无参数、无属性。 | [inbounds.md](inbounds.md) |
| `endpoints` | 与 `inbounds` 二选一或共用 | `0..1` | 7 类顶层 L3 隧道端点（用户态 / 系统态 OS TUN）。无参数、无属性。 | [endpoints.md](endpoints.md) |
| `outbounds` | **是** | `0..1` | 顶层拨号默认值、15 类叶出站（必须含 `direct`）与 4 类策略组。无参数、无属性。 | [outbounds.md](outbounds.md) |
| `routing` | **是** | 恰好 1 | `final`、`global-outbound`、`find-process`、`rulesets`、`sub-rule` 与有序 `rules`。 | [dns-and-routing.md](dns-and-routing.md#2-routing-路由引擎) |

### 2.1 `workers` 解析规则（`src/app/config/workers.cpp`）

`workers` 支持两种形式：

1. **显式正整数**：`workers <N>`（`1 <= N <= 4294967295`，**禁止**附带 `max=` 属性）。
   - 加载器自动计算宿主可用并行度 `H = min(hardware_concurrency, CPU 亲和核数, Linux cgroup v1/v2 CPU 配额向上取整)`（最小为 `1`）；若 `N > H`，则自动夹紧至 `H` 并记录告警。
2. **自适应字符串表达式**：`workers "auto" | "max" | "auto-<K>" | "max-<K>" [max=<M>]`
   - 可选属性 `max=<M>`（`1 <= M <= 4294967295`，唯一允许属性）。
   - `"auto"` / `"auto-<K>"`：基准 `base = min(H, P-Core 性能核数量)`（在异构大小核 CPU 上优先对齐性能核，避免把关键转发线程调度到能效核）。
   - `"max"` / `"max-<K>"`：基准 `base = H`（使用全部可用逻辑核）。
   - 最终值：`max(1, min(M, base > K ? base - K : 1))`。
3. **跨块限制**：当配置中存在任意 `tailscale` 端点时，解析后的 `workers` 必须 `<= 16`。

---

## 3. 自动脱糖与语法糖（9 条确定性展开规则）

配置加载器在结构解析前由 `normalize_groups()`（`src/app/config/groups.cpp`、`desugar.cppm`、`desugar_blocks.cppm`）执行 9 条确定性脱糖规则：

| # | 作用范围 | 语法糖写法 | 等价规范展开与约束 |
| --- | --- | --- | --- |
| 1 | `inbounds` / `outbounds` / `endpoints` | `<type> ["<tag>"] { ... }` | 展开为 `inbound\|outbound\|endpoint "<tag>" type="<type>" { ... }`（不可再重复写 `type=` 属性）。`inbounds` 省略 `<tag>` 时自动以 `<type>` 作标签（如 `tun { ... }` → `inbound "tun" type="tun"`）；`outbounds` 中 `direct` / `block` 省略 `<tag>` 默认取 `"direct"` / `"block"`（允许带 `display-name`）。 |
| 2 | `outbounds` / `endpoints` | `display-name="香港 01"` 或子节点 `display-name "香港 01"` | 提取至 `Config::outbound_display_names` 并从 AST 剥离。UTF-8 `<= 512` 字节，禁止 ASCII 控制字符（`< 0x20` 或 `0x7f`），不允许重复声明。 |
| 3 | `inbounds` / `outbounds` / `endpoints` 内任意深度 | `listen "127.0.0.1:7890"`、`server "[::1]:443"`、`fallback "1.1.1.1:443"`、`target "10.0.0.1:80"` | 仅当节点为 `listen`/`server`/`fallback`/`target` 且恰好 1 个字符串参数、无属性、无子节点时，展开为 `host="<host>" port=<u16>`。**注意**：不作用于顶层 `ntp`/`dns` 及 ShadowTLS 的 `handshake`（`handshake` 必须写 `host="..." port=...`）。 |
| 4 | `outbounds {}` 顶层 | 直接书写 `auto-detect-interface`、`interface`、`mark`、`network-type`、`network-strategy` | 自动提升为全局出站默认拨号参数并下发给未显式覆盖的 `direct`、DNS、非 detour 出站与端点。**禁止**加上 `default-` 前缀或写进 `routing {}`。 |
| 5 | `outbounds` 中 `vless` | 直接写子节点 `uuid-file "/abs/path"` | 展开为 `authentication { uuid-file "/abs/path"; }`（不可与 `authentication` 共存）。**仅 `vless` 出站支持**，`trojan`/`anytls`/`hysteria2`/`shadowtls`/`tuic`/`naive` 必须显式写 `authentication`。 |
| 6 | 策略组（4 类） | `members "a" "b" "c"`、`use "p1" "p2"` | 分别展开为多条 `member "a"; member "b"; ...` 与 `use "p1"; use "p2"; ...`。 |
| 7 | `http-clients {}` | `default "<client-name>"` | 提升为全局默认 HTTP 客户端（供 `rulesets` 远程规则集与 `proxy-providers` HTTP 源回退使用）。旧版 `client "<name>"` 子节点已被拒绝。 |
| 8 | `dns {}` | `servers { <type> "<name>" ... }`、`default "<srv>"`、`rulesets { <name> ... }`、`rules { - <pred> v1 v2 to="srv" rcode="..." }` | `servers` 展开为 `server "<name>" type="<type>"`；`default` 提升为全局默认域名解析器；`rulesets` 提升元数据子节点为属性；`rules` 中 `to=` → `server=`、`rcode=` → `predefined-rcode=` / `reject-rcode=`、无参布尔谓词补 `#true`、多参谓词展开为 `or {}`（多值 `rule-set` 复制为多条规则，不可与 `invert=#true`/`tag=`/`logic="or"` 同用）。 |
| 9 | `routing {}` | `rulesets { <name> ... }`、`sub-rule "<name>" { - ... }`、`rules { - <action\|pred> ... to="ob" invert=#true; - final "ob" }` | `to=` → `outbound=`；`invert=#true` 自动包装 `not {}`；`- final "<ob>"` 提升至 `routing { final "<ob>" }`；`sub-rule` 静态内联展开（最大嵌套深度 `8`、防环、每次顶层调用最多展开 `4,000,000` 项）；省略 `rules` 属性时自动注入 `sniff-timeout-ms=300 unknown="skip" udp=#true`。 |

---

## 4. 跨块依赖、校验不变量与 UDP 能力矩阵

加载器在 `src/app/config/dependencies.cpp` 与 `config.cpp` 执行全图强校验：

1. **全局唯一命名空间**：`direct`、`block`、全部 13 类代理出站、4 类策略组及全部 7 类 `endpoints` 共享唯一 `<tag>` 命名空间，禁止重名。
2. **未引用叶出站拒绝**：除 `direct`、`block` 与 `endpoints` 外，每个物理代理叶出站**必须**被至少一处引用（`routing.final`、`routing.global-outbound`、某条路由规则、某个策略组、某个 `detour`、某个 `http-client` 或某个 DNS `detour`），否则加载报错。
3. **统一无环 DAG 校验**：跨策略组成员、出站/端点 `detour` 与 `bootstrap-resolver`、DNS `domain-resolver` 与 `detour`、DNS `view` 构建统一依赖图（最大 `131,072` 节点、`2,097,152` 边），存在任何环路即拒绝加载。入站 `detour` 另做独立无环校验（禁止自指、禁止指向 `tun`）。
4. **`detour` 约束**：
   - 出站/端点的 `detour` 目标不能为 `block`，也不能为自动策略组（`fallback` / `url-test` / `load-balance`），仅允许叶出站、可路由端点或手动 `selector`。
   - **凡配置了 `detour` 的出站或端点，严禁再设置任何底层物理套接字选项或 `tcp-fast-open`**（这些物理选项应配置在最外层落地出站上）。
   - **数据报（UDP）`detour` 要求**：`hysteria2`（经非 `direct`）、`tuic`、`masque`、`naive`（`h3`）、`http-connect`（`udp #true` / `h3`）、`shadowsocks`（`udp-mode "native"`）、`masque-client` 端点以及 `udp`/`quic`/`https3` DNS 若设置 `detour`，目标必须具备 UDP 转发能力。`socks5` 出站启用 `udp #true` 时仅允许直连或 `detour "direct"`。
5. **全局 `certificate` 自动回退**：顶层声明 `certificate { ca-file ... }` 或 `certificate { store "system" }` 后，会自动填充所有未显式填写 `ca-file` 的客户端 TLS 出站（排除 VLESS REALITY 与 MASQUE `remote-public-key`）、VPN/MASQUE/Tailscale 端点、`http-clients` 及策略组 HTTPS 探活。回退后仍为空则拒绝加载。
6. **端口与设备防冲突**：同一 `(netns, port, ipv6)` 上相同协议（TCP/UDP）若绑定地址相同或含通配地址（`0.0.0.0`/`::`）则拒绝加载；Unix Socket 路径不可重复；所有 `tun` 入站与 `system #true` 端点的 `interface-name`（及 `device-fd`）不可冲突。
7. **出站 UDP 能力矩阵（`udp_capability.cpp`）**：
   - **始终支持 UDP**：`direct`、`vless`、`trojan`、`anytls`、`snell`、`tuic`、`masque` 及所有可路由 `endpoints`（注意 `tailscale` 仅在 `system #false` 时可路由）。
   - **按配置支持 UDP**：`shadowsocks`（配置 `udp-over-tcp "v2"` 或 `udp-mode "native"`）、`hysteria2`（`quic { udp #true }`，默认开启）、`naive`（`protocol` 为 `h3`/`quic`）、`socks5`（`udp #true`）。
   - **不支持 UDP**：`block`、`shadowtls`、`ssh`、`http-connect`（在路由/策略组 UDP 选路能力判定中返回不支持）。

---

## 5. 热重载与重启边界矩阵

触发 `SIGHUP`、`nexus control <sock> reload` 或 HTTP `POST /v1/reload` 时，内核按 `src/app/config/reload.cpp` 计算 4 级规范身份指纹（`full` / `tun_live` / `dns_policy` / `process`），自动选择最小影响的热切换路径；若命中需重启边界，内核**保留旧运行时继续服务**，记录 `restart_required=true` 与 `restart_reasons[]`（可通过 `GET /v1/health`、`GET /v1/status`、`GET /v1/operations/{id}` 或 IPC `status`/`operation <id>` 观测）。

> **接口返回契约提示**：本地 IPC `reload` 始终异步入队并返回 `id=<op_id> state=pending`；HTTP `POST /v1/reload` 在入队热重载或检测到需重启边界时返回 **`202 Accepted`**（JSON 中携带 `"state": "pending"`、`"restart_required": true|false` 与 `"restart_reasons": [...]`），仅在重载不可用或并发忙碌时返回 `409 Conflict`（详见 [HTTP 控制面参考](../reference/control-api.md)）。

| 运行模式 / 变更级别 | 可热重载范围（`restart_required: false`） | 必须重启进程范围（`restart_required: true`） |
| --- | --- | --- |
| **全模式始终可热重载** | • `log` 级别、`ring-level`、`ring-capacity`、`format`、`timestamp`、`privacy`、`domain-levels`（在不触发非法 sink 变更前提下）与日志重开<br>• 任意出站/端点 `display-name`<br>• `selector { selected }` 变更（前提是不改变正在运行的 `detour` 目标，且不为 `final`/`global-outbound` 选中 `block`） | • 更改不兼容的日志 `sink` 组合<br>• 在非 TCP 可换代模式修改策略组 `members` / 组类型 / `probe-*` |
| **TCP / DNS 可换代模式**（纯可换代 TCP/SS-UDP/DNS 监听器，无 TUN） | • 增删或修改可换代 `inbounds`（预建绑定新代监听器 → 原子切换接入 → 旧连接在 `shutdown-grace-ms` [重载默认 `5000` ms] 内排空）<br>• `outbounds`、叶节点凭据、`proxy-providers` 刷新、策略组变更<br>• `routing` 规则/规则集/默认出站与 `dns` 规则/服务器/策略变更 | • `workers`、`control`（`socket`/`read-uid`/`http-listen` 等）、`state`、`ntp`、`services`、`direct { network }`、`shutdown-grace-ms`、`sessions-per-listener`、`tcp-splice-pipes`<br>• `system #true` 端点及其凭据、Snell 重放密钥变更<br>• 增删不可热换代监听器（如 `tun`、QUIC 监听器）或非兼容 `dns { listen }` 变更 |
| **Routed TUN 模式**（含 `tun` 入站） | • `routing` 规则、内联/本地/远程规则集与 `global-outbound`（不含涉及内核路由的 `route-address-set` / `strict-route` DNS 劫持元组变更）<br>• 已有 `dns` 时的 `dns` 规则、服务器、策略、`edns`、`disable-cache`、`optimistic-cache-seconds` | • 从无到有新增 `dns`、`dns { listen }`、`dns { fake-ip }`、`dns { reverse-mapping }`、`dns { cache-capacity / cache-max-bytes }`<br>• `tun` 设备参数、`tun-strict-route-dns-hijack`、`tun-route-sets`、`outbounds` 顶层拨号默认值、出站凭据及任何 `inbounds`/`outbounds`/`endpoints` 结构变更 |
| **其他模式**（如纯 UDP/QUIC 入站） | • 仅 `log`、`display-name`、`selector { selected }` | • 其他任意配置或出站凭据变更 |

---

## 6. 端到端完整配置示例

### 6.1 现代桌面/路由客户端（TUN + FakeIP + REALITY + Hysteria 2 + 策略组 + 控制面）

```kdl
schema-version 1
role "client"
workers "auto"
shutdown-grace-ms 5000

certificate {
    store "system"
}

state {
    directory "/var/lib/nexus"
    cache-directory "/var/cache/nexus"
    fakeip-crash-mode "range-reserve"
    dns-cache-max-bytes 4194304
    ruleset-cache-max-bytes 67108864
}

log {
    level "info"
    ring-level "debug"
    ring-capacity 2048
    format "text"
    timestamp "rfc3339"
    privacy "redacted"
    sink "stderr"
}

control socket="/run/nexus/control.sock" \
        http-listen="127.0.0.1:9090" \
        dashboard-root="embedded" \
        metrics=#true

http-clients {
    default "direct-h2"
    direct-h2 {
        outbound "direct"
        protocol "h2"
        timeout-ms 15000
    }
}

dns {
    listen host="127.0.0.1" port=5353
    servers {
        local "sys"
        https "cf-doh" host="1.1.1.1" port=443 server-name="cloudflare-dns.com" detour="proxy"
    }
    fake-ip server="cf-doh" ipv4-pool="198.18.0.0/16" ipv6-pool="2001:2::/48" ttl-seconds=60
    strategy "prefer_ipv4"
    optimistic-cache-seconds 3600
    reverse-mapping #true
    default "sys"
    final "cf-doh"
}

inbounds {
    mixed "local" {
        listen "127.0.0.1:7890"
        authentication "none"
    }
    tun "system" {
        interface-name "nexus0"
        inet4-address "198.19.0.1/32"
        inet6-address "fd00:19::1/128"
        mtu 0
        auto-route #true
        strict-route #true
        route-exclude-private #true
        udp-mapping "address-port-dependent"
        udp-filtering "address-port-dependent"
        dns-hijack-tcp #true
    }
}

outbounds {
    auto-detect-interface #true
    direct
    block

    vless "hk-reality" display-name="香港 REALITY" {
        server "203.0.113.10:443"
        uuid-file "/etc/nexus/hk.uuid"
        flow "xtls-rprx-vision"
        tls {
            server-name "www.example.com"
            fingerprint "chrome"
            reality {
                public-key "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                short-id "0123456789abcdef"
            }
        }
    }

    hysteria2 "jp-hy2" display-name="日本 Hysteria2" {
        server "203.0.113.20:443"
        authentication { password-file "/etc/nexus/jp-hy2.pass" }
        tls {
            server-name "hy2.example.com"
            verify #true
        }
        quic {
            salamander-password-file "/etc/nexus/jp-hy2.salamander"
            congestion-control "bbr"
            send-bps 100000000
            receive-bps 500000000
            ports "20000-25000"
            hop-interval-ms 30000
        }
    }

    url-test "auto-best" display-name="自动测速" {
        members "hk-reality" "jp-hy2"
        probe-url "https://www.gstatic.com/generate_204"
        probe-expected-status 204
        probe-interval-ms 180000
        tolerance-ms 50
    }

    selector "proxy" display-name="主代理" {
        members "auto-best" "hk-reality" "jp-hy2" "direct"
        selected "auto-best"
    }
}

routing {
    global-outbound "proxy"
    final "proxy"
    find-process #true
    rules sniff-timeout-ms=300 sniff-max-packets=16 sniff-max-bytes=65535 sniff-max-flows=0 {
        - protocol "dns" action="hijack-dns"
        - inbound "system" action="sniff"
        - ip-is-private action="bypass"
        - domain-suffix "example.org" action="route-options" tls-record-fragment=#true fallback-delay="300ms"
    }
}
```

更多单协议入站/出站、传输层、DNS 响应规则、L3 端点与服务端配置请直接查阅顶部表格对应的专项参考手册及 [配置示例目录](examples/README.md)。
