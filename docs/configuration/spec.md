# Nexus 独立内核 KDL 2.0 配置参考

本文档为 Nexus 独立内核（`nexus`）主配置（`schema-version 1`）的权威规范参考，涵盖 KDL 2.0 语法基线、自动脱糖、全部顶层块、18 种入站、15 种叶出站与 4 种策略组、7 类顶层 `endpoints`、路由与 13 类 DNS 引擎、跨平台 TUN、持久化状态、日志、控制面、节点提供源、证书提供者、运维服务及热重载重启边界矩阵。所有节点名、属性与取值范围均与 `src/app/config/` 当前源码一一对应。

> **相关参考**：[顶层 `endpoints` 与 L3 隧道参考](endpoints.md) · [CLI 参考](../reference/cli.md) · [HTTP 控制面与 `/metrics` 参考](../reference/control-api.md) · [本地 IPC (`NEXUS/1`) 参考](../reference/ipc.md) · [KDL 与 BEVE 规则集说明](rule-sets.md) · [配置示例目录](examples/README.md)

## 目录

- [1. KDL 2.0 语法基线、容量策略与多文件加载](#1-kdl-20-语法基线容量策略与多文件加载)
- [2. 顶层结构与进程级选项](#2-顶层结构与进程级选项)
- [3. 自动脱糖与语法糖](#3-自动脱糖与语法糖)
- [4. `inbounds` 入站参考](#4-inbounds-入站参考)
- [5. `outbounds` 出站、`endpoints` 与策略组参考](#5-outbounds-出站endpoints-与策略组参考)
- [6. `routing` 路由与规则集](#6-routing-路由与规则集)
- [7. `dns` 域名解析与 FakeIP](#7-dns-域名解析与-fakeip)
- [8. `tun` 虚拟网卡与透明路由](#8-tun-虚拟网卡与透明路由)
- [9. `state` 持久化状态与缓存预算](#9-state-持久化状态与缓存预算)
- [10. `log` 结构化日志与环形缓冲](#10-log-结构化日志与环形缓冲)
- [11. `control` 本地 IPC 与 HTTP 控制面](#11-control-本地-ipc-与-http-控制面)
- [12. `http-clients`、`proxy-providers`、`certificate-providers` 与 `services`](#12-http-clientsproxy-providerscertificate-providers-与-services)
- [13. 热重载与重启边界矩阵](#13-热重载与重启边界矩阵)
- [14. 完整配置示例](#14-完整配置示例)

---

## 1. KDL 2.0 语法基线、容量策略与多文件加载

- **UTF-8 KDL 2.0**：解析器锁定为 `glaze-kdl`；布尔与空值使用 `#true` / `#false` / `#null`；支持 `//`、`/* ... */` 与 `/-` 注释。
- **严格校验与零历史兼容**：重复属性按 KDL 2.0 以最后值为准；语义层拒绝未知节点、未知属性、重复标签、悬空引用及已移除的废弃字段。敏感凭据优先使用 `*-file` 指向 `0600` 私有文件；`-D <dir>` 决定相对路径解析基准。
- **加载管线**：读取文件/目录合并（`-C <dir>` 词典序合并 + 可选 `--host-override <file>`）→ 脱糖 → 解析 → 语义与交叉引用校验 → 原子装配。`nexus check -c config.kdl [--print-merged]` 可离线校验。
- **无硬上限配置容量（默认对齐 `sing-box`）**：主配置文件与目录合并体积、以及 `inbounds`、`outbounds`、`endpoints`、策略组、各协议 `users`、路由/DNS 规则与规则集引用、`dns.servers` / `dns.view`、`http-clients`、REALITY `server-name` / `short-id`、WireGuard `peer` 等运维配置实体与运行期会话/子流容器（QUIC、XUDP、SS-2022 UDP、Hysteria 2 UDP、AnyTLS、gRPC、WireGuard 多 peer）均**不设人为硬编码数量上限**（仅受宿主内存与操作系统句柄约束）；运行期资源阈值（如 `sessions-per-listener`、`sniff-max-*`、连接池 `max-sessions`、`max-concurrent-streams`）及协议默认值（REALITY `max-time-difference-seconds` 默认 `0`、Hysteria 2 默认 `congestion-control "bbr"`、DNS 响应缓存保留上游 TTL）均默认对齐 `sing-box` 并支持 `0` 解除上限（按用户细粒度限额见下方 `user-limits` 语义）。外部二进制/远程规则集（KDL/BEVE/SRS）保留防 zip-bomb 解析保护（单文件 `256 MiB`）。

---

## 2. 顶层结构与进程级选项

主配置**必须**包含 `schema-version 1`、`role`、（`inbounds` 或 `endpoints` 至少声明其一）、`outbounds`（必须含 `direct`）与 `routing`（必须含 `final`）。旧版单数顶层 `inbound` / `outbound` / `endpoint` 已移除并会被拒绝。

| 顶层节点 | 必填 | 语法与约束 |
| --- | --- | --- |
| `schema-version` | 是 | 固定整数 `1`（与规则集 `schema-version 2` 独立版本化）。 |
| `role` | 是 | `"client"` 或 `"server"`，校验与启用组件角色一致。 |
| `workers` | 否 | 正整数（自动夹紧至宿主可用并行度 `H`）或 `"auto"` / `"max"` / `"auto-<K>"` / `"max-<K>"`（可选 `max=<M>`；异构 CPU 下 `"auto"` 优先对齐性能核 P-Core 数量，`"max"` 使用全部逻辑核 `H`）；含 `tailscale` 端点时上限为 `16`。 |
| `shutdown-grace-ms` | 否 | 优雅停机排空毫秒数，`0..30000`（默认 `0`；统一监听器热换代内部默认 `5000` ms）。 |
| `sessions-per-listener` | 否 | 每监听器最大活跃会话预算，非负整数（**默认 `0` = 不限**，与 `sing-box` 对齐；低内存环境可按需显式指定上限）。 |
| `tcp-splice-pipes` | 否 | Linux `splice(2)` 管道池大小，`0..65535`（Linux 默认 `64`，`0` 禁用）。 |
| `certificate` | 否 | 全局 TLS 根证书库：`certificate { ca-file "/path/ca.pem"; store "system"\|"custom"; }`。 |
| `ntp` | 否 | 内置 SNTPv4 时钟偏移校准：`ntp { server host="pool.ntp.org" port=123; interval-ms 1800000; timeout-ms 5000; }`。 |
| `log` / `state` / `control` | 否 | 分别见 [§10](#10-log-结构化日志与环形缓冲)、[§9](#9-state-持久化状态与缓存预算)、[§11](#11-control-本地-ipc-与-http-控制面)。 |
| `http-clients` / `proxy-providers` / `certificate-providers` / `services` | 否 | 具名 HTTP 客户端、节点提供源、证书提供者（`tailscale`）与运维服务（见 [§12](#12-http-clientsproxy-providerscertificate-providers-与-services)）。 |
| `dns` | 否 | 13 类 DNS 服务器、规则、视图、FakeIP 与乐观缓存（见 [§7](#7-dns-域名解析与-fakeip)）。 |
| `inbounds` / `endpoints` | 二选一或共用 | 18 类入站监听器（[§4](#4-inbounds-入站参考)）与 7 类顶层 L3 端点（[endpoints.md](endpoints.md)）。 |
| `outbounds` / `routing` | 是 | 拨号默认项、15 类叶出站与 4 类策略组（[§5](#5-outbounds-出站endpoints-与策略组参考)）；规则集、子规则与路由表（[§6](#6-routing-路由与规则集)）。 |

---

## 3. 自动脱糖与语法糖

配置加载器在结构校验前执行确定性脱糖（`src/app/config/desugar*.cppm`、`groups.cpp`）：

1. **地址端口简写**：`listen`、`server`、`fallback`、`target`（含 `endpoints` 内部）支持单字符串 `"127.0.0.1:7890"` 或 `"[::1]:7890"` 简写。
2. **容器简写与默认命名**：`inbounds` / `outbounds` / `endpoints` 均支持 `<type> "<tag>" { ... }` 简写；`inbounds` 省略名称时默认以类型名作标签；`outbounds` 中可极简写 `direct` / `block`；`certificate-providers` 支持 `tailscale "<tag>" endpoint="<ep>"`。
3. **出站拨号默认值提升**：在 `outbounds {}` 顶层直接声明 `auto-detect-interface`、`interface`、`mark`、`network-type`、`network-strategy`，自动下发为未显式覆盖出站的默认拨号参数。
4. **显示名（`display-name`）**：任意出站、端点或策略组均可通过属性或子节点声明 `display-name`（UTF-8，`<= 512` 字节，禁止控制字符），脱糖期提取且不触发重载重启，直透 `/v1/*` 控制面。
5. **多参展开与单用户简写**：`members "a" "b"` 与 `use "sub-a" "sub-b"` 自动展开；单用户 `vless` 支持直接写 `uuid-file "/path/uuid"`。

---

## 4. `inbounds` 入站参考

### 支持的 18 种入站类型

> 已移除过时弱安全协议 `SOCKS4` / `SOCKS4a` 与 `smux-v1`；服务端入站 TLS 严格执行纯 **TLS 1.3**。

| 入站类型 | 方向 / 承载 | 关键特性与专有字段 | 编译特性 |
| --- | --- | --- | --- |
| `socks5` | TCP + UDP ASSOCIATE | `listen`、可选 `users` 用户名/密码认证（回环允许显式无认证） | 基础图 |
| `mixed` | SOCKS5 + HTTP/1.1 | 单端口同时处理 SOCKS5（TCP/UDP）与 HTTP CONNECT / 正向代理 | 基础图 |
| `http` | HTTP/1.1 / H2 / H3 | 明文 H1 或启用 `tls` 升级现代 H2/H3（含 `connect-udp`），Basic 认证与 16 KiB 头上限 | 基础图 / `naive` |
| `fixed-tcp` | 固定目的 TCP | `listen`（TCP 或 Unix Socket `unix-path="/..."` / `"@abstract"`）、`target` | 基础图 |
| `fixed-udp` | 固定目的 UDP | `listen`、`target`、`udp-timeout-ms` | 基础图 |
| `vless` | TCP + UDP / XUDP | 多用户 `users`、`tls` / `reality`（`private-key-file` 同时支持 Base64URL 与 64 位 Hex，`max-time-difference-seconds` 默认 `0` 关闭，含 `mldsa65-seed-file`）、`decryption`（`mlkem768x25519plus.<native\|xorpub\|random>.<N>s.<base64url-keys>`，支持无 TLS 或叠层，不可与 `vision`/`grpc`/`xhttp` 混用）、`finalmask`（TCP `fragment`/`header`）、`flow "xtls-rprx-vision"`（与 `sing-box`/`Xray` 对齐：单连接带 Vision flow 走 Vision，无 flow 的普通 TCP/UDP/XUDP 自动平滑兼容）、传输 `httpupgrade`/`ws`/`grpc`（`max-concurrent-streams` 默认 `0` 不限）/`xhttp`、`multiplex`（`smux-v2`/`h2mux`） | `vless` / `grpc-vless` / `xhttp-vless` |
| `shadowsocks` | TCP + 原生 UDP + UoT v2 | 仅 SS-2022（`2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}`）、多用户 EIH、`udp-over-tcp "v2"`、`multiplex` | `ss2022` |
| `trojan` | TCP + 流内 UDP | 密码认证、`tls`、传输 `ws`/`httpupgrade`/`grpc`、`fallback`/`masquerade` | `trojan` |
| `anytls` | TCP + 子流复用 | 密码认证、`tls`、默认不限并发子流、支持叠加 `ws`/`httpupgrade`/`grpc` | `anytls` |
| `hysteria2` | QUIC TCP + UDP | 密码认证、`obfs "salamander"`、`brutal` 带宽上限（常规拥塞控制默认 `bbr`）、`masquerade` | `hy2-cli` |
| `snell` | Snell **v5 / v6** TCP + UDP | `version 5\|6`、`psk-file`、`user-file`/`userkey-file` 或多用户 `users { user "<name>" user-file="..." }`、`replay-window-seconds`；v5 支持 `obfs-mode "none"\|"http"\|"tls"`；v6 支持 `mode "default"\|"unshaped"\|"unsafe-raw"` | `snell` |
| `masque` | HTTP/3 `CONNECT-UDP` | `authority`、`authentication { bearer-file ... }`、`allow`（L3 `CONNECT-IP` 服务端已统一至顶层 `endpoints { masque-server }`） | `masque-cli` |
| `naive` | H2 / H3 `CONNECT` + `CONNECT-UDP` | Basic 认证、`tls`、双向 `padding` 抗流量分析填充 | `naive` |
| `shadowtls` | ShadowTLS v3 TCP | 外层伪装 TLS 握手（`handshake` cover 服务）+ 内层载荷透传 | `shadowtls-proxy` |
| `tuic` | TUIC v5 QUIC | UUID + 密码认证、原生数据报或流式 UDP、`congestion-control`（默认 `cubic`）、`finalmask`（UDP 遮罩） | `tuic` |
| `redirect` | Linux 透明 TCP | 基于 `SO_ORIGINAL_DST` 获取原始目的地址 | 基础图（Linux） |
| `tproxy` | Linux 透明 TCP + UDP | `IP_TRANSPARENT`，`udp #true` 开启透明 UDP（支持源/网关 MAC 与 DSCP 识别） | 基础图 / `tproxy-udp` |
| `tun` | 用户态 L4 Routed TUN | 详见 [§8 `tun` 虚拟网卡与透明路由](#8-tun-虚拟网卡与透明路由) | `tun-inbound` |

- **共享监听与配额**：`bind-interface`、`routing-mark`、`netns`、`tcp-fast-open`、`multipath-tcp`、`reuse-addr`、`udp-fragment`、`udp-timeout-ms`、`detour`、`tcp-keepalive`；多用户入站支持 `user-limits { connections; streams; byte-quota; bytes-per-second; burst-bytes; }`（省略某字段表示不限；对 `connections` / `streams`（上限 `65536`）或 `byte-quota` 显式设为 `0` 表示零配额即拒绝全部流量；`bytes-per-second` 与 `burst-bytes` 须为正整数）。
- **共享服务端 TLS**：`certificate-file` + `private-key-file`（支持 `cert-hot-reload`），或互斥的 `certificate-provider "<tag>"`（引用 `acme` 或顶层 `certificate-providers` 声明的 `tailscale` 证书提供者）；另支持 `ech-key-file`、`alpn` 及服务端 mTLS `client-ca-file` / `verify-client-certificate`。

---

## 5. `outbounds` 出站、`endpoints` 与策略组参考

### 15 种叶出站类型

> L3 VPN / Mesh 隧道（`wireguard`、`tailscale`、`openvpn`、`openconnect`）已从 `outbounds` 移除，统一迁入顶层 **`endpoints {}`**（见下文与 [endpoints.md](endpoints.md)）。

| 出站类型 | 传输与核心能力 | 关键专有字段 | 编译特性 |
| --- | --- | --- | --- |
| `direct` | 原生 TCP/UDP 直连 | `network strategy="require\|prefer\|fallback\|hybrid"`、绑定/mark/`netns`/`protect-path` | 基础图 |
| `block` | 终止连接（黑洞/拒绝） | 无必填字段，可直接写 `block` | 基础图 |
| `vless` | TCP + UDP（`xudp`/`packetaddr`/`fixed`） | `server`、`uuid-file`、`tls`/`reality`（含 `mldsa65-verify`）、`encryption`（`mlkem768x25519plus.<native\|xorpub\|random>.<1rtt\|0rtt>.<base64url-keys>`，上限 65536B，`"none"` 关闭）、`finalmask`（TCP `fragment`/`header`）、`flow "xtls-rprx-vision"`、uTLS `fingerprint`、`ech-config-file`/`ech-dns`、`tls-fragment`、传输 `ws`/`httpupgrade`/`grpc`/`xhttp`、`packet-encoding`、`multiplex` | `vless` / `grpc-vless` / `xhttp-vless` |
| `shadowsocks` | SS-2022 TCP + 原生 UDP / UoT v2 | `server`、`method`（`2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}`）、`password-file`/`key-file`、`identity-key-file`（EIH）、`udp-over-tcp "v2"`、`udp-mode "native"`、`multiplex` | `ss2022` |
| `trojan` | TLS TCP + 流内 UDP | `server`、`password-file`、`tls`、`finalmask`（TCP）、可选 `ws`/`httpupgrade`/`grpc` | `trojan` |
| `anytls` | TLS 子流池复用 | `server`、`password-file`、`tls`、`finalmask`（TCP）、`max-sessions`（默认 `0` 不限）、`min-idle`（默认 `0`）、`idle-timeout-ms`、`check-interval-ms` | `anytls` |
| `hysteria2` | QUIC TCP + UDP | `server`、`password-file`、`obfs "salamander"`、`up-mbps`/`down-mbps`、`congestion-control`（默认 `bbr`）、端口跳跃（`ports`/`hop-interval-ms`/`hop-interval-max-ms`）、`lazy-tcp-response`、`connection-reuse`、`quic` 窗口、`tls`（含 ECH） | `hy2-cli` |
| `tuic` | TUIC v5 QUIC | `server`、`uuid-file`、`password-file`、`udp-over-stream`、`congestion-control`（默认 `cubic`）、`zero-rtt-handshake`、`heartbeat-ms`、`tls`（含 ECH）、`finalmask`（UDP） | `tuic` |
| `naive` | H2 / H3 `CONNECT` + 双向 padding | `server`、`username`/`password-file`、`protocol "h2"\|"h3"\|"both"`、`padding #true`、`extra-header`、`tls` | `naive` |
| `snell` | Snell **v4 / v6** TCP + UDP | `server`、`version 4\|6`、`psk-file`、`user-file`/`userkey-file`；v4 支持 `obfs-mode`/`obfs "none"\|"http"\|"tls"` + `obfs-host` + `obfs-uri`（仅 HTTP）；v6 支持 `mode "default"\|"unshaped"\|"unsafe-raw"`（禁止 `obfs-*`）；`reuse`、`tcp-fast-open`、`multiplex` | `snell` |
| `shadowtls` | ShadowTLS v3 TCP 承载 | `server`、`password-file`、`strict-tls13`、`tls`（常作为下层 `detour`） | `shadowtls-proxy` |
| `socks5` | SOCKS5 TCP + UDP | `server`、可选认证、`udp #true` | 基础图 |
| `http-connect` | HTTP/1.1/2/3 CONNECT | `server`、可选 Basic 认证、`http-version`、`tls`（支持 `key-exchange` 与浏览器指纹默认 PQ） | 基础图 / `http-connect-tls` |
| `masque` | HTTP/3 `CONNECT-UDP` 代理 | `server`、`authority`、`protocol`、`path`、`header`、`authentication { bearer-file ... }`、`tls`（含 ECH 与独立 SPKI 公钥固定 `remote-public-key`） | `masque-outbound` |
| `ssh` | SSHv2 `direct-tcpip` 多路复用 | `server`、`user`、`password-file`/`private-key-file`、`private-key-passphrase-file`、`host-key-sha256`、`client-version`、`cipher` | `ssh` |

### 顶层 `endpoints`（7 类 L3 端点）

全部 L3 隧道统一声明在主配置顶层 `endpoints { ... }`，可路由端点与 `outbounds` 共享 tag 命名空间（完整字段与示例见 [顶层 `endpoints` 参考](endpoints.md)）：

| 端点类型 | 方向 / 形态 | 关键能力与配套生态 |
| --- | --- | --- |
| `wireguard` | 可路由（用户态 / `system` TUN） | 多 `peer`（无硬上限）、WARP `reserved`、`listen-port`、`on-demand`、`detour` |
| `tailscale` | 可路由（用户态 / `system` TUN） | 零静态 Pin 自动引导（`control-url` 默认官方控制面，自动解析/拉取公钥与动态 `DERPMap`）、多实例、配套 `dns` `tailscale` 与 `certificate-provider` `tailscale` |
| `openvpn-client` | 可路由（用户态 / `system` TUN） | UDP/TCP、多远端 `servers` + `remote-random`、AEAD（`aes-256-gcm`/`aes-128-gcm`/`chacha20-poly1305`）、`tls-crypt-v2`、mTLS、`SOFT_RESET` 在线密钥轮换、配套 `dns` `openvpn` |
| `openvpn-server` | 多客户端接入端点 | `listen`、`max-clients`、IP 地址池、mTLS / 密码认证、`PUSH_REPLY` 路由与 DNS 下发 |
| `openconnect` | 可路由（用户态 / `system` TUN） | HTTPS/CSTP + DTLS 1.2（DPD 自动回退）、mTLS、`group`、`cookie-file`、`totp`/`hotp`、配套 `dns` `openconnect` |
| `masque-client` | 可路由（用户态 / `system` TUN） | HTTP/1/2/3 `CONNECT-IP`、`advertise-routes`、SPKI `remote-public-key` / ECH |
| `masque-server` | 多客户端接入端点 | HTTP/1/2/3 `CONNECT-IP` 服务端、地址租约、`allow-ip`、`certificate-provider` |

### 共享拨号、TLS 与多路复用（`multiplex`）

- **链式拨号与拨号选项**：`detour "<tag>"`（加载期检测环）、`bind-interface`、`inet4-bind-address`、`inet6-bind-address`、`routing-mark`、`netns`、`protect-path`、`connect-timeout-ms`、`tcp-fast-open`、`multipath-tcp`、`tcp-keepalive`、`domain-resolver` / `bootstrap-resolver`。
- **客户端 TLS**：`server-name`、`ca-file`、`verify #true`、`certificate-sha256`（端点别名 `peer-fingerprint`，支持无锚/自签叶证书的 pin-only 验证：匹配叶证书或叶 SPKI SHA-256 且严格校验 `notBefore`/`notAfter` 有效期，明确拒绝过期、错钉或仅中间证书命中）、`alpn`、`fingerprint`（uTLS；配置 `chrome`/`edge`/`firefox`/`safari`/`ios`/`android`/`random` 且省略 `key-exchange` 时默认启用 `"x25519-mlkem768"`，显式 `key-exchange "x25519"` 可覆盖；HTTP CONNECT 与 Naive TLS 均尊重配置的 `key-exchange`）、`key-exchange`、`ech-config-file` / `ech-dns #true`（RFC 9849）、`tls-fragment`（支持布尔值或子节点块 `{ enabled #bool; record-fragment #bool; min|min-bytes 1..16384; max|max-bytes 1..16384; fallback-delay-ms 0..30000; }`）、客户端 mTLS（`client-cert-file` + `client-key-file`），以及 MASQUE 独立 SPKI 公钥固定 `remote-public-key`（PEM 或 Base64 SPKI，上限 16 KiB，恒定时间比对叶证书公钥并跳过 WebPKI CA 链，与 `ca-file`/`certificate-sha256`/ECH 互斥）。
- **正交 `finalmask` 流量遮罩块**（`vless` 入/出站、`trojan` 出站、`anytls` 出站支持 `tcp`；`tuic` 入/出站支持 `udp`）：
  - `finalmask { tcp { fragment packets="tlshello"|"<range>" length="<range>" interval-ms="<range>" max-split=<n>; header type="http"|"raw" [host="..." path="..." role="client"|"server" | prefix-hex="..." recv-delimiter-hex="..." strip-bytes=<n>]; }; }`
  - `finalmask { udp { header type="dtls"|"srtp"|"utp"|"wechat-video"|"wireguard"|"dns" [domain="..."]; salamander password="..."|password-file="..."; noise [reset-s="..."] { packet hex="..."|str="..."|rand="..." [byte-range="..."] [delay-ms="..."]; }; }; }`
- **多路复用（`multiplex`）**：仅支持 **`smux`**（别名 `smux-v2`）与 **`h2mux`**（`max-connections`、`min-streams`、`padding`）。

### 4 种策略组（`selector` / `fallback` / `url-test` / `load-balance`）

| 策略组类型 | 调度语义 | 专有字段 |
| --- | --- | --- |
| `selector` | 手动选择指定成员（可持久化至 `selector-state-directory`） | `selected "<tag>"`、`interrupt-exist-connections #bool` |
| `fallback` | 按声明顺序选用首个健康成员（支持控制面临时覆盖与 `--auto` 恢复） | 共享探活参数 |
| `url-test` | 选用最低有效延迟的健康成员 | `tolerance-ms <ms>` + 共享探活参数 |
| `load-balance` | 在健康成员间均衡分发新会话 | 共享探活参数 |

共享字段：`member` / `members`（支持引用叶出站与可路由端点）、`use "<provider>"`、`display-name`；自动组探活参数支持 `probe-url`、`probe-mode "http"|"h2-ping"`、`probe-expected-status`、`probe-ca-file`、`probe-server-name`、`probe-interval-ms`（`500..3600000`，默认 `180000` / `3m`）、`probe-timeout-ms`（`100..30000`，默认 `5000`）、`tolerance-ms`（`0..10000`，默认 `50`）、`idle-timeout-ms`（`0..86400000`，默认 `1800000` / `30m`）、`probe-concurrency`（`1..1024`）。

---

## 6. `routing` 路由与规则集

> **核心不变量（零隐式 DNS 查询）**：流量路由遵循三态逻辑（真 / 假 / 未知）。**除非显式配置 `action="resolve"`，否则路由引擎绝不隐式发起任何 DNS 网络请求**；`dns.reverse-mapping` 仅执行纯内存零 I/O 反查。

### 顶层字段

| 字段 | 说明 |
| --- | --- |
| `final "<tag>"` | **必填**。未命中任何规则时的默认出站、端点或策略组标签。 |
| `global-outbound "<tag>"` | 可选。控制面切为 `global` 模式时的默认目标标签（跨模式切换与重启保留；切换活动模式或全局出站自动清空 DNS 缓存；在启用 `hijack-dns` 的 `global`/`direct` 模式下，规则级 `route-options`、直连整形、地址/端口覆写与非劫持超时不会泄漏）。 |
| `find-process #bool` | 开启本机连接进程路径/名称查询（按需执行，受 20ms 预算保护；同时作用于 TUN TCP/UDP 归属查询并填充 TUN UDP 代理流的进程元数据与流量路由记录）。 |
| `rulesets { ... }` | 具名规则集（`local`/`remote`/`inline`；格式：`kdl`/`beve`/`srs`/`nxmm`/`json`/`domain-list`/`ipcidr-list`/`classical`/`adguard`；默认具名 HTTP 客户端统一在顶层 `http-clients { default "<tag>" }` 声明，见 [§12](#12-http-clientsproxy-providerscertificate-providers-与-services)）。 |
| `sub-rule "<name>" { - ... }` | 命名可复用子规则块，主 `rules` 中通过 `- sub-rule "<name>"` 调用。 |
| `rules [sniff-timeout-ms=300] [sniff-max-packets=16] [sniff-max-bytes=65535] [sniff-max-flows=0] [sniff-skip-ports="25,110,143,465,587,993,995"\|"none"] [unknown="skip"\|"pause"] [udp=#true] { - ... }` | 按声明顺序求值的路由规则列表。嗅探上限默认对齐 sing-box（`sniff-max-packets=16`、`sniff-max-bytes=65535`、`sniff-max-flows=0`、7 个服务端先发端口）；前三项设为 `0` 表示不设上限，`sniff-skip-ports="none"` 表示不跳过任何端口。 |

### 路由动作（`action`）与谓词

| 动作 | 语法示例与语义 |
| --- | --- |
| `route` | `- rule-set "gfw" to="proxy"`（`to="..."` 为 `action="route" outbound="..."` 简写；目标可为叶出站、策略组或可路由端点） |
| `bypass` | `- ip-is-private action="bypass" [outbound="direct"]`（直连放行；可选显式指定 `outbound` 及连接选项） |
| `reject` | `- rule-set "ads" action="reject" method="default"\|"drop" [no-drop=#bool]` |
| `sniff` | `- inbound "tun" action="sniff" [sniffer="..."] [sniff-timeout-ms=300] [override-destination=#bool]`（纯 UDP 嗅探器跳过 TCP 预读；服务端先发端口保留既有嗅探字段） |
| `resolve` | `- inbound "tun" action="resolve" [server="dns-direct"] [strategy="prefer_ipv4"] [disable-cache=#bool] [rewrite-ttl=<s>] [client-subnet="<cidr>"]`（支持与 `sniff` 组合用于 IP 目标 TCP 连接：回退按 `sniffed_domain` 解析并仅在解析成功后清除 `input.ip`） |
| `route-options` | `- domain-suffix "example.org" action="route-options" tls-record-fragment=#true [fallback-delay="300ms"] [override-address="..."] [override-port=443] [tcp-prefix="..."]`（**`fallback-delay` 必须为 `<= 60s` 的持续时间字符串**，拒绝纯数字） |
| `hijack-dns` | `- protocol "dns" action="hijack-dns"`（劫持 53 端口 DNS 流量至内置 DNS 引擎） |
| 特殊条目 | `- sub-rule "<name>"`、`- final "<tag>"` |

主要谓词（支持 `invert=#true` 且保留三态 `unknown`）：`inbound`、`network`、`protocol`、`domain`、`domain-suffix`、`domain-keyword`、`domain-wildcard`、`domain-regex`、`ip-cidr`、`ip-is-private`、`ip-version`、`source-ip-cidr`、`source-ip-is-private`、`port`、`port-range`、`source-port`、`source-port-range`、`auth-user`、`source-uid`、`process-path`、`process-name`、`process-path-regex`、`source-interface`、`dscp`、`source-mac`、`gateway-mac`、`rule-set`（支持 `ip-cidr-match-source=#true`），以及 VPN/DNS 上下文谓词 **`dns-server-address`** 与 **`dns-search-domain`**（在路由规则中均支持可选 `server="<dns-server-tag>"` 属性）。详见 [KDL 与 BEVE 规则集说明](rule-sets.md)。

---

## 7. `dns` 域名解析与 FakeIP

### 支持的 13 种上游服务器类型（`dns.servers`）

| 服务器类型 | 说明 | 所需编译特性 |
| --- | --- | --- |
| `local` / `hosts` | 操作系统解析器（可选 `bridge-socket="/abs/path/d.sock"` 异步桥接 Android `AndroidDnsBridge`）/ 静态域名到 IP 映射表 | 基础图 |
| `udp` / `tcp` | 传统 UDP/53 或 TCP/53 上游，可配置 `detour` | 基础图 |
| `tls` / `https` | DoT（RFC 7858）与 DoH H1.1/H2（RFC 8484） | `dns-tls` / `dns-https` |
| `quic` / `https3` | DoQ（RFC 9250，支持 1-RTT 恢复）与 DoH3 | `dns-quic` / `dns-https3` |
| `dhcp` / `mdns` | DHCP 动态上游发现 / `.local` 多播 DNS | `dns-dhcp` / `dns-mdns` |
| `tailscale` | 绑定 `tailscale` 端点（MagicDNS），支持 `endpoint`、`accept-default-resolvers`、`accept-search-domain` | `tailscale-*` |
| `openvpn` | 绑定 `openvpn-client` 端点（推送 DNS），支持 `endpoint`、`accept-default-resolvers`、`accept-search-domain` | `openvpn` |
| `openconnect` | 绑定 `openconnect` 端点（推送 DNS），支持 `endpoint`、`accept-default-resolvers`、`accept-search-domain` | `openconnect` |

### 核心配置项与规则动作

- **默认、视图与监听**：`default "<server>"`（拨号默认解析器）、`final "<server>"`（规则兜底）、`view "<name>" final="<server>" { ... }`、`listen host="127.0.0.1" port=5353`。
- **FakeIP（`dns-fakeip`）**：`fake-ip server="<upstream-server>" ipv4-pool="198.18.0.0/16" ipv6-pool="2001:2::/48" ttl-seconds=60`（`server` 引用 `dns.servers` 中已声明的真实上游服务器，须配合 `listen` 启用；IPv4 前缀须在 `/16../30`，IPv6 须为 ULA `fc00::/7`、RFC 5180 `2001:2::/48` 或 RFC 6666 `100::/64` 且前缀不长于 `/96`；接受 `AD`/`CD` 标志、下划线标签、`DO=1`、最长 `65535` 字节 RFC 1035 查询与入站 EDNS0 选项；省略 `ipv6-pool` 时对 `AAAA` 查询直接返回合成 `NOERROR/NODATA` 以防双栈客户端泄露或超时）。
- **策略与缓存**：`strategy "prefer_ipv4"|"prefer_ipv6"|"ipv4_only"|"ipv6_only"`（双栈 `CoalescedDualResolver` 通过 `capy::when_all` 并发查询 `A`/`AAAA`，内部默认超时 `10s`）、`optimistic-cache-seconds`（任意正整数秒，无 30 天人为封顶）、`disable-cache #bool`、`edns #bool`（按 RFC 6891 §7 接受服务端常见标准 EDNS0 选项与 `DO=1`，并严格校验 ECS 边界；`hosts`/`mdns`/本地 `tailscale` 回显最小 OPT 记录；`hosts` 跳过合法带作用域的链路本地 IPv6 如 `fe80::1%lo0`；DoH 校验自动剥离 `Content-Type` 附加参数）、`cache-flush-interval-ms`（`1000..3600000`）、`reverse-mapping #bool`。（`independent-cache` 已彻底移除。）
- **DNS 规则（`dns.rules`）**：支持 `route`（简写 `to="<server>"`）、`reject`、`predefined`、`route-options`（`client-subnet`/`rewrite-ttl`/`timeout-ms`）、`evaluate` + `match-response=#true`（`dns-response`）、`race` / `speculative` 竞速与 `mode="logical"` 复合逻辑；规则谓词额外支持 **`dns-server-address`** 与 **`dns-search-domain`**。

---

## 8. `tun` 虚拟网卡与透明路由

在 `inbounds` 中声明 `tun ["<name>"] { ... }`（需 `tun-inbound` 特性），提供用户态 **Routed L4 TUN** 转发（完整支持 FakeIP UDP 代理出站、UoT 封帧与别名回包地址重写）。（L3 MASQUE `CONNECT-IP` 已统一移至顶层 `endpoints { masque-client }`；已彻底移除旧字段 `endpoint-independent-nat`、`gso`、`vnet-hdr`、`connect-ip-outbound` 与 `connect-ip-route`。）

| 分组 | 字段与说明 |
| --- | --- |
| **设备与地址** | `interface-name "nexus0"`、`device-mode "system"\|"bridge"`、`inet4-address "198.19.0.1/32"`、`inet6-address "fd00:19::1/128"`。 |
| **外部接管 FD** | `device-fd <fd> ownership="borrow"\|"adopt" skip-ioctl=#bool`（供 Android `VpnService` / Apple `NEPacketTunnelProvider` 直接传入 TUN FD）。 |
| **策略路由与 DNS** | `auto-route #true`、`strict-route #true`、`host-dns "resolved"`（Linux `systemd-resolved`，需 `tun-host-dns`）、`route-address`、`route-exclude`、`route-exclude-private #true`、`route-address-set`、`route-exclude-address-set`。 |
| **Linux 原生重定向** | `auto-redirect #true`（要求 `auto-route #true` 且隐式启用 `strict-route`；使用专属 nftables 表）、`auto-redirect-input-mark` / `auto-redirect-output-mark` / `auto-redirect-reset-mark` / `auto-redirect-tproxy-mark` / `auto-redirect-tproxy-port`、`exclude-mptcp #true`。 |
| **精细过滤** | `include-routing-mark` / `exclude-routing-mark`（支持 `mask=`）、`include-mac-address` / `exclude-mac-address`、`include-uid` / `exclude-uid`、`include-android-user`、`include-interface` / `exclude-interface`、`include-package` / `exclude-package`。 |
| **L4 栈与 NAT** | `mtu`（`0` 或省略自动采用平台安全默认值：Linux/Android `9000`、macOS/iOS `4064`、Windows `1500`，或显式 `68..65535`）、`tcp-flows`（`1..65535`，默认 `4096`）、`tcp-buffer`（`4096..16MiB`）、`udp-idle-ms`（`1000..3600000`，默认 `300000` / `5m`）、`socket-mark`、**`udp-mapping`** 与 **`udp-filtering`**（均为 `"endpoint-independent"` / `"address-dependent"` / `"address-port-dependent"`）、`dns-hijack-tcp #bool`、`udp-reply-fragment #bool`、`udp-reject "drop"\|"icmp"`、`multi-queue #bool`。 |

> **Linux 网关提示**：网关启用 `auto-redirect #true` 时，宿主机须自行开启 `net.ipv4.ip_forward=1`（及 IPv6 `forwarding=1`），Nexus 不会修改全局内核转发参数。

---

## 9. `state` 持久化状态与缓存预算

```kdl
state {
    directory "/var/lib/nexus"
    cache-directory "/var/cache/nexus"
    fakeip-crash-mode "range-reserve"   // 或 "per-mapping"
    dns-cache-max-bytes 4194304         // 4096..1GiB，默认 4 MiB
    ruleset-cache-max-bytes 67108864    // 4096..1GiB，默认 64 MiB
}
```

- `directory`：存放 FakeIP 状态与独占目录锁；`cache-directory`：存放可随时安全清理的 DNS 消息与远程规则集 ETag 缓存。
- `fakeip-crash-mode`：`"range-reserve"`（按段预留、低闪存磨损）或 `"per-mapping"`（逐条落盘）。

---

## 10. `log` 结构化日志与环形缓冲

```kdl
log {
    level "info"
    ring-level "debug"
    ring-capacity 2048
    format "text"              // "text" | "jsonl"
    timestamp "rfc3339"        // "rfc3339" | "monotonic" | "none"
    privacy "redacted"         // "redacted" | "verbose"
    sink "file" path="/var/log/nexus/nexus.log" max-size-mib=64 max-files=5
    domain-levels { dns "warn"; route "info"; }
}
```

- `level` / `ring-level`：`trace` / `debug` / `info` / `warn` / `error` / `fatal` / `off`；`ring-capacity` 范围 `0..16384`。
- `sink`：`"stderr"`、`"journald"`（`log-journald`）、`"off"` 或带轮转属性的文件输出（`max-size-mib=1..4096`、`max-files=1..128`）。
- `domain-levels` 支持域：`core`、`net`、`tls`、`quic`、`dns`、`route`、`tun`、`proxy`、`control`、`state`。

---

## 11. `control` 本地 IPC 与 HTTP 控制面

```kdl
control socket="/run/nexus/control.sock" \
        read-uid=1001 \
        selector-state-directory="/var/lib/nexus/selectors" \
        http-listen="127.0.0.1:9090" \
        bearer-token-file="/etc/nexus/control.token" \
        metrics=#true \
        dashboard-root="embedded" {
    cors-allow-origin "http://127.0.0.1:5173"
}
```

| 字段 | 说明 |
| --- | --- |
| `socket` / `read-uid` | 本地 IPC（Unix Domain Socket 或 Windows Named Pipe）；POSIX 可通过 `read-uid` 授权只读观测 UID。详见 [IPC 参考](../reference/ipc.md)。 |
| `selector-state-directory` | 持久化策略组手动选择的私有目录（原子写入 `selectors.state`）。 |
| `http-listen` / `bearer-token-file` | HTTP/1.1 + SSE + WebSocket 控制面监听地址（非回环强制要求 `16..512` 字节 `bearer-token-file`）。详见 [HTTP 控制面参考](../reference/control-api.md)。 |
| `metrics` / `dashboard-root` / `cors-allow-origin` | 开启 `/metrics`（`metrics-openmetrics`）；`dashboard-root` 默认关闭，设为 `"embedded"` 托管内置控制台或设为绝对目录路径；精确 Origin 白名单。 |
| `max-connections-per-page` / `max-total-out-bytes` / `max-peer-out-bytes` | `/v1/connections` 分页上限（默认 `4096`，`0` 表示无上限或 `>= 1`）、全局输出缓冲上限（默认 `256 MiB`，`0` 表示无上限或 `>= 65536`）与单连接输出缓冲上限（默认 `16 MiB`，`0` 表示无上限或 `>= 65536`）。 |

---

## 12. `http-clients`、`proxy-providers`、`certificate-providers` 与 `services`

### 具名 HTTP 客户端（`http-clients`）

统一管理规则集下载、节点提供源同步与 ACME 使用的出站 HTTP 客户端池：

```kdl
http-clients {
    default "direct-h2"
    direct-h2 {
        outbound "direct"
        protocol "h2"             // "http/1.1" | "h2" | "h3" | "auto"
        timeout-ms 15000
        ca-file "/etc/ssl/certs/ca-certificates.crt"
    }
}
```

其他可选字段：`domain-resolver`、`header`、`max-redirects`（`0..100`，默认 `10`；允许跨源 HTTPS 重定向并在跨源跳转时剥离 `Authorization`/`Cookie`/`Proxy-Authorization`，严禁降级 `http://` 与环路）、`max-response-bytes`（`<= 256 MiB`）、`fingerprint`、`key-exchange`、`record-size-limit`（`64..16385`），以及 HTTP/3 专属的 `max-udp-payload-size`（`1200..1500`）、`disable-path-mtu-discovery`、`ech-config-file`。

### 节点提供源（`proxy-providers`）

支持从本地文件或远程 HTTPS 订阅加载节点，由策略组通过 `use "<name>"` 引用：

```kdl
proxy-providers {
    file "local-nodes" {
        path "/etc/nexus/nodes.uri"
        format "auto"             // "auto" | "uri" | "base64" | "clash" | "sing-box" | "sip008"
        ca-file "/etc/ssl/certs/ca-certificates.crt"
    }
    http "airport-sub" {
        url "https://sub.example.com/profile"
        http-client "direct-h2"
        update-interval-ms 3600000 // 1000..604800000
        tag-prefix "sub-"
        include "HK|SG|JP"
        exclude "Expired"
    }
}
```

*(注：`.ovpn` 配置文件通过 `nexus convert-config --from ovpn` / `--from auto` 或 `nexus workspace refresh-subscription --format ovpn` 转换为 `endpoints { openvpn-client ... }`。)*

### 证书提供者（`certificate-providers`）与运维服务（`services`）

- **`certificate-providers`**：声明 `tailscale "<tag>" endpoint="<ts-ep>"` 托管证书提供者，供服务端 TLS 的 `certificate-provider` 引用（详见 [endpoints.md](endpoints.md#3-配套-certificate-providers-与-vpn-dns)）。
- **`services`**：`memory-watchdog`（`memory-budget`）、`ssmapi`（`ssmapi`，支持 `prefix`、`cache-path` `0600` JSON 持久化、`cache-save-interval-ms`，兼容 `/server/v1/`、`GET /` 服务信息与 `GET /stats?clear=true`）、`sni-demux`（`sni-demux`）、`acme`（`acme`，支持 `key-type="p256"|"p384"` 启用 `ES256`/`ES384` 密钥与 CSR 轮换、`directory-url`、`email`、`challenge` `http-01|tls-alpn-01|dns-01`（多域名按 SNI 路由 TLS-ALPN-01 证书与 SAN 续期核验）、`state-dir`、`http-listen-host`/`port`、`tls-alpn-listen-host`/`port`、`ca-file`、`dns01-*`（含 `dns01-resolver`/`dns01-propagation-timeout-ms`/`dns01-poll-interval-ms` 异步 TXT 传播等待）、`eab-kid`/`eab-hmac-file`、`renew-before-seconds`、`check-interval-ms`）、`reverse-tunnel`（`reverse-tunnel`）、`bridge`（`bridge`）、`tor`（`tor`）、`derp-server`（`derp-server`，支持 `config-path` 持久化密钥、`stun-enabled`/`stun-host`/`stun-port`、`keepalive-interval-ms`/`keepalive-timeout-ms` 及 `verify-client-key`/`verify-client-endpoint`/`verify-client-url` 客户端鉴权）。

---

## 13. 热重载与重启边界矩阵

触发 `SIGHUP`、`nexus control <sock> reload` 或 `POST /v1/reload` 时，内核按变更差集自动选择最轻量安全切换路径；涉及不可热换代边界时保留旧运行时并返回 `409 Conflict`（`restart_required: true` + `restart_reasons[]`）：

| 重载级别 | 触发的变更范围 | 运行时行为与连接影响 | HTTP `POST /v1/reload` |
| --- | --- | --- | --- |
| **零中断 1ms 原子快照切换**（`restart_required: false`） | • `display-name` 修改、`log` 级别调整与日志重开<br>• 策略组 `selected` 变更<br>• 规则集内容、非 TUN 与 Routed TUN 的内联 `routing` / `rule-sets` / `global-outbound` 及 DNS 规则切换 | 新建连接立即采用新代次规则，**0 断连**，存量活跃会话保持原代次。 | `200 OK` / `202 Accepted` |
| **统一监听器换代（`ListenerReload`，`restart_required: false`）** | 可换代 TCP / SS-UDP / DNS 配置：<br>• 增删或修改可换代监听端口、入站、出站节点、凭据、策略组成员及用户态端点参数<br>• DNS 绑定与解析配置更新 | 预建并绑定新一代拓扑 → 原子翻转接入权 → 旧存量连接在 `shutdown-grace-ms`（重载默认 `5000` ms）内优雅排空。 | `200 OK` / `202 Accepted` |
| **需重启进程边界**（`restart_required: true`） | 涉及以下任一原因码：<br>• `workers`、`control`、`state`、`ntp`、`services`、`direct-network`、`process-options`、`log`（更改 `sink`/`format`/`timestamp`/`privacy`）<br>• `tun` 设备参数、`tun-strict-route-dns-hijack`、`tun-route-sets`、`endpoints` 系统态 TUN（`system #true`）及内核路由变更<br>• 非可换代/TUN 场景下的 `dns-listen` / `dns-fakeip` / `dns-reverse-mapping` / `dns-root` / `dns-response-rules` / `outbound-bootstrap` / `outbound-credentials` / `listeners` | **保留旧配置继续服务**，记录 `restart_required=true` 与 `restart_reasons[]`，可通过 `/v1/health`、`/v1/status`、`/v1/operations/{id}` 观测。 | `409 Conflict`（`state: "restart_required"`） |

---

## 14. 完整配置示例

### 14.1 最小客户端（含现代出站、TUN `udp-mapping` 与 `bypass`）

```kdl
schema-version 1
role "client"
workers "auto"

dns {
    servers {
        local "sys"
    }
    default "sys"
    final "sys"
}

inbounds {
    mixed "local" { listen "127.0.0.1:7890"; authentication "none"; }
    tun "system" {
        interface-name "nexus0"
        inet4-address "198.19.0.1/32"
        inet6-address "fd00:19::1/128"
        mtu 1500
        auto-route #true
        strict-route #true
        route-exclude-private #true
        udp-mapping "address-port-dependent"
        udp-filtering "address-port-dependent"
    }
}

outbounds {
    auto-detect-interface #true
    direct
    block
    vless "hk-01" display-name="香港 01" {
        server "203.0.113.10:443"
        uuid-file "/etc/nexus/hk01.uuid"
        flow "xtls-rprx-vision"
        tls {
            server-name "edge.example.com"
            ca-file "/etc/ssl/certs/ca-certificates.crt"
            verify #true
        }
    }
    snell "jp-snell6" display-name="日本 Snell v6" {
        server "203.0.113.20:6160"
        version 6
        psk-file "/etc/nexus/snell6.psk"
        mode "default"
    }
    selector "proxy" display-name="主代理" {
        members "hk-01" "jp-snell6" "direct"
        selected "hk-01"
    }
}

routing {
    global-outbound "proxy"
    final "proxy"
    rules sniff-timeout-ms=300 {
        - protocol "dns" action="hijack-dns"
        - inbound "system" action="sniff"
        - ip-is-private action="bypass"
        - domain-suffix "example.org" action="route-options" fallback-delay="300ms"
    }
}
```

更多多端点（WireGuard / Tailscale / OpenVPN / OpenConnect / MASQUE）、VPN DNS、FakeIP 与成对服务端示例见 [顶层 `endpoints` 参考](endpoints.md) 与 [配置示例目录](examples/README.md)。
