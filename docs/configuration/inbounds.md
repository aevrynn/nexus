# Nexus `inbounds`（18 类入站与 TUN）配置详表

本文档完整列出 `inbounds { ... }` 中全部 18 种入站类型、共享监听选项（`ListenOptions`）、多用户限额（`user-limits`）、服务端 TLS / REALITY 以及用户态 TUN（35+ 字段）的精确 KDL 2.0 键名、类型、默认值与约束，与 `src/app/config/{inbound,listen_types,user_limits,tun,hysteria2,trojan,anytls,snell,masque,naive,protocols_ext_inbounds}.cpp` 源码严格一致。

> **相关参考**：[主配置总纲](spec.md) · [`outbounds` 与传输层详表](outbounds.md) · [`dns` 与 `routing` 详表](dns-and-routing.md) · [顶层 `endpoints`](endpoints.md)

---

## 1. 声明方式与共享选项

### 1.1 书写形式与命名规则
- **简写（推荐）**：`<type> ["<tag>"] { ... }`；省略 `<tag>` 时默认以 `<type>` 作标签（例如 `mixed { ... }` 等价于 `inbound "mixed" type="mixed" { ... }`）。
- **规范写法**：`inbound "<tag>" type="<type>" { ... }`。
- **地址简写**：`listen "127.0.0.1:7890"` / `listen "[::1]:7890"`、`target "127.0.0.1:8080"`、`fallback "127.0.0.1:8443"` 自动展开为 `host="..." port=...`（ShadowTLS 的 `handshake` **不**支持单串简写，须写 `host="..." port=...`）。
- 已彻底移除过时弱安全协议 `SOCKS4` / `SOCKS4a` 与 `smux-v1`；服务端入站 TLS 严格仅支持 **TLS 1.3**。

### 1.2 共享监听选项 `ListenOptions`（除 `tun` 外所有 17 类入站均支持）

所有字段在单个入站内最多出现一次：

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `bind-interface` | 字符串（`1..15` 字节） | `""` | 绑定指定网卡；禁止 `.`/`..`、`/`、`:`、`\0`、控制字符及首尾空格。 |
| `routing-mark` | `uint32`（`0..4294967295`） | 未设置 | Linux `SO_MARK`。 |
| `netns` | POSIX 绝对路径（`< 4096` 字节） | `""` | 以 `/` 开头，在目标网络命名空间内创建监听套接字。 |
| `tcp-fast-open` | `#bool` | 未设置 | 启用服务端 TCP Fast Open。 |
| `multipath-tcp` | `#bool` | 未设置 | 启用 Linux `IPPROTO_MPTCP` 监听。 |
| `reuse-addr` | `#bool` | 未设置 | `SO_REUSEADDR` / UDP `SO_REUSEPORT` 复用控制。 |
| `udp-fragment` | `#bool` | 未设置 | `#true` 允许分片（`PMTUDISC_DONT`），`#false` 禁止分片（`PMTUDISC_DO`）。 |
| `udp-timeout-ms` | `uint32`（`1000..3600000`） | 未设置 | UDP 会话空闲超时；在 `fixed-udp` 上若未显式设置 `idle-timeout-ms` 则作为其回退值。 |
| `detour` | 字符串（有效入站标签） | 未设置 | 将接受的连接移交至另一入站处理（不可自指、不可指向 `tun`、禁止成环）。 |
| `tcp-keepalive` | `#bool` 和/或属性/子节点 | 未设置 | 支持三种写法：<br>1. 标量：`tcp-keepalive #true` / `#false`<br>2. 行内属性：`tcp-keepalive #true idle-s=30 interval-s=10 count=3`<br>3. 子块：`tcp-keepalive { idle-s 30; interval-s 10; count 3; }`（属性/子节点也兼容完整名 `tcp-keepalive-idle-seconds` 等；`#false` 与任意探测参数互斥）。 |
| `tcp-keepalive-idle-seconds` | `uint32`（`1..32767`） | 未设置 | 独立子节点别名（与 `tcp-keepalive` 内 `idle-s` 不可重复）。 |
| `tcp-keepalive-interval-seconds` | `uint32`（`1..32767`） | 未设置 | 独立子节点别名（与 `interval-s` 不可重复）。 |
| `tcp-keepalive-count` | `uint32`（`1..127`） | 未设置 | 独立子节点别名（与 `count` 不可重复）。 |

### 1.3 共享多用户限额 `user-limits`（`src/app/config/user_limits.cpp`）

支持在任意**带具名用户认证的入站**中声明：`socks5` / `mixed` / `http`（仅 `authentication "password"` 时）、`vless`、`shadowsocks`（仅含多用户 `authentication` 块时）、`trojan`、`anytls`、`hysteria2`、`shadowtls`、`tuic`、`naive`。（**`snell` 不支持 `user-limits`**。）

```kdl
user-limits {
    user "alice" connections=128 streams=512 byte-quota=10737418240 bytes-per-second=52428800 burst-bytes=4194304
    user "blocked-user" connections=0
}
```

| 属性 | 类型 / 范围 | 说明与约束 |
| --- | --- | --- |
| `connections` | `0..65536` | 每用户并发连接上限；省略为不限，显式 `0` 表示零配额（拒绝全部连接）。 |
| `streams` | `0..65536` | 每用户并发子流上限；**仅 `anytls`、`vless`、`hysteria2`、`tuic` 支持**，省略为不限，`0` 为零配额。 |
| `byte-quota` | `0..uint64_max` | 每用户累计字节配额；省略为不限，`0` 为零配额。 |
| `bytes-per-second` | `1..1000000000` | 令牌桶限速速率（字节/秒，须为正整数）。 |
| `burst-bytes` | `1..16777216`（16 MiB） | 令牌桶突发容量；**必须同时指定 `bytes-per-second`**。 |

每条 `user "<name>"` 必须匹配该入站已声明的用户名、不得重复、至少设置一个属性且不能有子节点。

### 1.4 共享服务端 `tls` 与 REALITY

#### 标准服务端 `tls { ... }`（`http`、`vless`、`trojan`、`anytls`、`hysteria2`、`masque`、`tuic`、`naive`）

| KDL 键 | 类型 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `certificate-file` | 绝对路径 | `""` | 证书链 PEM 文件；必须与 `private-key-file` 成对出现，与 `certificate-provider` 互斥。 |
| `private-key-file` | 绝对路径 | `""` | 私钥 PEM 文件（运行账号可读）；与 `certificate-file` 成对。 |
| `certificate-provider` | 有效名称 | `""` | 引用 `"acme"`（需配置 `services { acme }`）或 `certificate-providers` 中声明的 `tailscale` 标签；与静态证书及 `cert-hot-reload #true` 互斥。 |
| `cert-hot-reload` | `#bool` | `#false` | 监听证书文件变化自动热重载；与 `certificate-provider` 及 REALITY 互斥。 |
| `ech-key-file` | 绝对路径 | `""` | 服务端 ECH 密钥文件；**在 `vless` XHTTP H3、`http` H3、`naive` H3/`both` 上被拒绝**。 |
| `alpn` | `1+` 字符串参数（可重复） | 空 | `1..255` 可见 ASCII，去重；**在 `hysteria2`、`tuic`、`masque` 入站上被拒绝**（由协议固定）。 |

> 注：代理入站不支持客户端 mTLS（`client-ca-file` / `verify-client-certificate`）；服务端 mTLS 仅存在于 `endpoints { openvpn-server }`。

#### VLESS REALITY `tls { reality { ... } }`（仅 `vless` 入站）

与 `certificate-file` / `private-key-file` / `certificate-provider` / `cert-hot-reload` 互斥：

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `private-key-file` | **是** | 绝对路径 | — | X25519 私钥文件（同时支持未填充 Base64URL 与 64 位 Hex）。 |
| `fallback` | **是** | `host="<h>" port=<u16>` 或 `"h:p"` | — | 未鉴权探针回落的目标真实站点。 |
| `server-name` | **是** | 字符串（可重复，无硬上限） | — | 允许的 SNI 白名单，唯一。 |
| `short-id` | 否 | `0..16` 偶数位 Hex（可重复，无硬上限） | 全零 8 字节 | 自动右侧零填充至 8 字节；唯一。 |
| `max-time-difference` | 否 | `uint32` 秒（`0..4294967295`） | `0`（不校验） | 客户端时间差容忍秒数（与 `sing-box` 对齐默认 `0`；**键名无 `-seconds` 后缀**）。 |
| `fallback-resolver` | 否 | DNS 服务器名 | 未设置 | `fallback` 为域名时使用的解析器（需配置 `dns`）。 |
| `certificate-file` + `signing-key-file` | 否 | 绝对路径（必须成对） | 未设置 | 自定义 REALITY 签名证书链与密钥。 |
| `mldsa65-seed-file` | 否 | 绝对路径 | 未设置 | 后量子 ML-DSA-65 服务端认证种子文件。 |

---

## 2. 18 类入站逐一详表

### 2.1 `socks5` 与 `mixed`（本地/代理入口）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` 或 `host="<ip>" port=<u16>` | — | 数值 IPv4/IPv6（无 zone），端口 `1..65535`。 |
| `authentication` | **是** | `"none"` 或 `"password" username="<u>" password-file="<abs>"` | — | 单用户认证；`username` 为 `1..255` 可见 ASCII（`mixed` 禁止包含 `:`，`socks5` 允许 `:`）。 |
| `udp-advertise-ip` | 否 | 单播 IP 字符串 | 未设置 | UDP ASSOCIATE 宣告地址（非零单播 IPv4 `首字节 < 224` 或非多播 IPv6）。 |
| `user-limits` | 否 | 限额块（§1.3） | — | 仅 `authentication "password"` 时可用。 |

```kdl
mixed "local" {
    listen "127.0.0.1:7890"
    authentication "none"
    udp-advertise-ip "127.0.0.1"
    reuse-addr #true
}
```

### 2.2 `http`（HTTP/1.1 明文或 H2/H3 现代 HTTPS 代理）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` 或 `host="..." port=<u16>` | — | 数值 IP，端口 `1..65535`。 |
| `authentication` | **是** | `"none"` 或 `"password" username="<u>" password-file="<abs>"` | — | `username` `1..255` 可见 ASCII，禁止 `:`。 |
| `tls` | 否 | 服务端 TLS 块（§1.4） | 明文 HTTP/1.1 | 启用后切换现代 H2/H3 代理；`http3 #true` 时禁止 `ech-key-file`。 |
| `http2` | 否 | `#bool` | `#true`（有 `tls` 时） | 需 `tls`；启用 `tls` 时 `http2` 与 `http3` 至少一项为 `#true`。 |
| `http3` | 否 | `#bool` | `#false` | 需 `tls`；监听 UDP 同端口。 |
| `connect-udp` | 否 | `#bool` | `#false` | 需 `tls` 且 `http3 #true`（RFC 9298）。 |
| `handshake-timeout-ms` | 否 | `uint32`（`1..3600000`） | `10000` | 需 `tls`。 |
| `idle-timeout-ms` | 否 | `uint32`（`1..86400000`） | `60000` | 需 `tls`。 |
| `native-bytes` | 否 | `uint64`（`65536..1073741824`） | `8388608`（8 MiB） | 需 `tls`；HTTP/2 & HTTP/3 底层内存预算。 |
| `user-limits` | 否 | 限额块（§1.3） | — | 仅 `authentication "password"` 时可用。 |

### 2.3 `fixed-tcp` 与 `fixed-udp`（固定目的转发）

- **`fixed-tcp`**：
  - `listen`（**必填**）：`host="127.0.0.1"|" ::1" port=<1..65535>`（TCP 必须为回环）或 `unix-path="/abs/path"|"@abstract"`（`2..107` 字节，无 `\0`）。
  - `target`（**必填**）：`host="<host>" port=<1..65535>` 或 `unix-path="/..."|"@..."`。
  - **Unix Socket 约束**：若 `listen` 或 `target` 任一使用 `unix-path`，`routing` 必须为纯 `direct`（无 `rules`，`final` 指向无拨号/网络策略覆盖的 `direct`）。
- **`fixed-udp`**：
  - `listen`（**必填**）：数值 IP + 端口 `1..65535`。
  - `target`（**必填**）：合法目标主机 + 端口 `1..65535`。
  - `idle-timeout-ms`（可选，`1000..3600000`，默认 `60000`；未显式设置时若设置了 `ListenOptions.udp-timeout-ms` 则取之）。

### 2.4 `redirect` 与 `tproxy`（Linux 透明代理）

- `listen`（**必填**）：数值 IP + 端口 `1..65535`。
- `udp`（仅 `tproxy`，可选 `#bool`，默认 `#false`）：启用 `IP_TRANSPARENT` 透明 UDP（需 `tproxy-udp` 特性；`redirect` 禁止此键）。

### 2.5 `vless` 入站

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` 或 `host="..." port=<u16>` | — | 数值 IP，端口 `1..65535`。 |
| `authentication` | **是** | `authentication { user "<name>" uuid-file="<abs>" [flow="xtls-rprx-vision"\|""]; ... }` | — | 至少 1 名用户，用户名唯一；用户级 `flow` 覆盖入站级 `flow`。 |
| `tls` | 条件必填 | 标准服务端 TLS 或 `tls { reality { ... } }`（§1.4） | — | **除配置了 `transport "xhttp"` 或启用了非 `"none"` `decryption` 外必填**。 |
| `flow` | 否 | `"xtls-rprx-vision"` | 未设置 | 与 `transport`、`decryption`、`multiplex`（`enabled #true`）互斥；单连接按客户端实际请求是否携带 Vision flow 自动平滑兼容普通 TCP/UDP/XUDP。 |
| `decryption` | 否 | `"none"` 或 `mlkem768x25519plus.<native\|xorpub\|random>.<N>[s].[padding...].<b64url-keys>` | `""` | 最长 `65536` 字节；与 `vision`、`grpc`、`xhttp` 互斥（详见 [outbounds.md §2.4](outbounds.md#24-vless-encryption--decryptionvless-入出站)）。 |
| `transport` | 否 | `"httpupgrade"` / `"websocket"` / `"grpc"` / `"xhttp"` | 原始 TCP | 最多 1 个；`xhttp` H3 需非 REALITY `tls` 且禁 `ech-key-file`（传输块详表见 [outbounds.md §3](outbounds.md#3-传输层多路复用与正交-finalmask)）。 |
| `multiplex` | 否 | `multiplex { enabled #true; padding #bool; max-streams <u32>; }` | 关闭 | 与 `vision`、`xhttp` 互斥。 |
| `finalmask` | 否 | `finalmask { tcp { ... }; udp { ... }; }` | 未设置 | 详见 [outbounds.md §3.5](outbounds.md#35-正交-finalmask-流量遮罩)。 |
| `user-limits` | 否 | 限额块（§1.3，支持 `streams`） | — | — |

```kdl
vless "vless-in" {
    listen "0.0.0.0:443"
    authentication {
        user "alice" uuid-file="/etc/nexus/alice.uuid" flow="xtls-rprx-vision"
    }
    tls {
        reality {
            private-key-file "/etc/nexus/reality.key"
            fallback "www.example.com:443"
            server-name "www.example.com"
            short-id "0123456789abcdef"
            max-time-difference 0
            mldsa65-seed-file "/etc/nexus/mldsa65.seed"
        }
    }
    user-limits {
        user "alice" connections=256 streams=1024
    }
}
```

### 2.6 `shadowsocks` 入站（仅 SS-2022）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` | — | 同时承载 TCP 与原生 UDP。 |
| `method` | **是** | `"2022-blake3-aes-128-gcm"` \| `"2022-blake3-aes-256-gcm"` \| `"2022-blake3-chacha20-poly1305"` | — | 仅现代 SS-2022 AEAD。 |
| `key-file` | **是** | 绝对路径 | — | 服务端主 PSK 文件。 |
| `authentication` | 否 | `authentication { user "<name>" key-file="<abs>"; ... }` | 单用户 | 多用户 EIH（用户名与路径均须唯一）；**`2022-blake3-chacha20-poly1305` 禁止多用户**。入站不设 `udp-over-tcp` 键（客户端 UoT v2 会自动识别）。 |
| `multiplex` | 否 | `multiplex { enabled #bool; padding #bool; max-streams <u32>; }` | 关闭 | — |
| `user-limits` | 否 | 限额块（§1.3，不含 `streams`） | — | 仅多用户 `authentication` 时可用。 |

### 2.7 `trojan` 与 `anytls` 入站

两者均必填 `listen`、`authentication { user "<name>" password-file="<abs>"; ... }`、`tls`（§1.4），均支持可选 `transport`（`"websocket"` / `"httpupgrade"` / `"grpc"`，**不支持 `xhttp`**）与 `user-limits`：

- **`trojan` 专有**：
  - `fallback`（可选）：`"host:port"` 或 `host="..." port=<u16>`，未通过密码验证时的回落目标。
  - `fallback-for-alpn`（可选，可重复）：`fallback-for-alpn "<alpn>" "host:port"` 或块形式 `fallback-for-alpn { "h2" "127.0.0.1:8443"; "http/1.1" host="127.0.0.1" port=8080; }`（ALPN `1..255` 可见 ASCII 且唯一）。
  - `multiplex`（可选）：`enabled` / `padding` / `max-streams`。
  - `user-limits` 不支持 `streams`。
- **`anytls` 专有**：
  - **无 `fallback`、无 `multiplex`**（协议自带子流复用）。
  - `user-limits` **支持 `streams`**。

### 2.8 `hysteria2` 入站

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"`（UDP） | — | — |
| `authentication` | **是** | `authentication { user "<name>" password-file="<abs>"; ... }` | — | 至少 1 名用户。 |
| `tls` | **是** | 服务端 TLS 块（§1.4） | — | **禁止自定义 `alpn`**。 |
| `quic` | 否 | QUIC 与拥塞/混淆块（见下表） | 默认值 | 禁止写入出站专属键（如 `ports`、`hop-interval-ms`、`lazy-tcp-response` 等）。 |
| `masquerade` | 否 | 伪装回落块（见下表） | 未设置 | 非法认证请求返回伪装 HTTP/3 响应。 |
| `user-limits` | 否 | 限额块（§1.3，支持 `streams`） | — | — |

#### `hysteria2` `quic { ... }` 块（入站与共享字段；出站专属字段见 [outbounds.md §4.6](outbounds.md#46-hysteria2-出站)）

| KDL 键 | 方向 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `udp` | 双向 | `#bool` | `#true` | 启用 UDP 转发。 |
| `salamander-password-file` | 双向 | 绝对路径 | 未设置 | 开启 Salamander UDP 混淆（若同时设 `max-udp-payload-size` 须 `>= 1208`）。 |
| `handshake-timeout-ms` | 双向 | `1..3600000` | `10000` | QUIC 握手超时。 |
| `idle-timeout-ms` | 双向 | `1..86400000` | `30000` | 空闲超时。 |
| `native-bytes` | 双向 | `65536..1073741824` | `8388608` | `ngtcp2`/`nghttp3` 内存预算。 |
| `max-udp-payload-size` | 双向 | `1200..1500` | 未设置 | 开启 Salamander 时须 `>= 1208`。 |
| `disable-path-mtu-discovery` | 双向 | `#bool` | `#false` | 关闭 PMTUD。 |
| `send-bps` / `receive-bps` | 双向 | `0..1000000000000` | `0` | **单位为 bps（比特/秒，非 Mbps！）**；非零启用 Brutal 速率控制。 |
| `disable-loss-compensation` | 双向 | `#bool` | `#false` | 关闭 Brutal 丢包补偿。 |
| `congestion-control` | 双向 | `"bbr"` \| `"cubic"` \| `"reno"` | `"bbr"` | 常规拥塞控制算法（默认对齐 `sing-box`）。 |
| `init-stream-receive-window`<br>`max-stream-receive-window`<br>`init-conn-receive-window`<br>`max-conn-receive-window` | 双向 | 各 `65536..67108864` | 均 `0`（自动） | **4 个窗口键必须同时设置**，且满足 `init_stream <= max_stream <= max_conn`、`init_stream <= init_conn <= max_conn` 以及 `native_bytes >= max_conn + 65536`。 |
| `ignore-client-bandwidth` | 仅入站 | `#bool` | `#false` | 忽略客户端上报的 Brutal 带宽并改用标准拥塞控制。 |
| `stateless-retry` | 仅入站 | `"auto"` \| `"always"` \| `"off"` | `"auto"` | QUIC 无状态地址验证重试策略。 |
| `retry-burst` | 仅入站 | `1..10000` | 未设置 | 重试令牌桶突发（不可与 `retry-rate-per-second 0` 同用）。 |
| `retry-rate-per-second` | 仅入站 | `0..100000` | 未设置 | 重试限速速率。 |
| `max-sessions` | 仅入站 | `uint64` | 未设置（不限） | 入站最大并发 QUIC 会话数。 |

#### `hysteria2` `masquerade` 块
支持 `masquerade type="<t>" { ... }` 或子节点 `type "<t>"`：
- `type="string"`：可选 `status`（`200..599`，默认 `200`）、`content`（`<= 1 MiB`）、可重复 `header "<lower-name>" "<val>"`（最多 `32` 条，单值 `<= 4096` B，禁止 `hysteria-*`、`host`、`content-length` 及逐跳头）。
- `type="file"`：必填 `directory "<abs-path>"`，禁止其他字段。
- `type="proxy"`：必填 `url "http(s)://..."`（`8..2048` 字节，禁止 userinfo `@`）、可选 `rewrite-host`（`#bool`，默认 `#true`），禁止其他字段。

### 2.9 `snell` 入站（Snell v5 / v6）

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` | — | TCP + UDP。 |
| `psk-file` | **是** | 绝对路径 | — | 预共享密钥文件。 |
| `version` | 否 | `5` \| `6` | `5` | 入站仅支持 v5 / v6（出站为 v4 / v6）。 |
| `user-file` / `userkey-file` | 否 | 绝对路径 | 未设置 | 单用户密钥文件；与 `users` 互斥。 |
| `users` | 否 | `users { user "<name>" user-file="<abs>"; ... }` | 空 | 多用户（支持 `userkey-file=` 属性或子节点）；与 `user-file` 互斥。 |
| `replay-window-seconds` | 否 | `1..86400` | `60` | 重放时间窗口（秒）。 |
| `replay-cache-capacity` | 否 | `0` 或 `16..2147483647` | 未设置 | `0` 表示不限重放缓存条数。 |
| `obfs-mode` / `obfs` | 否 | `"none"` \| `"http"` \| `"tls"` | `"none"` | **仅 `version 5`**（`version 6` 拒绝）。 |
| `mode` | 否 | `"default"` \| `"unshaped"` \| `"unsafe-raw"` | `"default"` | **仅 `version 6`**（`version 5` 拒绝）。 |

### 2.10 `masque` 入站（HTTP/3 `CONNECT-UDP` / 遗留 `connect-ip`）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"`（UDP） | — | — |
| `authority` | **是** | 主机名（无 `/`、`?`、`#`、`@`、`\`） | — | 匹配 `:authority` 伪头。 |
| `authentication` | **是** | `authentication { bearer-file "<abs>"; }` | — | 仅接受单个 `bearer-file`。 |
| `tls` | **是** | 服务端 TLS 块（§1.4） | — | **禁止自定义 `alpn`**。 |
| `allow` | 条件必填 | 可重复 `allow cidr="<net>/<pfx>" first-port=<u16> last-port=<u16>` | — | 规范 CIDR（无主机位），`1 <= first <= last <= 65535`；与 `connect-ip` 至少二选一。 |
| `connect-ip` | 条件必填 | 块：`interface-name`、可重复 `local-address`、`client-address`（数量须与 `local-address` 相等）、可重复 `allow-ip`（`1..64` B） | 未设置 | 推荐新部署改用顶层 `endpoints { masque-server }`。 |
| `dns-timeout-ms` | 否 | `1..60000` | `5000` | 解析超时。 |
| `native-bytes` | 否 | `65536..1073741824` | `8388608` | 底层内存预算。 |

> **独立部署约束（`config.cpp:470-472`）**：配置含 `masque` 入站时，必须满足 `inbounds` 仅此 1 项、无 `dns`、无 `routing.rules`、`final` 为无自定义拨号/网络策略的 `direct`、无 `block`、无其他代理出站或端点。

### 2.11 `shadowtls` 入站（ShadowTLS v3）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` | — | TCP。 |
| `handshake` | **是** | `handshake host="<host>" port=<u16>` | — | 伪装 TLS 握手目标服务器（**不支持 `"host:port"` 简写**）。 |
| `target` | **是** | `"host:port"` 或 `host="..." port=<u16>` | — | 鉴权通过后的内层后端目标（如本地 SS/VLESS 端口）。 |
| `authentication` | **是** | `authentication { user "<name>" password-file="<abs>"; ... }` | — | 至少 1 名用户。 |
| `strict-tls13` | 否 | `#bool` | `#true` | 严格强制外层握手为 TLS 1.3。 |
| `wildcard-sni` | 否 | `"off"` \| `"authed"` \| `"all"` | `"off"` | 允许按客户端 SNI 动态伪装握手。 |
| `handshake-for-server-name` | 否 | 单行 `handshake-for-server-name "<sni>" "h:p"` 或块内 `server\|entry "<sni>" ...` / `<sni> "h:p"` | 空 | 按 SNI 覆盖伪装握手目标（合法非 IPv4 域名，自动小写，唯一）。 |
| `user-limits` | 否 | 限额块（§1.3，不含 `streams`） | — | — |

### 2.12 `tuic` 入站（TUIC v5）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"`（UDP） | — | — |
| `authentication` | **是** | `authentication { user "<name>" uuid-file="<abs>" password-file="<abs>"; ... }` | — | 每用户必填 `uuid-file` 与 `password-file`。 |
| `tls` | **是** | 服务端 TLS 块（§1.4） | — | **禁止自定义 `alpn`**。 |
| `congestion-control` | 否 | `"cubic"` \| `"reno"` \| `"bbr"` | `"cubic"` | — |
| `udp` | 否 | `#bool` | `#true` | — |
| `zero-rtt-handshake` | 否 | `#bool` | `#false` | — |
| `handshake-timeout-ms` | 否 | `1..3600000` | `10000` | — |
| `idle-timeout-ms` | 否 | `1..86400000` | `30000` | — |
| `native-bytes` | 否 | `65536..1073741824` | `8388608` | — |
| `finalmask` | 否 | `finalmask { udp { ... }; }` | 未设置 | **仅允许 `udp` 遮罩块**（`tcp` 被拒绝）。 |
| `user-limits` | 否 | 限额块（§1.3，支持 `streams`） | — | — |

### 2.13 `naive` 入站（NaiveProxy H2 / H3）

| KDL 键 | 必填 | 类型 / 语法 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `"ip:port"` | — | `protocol "both"` 时同时监听同端口 TCP 与 UDP。 |
| `tls` | **是** | 服务端 TLS 块（§1.4） | — | `protocol` 为 `h3`/`quic`/`both` 时**禁止 `ech-key-file`**。 |
| `authentication` | **是** | `authentication { user "<name>" [username="<login>"] password-file="<abs>"; ... }` | — | 省略 `username` 时以 `<name>` 作为 Basic 登录名（`1..255` 可见 ASCII，禁止 `:`，全局唯一）。 |
| `protocol` | 否 | `"h2"`\|`"https"` \| `"h3"`\|`"quic"` \| `"both"` | `"h2"` | — |
| `padding` | 否 | `#bool` | `#true` | 双向填充抗流量分析。 |
| `fallback-status` | 否 | `200` \| `404` | `404` | 非代理普通请求返回的伪装 HTTP 状态码。 |
| `handshake-timeout-ms` | 否 | `1..3600000` | `10000` | — |
| `idle-timeout-ms` | 否 | `1..86400000` | `60000` | — |
| `native-bytes` | 否 | `65536..1073741824` | `8388608` | — |
| `user-limits` | 否 | 限额块（§1.3，不含 `streams`） | — | — |

### 2.14 `tun` 入站（用户态 L4 协议栈）

> `tun` 入站**不接受** `ListenOptions` 与 `user-limits`。L3 `CONNECT-IP` 请使用顶层 `endpoints { masque-client }`；已彻底移除 `endpoint-independent-nat`、`gso`、`vnet-hdr`、`connect-ip-outbound`、`connect-ip-route`。

| 分组 | KDL 键 | 类型 / 范围 | 默认值 | 约束与平台行为 |
| --- | --- | --- | --- | --- |
| **设备与地址** | `interface-name` | `1..15` 字节 `[A-Za-z0-9._-]` | `"nexus0"`（`device-fd` 下省略为空） | 不得与同配置内其他 `tun` 或 `system #true` 端点重名。 |
| | `device-mode` | `"system"` \| `"bridge"` | `"system"` | `"bridge"` 禁止 `strict-route`、`auto-route`、`device-fd`、`auto-redirect`。 |
| | `device-fd` | `<fd>=3+ [ownership="borrow"\|"adopt"] [skip-ioctl=#bool]` | 未设置（`borrow`、`skip-ioctl=#false`） | 外部注入 FD（Android `VpnService` / Apple `NEPacketTunnelProvider`）；禁止与 `strict-route`、`auto-route`、`inet4-address`、`inet6-address` 同用。 |
| | `inet4-address` | IPv4 CIDR（`/1../32`） | 未设置 | `auto-route #true` 时与 `inet6-address` 至少设其一。 |
| | `inet6-address` | IPv6 CIDR（`/1../128`） | 未设置 | 启用时要求 `mtu >= 88`。 |
| | `mtu` | `0`（自动）或 `68..65535` | 宿主安全默认值：Linux/Android `9000`、macOS/iOS `4064`、Windows `1500` | `0` 解析为宿主平台默认 MTU；有 IPv6 时须 `>= 88`。 |
| **路由与 DNS** | `auto-route` | `#bool` | `#false` | 自动安装策略路由（需先配置地址）。 |
| | `strict-route` | `#bool` | `#false` | **仅 Linux/Android**；需 `auto-route #true`；禁 `device-fd` 与 `include/exclude-package`；共存入站仅限回环 `mixed`/`socks5`/`http`；自动赋予非零 `socket-mark`（默认 `0x6e780001`）并下发至直连/DNS/非 detour 出站；要求非 detour 出站/端点使用数值 IP。 |
| | `auto-redirect` | `#bool` | `#false` | Linux 原生 nftables 重定向；需 `auto-route #true`，隐式开启 `strict-route #true`，禁 `device-fd` 与显式 `strict-route #false`；网关部署需宿主机自行开启 `ip_forward=1`。 |
| | `host-dns` | `"resolved"` | 未设置 | 联动 Linux `systemd-resolved`（需 `tun-host-dns`、`strict-route #true` 且 `dns { listen }` 监听 TUN 地址的 `53` 端口）。 |
| | `route-exclude-private` | `#bool` | `#false` | 需 `strict-route`（Linux/Android）或 `auto-route`（其他平台）。 |
| | `route-address` | 可重复 CIDR（最多 `65536`） | 空 | 需 `auto-route` 且对应地址族已启用。 |
| | `route-exclude` | 可重复 CIDR（`/1..32\|128`，最多 `65536`） | 空 | 需 `strict-route`（Linux/Android）或 `auto-route`（其他平台）及对应地址族。 |
| | `route-address-set` | 可重复规则集名（最多 `16`） | 空 | 需 `auto-route` 且引用 `routing.rulesets` 中已有名称。 |
| | `route-exclude-address-set` | 可重复规则集名（最多 `16`） | 空 | 需 `strict-route`（Linux/Android）或 `auto-route`（其他平台）及已声明规则集。 |
| **标记与过滤** | `socket-mark` | `uint32` | 未设置（`strict-route` 默认 `0x6e780001`） | `strict-route` 下须非零。 |
| | `include-routing-mark` / `exclude-routing-mark` | `<u32> [mask=<1..u32_max>]` | 未设置（`mask=0xffffffff`） | 要求 `(mark & ~mask) == 0`；需 `strict-route`（Linux/Android）或 `auto-route`（其他平台）。 |
| | `include-uid` / `exclude-uid` | 可重复 `<u32>` 或 `"lo:hi"` / `"lo-hi"`（各最多 `16`） | 空 | 需 `auto-redirect` 或 `strict-route`；`include-uid` 与 `include-android-user` 总数 `<= 16`。 |
| | `include-android-user` | 可重复 `0..999`（最多 `8`） | 空 | 需 `auto-redirect` 或 `strict-route`。 |
| | `include-interface` / `exclude-interface` | 可重复网卡名（各最多 `8`） | 空 | 需 `auto-redirect` 或 `strict-route`。 |
| | `include-package` / `exclude-package` | 可重复 Android 包名（`1..128` 字节，含 `.`） | 空 | 二者互斥，且与 `strict-route #true` 互斥。 |
| **nftables 细粒度** | `auto-redirect-input-mark`<br>`auto-redirect-output-mark`<br>`auto-redirect-reset-mark`<br>`auto-redirect-tproxy-mark` | `uint32`（`tproxy-mark >= 1`） | 未设置 | 均要求 `auto-redirect #true`。 |
| | `auto-redirect-tproxy-port` | `1..65535` | 未设置 | 要求 `auto-redirect #true`。 |
| | `include-mac-address` / `exclude-mac-address` | 可重复 MAC（`:` 或 `-` 分隔，各最多 `16`） | 空 | 要求 `auto-redirect #true`。 |
| | `exclude-mptcp` | `#bool` | `#false` | 要求 `auto-redirect #true`。 |
| **用户态 L4 栈与 NAT** | `tcp-flows` | `1..65535`（不可为 `0`） | `4096` | 最大并发用户态 TCP 流数。 |
| | `tcp-buffer` | `4096..16777216`（16 MiB） | `262144`（256 KiB） | 单 TCP 流缓冲字节数。 |
| | `udp-idle-ms` | `1000..3600000` | `300000`（5m） | UDP NAT 空闲回收超时。 |
| | `udp-mapping` | `"endpoint-independent"` \| `"address-dependent"` \| `"address-port-dependent"` | `"endpoint-independent"` | **启用 FakeIP 时不能为 `"endpoint-independent"`**。 |
| | `udp-filtering` | 同上三选一 | `"address-port-dependent"` | UDP NAT 过滤模式。 |
| | `udp-reject` | `"drop"` \| `"icmp"` | `"drop"` | 拒绝 UDP 时的行为。 |
| | `dns-hijack-tcp` | `#bool` | `#false` | 拦截 TCP/53（需 `dns` 与 `routing` 中的 `hijack-dns` 规则）。 |
| | `udp-reply-fragment` | `#bool` | `#false` | 允许对超 MTU UDP 回包进行 IP 分片。 |
| | `multi-queue` | `#bool` | `#false` | 开启 Linux `IFF_MULTI_QUEUE` 多队列并发。 |

TUN 转发 UDP 到 VLESS 出站时可以使用默认的 XUDP，FakeIP 目标也支持这条路径。回包仍按会话和目标检查来源。启用 QUIC 域名分流时，参见[嗅探与路由规则](dns-and-routing.md)。

`route-address-set` 和 `route-exclude-address-set` 可以单独引用 `routing.rulesets`。即使 `routing` 只配置了 `final`，启动和热更新也会加载这些文件。Nexus 按启用的地址族提取目标 CIDR，与显式前缀合并去重。包含和排除列表各自最多下发 65536 个前缀。超出容量时，启动或热更新会报错，避免只应用部分路由。此限制只针对系统路由下发。
