# Nexus 顶层 `endpoints` 与 `certificate-providers` 配置详表

本文档为 Nexus 主配置（`schema-version 1`）顶层 **`endpoints { ... }`**、**`certificate-providers { ... }`** 及配套 VPN DNS 的权威逐字段参考，与 `src/app/config/endpoints*.cpp`、`endpoint_types.cppm` 与 `services.cpp` 当前源码完全一致。

> **相关参考**：[主配置总纲](spec.md) · [`outbounds` 与拨号选项](outbounds.md) · [`dns` 与 `routing`](dns-and-routing.md) · [系统态 TUN 架构规范](../architecture/endpoint-system-tun.md) · [WireGuard 示例](examples/wireguard/client.kdl)

---

## 1. 架构模型、共享 L3 选项与共享 VPN TLS

### 1.1 核心约定
- **双书写形式**：支持简写 `<type> "<tag>" { ... }` 与规范写法 `endpoint "<tag>" type="<type>" { ... }`，均支持 `display-name`（属性或子节点）及 `server`/`listen` `"host:port"` 简写。
- **恰好 7 类端点**：`wireguard`、`tailscale`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`（无独立 `warp`、`tun` 或 `derp` 端点类型：WARP 是 `wireguard` 启用 `warp #true`/`reserved`；TUN 属于 `inbounds`；DERP 属于 `services { derp-server }`）。
- **可路由性**：
  - **可路由端点**（与 `outbounds` 共享唯一 `<tag>` 命名空间，可用于 `routing`、`detour` 与策略组）：`wireguard`、`openvpn-client`、`openconnect`、`masque-client`，以及 **`system #false` 的 `tailscale`**。
  - **不可路由端点**：`openvpn-server`、`masque-server`，以及 **`system #true` 的 `tailscale`**（`NamedEndpoint::is_routable()` 返回 `#false`）。
- **跨平台双模式**：全部 7 类在 Linux / macOS / Windows 上均支持用户态 L3 栈（`system #false`，默认）与系统态 OS TUN（`system #true`）；所有 `tun` 入站与 `system #true` 端点的 `interface-name` 必须全局唯一。
- **独立运行**：声明至少 1 个 `endpoints` 时可省略 `inbounds`（仍须保留 `schema-version 1`、`role`、`outbounds { direct; }` 与 `routing { final ...; }`）。配置含任意 `tailscale` 端点时 `workers <= 16`。

### 1.2 共享 L3 端点选项 `EndpointL3Options`（全部 7 类支持）

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `system` | `#bool` | `#false` | `#false` 为用户态 L3 栈；`#true` 接管 OS TUN 网卡。 |
| `interface-name` | `1..15` 字节 `[A-Za-z0-9._-]` | `system #true` 自动赋予：`wg0`/`ts0`/`ovpn0`/`ovpns0`/`oc0`/`masque0`/`masques0` | 同配置全局唯一。 |
| `mtu` | 整数（WG `68..1500`；TS/MASQUE `1280..1500`；OVPN/OC `576..1500`） | WG `1420`；TS/MASQUE `1280`；OVPN/OC `1400` | 接口 MTU。 |
| `udp-mapping` | `"endpoint-independent"` \| `"address-dependent"` \| `"address-port-dependent"` | `"endpoint-independent"` | 用户态 L3 栈 UDP NAT 映射行为。 |
| `udp-filtering` | 同上三选一 | `"address-port-dependent"` | 用户态 L3 栈 UDP NAT 过滤行为。 |
| `udp-nat-max` | `1..1048576` | `16384` | 用户态 UDP NAT 表最大条目数。 |
| `udp-timeout-ms` | `1000..3600000` | `300000`（5m） | 用户态 UDP NAT 会话空闲超时。 |
| `on-demand` | `#bool` | `#false` | 按需唤醒、空闲休眠；**WireGuard 禁止与 `detour` 同用**；**`openvpn-client` 与 `openconnect` 禁止与 `system #true` 同用**。 |
| `idle-timeout-s` / `idle-timeout` | `10..86400` | `120` | `on-demand` 空闲休眠秒数。 |

### 1.3 共享客户端拨号与 VPN TLS 块
- **客户端拨号**（`wireguard`/`tailscale`/`openvpn-client`/`openconnect`/`masque-client`）：支持 `detour`（仅叶节点/手动 `selector`，禁物理套接字选项；`masque-client` 需数据报 detour；`openconnect` 当 `dtls #true` 且 `dtls-fallback #false` 时禁非 `direct` TCP detour）、`bootstrap-resolver`/`domain-resolver`，以及 [outbounds.md §1.2](outbounds.md#12-共享出站拨号选项-dialoptions除-block-外所有叶出站均支持) 全部套接字选项（`openvpn-client` `transport "udp"` 时拒绝 TCP 专属选项）。
- **共享 VPN `tls { ... }`**（`openvpn-client`、`openconnect`）：支持 `server-name`（默认回退 `server.host`）、`ca-file`（回退顶层 `certificate`）、`verify #true`、`certificate-sha256` / `peer-fingerprint`（支持自签/无锚叶证书 pin-only 有效期校验）、`key-exchange`（配置浏览器/随机 `fingerprint` 且省略时默认 `"x25519-mlkem768"`）、`fingerprint`、`alpn`、`tls-fragment`（布尔或子块），以及**客户端双向 mTLS 凭据 `client-cert-file` + `client-key-file`**（须成对）。

---

## 2. 7 类 Endpoint 逐字段详表

### 2.1 `wireguard`（含 Cloudflare WARP）

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `private-key-file` | **是** | 绝对路径（`0600`） | — | WireGuard 私钥文件。 |
| `local-address` / `address` | 否 | 可重复 IP 或 CIDR | `10.0.0.2`（仅设 IPv6 时清除默认 IPv4） | 本端隧道地址。 |
| `listen-port` | 否 | `0..65535` | `0` | 本地 UDP 监听端口。 |
| `connect-timeout-ms` | 否 | `1..3600000` | `10000` | — |
| `route-exclude` | 否 | 可重复非 `/0` CIDR | 空 | 排除路由网段。 |
| **单对端字段**（与 `peer`/`peers` 互斥） | 条件必填 | `server`（默认端口 `51820`）、`peer-public-key-file`（必填）、`preshared-key-file`、`reserved`（3 个 `0..255` 整数或 3 字节 Base64，非零自动设 `warp #true`）、`warp #bool`（默认 `#false`）、`keepalive-s` / `persistent-keepalive-s` / `persistent-keepalive`（`0..65535`，默认 `0`） | — | — |
| **多对端块** `peer { ... }` 或 `peers { peer { ... } }` | 条件必填 | 无硬上限；每 `peer` 必填 `server`、`peer-public-key-file`/`public-key-file`；可选 `preshared-key-file`、`allowed-ips`/`allowed-ip`（允许 `/0`）、`reserved`、`warp`、`keepalive-s`/`persistent-keepalive-s`/`persistent-keepalive` | — | 与单对端字段互斥。 |

### 2.2 `tailscale`（零静态 Pin 自动引导）

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `control-url` | `"http(s)://..."` | `"https://controlplane.tailscale.com"` | 支持任意 Headscale 控制面。 |
| `control-address` | `"<host>"` 或 `host="<h>" port=<1..65535>` | DNS 自动解析（端口默认 `443`） | 可选直连地址覆盖。 |
| `control-server-name` / `ca-file` / `control-key` | 字符串 / 绝对路径 / 公钥串 | 系统 CA；省略 `control-key` 时自动 `GET /key?v=<capver>` 拉取 | 显式填 `control-key` 启用强公钥固定。 |
| `derp { ... }` 或可重复 `derp-candidate { ... }` | 互斥；省略时自动消费控制面动态 `DERPMap` | 自动选择 `home_derp` | 块内字段：**必填 `region`/`region-id`（`1..65535`）+ `server`（或 `server-address`）且端口非零**；可选 `server-url`（`https://...`）、`authority`、`server-name`、`ca-file`、`public-key`/`server-key`。 |
| `listen` / `listen-port` | `host="<num-ip>" port=<0..65535>` / `0..65535` | `0.0.0.0:0` | 本地 WireGuard UDP 监听。 |
| `auth-key-file` / `state-dir` | 绝对路径（`0600`）/ 绝对目录 | 未设置 | 节点认证密钥与持久化状态目录。 |
| `hostname` / `ephemeral` | `1..63` B / `#bool` | `""` / `#false` | 节点名与临时节点标志。 |
| `accept-routes` / `advertise-routes`(`advertise-route`) | `#bool` / CIDR 列表（允许 `/0`） | `#false` / 空 | 接收/广播子网路由。 |
| `exit-node` / `exit-node-allow-lan-access` | 节点名或 IP / `#bool` | `""` / `#true` | 出口节点与局域网直连放行。 |
| `discover-paths` / `stun-server` | `#bool` / `"<str>"` 或 `host= port=` | `#false` / 空 | 直连路径探测与 STUN。 |

### 2.3 `openvpn-client`

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `server` 或 `servers { server\|remote ... }` | **是** | `host="<h>" [port=1194] [transport="udp"\|"tcp"]` | 端口 `1194` | 支持多远端回退与 `remote-random #bool`（默认 `#false`）。 |
| `transport` | 否 | `"udp"` \| `"tcp"` | `"udp"` | `udp` 时拒绝 TCP 拨号选项。 |
| `cipher` / `data-ciphers` | 否 | `"aes-256-gcm"` \| `"aes-128-gcm"` \| `"chacha20-poly1305"` | `"aes-256-gcm"` | 仅现代 AEAD；拒绝历史 CBC、真实 LZO/LZ4 压缩与 L2 `tap`。 |
| `tls` | 否 | 共享 VPN `tls`（§1.3） | — | 支持 mTLS `client-cert-file` + `client-key-file` 与 `peer-fingerprint`。 |
| `tls-auth-mode` / `static-key-file` / `key-direction` / `tls-auth-sha1` | 否 | `"none"`\|`"tls-auth"`\|`"tls-crypt"`\|`"tls-crypt-v2"` / 绝对路径 / `-1`\|`0`\|`1`\|`"bidirectional"` / `#bool` | `"none"`（设 `static-key-file` 自动切 `"tls-crypt"`） / `-1` / `#false` | 静态控制通道密钥保护。 |
| `authentication` 或直写 `username` + `password-file` | 否 | `username` + `password-file`（成对） | 未设置 | 可与 mTLS 组合双因素。 |
| `reneg-sec` / `reneg-bytes` / `reneg-pkts` | 否 | `0..86400` / `uint64` / `uint64` | `3600` / `0` / `0` | `CONTROL_SOFT_RESET_V1` 在线双槽平滑密钥轮换。 |
| `mss-fix` | 否 | `0` 或 `576..1500` | `0` | TCP MSS 钳制。 |
| `pull-filter` / `route-no-pull` / `explicit-exit-notify` | 否 | `"accept"\|"ignore"\|"reject" "<prefix>"` / `#bool` / `#bool\|0..10` | 空 / `#false` / `0` | 推送过滤与退出通知。 |
| `local-address` / `address` | 否 | IP/CIDR | `10.8.0.2/32` | — |
| `keepalive` / `keepalive-s` | 否 | `<interval 0..3600> [timeout 0..86400]` 或 `interval= timeout=` | `10` / `60` | — |
| `connect-timeout-ms` | 否 | `1..3600000` | `10000` | — |

### 2.4 `openvpn-server`（多客户端服务端端点）

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | 数值 IP + 端口（默认 `1194`） | — | — |
| `address` | **是** | 可重复 CIDR | — | 客户端租约地址池。 |
| `tls` | **是** | 必填 `certificate-file` + `private-key-file`；可选 `client-ca-file`、`verify-client-certificate "require"\|"optional"\|"none"`（默认 `"require"`） | — | **不支持 `certificate-provider`**。 |
| `transport` / `max-clients` | 否 | `"udp"\|"tcp"` / `1..65535` | `"udp"` / `256` | — |
| `users` / `authentication` | 否 | `user "<name>" password-file="<abs>"`（或子节点） | 空 | 多用户口令认证。 |
| `static-key-file` / `tls-auth-mode` / `key-direction` / `tls-auth-sha1` / `data-ciphers` / `reneg-sec` / `mss-fix` | 否 | 同 `openvpn-client` | 同上 | — |
| `push { ... }` | 否 | `routes`/`route`（CIDR）、`dns`（IP）、`search-domains`/`search-domain`、`redirect-gateway`（默认 `#false`）、`ping`（`0..3600`，默认 `10`）、`ping-restart`（`0..86400`，默认 `60`） | 默认值 | `PUSH_REPLY` 下发参数。 |

### 2.5 `openconnect`（HTTPS/CSTP + DTLS 1.2）

- **必填**：`server`（默认端口 `443`），以及以下 3 种凭据之一：`cookie-file`、`username`+`password-file`、或 `tls { client-cert-file ...; client-key-file ...; }`。
- **认证与企业参数**：`authentication` 块或直写 `username`/`password-file`/`group`/`cookie-file`/`token-mode "totp"|"hotp"` + `token-secret-file`（成对）；`user-agent`（`1..256` B，默认 `"AnyConnect Linux_64 5.0"`）。
- **TLS 与隧道**：`tls`（§1.3）、`dtls`（默认 `#true`）、`dtls-fallback`（默认 `#true`，DPD 超时自动切 CSTP）、`dpd`/`dpd-s`（`0..3600`，默认 `30`）、`keepalive`/`keepalive-s`（`0..3600`，默认 `20`）、`local-address`/`address`（默认 `10.99.0.2/32`）、`connect-timeout-ms`（默认 `10000`）。

### 2.6 `masque-client` 与 `masque-server`（HTTP/1/2/3 `CONNECT-IP`）

| 端点 | 必填字段 | 可选字段与精确默认值 |
| --- | --- | --- |
| **`masque-client`** | `server`（默认 `443`）、`tls`（QUIC TLS 块，含 `remote-public-key` SPKI 固定 / ECH / `peer-fingerprint`） | `authority`（默认 `server-name`→`host`）、`version 1\|2\|3`（默认 `3`）、`disable-version-fallback`（`#false`）、`path`（`"/.well-known/masque/ip/*/*/"`，`<= 512` B）、`protocol`（`"connect-ip"`）、`header`/`headers`（最多 `32` 条）、`authentication`（`bearer-file` 或 `username`+`password-file`）、`local-address`/`address`、`advertise-routes`/`advertise-route`（允许 `/0`）、`handshake-timeout-ms`（`10000`）、`idle-timeout-ms`（`300000`）、`connect-timeout-ms`（`10000`）、**`native-bytes`（整数 `65536..268435456`，默认 `8388608`）**。 |
| **`masque-server`** | `listen`（数值 IP，默认 `443`）、`tls`（`certificate-file`+`private-key-file`+`cert-hot-reload` 或 `certificate-provider`；可选 `ech-key-file`/`alpn`） | `version`/`versions`（`1\|2\|3`，默认 `[3]`）、`path`（`"/.well-known/masque/ip/*/*/"`）、`authority`、`authentication`（`bearer-file` 或 `username`+`password-file`）、`address`、`client-address`（`system #true` 时须规范网络 CIDR）、`advertise-routes`、`allow-ip`、**`native-bytes`（整数 `65536..268435456`，默认 `8388608`）**。 |

---

## 3. 配套 `certificate-providers` 与 VPN DNS

- **`certificate-providers {}`**：仅支持 `type="tailscale"`，写法 `tailscale "<tag>" endpoint="<ts-ep>"` 或 `certificate-provider "<tag>" type="tailscale" endpoint="<ts-ep>"`（`endpoint` 可写属性或子节点）。标签 `"acme"` 为保留名（映射至 `services { acme }`），引用的 `<ts-ep>` 必须为已声明的 `tailscale` 端点。
- **VPN DNS**：在 `dns { servers { ... } }` 中声明 `tailscale` / `openvpn` / `openconnect` 服务器绑定对应端点，详见 [dns-and-routing.md §1.3](dns-and-routing.md#13-13-类-dns-上游服务器dns--servers----)。

```kdl
certificate-providers {
    tailscale "ts-cert" endpoint="ts-mesh"
}

dns {
    servers {
        local "sys"
        tailscale "ts-dns" endpoint="ts-mesh" accept-default-resolvers=#false accept-search-domain=#true
        openvpn "corp-dns" endpoint="corp-vpn" accept-default-resolvers=#true accept-search-domain=#true
        openconnect "oc-dns" endpoint="corp-oc" accept-default-resolvers=#true accept-search-domain=#true
    }
    rules {
        - dns-search-domain="corp.example" to="corp-dns"
    }
    default "sys"
    final "sys"
}
```

---

## 4. 综合配置示例

```kdl
schema-version 1
role "client"
workers "auto" max=16

endpoints {
    wireguard "wg-office" {
        private-key-file "/etc/nexus/wg-priv.key"
        local-address "10.42.0.2/32" "fd42::2/128"
        mtu 1420
        udp-mapping "address-port-dependent"
        on-demand #true
        idle-timeout-s 180
        peer {
            server "198.51.100.10:51820"
            public-key-file "/etc/nexus/wg-peer.pub"
            allowed-ips "10.42.0.0/16" "fd42::/48"
            keepalive-s 25
        }
    }

    tailscale "ts-mesh" {
        auth-key-file "/etc/nexus/ts-auth.key"
        state-dir "/var/lib/nexus/tailscale"
        hostname "workstation"
        accept-routes #true
    }

    masque-client "corp-ip" {
        server "203.0.113.50:443"
        version 3
        native-bytes 8388608
        authentication { bearer-file "/etc/nexus/masque.token" }
        tls {
            server-name "masque.example.net"
            verify #true
            ca-file "/etc/ssl/certs/ca-certificates.crt"
        }
    }
}

inbounds {
    mixed "local" { listen "127.0.0.1:7890"; authentication "none"; }
}

outbounds {
    direct
    block
}

routing {
    rules {
        - ip-cidr "10.42.0.0/16" to="wg-office"
        - ip-cidr "100.64.0.0/10" to="ts-mesh"
        - ip-cidr "172.20.0.0/16" to="corp-ip"
        - ip-is-private action="bypass"
    }
    final "direct"
}
```
