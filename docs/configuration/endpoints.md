# Nexus 顶层 `endpoints` 与 `certificate-providers` 配置详表

本文说明顶层 `endpoints { ... }`、`certificate-providers { ... }` 和配套 VPN DNS 的字段与约束。宿主解析[端点和证书提供方配置](../../src/app/config/endpoints.cpp)。各端点的协议状态和认证逻辑见 [VPN 插件](../../plugins/vpn/)。

> **相关参考**：[主配置总纲](spec.md) · [`outbounds` 与拨号选项](outbounds.md) · [`dns` 与 `routing`](dns-and-routing.md) · [系统态 TUN 架构规范](../architecture/endpoint-system-tun.md) · [WireGuard 示例](examples/wireguard/client.kdl)

---

## 1. 架构模型、共享 L3 选项与共享 VPN TLS

### 1.1 核心约定
- **双书写形式**：支持简写 `<type> "<tag>" { ... }` 与规范写法 `endpoint "<tag>" type="<type>" { ... }`，均支持 `display-name`（属性或子节点）及 `server`/`listen` `"host:port"` 简写。
- **8 类随包端点**：`wireguard`、`tailscale`、`netbird`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`。WARP 使用 `wireguard`，TUN 入站在 `inbounds` 配置，独立 DERP 中继通过[具名服务](services.md#18-derp-与-stun-中继服务)配置。
- **可路由性**：
  - **可路由端点**（与 `outbounds` 共享唯一 `<tag>` 命名空间，可用于 `routing`、`detour` 与策略组）：`wireguard`、`openvpn-client`、`openconnect`、`masque-client`，以及 **`system #false` 的 Mesh 端点（含 `tailscale`）**。
  - **不可路由端点**：`openvpn-server`、`masque-server`，以及 **`system #true` 的 Mesh 端点（含 `tailscale`）**（`NamedEndpoint::is_routable()` 返回 `#false`）。
- 用户态 L3 栈默认使用 `system #false`。启用 `system #true` 需要相应的协议角色和[平台 TUN 支持](../architecture/endpoint-system-tun.md)。所有 `tun` 入站与系统态端点的 `interface-name` 必须全局唯一。
- 发行包共用端点角色。系统 TUN 由平台能力决定，Android VPN 使用 VpnService 提供的 TUN 和套接字保护。实际可用角色见 [`GET /v1/capabilities`](../reference/control-api.md#get-v1capabilities) 和[平台清单](../../packaging/protocol-modules.list)。
- **独立运行**：声明至少 1 个 `endpoints` 时可省略 `inbounds`（仍须保留 `outbounds { direct; }` 与 `routing { final ...; }`）。配置含任意 Mesh 端点时 `workers <= 16`，包括 `tailscale`。

### 1.2 L3 端点选项

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `system` | `#bool` | `#false` | `#false` 为用户态 L3 栈；`#true` 接管 OS TUN 网卡。 |
| `interface-name` | `1..15` 字节 `[A-Za-z0-9._-]` | `system #true` 自动赋予：`wg0`/`ts0`/`nb0`/`ovpn0`/`ovpns0`/`oc0`/`masque0`/`masques0` | 同配置全局唯一。 |
| `mtu` | 整数（WG `68..1500`；TS/MASQUE `1280..1500`；OVPN/OC `576..1500`） | WG `1420`；TS/MASQUE `1280`；OVPN/OC `1400` | 接口 MTU。 |
| `on-demand` | `#bool` | `#false` | `wireguard`、用户态 `masque-client` 及声明该能力的用户态 Mesh 端点支持。WireGuard 禁止与 `detour` 同用。 |
| `idle-timeout-s` | `10..86400` | `120` | 空闲休眠秒数。须启用 `on-demand #true`。 |

### 1.3 共享客户端拨号与 VPN TLS 块
- **客户端拨号**（`wireguard`/`tailscale`/`openvpn-client`/`openconnect`/`masque-client`）：支持 `detour`（仅叶节点/手动 `selector`，禁物理套接字选项；`masque-client` 需数据报 detour；`openconnect` 当 `dtls #true` 且 `dtls-fallback #false` 时禁非 `direct` TCP detour）、`domain-resolver`，以及 [outbounds.md §1.2](outbounds.md#12-共享出站拨号选项-dialoptions除-block-外所有叶出站均支持) 全部套接字选项（`openvpn-client` `transport "udp"` 时拒绝 TCP 专属选项）。
- **共享 VPN `tls { ... }`**（`openvpn-client`、`openconnect`）：支持 `server-name`（默认回退 `server.host`）、`ca-file`（回退顶层 `certificate`）、`verify #true`、`certificate-sha256`（支持自签/无锚叶证书 pin-only 有效期校验）、`key-exchange`（配置浏览器/随机 `fingerprint` 且省略时默认 `"x25519-mlkem768"`）、`fingerprint`、`alpn`、`tls-fragment`（布尔或子块），以及**客户端双向 mTLS 凭据 `client-cert-file` + `client-key-file`**（须成对）。

---

## 2. 端点选项

### 2.1 `wireguard`（含 Cloudflare WARP）

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `private-key-file` | **是** | 绝对路径（运行账号可读） | — | WireGuard 私钥文件。 |
| `local-address` | 否 | 可重复 IP 或 CIDR | `10.0.0.2`（仅设 IPv6 时清除默认 IPv4） | 本端隧道地址。 |
| `udp-bind-port` | 否 | `0..65535` | `0` | 绑定本地 UDP 端口，0 表示系统分配。 |
| `connect-timeout-ms` | 否 | `1..3600000` | `10000` | — |
| `route-exclude` | 否 | 可重复非 `/0` CIDR | 空 | 仅用于 `system #true`，排除系统路由网段。 |
| **单对端字段**（与 `peer`/`peers` 互斥） | 条件必填 | `server`（默认端口 `51820`）、`peer-public-key-file`（必填）、`preshared-key-file`、`reserved`（3 个 `0..255` 整数或 3 字节 Base64，非零自动设 `warp #true`）、`warp #bool`（默认 `#false`）、`keepalive-s`（`0..65535`，默认 `0`） | — | — |
| **多对端块** `peer { ... }` 或 `peers { peer { ... } }` | 条件必填 | 无硬上限；每 `peer` 必填 `server`、`peer-public-key-file`；可选 `preshared-key-file`、`allowed-ips`（允许 `/0`）、`mtu`（不得超过接口 MTU，IPv6 最小 1280）、`reserved`、`warp`、`keepalive-s` | — | 与单对端字段互斥。 |

### 2.2 `tailscale`

Linux 发行包支持用户态和系统态，保留 `type="tailscale"` 和系统接口默认名 `ts0`。Android ARM64 仅支持用户态，请省略 `system` 或设为 `#false`。VPN 模式复用 `VpnService` 的 TUN。应用中的设置见 [Tailscale 端点和出口节点](../../android/README.md#tailscale-端点和出口节点)。

控制面默认使用 HTTPS。显式指定 `http://` 且未固定 `control-key` 时，首次 `/key` 响应无法验证服务端身份。请使用 HTTPS 或通过可信渠道预先取得并固定公钥。DERP 通道使用 TLS。

要跨进程重启保留节点身份，请设置 `state-dir` 并保持 `ephemeral #false`。省略目录或启用临时节点时，身份只在当前进程中使用。Linux 上，状态目录必须属于运行账号，权限为 `0700`。身份文件由同一账号持有，权限为 `0600`。

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `control-url` | `"http(s)://..."` | `"https://controlplane.tailscale.com"` | 可配置兼容的 Headscale 控制面。 |
| `control-address` | `"<host>"` 或 `host="<h>" port=<1..65535>` | DNS 自动解析（端口默认 `443`） | 可选直连地址覆盖。 |
| `control-server-name` / `ca-file` / `control-key` | 字符串 / 绝对路径 / 公钥串 | 系统 CA；省略 `control-key` 时自动 `GET /key?v=<capver>` 拉取 | 显式填 `control-key` 启用强公钥固定。 |
| `derp { ... }` 或可重复 `derp-candidate { ... }` | 互斥；省略时自动消费控制面动态 `DERPMap` | 自动选择 `home_derp` | 块内字段：**必填 `region`（`1..65535`）+ `server`（或 `server-address`）且端口非零**；可选 `server-url`（`https://...`）、`authority`、`server-name`、`ca-file`、`public-key`。 |
| `listen` / `listen-port` | `host="<num-ip>" port=<0..65535>` / `0..65535` | `0.0.0.0:0` | 本地 WireGuard UDP 监听。 |
| `auth-key-file` / `state-dir` | 绝对路径（运行账号可读）/ 绝对目录 | 未设置 | 节点认证密钥与持久化状态目录。 |
| `hostname` / `ephemeral` | `1..63` B / `#bool` | `""` / `#false` | 节点名与临时节点标志。 |
| `accept-routes` / `advertise-routes` | `#bool` / CIDR 列表（允许 `/0`） | `#false` / 空 | 接收/广播子网路由。 |
| `exit-node` / `exit-node-allow-lan-access` | 节点名或 IP / `#bool` | `""` / `#true` | 出口节点与局域网直连放行。 |
| `discover-paths` / `stun-server` | `#bool` / `"<str>"` 或 `host= port=` | `#false` / 空 | 启用直连与 Peer Relay 路径探测，可指定 STUN 服务。 |

用户态 Tailscale 支持 `on-demand #true`。活动连接结束后从最后一个流释放时开始计时。端点用于 Mesh DNS 或证书提供、固定 UDP 监听端口或发布路由时保持在线。配置了非直连 detour 时通过 DERP 转发。

可通过 `channel-detour "control" outbound="节点标签"` 和 `channel-detour "relay" outbound="节点标签"` 分别选择控制或 DERP 的拨号出站。未配置的角色沿用端点的默认 detour。仅覆盖流通道时，直连 UDP 仍采用宿主底层。

### `netbird`

NetBird 使用同一套 Mesh 主机接口。配置 `auth-key-file` 可使用 setup key 注册。支持 OAuth 设备授权的控制服务会提供登录 URL，可通过控制 API 查看。建议为长期使用的端点配置绝对路径 `state-dir`，以保留设备身份。Android 工作区会为设备分配本地身份目录。

| KDL 键 | 默认值 | 说明 |
| --- | --- | --- |
| `control-url` | `https://api.netbird.io` | HTTPS 管理服务地址，可附端口。 |
| `state-dir`、`auth-key-file`、`ca-file` | 省略 | 设备身份目录、setup key 文件和信任库路径。 |
| `hostname`、`listen-port` | 端点标签、`0` | 节点名和 WireGuard UDP 端口。 |
| `accept-routes`、`exit-node` | `#true`、省略 | 接收分配的路由，出口按节点名或 WireGuard 公钥选取。 |
| `channel-detour` | 沿用端点 detour | 角色为 `management`、`signal`、`relay`。流式中继 detour 使用 WebSocket。 |

在 DNS 配置中用 `type="mesh" endpoint="端点标签"` 使用下发的本地记录、分流解析和动态域名路由。用户态端点可启用 `on-demand #true`。

### 2.3 `openvpn-client`

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `server` 或 `servers { server\|remote ... }` | **是** | `host="<h>" port=<1..65535> [transport="udp"\|"tcp"]` | 必须指定端口 | 支持多远端回退与 `remote-random #bool`（默认 `#false`）。 |
| `transport` | 否 | `"udp"` \| `"tcp"` | `"udp"` | `udp` 时拒绝 TCP 拨号选项。 |
| `cipher` / `data-ciphers` | 否 | `"aes-256-gcm"` \| `"aes-128-gcm"` \| `"chacha20-poly1305"` | `"aes-256-gcm"` | 仅现代 AEAD；拒绝历史 CBC、真实 LZO/LZ4 压缩与 L2 `tap`。 |
| `tls` | 否 | 共享 VPN `tls`（§1.3） | — | 支持 mTLS `client-cert-file` + `client-key-file` 与 `certificate-sha256`。 |
| `tls-auth-mode` / `static-key-file` / `key-direction` / `tls-auth-sha1` | 否 | `"none"`\|`"tls-auth"`\|`"tls-crypt"`\|`"tls-crypt-v2"` / 绝对路径 / `-1`\|`0`\|`1`\|`"bidirectional"` / `#bool` | `"none"`（设 `static-key-file` 自动切 `"tls-crypt"`） / `-1` / `#false` | 静态控制通道密钥保护。 |
| `authentication` | 否 | `username` + `password-file`（成对） | 未设置 | 可与 mTLS 组合双因素。 |
| `reneg-sec` / `reneg-bytes` / `reneg-pkts` | 否 | `0..86400` / `uint64` / `uint64` | `3600` / `0` / `0` | `CONTROL_SOFT_RESET_V1` 在线双槽平滑密钥轮换。 |
| `mss-fix` | 否 | `0` 或 `576..1500` | `0` | TCP MSS 钳制。 |
| `pull-filter` / `route-no-pull` / `explicit-exit-notify` | 否 | `"accept"\|"ignore"\|"reject" "<prefix>"` / `#bool` / `#bool\|0..10` | 空 / `#false` / `0` | 推送过滤与退出通知。 |
| `local-address` | 否 | IP/CIDR | `10.8.0.2/32` | — |
| `keepalive` | 否 | `<interval 0..3600> [timeout 0..86400]` 或 `interval= timeout=` | `10` / `60` | 单位为秒，超时 0 关闭超时检测。单独导入 `.ovpn` 的 `ping-restart` 时保留默认发送间隔 10 秒。 |
| `connect-timeout-ms` | 否 | `1..3600000` | `10000` | — |

### 2.4 `openvpn-server`（多客户端服务端端点）

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `listen` | **是** | `host="<数值 IP>" port=<1..65535>` | 必须指定端口 | — |
| `address` | **是** | IPv4 前缀长度 8 至 30，IPv6 前缀长度 1 至 127 | — | 每个地址族最多一个 CIDR，双栈租约同时分配两个地址。 |
| `tls` | **是** | 必填 `certificate-file` + `private-key-file`；可选 `client-ca-file`、`verify-client-certificate "require"\|"optional"\|"none"`（默认 `"require"`） | — | **不支持 `certificate-provider`**。 |
| `transport` / `max-clients` | 否 | `"udp"\|"tcp"` / `1..65535` | `"udp"` / `256` | — |
| `users` | 否 | `user "<name>" password-file="<abs>"`（或子节点） | 空 | 多用户口令认证。 |
| `issue-auth-token` | 否 | `#bool` | `#true` | 口令认证通过后，为当前会话签发重协商令牌。 |
| `static-key-file` / `tls-auth-mode` / `key-direction` / `tls-auth-sha1` / `data-ciphers` / `reneg-sec` / `mss-fix` | 否 | 同 `openvpn-client` | 同上 | — |
| `push { ... }` | 否 | `routes`（CIDR）、`dns`（IP）、`search-domains`、`redirect-gateway`（默认 `#false`）、`ping`（`0..3600`，默认 `10`）、`ping-restart`（`0..86400`，默认 `60`） | 默认值 | `PUSH_REPLY` 下发参数。 |

`tls-auth` 的 `key-direction` 表示本端的密钥方向，与 OpenVPN 配置文件一致。两端使用同一份静态密钥，通常服务端填 `key-direction 0`、客户端填 `key-direction 1`，也可以反过来。若两端都省略该项或设为 `"bidirectional"`，收发共用同一把认证密钥。旧版 Nexus 两端曾使用相同的数字，升级服务端时需把服务端的方向改为客户端的相反值。`tls-crypt` 和 `tls-crypt-v2` 无需设置方向。

原生 `openvpn-client` 与 `openvpn-server` 直接选择随包的 `openvpn` 模块。也可在 [`libraries`](../reference/protocol-plugins.md#使用) 声明库，用别名选择 IP 监听器。宿主处理 `listen`、`tls` 和共享 L3 选项，将 `options` 中的地址池、用户、密钥和推送策略交给插件。此时 `transport` 固定为 `"ip-listener"`，由 `listen` 的 `network` 选择 `"udp"`（默认）或 `"tcp"`。将 `mtu` 放在 `options` 外。以下示例要求客户端提供受信任的证书。

```kdl
libraries {
    - "vpn-listener" module="openvpn"
}
endpoints {
    vpn-listener "office" {
        transport "ip-listener"
        listen host="0.0.0.0" port=1194 network="udp"
        mtu 1400
        tls {
            certificate-file "/etc/nexus/vpn.crt"
            private-key-file "/etc/nexus/vpn.key"
            client-ca-file "/etc/nexus/clients-ca.crt"
            verify-client-certificate "require"
        }
        options {
            address "10.8.0.1/24"
            max-clients 100
        }
    }
}
```

### 2.5 `openconnect`（HTTPS/CSTP + DTLS 1.2）

- **必填**：`server`（默认端口 `443`），以及以下任一凭据。`authentication` 可提供 `cookie-file` 或 `username` 和 `password-file`，也可在 `tls` 中提供 `client-cert-file` 和 `client-key-file`。
- **认证与企业参数**：`authentication` 块内填写 `username`/`password-file`/`group`/`cookie-file`/`token-mode "totp"|"hotp"` + `token-secret-file`（成对）；`user-agent`（`1..256` B，默认 `"AnyConnect Linux_64 5.0"`）。
- **TLS 与隧道**：`tls`（§1.3）、`dtls`（默认 `#true`）、`dtls-fallback`（默认 `#true`，DPD 超时自动切 CSTP）、`dpd`（`0..3600`，默认 `30`）、`keepalive`（`0..3600`，默认 `20`）、`local-address`（默认 `10.99.0.2/32`）、`connect-timeout-ms`（默认 `10000`）。

### 2.6 `masque-client` 与 `masque-server`（HTTP/1/2/3 `CONNECT-IP`）

端点根据传输协议选择 ALPN。客户端和服务端的 `tls` 块均不接受自定义 `alpn`。

| 端点 | 必填字段 | 可选字段与精确默认值 |
| --- | --- | --- |
| **`masque-client`** | `server`（默认 `443`）、`tls`（QUIC TLS 块，含 `remote-public-key` SPKI 固定 / ECH / `certificate-sha256`） | `authority`（默认 `server-name`→`host`）、`version 1\|2\|3`（默认 `3`）、`disable-version-fallback`（`#false`）、`path`（`"/.well-known/masque/ip/*/*/"`，`<= 512` B）、`protocol`（`"connect-ip"`）、`header`/`headers`（最多 `32` 条）、`authentication`（`bearer-file` 或 `username`+`password-file`）、`local-address`、`advertise-routes`（允许 `/0`）、`handshake-timeout-ms`（`10000`）、`idle-timeout-ms`（`300000`）、`connect-timeout-ms`（`10000`）、**`native-bytes`（整数 `65536..268435456`，默认 `8388608`）**。 |
| **`masque-server`** | `listen`（数值 IP，默认 `443`）、`tls`（`certificate-file`+`private-key-file`+`cert-hot-reload` 或 `certificate-provider`；可选 `ech-key-file`） | `version`（`1\|2\|3`，默认 `[3]`）、`path`（`"/.well-known/masque/ip/*/*/"`）、`authority`、`authentication`（`bearer-file` 或 `username`+`password-file`）、`address`、`client-address`（`system #true` 时须规范网络 CIDR）、`advertise-routes`、`allow-ip`、**`native-bytes`（整数 `65536..268435456`，默认 `8388608`）**。 |

---

## 3. 配套 `certificate-providers` 与 VPN DNS

- **`certificate-providers {}`**：仅支持 `type="tailscale"`，写法 `tailscale "<tag>" endpoint="<ts-ep>"` 或 `certificate-provider "<tag>" type="tailscale" endpoint="<ts-ep>"`（`endpoint` 可写属性或子节点）。标签 `"acme"` 为保留名（映射至 `services { acme }`），引用的 `<ts-ep>` 必须为已声明的 [Mesh 父端点](../reference/protocol-plugins.md#mesh-端点)（含 `tailscale`）。出口视图不能单独作为证书提供方。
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
workers "auto" max=16

endpoints {
    wireguard "wg-office" {
        private-key-file "/etc/nexus/wg-priv.key"
        local-address "10.42.0.2/32" "fd42::2/128"
        mtu 1420
        on-demand #true
        idle-timeout-s 180
        peer {
            server "198.51.100.10:51820"
            peer-public-key-file "/etc/nexus/wg-peer.pub"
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
