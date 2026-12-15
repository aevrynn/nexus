# Nexus 顶层 `endpoints` 与 L3 隧道配置参考

本文档为 Nexus 主配置（`schema-version 1`）顶层 **`endpoints { ... }`**、**`certificate-providers { ... }`** 及配套 VPN DNS 传输的权威字段参考，与 `src/app/config/endpoints*.cpp` 及 `src/relay/endpoints/` 当前源码一一对应。

> **相关参考**：[KDL 2.0 主配置规范](spec.md) · [系统态 TUN 架构规范](../architecture/endpoint-system-tun.md) · [CLI 参考](../reference/cli.md) · [WireGuard 配置示例](examples/wireguard/client.kdl)

---

## 1. 架构模型与共享约定

Nexus 将所有具备双向 L3 / IP 隧道语义的 VPN 与 Mesh 能力统一收口至主配置顶层 `endpoints {}`（不再保留旧版 `outbounds` 中的 `wireguard`/`tailscale`/`openvpn`/`openconnect`、TUN `connect-ip-outbound` 或独立 `nexus endpoint` 子命令）：

- **双书写形式**：支持显式 `endpoint "<tag>" type="<type>" { ... }` 与简写 `<type> "<tag>" { ... }`（由 `src/app/config/groups.cpp` 统一脱糖）。
- **跨平台双模式（全 7 类一致）**：全部 7 类端点在 Linux、macOS 与 Windows 上均同时支持用户态 L3 栈（`system #false`，默认）与系统态 OS TUN（`system #true`）；同配置内禁止多个 `system #true` 端点（或 `tun` 入站）复用同一 `interface-name`，详见 [端点系统态 TUN 架构](../architecture/endpoint-system-tun.md)。
- **共享路由命名空间**：可路由端点（`wireguard`、`tailscale`、`openvpn-client`、`openconnect`、`masque-client`）与 `outbounds` 共享唯一 `<tag>` 命名空间（禁止重名），可直接作为 `routing` 的 `to` 目标、策略组成员或 `detour` 上游；支持在单份主配置中内联声明多个同类端点。
- **独立运行**：当主配置声明了至少一个 `endpoints` 条目时，`inbounds` 可省略（需保留 `schema-version 1`、`role`、`outbounds { direct; }` 与 `routing { final ...; }`）。
- **单机 `workers` 限制**：含 `tailscale` 端点时 `workers` 上限为 `16`。

### 共享 L3 端点选项（`EndpointL3Options`）

全部 7 类端点均支持以下公共 L3 字段：

| 字段 | 类型 / 范围 | 说明 |
| --- | --- | --- |
| `system` | `#true` / `#false` | `#false`（默认）以用户态 L3 栈运行；`#true` 在 Linux / macOS / Windows 上创建并接管操作系统 TUN 网卡。 |
| `interface-name` | 字符串（`1..15` 字节，合法内核接口名） | 系统态 TUN 接口名（省略且 `system #true` 时按协议授予默认值 `wg0`/`ts0`/`ovpn0`/`ovpns0`/`oc0`/`masque0`/`masques0`）。 |
| `mtu` | 整数 | 接口 MTU（WireGuard `68..1500` 默认 `1420`；Tailscale/MASQUE `1280..1500` 默认 `1280`；OpenVPN/OpenConnect `576..1500` 默认 `1400`）。 |
| `udp-mapping` | `"endpoint-independent"` / `"address-dependent"` / `"address-port-dependent"` | 用户态 L3 栈 UDP NAT 映射行为。 |
| `udp-filtering` | `"endpoint-independent"` / `"address-dependent"` / `"address-port-dependent"` | 用户态 L3 栈 UDP NAT 过滤行为。 |
| `udp-nat-max` | `1..1048576`（默认 `16384`） | 用户态 UDP NAT 表最大条目数。 |
| `udp-timeout-ms` | `1000..3600000`（默认 `300000`） | 用户态 UDP NAT 会话空闲超时毫秒数。 |
| `on-demand` | `#true` / `#false` | 启用按需唤醒，空闲后自动休眠释放资源（WireGuard 中不可与 `detour` 同用）。 |
| `idle-timeout-s` / `idle-timeout` | `10..86400`（默认 `120`） | `on-demand` 空闲休眠阈值（秒）。 |

---

## 2. 7 类 L3 Endpoint 完整字段

### 2.1 `wireguard`（用户态 / 系统 TUN，可路由）

- **必填**：`private-key-file`（绝对路径 `0600`）、至少一条 `local-address`（别名 `address`，IP 或 CIDR），以及单对端（`server` + `peer-public-key-file`）或至少一个 `peer { ... }` 块（二者互斥，peer 数量无硬上限）。
- **单对端与公共字段**：`server host="..." port=...`、`listen-port`（`0..65535`）、`peer-public-key-file`、`preshared-key-file`、`reserved`（3 个 `0..255` 整数或 3 字节 Base64，非零自动开启 `warp`）、`warp #bool`、`keepalive-s`（别名 `persistent-keepalive-s` / `persistent-keepalive`，`0..65535`）、`connect-timeout-ms`、`route-exclude "<cidr>"...`、`detour "<tag>"`、`bootstrap-resolver` / `domain-resolver` 及标准拨号选项。
- **多对端块（`peer { ... }` 或 `peers { peer { ... } }`）**：每个 `peer` 块无参数/属性，支持 `server`（必填）、`public-key-file` / `peer-public-key-file`（必填）、`preshared-key-file`、`allowed-ips` / `allowed-ip`（CIDR 列表）、`reserved`、`warp`、`keepalive-s`。

### 2.2 `tailscale`（零静态 Pin 自动引导，可路由）

- **控制面自动引导**：
  - `control-url`：默认 `"https://controlplane.tailscale.com"`，支持任意自建 Headscale URL。
  - `control-address`：可选；省略时通过 DNS 自动解析 `control-url` 主机名。
  - `control-server-name` / `ca-file`：可选；省略 `ca-file` 时使用系统根证书库。
  - `control-key`：可选；省略时自动通过 `GET /key?v=<capver>` 拉取控制面公钥，显式填写时启用强公钥固定。
  - `derp` / `derp-candidate`：可选；省略时自动消费控制面 `MapResponse` 下发的动态 `DERPMap` 并探测选择 `home_derp`。
- **身份与组网**：`auth-key-file`（`0600`）、`state-dir`（持久化节点密钥目录）、`hostname`、`ephemeral #bool`、`listen` / `listen-port`（默认 `0.0.0.0:0` 自动绑定）、`accept-routes #bool`、`advertise-routes` / `advertise-route`、`exit-node`、`exit-node-allow-lan-access`（默认 `#true`）、`discover-paths #bool`、`stun-server`、`detour`、`bootstrap-resolver` / `domain-resolver`。

### 2.3 `openvpn-client`（用户态 / 系统 TUN，可路由）

- **远端与传输**：`server`（单远端）或 `servers`（多远端列表，支持按项覆盖 `transport`）、`remote-random #bool`、`transport "udp"|"tcp"`、`connect-timeout-ms`、`detour`、`bootstrap-resolver`。
- **加密与控制通道认证**：
  - `cipher` / `data-ciphers`：支持现代 AEAD（`"aes-256-gcm"`、`"aes-128-gcm"`、`"chacha20-poly1305"`；服务端未推送 `peer-id` 时自动回退 `P_DATA_V1` 帧格式，兼容 `comp-lzo no` / `compress stub` / `stub-v2` 帧头；历史 CBC / 真实 LZO / LZ4 压缩 / L2 `tap` 明确拒绝）。
  - `tls { ... }`：`server-name`、`ca-file`、`verify #true`、`certificate-sha256` / `peer-fingerprint`（支持自签/无锚叶证书的 pin-only 叶指纹/SPKI 校验并严格校验有效期）、`key-exchange`（配置浏览器/随机 `fingerprint` 且省略时默认 `"x25519-mlkem768"`）、`fingerprint`、`alpn`、`tls-fragment`，以及客户端双向 mTLS 凭据 `client-cert-file` + `client-key-file`。
  - 静态控制密钥：`tls-auth-mode "none"|"tls-auth"|"tls-crypt"|"tls-crypt-v2"`、`static-key-file`、`key-direction`（`-1` / `0` / `1` / `"bidirectional"`）、`tls-auth-sha1 #bool`。
  - 口令认证：`authentication { username "..."; password-file "..."; }` 或同级 `username` + `password-file`（可与 mTLS 双因素组合）。
- **密钥轮换与会话控制**：`reneg-sec`（默认 `3600`，`CONTROL_SOFT_RESET_V1` 双槽在线平滑轮换）、`reneg-bytes`、`reneg-pkts`、`mss-fix`（`0` 或 `576..1500`）、`pull-filter "accept"|"ignore"|"reject" "<prefix>"`、`route-no-pull #bool`、`explicit-exit-notify`（布尔或 `0..10`）、`local-address`、`keepalive` / `keepalive-s`。
- **`.ovpn` 直接导入**：支持经 `nexus convert-config --from ovpn`（或 `--from auto`）与 `nexus workspace refresh-subscription --format ovpn` 直接解析 `.ovpn` 文件及内联 `<ca>` / `<cert>` / `<key>` / `<tls-auth>` / `<tls-crypt>` / `<tls-crypt-v2>` / `<auth-user-pass>` 块。

### 2.4 `openvpn-server`（多客户端接入端点）

- **监听与地址池**：`listen`（数值 IP + 端口）、`transport "udp"|"tcp"`、`max-clients`（`1..65535`，默认 `256`）、`address "<cidr>"`（客户端 IP 租约池）。
- **认证与 TLS**：`tls`（必填 `certificate-file` + `private-key-file`，不支持 `certificate-provider`；可选 `client-ca-file`、`verify-client-certificate "require"|"optional"|"none"`）、`users` / `authentication`（`user "<name>" password-file="..."`）、`static-key-file`、`tls-auth-mode`、`key-direction`、`tls-auth-sha1`、`data-ciphers`。
- **推送与轮换**：`push { routes ...; dns ...; search-domains ...; redirect-gateway #bool; ping <s>; ping-restart <s>; }`、`reneg-sec`、`mss-fix`。

### 2.5 `openconnect`（HTTPS/CSTP + DTLS，可路由）

- **远端与 TLS**：`server`、`tls`（同 VPN TLS 选项，完整支持客户端 mTLS `client-cert-file` + `client-key-file` 与 `peer-fingerprint` / `certificate-sha256`）、`connect-timeout-ms`、`detour`、`bootstrap-resolver`。
- **企业登录与双因素**：`authentication` 或同级 `username` + `password-file`、`group`（`auth-group`）、`cookie-file`、`token-mode "totp"|"hotp"` 与 `token-secret-file`（二者成对出现）、`user-agent`（默认 `"AnyConnect Linux_64 5.0"`）。
- **隧道与保活**：`dtls`（默认 `#true`）、`dtls-fallback`（默认 `#true`，DPD 超时自动回退至 CSTP）、`dpd` / `dpd-s`（默认 `30`）、`keepalive` / `keepalive-s`（默认 `20`）、`local-address`。

### 2.6 `masque-client`（`CONNECT-IP` L3 客户端，可路由）

- **目标与协议**：`server`、`authority`、`version 1|2|3`（默认 `3`）、`disable-version-fallback #bool`、`path`（默认 `"/.well-known/masque/ip/*/*/"`）、`protocol`（默认 `"connect-ip"`）、`header` / `headers`、`native-bytes #bool`。
- **认证与 TLS**：`authentication`（`bearer-file` 或 `username` + `password-file`）、`tls`（支持 `server-name`、`ca-file`、`verify #true`、`certificate-sha256` / `peer-fingerprint` 含 pin-only 叶证书有效期校验、独立 SPKI 公钥固定 `remote-public-key`、`key-exchange` 含浏览器指纹默认 PQ、`fingerprint`、`alpn`、ECH）。
- **路由与超时**：`local-address` / `address`、`advertise-routes` / `advertise-route`、`handshake-timeout-ms`、`idle-timeout-ms`、`connect-timeout-ms`、`detour`、`bootstrap-resolver`。

### 2.7 `masque-server`（`CONNECT-IP` L3 服务端）

- **监听与版本**：`listen`（数值 IP + 端口）、`version` / `versions`（`1|2|3`）、`path`、`authority`、`native-bytes #bool`。
- **TLS 与认证**：`tls`（`certificate-file` + `private-key-file` 或 `certificate-provider`、`ech-key-file`、`alpn`、`cert-hot-reload`）、`authentication`。
- **地址与准入**：`address`、`client-address`、`advertise-routes`、`allow-ip`。

---

## 3. 配套 `certificate-providers` 与 VPN DNS

### `certificate-providers {}`（Tailscale 自动证书）

通过顶层 `certificate-providers {}` 声明由 `tailscale` 端点托管签发的证书提供者（`acme` 为保留名，对应 `services.acme`），随后可在任意服务端入站或 `masque-server` 的 `tls` 块中以 `certificate-provider "<tag>"` 引用（与 `certificate-file` / `private-key-file` / `cert-hot-reload` 互斥；注意 `openvpn-server` 仅支持显式 `certificate-file` + `private-key-file`）：

```kdl
certificate-providers {
    tailscale "ts-cert" endpoint="ts-mesh"
    // 等价完整写法：
    // certificate-provider "ts-cert" type="tailscale" endpoint="ts-mesh"
}
```

### VPN 专属 DNS 上游（`tailscale` / `openvpn` / `openconnect`）

在 `dns.servers` 中绑定同名端点，按需消费端点下发的私域解析器与搜索域，并可搭配 `dns-server-address` / `dns-search-domain` 规则谓词精细分流：

```kdl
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

## 4. 综合配置示例（多端点 + VPN DNS + Tailscale 证书）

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
            server host="198.51.100.10" port=51820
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

    openvpn-client "corp-vpn" {
        server host="vpn.example.net" port=1194
        transport "udp"
        cipher "aes-256-gcm"
        tls-auth-mode "tls-crypt-v2"
        static-key-file "/etc/nexus/ovpn-tc2.key"
        tls {
            server-name "vpn.example.net"
            ca-file "/etc/nexus/corp-ca.pem"
            client-cert-file "/etc/nexus/client.crt"
            client-key-file "/etc/nexus/client.key"
            verify #true
        }
        reneg-sec 3600
    }
}

certificate-providers {
    tailscale "ts-cert" endpoint="ts-mesh"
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
        - domain-suffix "corp.example" to="corp-vpn"
        - ip-is-private action="bypass"
    }
    final "direct"
}
```
