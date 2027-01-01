# Nexus `outbounds`、传输层、策略组与 `proxy-providers` 配置详表

本文列出原生 `outbounds` 的拨号默认值、共享 `DialOptions`、客户端 TLS / uTLS / ECH / REALITY / VLESS 加密、传输层、15 类叶出站和 4 类策略组。[第 5.2 节](#52-proxy-providers-节点提供源)单独介绍管理清单中的 `proxy-providers`。

> **相关参考**：[主配置总纲](spec.md) · [`inbounds` 详表](inbounds.md) · [`dns` 与 `routing` 详表](dns-and-routing.md) · [顶层 `endpoints`](endpoints.md)

---

## 引用端点的指定出口

已有 WireGuard 端点 `wg` 和 Tailscale 端点 `ts` 时，可直接在引用处选择对端或出口。支持 `derive_exit` 的用户态插件端点也可以通过 `exit-node` 派生出站。每个视图有自己的路由状态，复用父身份。需要稳定名称时用 `reference` 命名，后续用这个名称作为普通出站。

```kdl
outbounds {
    reference "paris-vpn" endpoint="ts" exit-node="paris"
    selector "pick" {
        member "wg" peer="east"
        member "ts" exit-node="paris"
        member "ts" exit-node="100.64.1.2"
        selected "ts" exit-node="paris"
    }
}
routing {
    rules { - "domain" "example.net" to="wg" peer="east"; }
    final "paris-vpn"
}
```

- WireGuard 在端点中用 `peer "east" { … }` 命名。对端必须存在且名称唯一。选择单个对端仍遵循其 `allowed-ips` 和 MTU。引用对端时不能固定 UDP 绑定端口。
- Tailscale 用户态端点的多个出口共享同一身份和控制连接，可并发使用。直接引用 `ts` 时仍使用端点自身的出口设置。系统接口模式不支持这种多出口引用。
- 相同端点与相同参数只创建一个出口。参数也可用于 `detour` 与 `final`。引用未知端点、混用两种参数或产生循环依赖会导致配置检查失败。
- 导入 sing-box 时，完整 KDL 保留端点引用。独立节点和托管订阅无法表达共享身份。工作区自行管理 DNS，含参数化 DNS 拨号链的配置应导入为完整 KDL。

## 1. 顶层拨号默认值与共享 `DialOptions`

### 1.1 `outbounds {}` 顶层拨号默认值提升
在 `outbounds {}` 顶层直接声明以下 5 项（**不可**加 `default-` 前缀，也**不可**写入 `routing {}`），会自动下发给所有未显式设置对应物理绑定或 `detour` 的出站、端点与 DNS：

```kdl
outbounds {
    auto-detect-interface #true
    // interface "eth0"
    // mark 0x100
    // network-type "ethernet"
    // network-strategy "prefer" fallback="wifi" fallback-delay-ms=300
    direct
    block
}
```

- `network-type` 取值：`"ethernet"` / `"wifi"` / `"cellular"` / `"vpn"` / `"other"`。
- `network-strategy` 取值：`"require"`（禁 `fallback`）/ `"prefer"`（必设 `fallback`）/ `"fallback"` / `"hybrid"`；`fallback` 不能等于 `network-type`；`fallback-delay-ms` 范围 `0..60000`（除 `hybrid` 外须 `>= 1`；默认值：`hybrid=0`、`fallback=500`、`prefer`/`require=300`）。

### 1.2 共享出站拨号选项 `DialOptions`（除 `block` 外所有叶出站均支持）

> **重要限制**：
> 1. 凡配置了 `detour` 的出站，**严禁**设置任何物理套接字选项或 `tcp-fast-open`。
> 2. 纯 QUIC / UDP 出站（`hysteria2`、`tuic`、`masque`、`naive` `h3`、`http-connect` `h3`）**严禁**设置 TCP 专属选项与 `tcp-fast-open`。

| KDL 键 | 类型 / 范围 | 适用范围 | 说明与约束 |
| --- | --- | --- | --- |
| `connect-timeout-ms` | `1..3600000`（默认 `10000`） | 所有非 `block` 出站 | 建连超时毫秒数。 |
| `detour` | 有效出站/端点/`selector` 标签 | 除 `direct`/`block` 外所有叶出站 | 不可指向 `block` 或自动策略组；不可成环；UDP/QUIC 协议需数据报能力目标。 |
| `domain-resolver` | DNS 服务器或 `view` 名 | 除 `direct`/`block` 外所有叶出站 | 需配置 `dns` 且服务器 `host` 为域名。 |
| `netns` | POSIX 绝对路径（`< 4096` B） | 物理直连套接字 | 与 `auto-detect-interface` 及 `direct { network }` 互斥。 |
| `protect-path` | POSIX 绝对路径（`< 108` B） | 物理直连套接字 | Android 免 Root `VpnService.protect()` UDS 保护套接字路径。 |
| `bind-interface` | 合法网卡名（`1..15` B） | 物理直连套接字 | 与 `direct { network }` 互斥。 |
| `inet4-bind-address` | IPv4 地址或 CIDR（无端口） | 物理直连套接字 | 与 `direct { network }` 互斥。 |
| `inet6-bind-address` | IPv6 地址或 CIDR（无 zone、非 IPv4 映射） | 物理直连套接字 | 与 `direct { network }` 互斥。 |
| `udp-bind-port` | `0..65535` | 物理直连套接字 | 指定本地 UDP 绑定端口。 |
| `routing-mark` | `0..4294967295` | 物理直连套接字 | Linux `SO_MARK`。 |
| `reuse-addr` | `#bool` | 物理直连套接字 | — |
| `udp-fragment` | `#bool` | 物理直连套接字 | — |
| `bind-address-no-port` | `#bool` | 仅 TCP 物理套接字 | `IP_BIND_ADDRESS_NO_PORT`。 |
| `multipath-tcp` | `#bool` | 仅 TCP 物理套接字 | 客户端 MPTCP。 |
| `tcp-keepalive` | `#bool` | 仅 TCP 物理套接字 | 指定任一探测参数即启用保活，`#false` 与探测参数互斥。 |
| `tcp-keepalive-idle-seconds` | `1..32767` | 仅 TCP 物理套接字 | — |
| `tcp-keepalive-interval-seconds` | `1..32767` | 仅 TCP 物理套接字 | — |
| `tcp-keepalive-count` | `1..127` | 仅 TCP 物理套接字 | — |
| `tcp-fast-open` | `#bool` | `direct`、`vless`、`shadowsocks`、`trojan`、`anytls`、`snell`、`ssh`、`shadowtls`、`naive`(H2)、`socks5`、`http-connect`(非 H3) | 不可与 `detour` 或 `vless` XHTTP 同用；`hysteria2`/`tuic`/`masque` 不支持。 |

---

## 2. 客户端 TLS、uTLS、REALITY 与 VLESS 加密

### 2.1 客户端 `tls { ... }` 全字段表

| KDL 键 | 类型 / 语法 | 默认值 | 适用出站与约束 |
| --- | --- | --- | --- |
| `server-name` | 主机名（`1..253` B） | **必填** | TLS SNI 与证书主机名校验目标。 |
| `verify` | `#true`（仅接受 `#true`） | **必填** | 显式确认开启证书验证（VLESS REALITY 块内禁止）。 |
| `ca-file` | 绝对路径 | 顶层 `certificate` 回退 | 与 VLESS REALITY、MASQUE `remote-public-key` 互斥。 |
| `certificate-sha256` | `1+` 参数（64 位 Hex 或 95 位冒号 Hex，可重复） | 空 | 叶证书或叶 SPKI SHA-256 固定（含 pin-only 有效期校验）。与 REALITY / `remote-public-key` 互斥。 |
| `alpn` | `1+` 字符串参数（可重复，唯一） | 空 | `hysteria2`、`tuic`、`masque` 固定使用 `h3`，这三种协议及 `shadowtls` 不接受此字段。 |
| `key-exchange` | `"x25519"` \| `"x25519-mlkem768"` \| `"x25519-mlkem768-only"` | `"x25519"`（但配置浏览器/随机 `fingerprint` **或 VLESS REALITY** 且省略时默认 **`"x25519-mlkem768"`**！） | `fingerprint "tls12"` 时必须为 `"x25519"`。 |
| `fingerprint` | 规范指纹名（见 §2.2） | `"native"` | `tls12` 仅允许 `vless`（非 REALITY/Vision/XHTTP/ECH、默认 `record-size-limit`）、`trojan`、`anytls`、`naive`(H2)、`http-connect`(非 H3)，且禁 ECH。 |
| `record-size-limit` | `uint16`（`64..16385`） | 未设置 | **仅 `vless`、`trojan`、`anytls`** 支持；禁 `tls12`。 |
| `ech-dns` | `#true` | `#false` | 通过 DNS HTTPS 记录自动获取 ECHConfig（需 `dns`、`NEXUS_DNS_RESPONSE`、域名 `server-name`、TLS 1.3）；与 `ech-config-file`、`shadowtls`、REALITY、`remote-public-key` 互斥。 |
| `ech-config-file` | 绝对路径 | `""` | 静态 ECHConfigList 文件；与 `ech-dns` 互斥。 |
| `ech-query-server-name` | 合法非 IPv4 域名 | `""` | 覆盖 ECH DNS 查询域名；需 `ech-dns #true`。 |
| `tls-fragment` | `#bool` 或子块（见下） | 关闭 | 仅在 `tls` 块内设置，支持 `vless`（非 XHTTP H3）、`trojan`、`anytls`、`naive`（非 H3）、`http-connect`（非 H3）。子块可设置 `enabled`（默认 `#true`）、`record-fragment`（默认 `#false`）、`min`（`1..16384`，默认 `10`）、`max`（`1..16384`，默认 `100`，`min <= max`）、`fallback-delay-ms`（`0..30000`，默认 `500`）。 |
| `remote-public-key` | PEM 或严格 Base64 SPKI DER（`<= 16 KiB`） | 空 | **仅 `masque` 出站与 `masque-client` 端点**；恒定时间公钥固定，跳过 WebPKI CA 链；与 `ca-file`、`certificate-sha256`、ECH 互斥。 |

> 客户端 mTLS（`client-cert-file` + `client-key-file`）仅存在于 `endpoints` 的 `openvpn-client` 与 `openconnect`。

### 2.2 uTLS `fingerprint` 规范名称
- **11 个规范值**：`native`、`tls13-grease`、`tls13-randomized`、`chrome`（基线 `chrome-159`）、`firefox`（`firefox-162`）、`safari`（`safari-26.3`）、`ios`（`ios-26.3`）、`android`（`android-17`）、`edge`（`edge-159`）、`random`、`tls12`。
- KDL 仅接受规范名称。版本号只标记当前实现的基线，不能用于选择历史版本。外部订阅导入时会将可识别的带版本名称转换为家族短名。

### 2.3 REALITY 出站块（`vless` 专属：`tls { server-name ...; reality { ... }; }`）
- `public-key`（**必填**）：64 位 Hex 或解码为 32 字节的未填充 Base64URL。
- `short-id`（可选）：`0..16` 偶数位 Hex（默认全零）。
- `mldsa65-verify`（可选）：解码为恰好 `1952` 字节的 Base64URL，验证服务端后量子 ML-DSA-65 签名。
- 约束：省略 `key-exchange` 时默认 `"x25519-mlkem768"`；禁止 `ca-file`、`verify`、`certificate-sha256`、`ech-*`、`fingerprint "tls12"`。

### 2.4 VLESS Encryption / Decryption（`vless` 入/出站）
- 键名：出站 `encryption "<spec>"`，入站 `decryption "<spec>"`；`"none"` 或 `""` 关闭；最长 `65536` 字节。
- 格式：`mlkem768x25519plus.<mode>.<rtt_or_ticket>[.<padding>...].<key1>[.<key2>...]`
  - `<mode>`：`native` | `xorpub` | `random`。
  - 出站 `<rtt>`：`1rtt` | `0rtt`；密钥为解码 `32` 或 `1184` 字节的 Base64URL。
  - 入站 `<ticket>`：秒数（如 `600s` 或 `600`）；密钥为解码 `32` 或 `64` 字节的 Base64URL。
  - 中间允许若干长度 `< 20` 字节的填充参数段。
- 约束：与 `vision`、`grpc`、`xhttp` 互斥；出站叠加 `websocket` 时必须同时开启 `tls`。

---

## 3. 传输层、多路复用与正交 FinalMask

### 3.1 `websocket` 与 `httpupgrade`（`vless` / `trojan` / `anytls` 入出站）
```kdl
transport "websocket" {
    host "cdn.example.com"
    path "/ws"
    header "User-Agent" "Mozilla/5.0"
    max-early-data 2048
    early-data-header-name "Sec-WebSocket-Protocol"
}
```
| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `host` | 字符串（`<= 512` B） | `""` | 禁止 `\r`/`\n`/`\0`。 |
| `path` | 以 `/` 开头（`<= 4096` B） | `"/"` | `websocket` 支持路径内 `?ed=<0..8192>` 参数（自动剥离并在未显式设 `max-early-data` 时生效）。 |
| `header` | 可重复 `header "<name>" "<val>"`（最多 `64` 条） | 空 | 总开销 `sum(name+val+4) <= 16384`。 |
| `max-early-data` | `0..8192`（**仅 `websocket`**） | `0` | Early Data 最大字节数。 |
| `early-data-header-name` | HTTP Token（`1..128` B，**仅 `websocket`**） | `""` | 禁止 `host`/`connection`/`upgrade`/`content-length`/`transfer-encoding`/`expect`/`trailer`/`proxy-connection`/`sec-websocket-{key,version,accept,extensions}`。 |

### 3.2 `grpc`（`vless` / `trojan` / `anytls` 入出站）

| KDL 键 | 方向 | 类型 / 范围 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `service-name` | 双向 | `<= 255` 字节 `[A-Za-z0-9_.-]` | `""` | gRPC 服务名（Gun）。 |
| `authority` | 双向 | `1..512` 可见 ASCII（无 `/ ? # @ \`） | `""` | **入站必填**。 |
| `response-policy` | 仅出站 | `"standard"` \| `"sing-box-lite"` | `"standard"` | 响应头/状态校验策略。 |
| `permit-without-stream` | 双向 | `#bool` | `#false` | 无活跃流时允许保活 PING。 |
| `idle-timeout-ms` / `ping-timeout-ms` | 双向 | `0..3600000` | `0` | 保活空闲/PING 超时。 |
| `max-concurrent-streams` | 双向 | `0..4294967295` | `0`（不限） | 每条 H2 连接最大并发流。 |
| `max-sessions` | 仅出站 | `uint64` | `0`（不限） | 出站 H2 会话池上限。 |
| `input-window` | 双向 | `>= message-bytes + 5` 且 `<= INT32_MAX` | `2097152`（2 MiB） | 接收窗口。 |
| `message-bytes` | 双向 | `>= hunk-bytes + 4` 且 `<= 4194304` | `1048640`（1 MiB + 64） | 单条 gRPC 消息上限。 |
| `hunk-bytes` | 双向 | `1..1048576` | `1048576`（1 MiB） | 单块载荷上限。 |
| `output-bytes` / `output-messages` | 双向 | `5..67108864` / `1..64` | `2097152` / `64` | 发送队列预算。 |
| `library-bytes` | 双向 | `1..67108864` | `4194304`（4 MiB） | `nghttp2` 内部缓冲上限。 |

### 3.3 `xhttp`（仅 `vless` 入出站）

| KDL 键 | 方向 | 类型 / 范围 | 默认值 | 约束 |
| --- | --- | --- | --- | --- |
| `protocol` | 双向 | `"h1"` \| `"h2"` \| `"h3"` | `"h2"` | — |
| `host` | 双向 | Authority 字符串（`1..512` B） | `""` | 无 `/ ? # @ \`。 |
| `path` | 双向 | 以 `/` 开头（`<= 1024` B） | `"/"` | 路径段仅 `[A-Za-z0-9._~-]`，自动补齐末尾 `/`。 |
| `mode` | 双向 | `"auto"` \| `"stream-one"` \| `"packet-up"` \| `"stream-up"` | `"auto"` | `stream-one` 禁 `h1` 与 `download-settings`；`stream-up` 上下行均禁 `h1`。 |
| `no-grpc-header` | 双向 | `#bool` | `#false` | — |
| `header` | 双向 | 可重复 `header "<lower>" "<val>"`（最多 `32` 条） | 空 | 总开销 `<= 8192`；禁止 `host`/`content-type`/`referer`/`x-padding` 等 14 个保留头。 |
| `x-padding-bytes` | 双向 | `0..8192` 或 `"lo-hi"` | `"100-1000"` | `lo <= hi`。 |
| `x-padding-placement` | 双向 | `"referer"` \| `"query"` \| `"header"` | `"referer"` | — |
| `x-padding-header` | 双向 | 字符串 | `"x-padding"` | `placement="header"` 时不得与 `content-type` 或自定义头冲突。 |
| `sc-max-each-post-bytes` | 双向 | `1..8388608`（8 MiB） | `1000000` | `packet-up` 单 POST 载荷上限。 |
| `sc-max-buffered-posts` | 双向 | `1..256` | `30` | 乱序 POST 缓存上限。 |
| `max-sessions` | 双向 | `1..1024` | `64` | 最大并发 XHTTP 会话数。 |
| `buffer-bytes` | 双向 | `sc-max-each-post-bytes..67108864` | `8388608` | 缓冲预算。 |
| `sc-min-posts-interval-ms` | 双向 | `0..1000` | `30` | `packet-up` 发送最小间隔。 |
| `pair-timeout-ms` | 双向 | `100..120000` | `30000` | 上下行配对超时。 |
| `xmux` | 仅出站 | 子块：`max-concurrency`（`1..256`, 8）、`max-connections`（`1..64`, 4）、`c-max-reuse-times`（`0..1e6`, 0）、`c-max-lifetime-ms`（`0..86400000`, 0）、`h-max-request-times`（`0..1e7`, 0）、`h-max-reusable-secs`（`0..86400`, 0） | 默认值 | `0` 表示不限制对应复用周期。 |
| `download-settings` | 仅出站 | 子块：必填 `server`；可选 `host`、`path`、`protocol`（`h1`\|`h2`\|`h3`, def `h2`）、`tls { server-name; ca-file; verify #true; }`（`h3` 必填 `tls`） | 未设置 | 上下行物理分离通道配置。 |

### 3.4 通用多路复用 `multiplex`
Nexus 支持 `smux-v2` 与 `h2mux`。与 sing-box `testing` 互通时，请在出站选择 `h2mux`，并在对端入站启用多路复用。当前 sing-box 默认使用 SMUX v1 帧，Nexus 只接受 SMUX v2 帧。`anytls` 不支持额外的 `multiplex`。

- **出站**（`vless` / `shadowsocks` / `trojan` / `snell`）：`enabled`（默认 `#true`）、`protocol`（`"smux-v2"`\|`"h2mux"`，默认 `"smux-v2"`）、`max-connections`（`1..u32_max`，默认 `4`）、`min-streams`（`1..u32_max`，默认 `4`）、`max-streams`（`0..u32_max`，默认 `0` = 不限，非零时须 `>= min-streams`）、`padding`（默认 `#false`）、`only-tcp`（默认 `#false`）。
- **入站**（`vless` / `shadowsocks` / `trojan`）：`enabled`（默认 `#true`）、`padding`（默认 `#false`）、`max-streams`（`0..u32_max`，默认 `0` = 不限）。

### 3.5 正交 `finalmask` 流量遮罩
支持于：`vless`（入/出站）、`trojan`（仅出站）、`anytls`（仅出站）、`tuic`（入/出站，**仅 `udp` 块**）。

```kdl
finalmask {
    tcp {
        fragment packets="tlshello" length="10-50" interval-ms="5-20" max-split=0
        header type="http" host="www.example.com" path="/" // 加 role="response" 生成 HTTP 200 响应头
        // header type="raw" prefix-hex="deadbeef" recv-delimiter-hex="0d0a" strip-bytes=0
    }
    udp {
        header type="wechat-video" // 可选: dtls | srtp | utp | wechat-video | wireguard | dns [domain="www.baidu.com"]
        salamander password-file="/etc/nexus/mask.pass" // 或 password="明文(4..1024B)"，二选一
        noise reset-s="60-120" {
            packet rand="32-128" byte-range="0-255" delay-ms="5-15"
            // packet hex="aabbccdd" / packet str="hello"
        }
    }
}
```

- `tcp.fragment`：`packets`（默认 `1-1`，范围 `1..65535` 或 `"tlshello"`）、`length`（默认 `10-50`，`1..65535`）、`interval-ms`（默认 `0-0`，`0..60000`）、`max-split`（默认 `0` = 不限，`0..65535`）。
- `tcp.header`：`type="http"` 默认生成请求头（`host="www.example.com"`、`path="/"`），设 `role="response"` 切换为 HTTP 200 响应头；`type="raw"`（省略 `type` 时默认）须至少设置 `prefix-hex`（`<= 4096` B）、`recv-delimiter-hex` 或 `strip-bytes`（`0..16384`）之一。
- `udp.noise`：`reset-s` 范围 `0..86400`；至少 1 条 `packet`；`rand` 范围 `0..1400`（上限 `>= 1`）、`str` `1..1400` B、`byte-range` `0..255`、`delay-ms` `0..10000`。

---

## 4. 15 类叶出站逐一详表

所有叶出站均支持 `display-name`（属性或子节点）；除 `direct`/`block` 外均需被引用且支持 `DialOptions`（§1.2）。

### 4.1 `direct`（必填，恰好 1 个）与 `block`（可选，最多 1 个）
- **`direct`**：接受所有 `DialOptions`、`tcp-fast-open`、`connect-timeout-ms`，以及多网卡调度 `network` 块（与 `bind-interface`/`netns`/`inet*-bind-address` 互斥）：
  ```kdl
  direct {
      tcp-fast-open #true
      network strategy="prefer" type="ethernet" fallback="wifi" fallback-delay-ms=300 {
          interface "eth0" type="ethernet"
          interface "wlan0" type="wifi"
      }
  }
  ```
  `network` 内需 `1..16` 条唯一 `interface "<name>" type="<nt>"`，且 `type` 与 `fallback` 必须在子节点中出现。
- **`block`**：无子节点，可直接写 `block` 或 `block "reject"`。

### 4.2 `vless` 出站
- **必填**：`server`、`authentication { uuid-file "<abs>"; }`（或直写 `uuid-file "<abs>"`，互斥）。
- **条件必填**：`tls`（§2.1 或 §2.3 REALITY；除配置了 `transport "xhttp"` 或启用非 `"none"` `encryption` 外必填）。
- **可选**：`flow "xtls-rprx-vision"`、`packet-encoding "xudp"|"packetaddr"|"fixed"`（默认 `"xudp"`；`packetaddr`/`fixed` 禁 `vision`/`grpc`/`xhttp`）、`encryption`（§2.4）、`transport`（`httpupgrade`/`websocket`/`grpc`/`xhttp`）、`multiplex`（§3.4，禁 `vision`/`xhttp`）、`finalmask`（§3.5）、`tcp-fast-open`（禁 `detour`/`xhttp`）。

### 4.3 `shadowsocks` 出站（SS-2022）
- **必填**：`server`、`method`（`2022-blake3-{aes-128-gcm,aes-256-gcm,chacha20-poly1305}`）、`key-file "<abs>"`（**注意不是 `password-file`**）。
- **可选**：`identity-key-file "<abs>"`（可重复最多 `8` 个唯一路径，多用户 EIH；`chacha20-poly1305` 禁止）、`udp-over-tcp "v2"` 与 `udp-mode "native"`（互斥；`native` + `detour` 需数据报目标）、`multiplex`、`tcp-fast-open`。

### 4.4 `trojan` 出站
- **必填**：`server`、`authentication { password-file "<abs>"; }`（必须包裹在 `authentication` 块内）、`tls`（§2.1）。
- **可选**：`tls` 块内的 `tls-fragment`、`transport`（`websocket`/`httpupgrade`/`grpc`）、`multiplex`、`finalmask`、`tcp-fast-open`。

### 4.5 `anytls` 出站
与 `trojan` 相同（必填 `server`、`authentication { password-file ... }`、`tls`；支持 `transport`、`finalmask`、`tls-fragment`、`tcp-fast-open`），但**不支持 `multiplex`**，并新增专用 **`pool { ... }`** 连接池块：
```kdl
anytls "sg-anytls" {
    server "203.0.113.30:443"
    authentication { password-file "/etc/nexus/anytls.pass" }
    tls { server-name "any.example.com"; verify #true; fingerprint "chrome"; }
    pool {
        max-sessions 0          // uint64，默认 0 = 不限
        min-idle 2              // uint64，默认 0（max-sessions > 0 时须 <= max-sessions）
        idle-timeout-ms 30000   // 1..86400000，默认 30000
        check-interval-ms 30000 // 1..86400000，默认 30000
    }
}
```

### 4.6 `hysteria2` 出站
- **必填**：`server`、`authentication { password-file "<abs>"; }`、`tls`（§2.1，支持 ECH，禁 `tls12`/`record-size-limit`/`tls-fragment`）。
- **可选 `quic { ... }`**：除 [inbounds.md §2.8](inbounds.md#28-hysteria2-入站) 全部双向字段（`salamander-password-file`、`send-bps`/`receive-bps`、`congestion-control` 默认 `"bbr"` 等）外，专有出站字段：
  - `ports`（逗号分隔端口/区间，如 `"20000-30000,40000"`，`<= 512` B）
  - `hop-interval-ms`（`500..86400000`，配置 `ports` 时默认 `30000`）
  - `hop-interval-max-ms`（`500..86400000`，须 `>= hop-interval-ms`，需 `ports`）
  - `lazy-tcp-response`（`#bool`，默认 `#false`）
  - `connection-reuse`（`#bool`，默认 `#true`）
  - `max-streams-per-connection`（`uint64`，默认不限）
  - `pool-idle-timeout-ms`（`1000..86400000`）
- **约束**：仅接受非 TCP 物理拨号选项（禁 `tcp-fast-open`、`tcp-keepalive*` 等）；非 `direct` `detour` 须支持数据报。

### 4.7 `snell` 出站（Snell v4 / v6）

- 必须指定 `server` 和 `psk-file "<abs>"`。密钥为可打印 ASCII，v4 要求 1..255 字节，v6 要求 12..255 字节。可用 `user-file` 指定单用户密钥。
- `version` 默认为 `4`，可选 `6`。v4 对应 v5 入站，v6 对应 v6 入站。
- v4 支持 `obfs-mode`，可选 `"none"`（默认）、`"http"` 或 `"tls"`。后两者允许设置 `obfs-host`。仅 HTTP 混淆支持 `obfs-uri`，其值必须以 `/` 开头。
- v6 支持 `mode`，可选 `"default"`（默认）、`"unshaped"` 或 `"unsafe-raw"`。最后一种模式不加密记录。v6 拒绝所有 `obfs-*` 字段。
- `reuse` 默认为 `#false`。开启后，双向逻辑流正常结束的 TCP 连接可再次握手。每个工作线程按承载最多保留 10 条空闲连接，空闲时限为 180 秒。UDP 关联独占连接。
- 公共出站选项支持 `multiplex`、`tcp-fast-open` 和底层出站链。旧字段 `userkey-file` 和 `obfs` 已移除，请分别改用 `user-file` 和 `obfs-mode`。

### 4.8 `shadowtls` 出站（ShadowTLS v3）
- **必填**：`server`、`authentication { password-file "<abs>"; }`、`tls`（§2.1，**禁止 ECH 与 `fingerprint "tls12"`**）。
- **可选**：`strict-tls13`（`#bool`，默认 `#true`）、`tcp-fast-open`。常作为下层 `detour` 为 SS-2022 / VLESS 提供外层伪装。

### 4.9 `tuic` 出站（TUIC v5）
- **必填**：`server`、`authentication { uuid-file "<abs>"; password-file "<abs>"; }`、`tls`（§2.1，支持 `certificate-sha256` 与 ECH，禁 `tls12`）。
- **可选**：`congestion-control`（`"cubic"`\|`"reno"`\|`"bbr"`，默认 `"cubic"`）、`udp-over-stream`（`#bool`，默认 `#false`）、`zero-rtt-handshake`（`#bool`，默认 `#false`）、`heartbeat-ms`（`1..3600000`，默认 `10000`）、`handshake-timeout-ms`（`1..3600000`，默认 `10000`）、`idle-timeout-ms`（`1..86400000`，默认 `30000`）、`native-bytes`（`65536..1073741824`，默认 `8388608`）、`finalmask { udp { ... }; }`（仅 `udp`）。仅接受非 TCP 物理拨号选项。

### 4.10 `masque` 出站（HTTP/3 `CONNECT-UDP` / `CONNECT-IP`）
- **必填**：`server`、`authority`、`authentication { bearer-file "<abs>"; }`、`tls`（支持 `certificate-sha256`、ECH，或互斥的 `remote-public-key` 独立 SPKI 公钥固定）。
- **可选**：`mode "connect-udp"|"connect-ip"`（默认 `"connect-udp"`；L3 场景更推荐使用顶层 `endpoints { masque-client }`）、`handshake-timeout-ms`（默认 `10000`）、`idle-timeout-ms`（默认 `300000`）、`native-bytes`（`65536..1073741824`，默认 `8388608`）。
- **仅 `mode "connect-ip"` 允许**：`protocol`（默认 `"connect-ip"`）、`path`（默认 `"/.well-known/masque/ip/*/*/"`）、可重复 `header "<name>" "<val>"`、`mtu`（`68..1500`，默认 `1280`）、可重复 `local-address`。

### 4.11 `ssh` 出站（SSHv2 `direct-tcpip` 多路复用）
- **必填**：`server`（属性形式 `port` 默认 `22`）、`user`（`1..128` B）、`host-key-sha256`（至少 1 个指纹，支持 `SHA256:<b64>` / 64 位 Hex / 95 位冒号 Hex，可重复）、以及 `password-file` 与 `private-key-file` 至少其一。
- **可选**：`private-key-passphrase-file`、`client-version`（须以 `"SSH-2.0-"` 开头，`<= 128` B）、`cipher`（`"chacha20-poly1305@openssh.com"`\|`"aes256-gcm@openssh.com"`\|`"aes128-gcm@openssh.com"`，默认自动协商）、`keepalive-interval-ms`（`0..3600000`，默认 `30000`，`0` 关闭）、`max-sessions`（`uint64`，默认 `0` 不限）、`tcp-fast-open`。

### 4.12 `naive` 出站（NaiveProxy H2 / H3）

Naive 的 H2 和 H3 出站可同时设置 `stream-receive-window` 和 `connection-receive-window`，单位为字节，范围为 65536 到 67108864。流窗口不能超过连接窗口，H3 的 `native-bytes` 还需在连接窗口之外预留 65536 字节。省略两项时沿用协议默认值。

Naive 和支持复用连接的 HTTP CONNECT 可用 `connection-rotation-interval "30m"` 指定连接寿命。默认关闭。到期的连接停止接收新请求，已有请求完成后释放。HTTP/1.1 不支持该选项。

- **必填**：`server`、`authentication username="<u>" password-file="<abs>"`（**行内属性写法**，`username` 禁 `:`）、`tls`（§2.1）。
- **可选**：`protocol`（`"h2"`\|`"h3"`，默认 `"h2"`；**不支持 `"both"`**）、`padding`（`#bool`，默认 `#true`）、可重复 `extra-header "<lower-name>" "<val>"`（总预算 `<= 16384` B，禁保留头）、`max-sessions`（默认 `0` 不限）、`handshake-timeout-ms`（默认 `10000`）、`idle-timeout-ms`（默认 `60000`）、`native-bytes`（默认 `8388608`）、`tcp-fast-open`（`h3` 下禁 `#true`）。`h3` 同样禁 `tls12`、`tls-fragment` 与 TCP 拨号选项。

导入 Mihomo YAML 时，Naive 的 `protocol: https`（默认）映射为 `h2`，`protocol: quic` 映射为 `h3`，均仅代理 TCP 目标。显式 `protocol` 优先于旧订阅的 `network: quic`。遇到不支持的协议值会跳过该节点并记录警告。`sni` 用作 TLS 服务器名称，拨号地址仍取 `server`。

### 4.13 `socks5` 与 `http-connect` 出站
- **共有**：必填 `server`；可选行内 `authentication username="<u>" password-file="<abs>"`（`http-connect` 禁 `:`）、`udp`（默认 `#false`：`socks5` 启用时禁非 `direct` detour；`http-connect` 启用时要求 `http-version "h3"`）、`tcp-fast-open`（`h3` 下禁 `#true`）。
- **`http-connect` 专有**：`http-version`（`"h1"`\|`"auto"`\|`"h2"`\|`"h3"`，默认 `"h1"`）、`tls`（非 `h1` 必填，支持 ECH 与浏览器指纹默认 PQ）、`max-sessions`（默认 `0`）、`handshake-timeout-ms`（默认 `10000`）、`idle-timeout-ms`（默认 `60000`）、`native-bytes`（默认 `8388608`）。

---

## 5. 4 类策略组与 `proxy-providers`

### 5.1 策略组（`selector` / `fallback` / `url-test` / `load-balance`）

原生配置中的每组至少有一个 `member`，多个成员也可用 `members` 声明。成员可为叶出站、可路由端点或其他策略组。组引用不能成环，`fallback` 和 `url-test` 禁止嵌套 `load-balance`。策略组手动选择持久化由全局 `control selector-state-directory="..."` 或 `state { directory "..." }` 控制。

| KDL 键 | 适用组类型 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `member` / `members` | 全部 4 类 | 唯一出站/端点/组标签 | — | `members "a" "b"` 自动展开。 |
| `selected` | 仅 `selector` | 静态成员标签 | 首个静态 `member` | 可通过 `SIGHUP` / 控制面热切换。 |
| `interrupt-exist-connections` | 全部 4 类 | `#bool` | `#false` | 切组时主动关闭旧活跃连接。 |
| `probe-url` | `fallback`(必填)、`url-test`(必填)、`load-balance`(可选) | `"http(s)://..."`（`<= 1024` B） | `""` | 以下所有 `probe-*` 与 `idle-timeout-ms` 均要求已设 `probe-url`。 |
| `probe-mode` | 同上 | `"http"` \| `"http-reuse"` \| `"h2-ping"` | `"http"` | `http` 包含建连时间。`http-reuse` 优先测同连接第二次 HEAD 的耗时，服务器关闭连接时采用首次 HEAD 的耗时。两次请求共用一个超时预算。`h2-ping` 禁止 `probe-expected-status`。 |
| `probe-expected-status` | 同上（`http` 或 `http-reuse`） | `1..512` 参数：整数 `100..599` 或 `"*"`/`"200-299"`/`"204,302"` | 空（默认 `200..299`） | — |
| `probe-ca-file` | 同上（仅 `https://`） | 绝对路径（`<= 1024` B） | 全局 `certificate` 回退 | — |
| `probe-server-name` | 同上（仅 `https://`） | 字符串（`1..253` B） | `""` | 探活 TLS SNI 覆盖。 |
| `probe-interval-ms` | 同上 | `500..3600000` | `180000`（3m） | 探活周期。 |
| `probe-timeout-ms` | 同上 | `100..30000` | `5000`（5s） | 单次探活超时。 |
| `idle-timeout-ms` | 同上 | `0..86400000` | `1800000`（30m） | 无流量后暂停探活的空闲阈值。 |
| `probe-concurrency` | 同上 | `1..1024` | `4` | 最大并发探活数。 |
| `tolerance-ms` | **仅 `url-test`** | `0..10000` | `50` | 延迟切换迟滞容差，避免抖动。 |

### 5.2 `proxy-providers` 节点提供源

**仅用于管理清单。** 清单可在顶层 `proxy-providers {}` 中声明 `file "<name>" { ... }`、`http "<name>" { ... }` 或 `provider "<name>" [type="file"|"http"] { ... }`。四类策略组都可用 `use "p1" "p2"` 引用已声明的源，同一组内不能重复引用同一来源。工具将 `use` 展开成具体 `member`，并移除 `proxy-providers`。有重名节点时，可用 `tag-prefix` 区分来源。

| KDL 键 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `type` | `"file"` \| `"http"` | `"file"`（设 `url` 时自动为 `"http"`） | — |
| `path` | 绝对路径（`<= 1024` B） | `""` | `type="file"` 时**必填**。 |
| `url` | `"https://..."`（`<= 2048` B） | `""` | `type="http"` 时**必填**（仅 HTTPS）。 |
| `http-client` | 有效 `http-clients` 名 | `http-clients { default }` | HTTPS 源需要显式或默认客户端。出站必须能在订阅展开前确定，不能依赖待拉取的节点或自动选路组。 |
| `cache-dir` | 绝对路径 | `""` | 指定时，HTTPS 订阅缓存写入其 `providers/`，生成的凭据写入 `secrets/`。保留生效配置和回退配置引用的凭据。 |
| `format` | `"auto"` \| `"uri"`(`"uri-list"`) \| `"base64"` \| `"clash"`(`"clash-yaml"`) \| `"sing-box"`(`"singbox"`\|`"singbox-json"`) \| `"sip008"` | `"auto"` | 注：`.ovpn` 经 CLI `convert-config` / `workspace refresh-subscription` 转为 `endpoints { openvpn-client }`，不在此处解析。 |
| `update-interval-ms` | `1000..604800000`（1 秒至 7 天） | `3600000`（1 小时） | `provider watch` 检查本地文件或刷新 HTTPS 订阅的间隔。 |
| `filter { ... }`（或直写子节点） | `include "<regex>"`（可重复）、`exclude "<regex>"`（可重复）、`tag-prefix "<str<=128B>"`、`detour "<tag>"`、`ca-file "<abs>"` | 空 | 正则限长 `1..4096` B（按 `\|` 自动拆分为 `<= 64` 段、每段 `<= 255` B）。 |

以下片段在管理清单中引用已配置的 HTTP 客户端 `direct-h2`。若清单已有 `outbounds` 块，只需将 `selector` 加入该块。使用 [`nxd provider sync` 或 `watch`](../reference/cli.md#4-节点提供源-provider) 发布完整原生配置，再交给 `nxd check` 和 `nxd run`。服务自身不监视订阅，托管远程规则集仍由服务刷新。

```kdl
proxy-providers {
    http "airport" {
        url "https://sub.example.com/profile"
        http-client "direct-h2"
        format "auto"
        update-interval-ms 3600000
        filter {
            tag-prefix "hk-"
            include "HK|SG|JP"
            exclude "Expired|Traffic"
        }
    }
}
outbounds {
    direct
    selector "proxy" {
        use "airport"
    }
}
```
