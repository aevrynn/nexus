# Nexus `services`、`http-clients`、`log`、`state`、`control`、`certificate` 与 `ntp` 配置详表

本文档完整列出主配置中除入站/出站/DNS/路由/端点外的全部 7 个顶层基础设施块及其精确 KDL 2.0 键名、默认值与校验约束，与 `src/app/config/{services,service_types,http_clients,logging,state_options,extra_parse,config}.*` 源码严格一致。

> **相关参考**：[主配置总纲](spec.md) · [HTTP 控制面参考](../reference/control-api.md) · [本地 IPC (`NEXUS/1`) 参考](../reference/ipc.md)

---

## 1. `services` 服务与插件

顶层 `services {}` 无参数、无属性。宿主节点 `memory-watchdog`、`listener-users`、`sni-demux`、`acme`、`reverse-tunnel`、`bridge` 各最多声明一次。还可通过 `libraries` 中的别名添加多个[插件服务](#原生插件服务)，每个实例名须唯一。

### 1.1 `memory-watchdog`（内存压力看门狗，仅属性）
| 属性 | 类型 / 范围 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `soft-mb` | `>= 1` | `64` | 软水位（MiB），须满足 `soft-mb <= hard-mb <= emergency-mb`。 |
| `hard-mb` | `>= 1` | `88` | 硬水位（MiB），开始主动回收池化缓冲。 |
| `emergency-mb` | `>= 1` | `104` | 紧急水位（MiB），触发新连接准入泄载。 |
| `cooldown-ms` | `100..600000` | `5000` | 从实际回收时刻计算。压力短暂恢复后仍沿用冷却时间。超过上次回收级别或重新进入紧急状态时立即处理。 |

### 1.2 `listener-users` 与 SSMAPI

Linux 随包的 `nxd-ssmapi.so` 提供 Shadowsocks 2022 用户管理 API。将下面的片段合入现有 SS-2022 配置。已有 `libraries` 或 `control` 时，在原节点内补充对应字段。

```kdl
libraries {
    - "panel" module="ssmapi"
}
services {
    listener-users cache-path="/var/lib/nexus/listener-users-v2.json" cache-save-interval-ms=60000
    panel "accounts" {
        control-http "/server/v1" "/ssmapi" users=#true
    }
}
control http-listen="127.0.0.1:9090" bearer-token-file="/etc/nexus/control.token"
```

`panel` 是库别名，`accounts` 是实例名。宿主沿用 `control http-listen` 上的鉴权与 CORS 策略。非回环地址必须配置令牌，回环地址也建议配置。示例将同一实例挂载到两个前缀，按需保留其中一个即可。Web 控制台使用 `/ssmapi`。没有默认前缀。

- 每个实例最多一个 `control-http`，含 1 至 16 个绝对路径。宿主按完整路径或其下级路径匹配。所有实例的前缀都不能重复或相互包含。`/v1`、`/metrics` 及其子路径保留给宿主，不能挂载 `/v1/ssmapi`。
- 路径段仅允许 ASCII 字母、数字和 `-._~`，不得为空、`.` 或 `..`。宿主去掉一个末尾的 `/`，拒绝根路径、百分号编码和查询串。
- SSMAPI 需要 `users=#true` 和一个 `listener-users`。反过来，声明了 `listener-users` 就必须至少有一个服务通过 `users=#true` 申请使用它。TCP、UDP 和热重载后的监听器共用这份用户目录与计量。只有宿主接触缓存路径。

[SS-2022 入站](inbounds.md#26-shadowsocks-入站仅-ss-2022)使用 AES-128-GCM 时匹配 16 字节用户密钥，AES-256-GCM 匹配 32 字节，ChaCha20-Poly1305 不支持多用户。启用目录后，即使目录为空，支持多用户的监听器仍要求用户认证，不能仅凭服务端主密钥登录。静态 `authentication` 用户继续有效。每个动态账户应使用独立的用户密钥，避免与主密钥或静态用户重复。

`listener-users` 只接受下列属性。

| 属性 | 类型 / 范围 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `cache-path` | 绝对路径 | 未设置 | 省略时只在内存维护用户与计量，进程重启后丢失。启用时由宿主写入私有 JSON v2 文件，含敏感凭据。 |
| `cache-save-interval-ms` | `1000..86400000` | `60000` | 启用持久化后的保存周期，单位为毫秒。 |

旧的 `services { ssmapi ... }` 写法和含明文 `uPSK` 的 v1 缓存都会被拒绝。升级前先备份原文件，再按[迁移说明](../reference/control-api-streams.md#升级旧缓存)通过管理 API 导入账户并保留剩余配额。

### 1.3 `sni-demux`（TLS SNI/ALPN 前端分流）
- **属性**：`listen-host`（默认 `"127.0.0.1"`）、`listen-port`（`1..65535`，默认 `443`）、`fallback-upstream`（默认 `"127.0.0.1:8443"`）。
- **子节点**（可重复）：`rule "<host-pattern>" upstream="<host:port>" [alpn="<alpn>"]`。按声明顺序匹配主机名和可选的 ALPN，未命中时转发至 `fallback-upstream`。

### 1.4 `acme`（自动化证书签发与续期，保留 `certificate-provider "acme"`）

签发和续期由 `nxd acme watch -c /etc/nexus/config.kdl` 负责，也可启用 `nxd-acme.service`。改动配置后重启签发任务。普通 ACME 证书写入 `state-dir/credential.pem`，`nxd` 会热加载。首次签发前对应 TLS 握手不可用，续期失败时保留原有证书。HTTP-01 和 TLS-ALPN-01 验证期间要让出配置的挑战端口。

Tailscale 证书签发依赖 Linux 本地 `control-socket`。两个程序需以同一用户运行。证书存放在端点状态目录的 `certs` 下，未指定状态目录时使用套接字所在目录的 `certs`。

- **必填属性**：`directory-url`（ACME 目录 URL）、`state-dir`（绝对目录路径）；**必填子节点**：至少 1 条 `domain "<fqdn>"`。
- **可选属性**：
  - `email`（联系邮箱）、`challenge`（`"http-01"` \| `"tls-alpn-01"` \| `"dns-01"`，默认 `"http-01"`）
  - `http-listen-host`（默认 `"127.0.0.1"`）、`http-listen-port`（`0..65535`，默认 `0`）
  - `tls-alpn-listen-host`（默认 `"127.0.0.1"`）、`tls-alpn-listen-port`（`0..65535`，默认 `0`）
  - `ca-file`（自定义 ACME 服务端根证书）、`key-type`（`"p256"` \| `"p384"`，默认 `"p256"`）
  - `renew-before-seconds`（`0..int64_max`，默认 `2592000` / 30 天）、`check-interval-ms`（`1..86400000`，默认 `3600000`）
  - DNS-01（仅 `challenge="dns-01"`，支持属性或单参子节点）：`dns01-provider="file"|"cloudflare"|"alidns"`、`dns01-api-token-file`（Cloudflare）、`dns01-access-key-id-file` + `dns01-access-key-secret-file`（AliDNS）、`dns01-resolver`、`dns01-propagation-timeout-ms`（`0..3600000`，默认 `0`）、`dns01-poll-interval-ms`（`100..60000`，默认 `2000`）
  - EAB（属性或子节点，成对）：`eab-kid`（`<= 256` B）+ `eab-hmac-file`（绝对路径）

```kdl
services {
    memory-watchdog soft-mb=96 hard-mb=128 emergency-mb=160 cooldown-ms=5000
    acme directory-url="https://acme-v02.api.letsencrypt.org/directory" \
         state-dir="/var/lib/nexus/acme" \
         email="ops@example.com" \
         challenge="tls-alpn-01" \
         tls-alpn-listen-host="0.0.0.0" \
         tls-alpn-listen-port=443 \
         key-type="p256" {
        domain "edge.example.com"
    }
}
```

### 1.5 `reverse-tunnel`（内网穿透反向隧道，仅属性）
- **必填**：`token="<secret>"`。
- **可选**：`mode="server"|"client"`（默认 `"server"`）、`max-streams=<uint64>`（默认 `0` = 不限）、`heartbeat-timeout-ms=<1..86400000>`（默认 `30000`）、`control-host`（`"127.0.0.1"`）、`control-port`（`0..65535`，默认 `0`）、`expose-host`（`"127.0.0.1"`）、`expose-port`（`0`）、`target-host`（`"127.0.0.1"`）、`target-port`（`0`）。

### 1.6 `bridge`（二/三层接口桥接，仅属性）
- `tun-interface`（默认 `"nexus-tun0"`）、`physical-interface`（默认 `"eth0"`）、`mtu`（`576..65535`，默认 `1500`）、`allow-ipv4`（默认 `#true`）、`allow-ipv6`（默认 `#true`）、`drop-link-local`（默认 `#true`）。

### 1.7 Tor 出站与控制服务

Linux 随包的 [Tor 插件](../../plugins/service/tor/)连接已有的 Tor 进程。通过同一个库别名分别声明 SOCKS 出站和控制服务，按需选用其中一个或同时启用。将下面的片段合入主配置，在路由或策略组中引用 `privacy`，控制操作按实例名 `local-control` 查找服务。只声明控制服务不会创建出站。

```kdl
libraries {
    - "onion" module="tor"
}
outbounds {
    direct
    onion "privacy" {
        server host="127.0.0.1" port=9050
        options {
            isolate-streams #true
        }
    }
}
services {
    onion "local-control" {
        options {
            control-host "127.0.0.1"
            control-port 9051
            control-cookie-file "/var/lib/tor/control_auth_cookie"
        }
    }
}
```

- **出站**需要显式指定 `server`。默认只允许 `127.0.0.1`、`::1` 和 `localhost`，远程 SOCKS 服务器需在 `options` 中设置 `allow-remote-socks #true`。默认 `isolate-streams #true` 在对端选择用户名认证时为每条流生成独立标识，设为 `#false` 时仅协商无认证模式。
- **控制服务**默认连接 `127.0.0.1:9051`。可指定 `control-cookie-file`（Tor 生成的 32 字节二进制 Cookie）或 `control-password-file`（单行密码），两者互斥。请使用运行账号可读的私有文件绝对路径。仅在控制端无需凭据时省略两项。
- **迁移**时拆开原来 `services { tor ... }` 中的 SOCKS 和控制设置。将 `socks-host`、`socks-port` 移到出站的 `server`，把控制凭据移入文件。旧服务简写、明文 `control-password`、`cookie-hex` 和 `options "isolate"`、`options "shared"` 均不再接受。

### 1.8 DERP 与 STUN 中继服务

Linux 随包的 [DERP 插件](../../plugins/service/derp/)使用宿主的被动监听接口。先声明 `module="derp"`，再将原有的 `derp-server` 节点完整放入具名服务的 `options`。直接在 `services` 下使用旧的 `derp-server` 节点会被拒绝。示例中的 `ts-mesh` 应指向配置中已有的 Mesh 端点。

```kdl
libraries {
    - "relay" module="derp"
}
services {
    relay "edge-relay" {
        options {
            derp-server listen-host="0.0.0.0" listen-port=8443 \
                        cert-file="/etc/nexus/derp.crt" key-file="/etc/nexus/derp.key" \
                        config-path="/var/lib/nexus/derper.key" \
                        stun-enabled=#true stun-host="0.0.0.0" stun-port=3478 {
                verify-client-endpoint "ts-mesh"
            }
        }
    }
}
```

- `listen-host` 和 `listen-port` 默认使用 `127.0.0.1:0`。端口范围为 `0..65535`。可选的 `cert-file` 与 `key-file` 须成对指定，`config-path` 指定持久化节点密钥文件。文件路径必须是绝对路径。
- `stun-enabled` 默认 `#false`。开启后 `stun-host` 和 `stun-port` 默认使用 `127.0.0.1:3478`。端口范围为 `0..65535`。
- `max-peers` 默认 `1024`，`keepalive-interval-ms` 范围为 `0..3600000`，默认 `60000`。`keepalive-timeout-ms` 范围为 `0..7200000`，默认 `120000`。
- 可重复添加 `verify-client-key "<pub>"`、`verify-client-url "http(s)://..."`、`verify-client-endpoint "<ep>"` 子节点，用于客户端鉴权。

---

## 2. `certificate` 与 `ntp`

- **`certificate {}`**：全局 TLS 根证书库回退源（自动填充所有未显式配置 `ca-file` 的 TLS 出站、端点、`http-clients` 与策略组 HTTPS 探活）。
  - `ca-file "<abs-path>"`：显式 PEM 根证书路径。
  - `store "system"|"custom"`（默认 `"custom"`）：设为 `"system"` 且未设 `ca-file` 时自动探测 `/etc/ssl/certs/ca-certificates.crt`、`/etc/pki/tls/certs/ca-bundle.crt`、`/etc/ssl/cert.pem`。最终必须解析出非空 CA 文件。
- **`ntp {}`**：内置 SNTPv4 时钟偏移校准：
  - `server host="<host>" [port=<1..65535, def 123>]`（**必填**，不支持单串简写）
  - `interval-ms`（`1000..86400000`，默认 `1800000` / 30m）
  - `timeout-ms`（`100..30000`，默认 `5000` / 5s）

---

## 3. `log` 结构化日志与环形缓冲

| KDL 节点 | 类型 / 范围 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `level` | `"trace"` \| `"debug"` \| `"info"` \| `"warn"` \| `"error"` \| `"fatal"` \| `"off"` | `"info"` | 主输出最低日志级别。 |
| `ring-level` | 同上 7 级 | `"trace"` | 内存环形缓冲（供 `/v1/logs` 与 IPC 观测）最低级别。 |
| `ring-capacity` | `0..16384` | `2048` | 内存环形缓冲最大条数。 |
| `format` | `"text"` \| `"jsonl"` | `"text"` | 文本或结构化 JSON Lines。 |
| `timestamp` | `"rfc3339"` \| `"monotonic"` \| `"none"` | `"rfc3339"` | 时间戳格式。 |
| `privacy` | `"redacted"` \| `"verbose"` | `"redacted"` | 脱敏或完整输出域名/IP。 |
| `domain-levels { <domain> "<level>"; }` | 10 个子域：`core`/`net`/`tls`/`quic`/`dns`/`route`/`tun`/`proxy`/`control`/`state` | 沿用 `level` | 分模块精细调级。 |
| `sink "<type>" [...]` | `1..4` 路唯一输出；`"stderr"` / `"journald"` / `"off"`（使用 `"off"` 时必须为唯一 sink） / `"file" path="<abs>" [max-size-mib=<1..4096>] [max-files=<1..128, def 1, 需 max-size-mib>]` | `sink "stderr"` | 文件路径禁止与任何凭据、证书、状态或规则集路径冲突；POSIX 校验权限与符号链接，Windows 校验私有 DACL 与重解析点。 |

---

## 4. `state` 持久化状态与缓存预算

| KDL 节点 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `directory` | 规范绝对目录（无尾 `/`） | 未设置 | 存放 FakeIP 状态（`<dir>/fakeip`）与回退策略组选择状态；不得与 `cache-directory` 托管子目录（`dns`/`rulesets`/`nxmm`）重叠。 |
| `cache-directory` | 规范绝对目录（无尾 `/`） | 未设置 | 可随时安全清空的 DNS 持久缓存与远程规则集 ETag 缓存目录。 |
| `fakeip-crash-mode` | `"range-reserve"` \| `"per-mapping"` | `"range-reserve"` | 按段预留（低闪存磨损）或逐条同步落盘。 |
| `dns-cache-max-bytes` | `4096..1073741824`（1 GiB） | `4194304`（4 MiB） | 磁盘 DNS 缓存容量预算。 |
| `ruleset-cache-max-bytes` | `4096..1073741824`（1 GiB） | `67108864`（64 MiB） | 磁盘规则集缓存容量预算。 |

---

## 5. `control` 本地 IPC 与 HTTP 控制面

必须设置 `socket` 与 `http-listen` 至少其一：

| 属性 / 子节点 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- |
| `socket` | POSIX 绝对路径（`/` 开头、无尾 `/`）或 Windows Named Pipe | 未设置 | 本地 `NEXUS/1` IPC 监听通道。 |
| `read-uid` | `0..4294967294` | 未设置 | 需 `socket`；授权指定 POSIX UID 只读观测权限。 |
| `selector-state-directory` | 规范绝对目录（无尾 `/`） | 回退 `state.directory` | 持久化策略组手动选择目录（原子写入 `selectors.state`）。 |
| `http-listen` | `"ipv4:port"` 或 `"[ipv6]:port"`（必须为数值 IP） | 未设置 | 启用 HTTP/1.1 + WebSocket 控制面；**非回环监听强制要求 `bearer-token-file`**。 |
| `bearer-token-file` | 绝对文件路径（内容 `16..512` 字节） | 未设置 | 需 `http-listen`。 |
| `metrics` | `#bool` | `#false` | 需 `http-listen`；启用 OpenMetrics `/metrics`（需 `metrics-openmetrics` 特性）。 |
| `dashboard-root` | 不含 `..` 的非空目录路径 | 省略时关闭 | 需 `http-listen` 和 `control-http`。可用 `nxd dashboard export /srv/nexus-ui` 创建静态目录，详见 [Web 控制台](../reference/control-api-streams.md#6-web-控制台-dashboard-root)。 |
| `cors-allow-origin` | 逗号分隔属性和/或子节点 `cors-allow-origin "<o1>" "<o2>"` | 空 | 需 `http-listen`；仅允许 `"*"` 或精确 `http(s)://host[:port]`（无路径/查询/片段）。 |
| `max-connections-per-page` | `0`（不限）或 `>= 1` | `4096` | 需 `http-listen`；`/v1/connections` 单页上限。 |
| `max-total-out-bytes` | `0`（不限）或 `>= 65536` | `268435456`（256 MiB） | 需 `http-listen`；控制面全局总出队缓冲上限。 |
| `max-peer-out-bytes` | `0`（不限）或 `>= 65536` | `16777216`（16 MiB） | 需 `http-listen`；单控制面客户端出队缓冲上限。 |

---

## 6. `http-clients` 具名 HTTP 客户端

顶层 `http-clients {}` 内支持可选 `default "<client-name>"`（提升为全局默认客户端）与若干 `<name> { ... }`（禁止旧版 `client "<name>"` 写法）：

| KDL 键 | 必填 | 类型 / 范围 | 默认值 | 说明与约束 |
| --- | --- | --- | --- | --- |
| `outbound` | **是** | 手动出站/端点/`selector` 标签 | — | 禁止 `block` 或自动策略组。 |
| `domain-resolver` | 条件必填 | DNS 服务器名 | 回退 `dns { default }` | 二者均未设置时报错。 |
| `domain-strategy` | 否 | `"prefer_ipv4"`、`"prefer_ipv6"`、`"ipv4_only"`、`"ipv6_only"` | 继承 `dns.strategy` | 仅用于此客户端解析请求的目标域名。例如，远程规则下载可指定 `"ipv4_only"`，其他 DNS 查询仍可优先使用 IPv6。 |
| `ca-file` | 条件必填 | 绝对路径 | 回退 `certificate` | 回退后仍空时报错。 |
| `protocol` | 否 | `"http/1.1"` \| `"h2"` \| `"h3"` \| `"auto"` | `"http/1.1"` | — |
| `timeout-ms` | 否 | `1..3600000` | `10000` | 单请求总超时。 |
| `max-response-bytes` | 否 | `1..268435456`（256 MiB） | `1048576`（1 MiB） | 响应体上限。 |
| `max-redirects` | 否 | `0..100` | `10` | 允许跨源 HTTPS 重定向（自动剥离 `Authorization`/`Cookie`/`Proxy-Authorization`），禁止降级 `http://` 与环路。 |
| `header` | 否 | 可重复 `header "<name>" "<val>"` | 空 | 小写唯一，总预算 `<= 16384` B，拒绝 14 个逐跳/保留头。 |
| `fingerprint` | 否 | uTLS 指纹（同 [outbounds.md §2.2](outbounds.md#22-utls-fingerprint-规范名称)） | `"native"` | `tls12` 仅限 `http/1.1`/`h2`、`x25519` 及默认记录长度。 |
| `key-exchange` | 否 | `"x25519"` \| `"x25519-mlkem768"` \| `"x25519-mlkem768-only"` | `"x25519"` | — |
| `record-size-limit` | 否 | `64..16385` | 未设置 | 仅 `http/1.1` / `h2`。 |
| `ech-config-file` / `max-udp-payload-size` / `disable-path-mtu-discovery` | 否 | 绝对路径 / `1200..1500` / `#bool` | 未设置 / `#false` | **仅 `protocol "h3"`**。 |

### 原生插件服务

在 `services` 中使用 `库名 "实例名"` 或 `库名.协议名 "实例名"` 引用顶层 `libraries` 声明的库。`options` 按描述符传递字符串或 KDL 块。宿主解析与 `options` 同级的 [`control-http`](#12-listener-users-与-ssmapi)，控制挂载路径和用户目录授权。服务名不能重复。仅加载受信任的本地库，配置检查也会运行库代码。详见[服务生命周期](../reference/protocol-plugins.md#服务)。
