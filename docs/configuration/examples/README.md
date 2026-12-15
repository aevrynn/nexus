# 配置示例

本目录提供按部署场景组织的 KDL 2.0 配置文件示例，全部遵循规范 `schema-version 1` 语法（详见 [主配置总纲](../spec.md)、[`inbounds` 详表](../inbounds.md)、[`outbounds` 详表](../outbounds.md)、[`dns` 与 `routing`](../dns-and-routing.md)、[顶层 `endpoints`](../endpoints.md) 与 [`services` 与基础设施](../services.md)）。运行前可通过 `nexus check --config <file>` 校验语法、引用与编译特性边界。

## 1. 客户端与低内存基线示例

- [low-memory-client.kdl](low-memory-client.kdl)：面向低内存移动端扩展与嵌入式路由器的精简客户端基线（`workers 1`、`tcp-splice-pipes 4`、有界 DNS/规则集缓存与本地控制面）。
- [ergonomic-client.kdl](ergonomic-client.kdl)：演示规范 KDL 2.0 语法糖（`outbounds` 共享拨号默认项、`direct`/`block` 自动命名、`host:port` 短写、单用户 `vless` 直写 `uuid-file`、`members` 列表与 `- ip-is-private to="direct"` 简写）。
- [socks5.kdl](socks5.kdl)：监听 `127.0.0.1:1080` 的最小 SOCKS5 入站配置，加载同目录相对路径规则集并执行 `block`/`direct` 路由。
- [mixed.kdl](mixed.kdl)：将入站切换为 `mixed`，在同一端口同时支持 SOCKS5（TCP/UDP）与 HTTP/1.1（CONNECT 隧道及单次正向代理）。

所有配置均使用规范块结构：入站位于 `inbounds { ... }`、L3 端点位于顶层 `endpoints { ... }`、出站与策略组位于 `outbounds { ... }`、DNS 服务器位于 `dns { servers { ... } }`、规则位于 `rules { - ... }`。主配置与各实体数量不设人为硬上限（与 `sing-box` 对齐），外部规则集文件保留 `256 MiB` 反 zip-bomb 防护（最多 `4,000,000` 条规则）；任何未知节点、属性、已移除历史字段或未启用特性均在启动前拒绝。

## 2. DNS 上游与多级引导示例

```kdl
dns {
    servers {
        local "system"
        udp "bootstrap" host="127.0.0.1" port=5353
        tcp "remote" host="dns.example" domain-resolver="bootstrap"
    }
    rules {
        - domain="internal.example" server="system"
        - domain-suffix="example.net" server="remote"
    }
    final "remote"
    strategy "prefer_ipv6"
    edns #true
}
```

- `final` 可省略（默认首个服务器）；`udp`/`tcp` 默认端口 53，UDP 截断自动回退 TCP。
- 域名型上游须通过 `domain-resolver` 指定显式引导服务器，启动前检查缺失引用与循环依赖；数值地址不得声明 `domain-resolver`。
- `strategy` 支持 `prefer_ipv4`、`prefer_ipv6`、`ipv4_only` 与 `ipv6_only`（双栈查询并发执行）；`disable-cache #true` 可禁用显式上游缓存；`edns #true` 启用 1232B EDNS(0)（按 RFC 6891 §7 兼容服务端常见标准选项与 `DO=1`，`hosts`/`mdns`/本地 `tailscale` 自动回显最小 OPT 记录）。

## 3. 成对 Client / Server 示例

### VLESS / TLS 成对示例（`paired/`）

- [paired/client.kdl](paired/client.kdl)：本机 Mixed 与双栈 TUN、DNS/FakeIP、有序规则、`selector` 策略组、VLESS/TLS 出站与本地控制面。
- [paired/server.kdl](paired/server.kdl)：对应的 VLESS/TLS 入站、受限 `direct` 出站与目标拒绝规则。
- [paired/rules/blocked.kdl](paired/rules/blocked.kdl) 与 [paired/rules/private.kdl](paired/rules/private.kdl)：谓词规则集（`schema-version 2`）。

部署前须替换文档占位域名/地址（`edge.example.net`、`192.0.2.*`）并自行生成、保护对应 `0600` 凭据文件（UUID、TLS 证书与私钥、控制面 token）；仓库不随附真实凭据。未设指纹或使用 `native` 时常规 TLS 出站默认采用 `x25519`，配置浏览器/随机 `fingerprint` 或 VLESS REALITY 且省略 `key-exchange` 时默认启用后量子 `"x25519-mlkem768"`（可显式设为 `"x25519"` 或 `"x25519-mlkem768-only"`）；在 `vless` / `shadowsocks` 等出站中可通过 `bootstrap-resolver` 指定节点域名解析器。

### Trojan 成对示例（`trojan/`）

- [trojan/client.kdl](trojan/client.kdl) 与 [trojan/server.kdl](trojan/server.kdl)：对应 `trojan` 特性的 TCP/UDP 入出站（分别监听 `127.0.0.1:1080` 与 `127.0.0.1:2443`），部署者须自行准备密码文件与匹配 `localhost` SAN 的证书及私钥。完整字段见[配置规范](../spec.md)与[支持矩阵](../../planning/proxy-kernel-support-matrix.md)。

### WireGuard 顶层 `endpoints` 示例（`wireguard/`）

- [wireguard/client.kdl](wireguard/client.kdl)（用户态 `wireguard` 端点 + SOCKS5 分流）、[wireguard/default-client.kdl](wireguard/default-client.kdl)（`system #true` 系统 TUN 默认出口）与 [wireguard/server.kdl](wireguard/server.kdl)（服务端 `endpoints` 装配）。更多 7 类端点示例见 [顶层 `endpoints` 参考](../endpoints.md)。

### 最小静态转发参考

- [client.kdl](client.kdl) 与 [server.kdl](server.kdl)：演示 `fixed-tcp`、`direct` 与默认路由的基础结构。

## 4. 常见片段参考

### 网络 `workers`

顶层 `workers` 默认为 `1`，支持显式正整数（超过宿主可用并行度 `H` 时自动夹紧并记录告警）及表达式 `"auto"`、`"max"`、`"max-<K>"`、`"auto-<K>"`（可附 `max=<M>` 上限属性）。Linux 上 `H` 取 `sched_getaffinity`、cgroup v2/v1 CPU 配额与 `hardware_concurrency()` 的正值最小值（下限 1）。含 `tailscale` 端点时 `workers` 上限为 `16`；部分特殊入站（如 VLESS XHTTP 入站）要求解析结果为 `workers == 1`。详见[并发架构](../../architecture/concurrency.md)。

### SOCKS5 用户名/密码认证

```kdl
authentication "password" username="alice" password-file="/absolute/path/to/password"
```

密码文件须为当前有效用户拥有的 `0600` 常规文件（禁止符号链接，内容 1..255 可打印 ASCII 字节，可带末尾换行）；`mixed` 入站拒绝单独的 SOCKS5 明文密码配置以免 HTTP 路径绕过认证。

### Shadowsocks 2022（TCP / 原生 UDP / UoT）

启用 `ss2022` 特性（或包含它的 `profile-embedded` / `profile-sidecar` / `profile-linux`）后，支持 `2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm` 与 `2022-blake3-chacha20-poly1305` 的 TCP、原生 UDP 与 UoT v2 入出站：

```kdl
schema-version 1
role "client"
inbounds { socks5 "local" { listen host="127.0.0.1" port=1080; authentication "none"; } }
outbounds {
    direct "direct"
    shadowsocks "edge" {
        server host="127.0.0.1" port=8388
        method "2022-blake3-aes-128-gcm"
        key-file "/etc/nexus/ss2022.key"
    }
}
routing { final "edge"; }
```

服务端入站示例：

```kdl
schema-version 1
role "server"
inbounds {
    shadowsocks "ss-in" {
        listen host="127.0.0.1" port=8388
        method "2022-blake3-aes-128-gcm"
        key-file "/etc/nexus/ss2022.key"
    }
}
outbounds { direct "direct"; }
routing { final "direct"; }
```

密钥文件须为 `0600` 常规文件（16 或 32 字节标准带填充 Base64 PSK）；同一进程内同密钥监听器共享内存防重放状态，重启后不保留，详见[VLESS、Trojan 与 SS-2022 架构边界](../../architecture/protocols/vless-trojan-ss.md)。
