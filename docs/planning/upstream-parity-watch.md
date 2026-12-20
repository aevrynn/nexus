# 多内核上游对照与持续演进机制（Upstream Parity Watch）

为了在不引入历史包袱的前提下持续消灭边界缺陷并紧跟前沿抗封锁能力，Nexus 对主流开源代理 / VPN 内核建立**按领域分治、定期巡检、直接调研后直修复**的长期跟踪机制。

---

## 一、上游分域对照矩阵

| 上游内核 | 主责对照领域 | 对 Nexus 的核心价值 | 源码对应区域 |
| --- | --- | --- | --- |
| **sing-box** | 全平台 TUN（Linux / Darwin / Wintun / Android `VpnService` / iOS `NetworkExtension`）、FakeIP、DNS、Rule-Set、通用代理语义与防环回策略 | 跨平台系统网络栈与核心架构的主对照基线 | `src/net/tun/`、`src/net/dns/`、`src/net/rules/`、`src/relay/endpoints/` |
| **Xray-core** | VLESS / Vision / REALITY / XHTTP / XUDP、`FinalMask`（TLS 分片与流量遮罩）、`VLESS Encryption`（`mlkem768x25519plus`）、REALITY `ML-DSA-65` | 现代抗封锁协议原厂规范、后量子抗主动探测与 DPI 边界兼容性 | `src/protocols/proxy/vless/`、`src/net/tls/`、`src/net/transport/xhttp/` |
| **mihomo (Clash Meta)** | Clash YAML / Provider 订阅解析、URL-Test / 健康检查、Sniffer、REST / WS 控制面与桌面端系统代理兼容坑点 | 高频客户端日常体验与真实机场订阅 / 桌面操作系统边界兼容 | `src/app/provider/`、`src/app/control_api/`、`src/net/sniff/`、`src/base/platform/` |
| **Tailscale** | DERP 中继、MagicDNS、`MapResponse` 增量更新、网络切换漫游重连与 Exit Node 防环回 | Mesh VPN 在弱网漫游、NAT 穿透与动态路由下发下的稳定性 | `src/protocols/vpn/tailscale/`、`src/app/tools/tailscale_*` |
| **Hysteria 2** | QUIC 拥塞控制（Brutal/BBR）、Salamander 混淆与多端口跳跃（Port Hopping） | QUIC 高丢包弱网恢复与速率/连接生命周期边界 | `src/protocols/proxy/hysteria2/`、`src/net/quic/` |

---

## 二、三条准入红线（保持内核纯净）

每次对照上游 Release、Security Advisory 或关键 PR 时，仅吸纳满足以下三类之一的内容；**调研确认属于有效边界问题后直接排期/动手修复，不额外复制历史包袱**：

1. **互操作与安全缺陷修复**：握手状态机边界、密码校验、长度与重放限制、句柄/内存/协程泄漏、死锁与数据竞争。
2. **操作系统与弱网边角 Bug**：Linux / macOS / Windows / Android / iOS 的 TUN 创建与路由撤销、scoped IPv6、`DNS`/hosts 读取、`sleep/wake` 恢复与连接半开状态。
3. **高价值且正交的抗封锁能力**：例如 `Xray-core` 的混合后量子（`ML-KEM-768` / `ML-DSA-65`）握手扩展、TLS ClientHello 分片与正交遮罩层。

**明确拒绝项**：
- 绝不为了对齐而引入已淘汰弱密码套件（经典 SS、CBC/RC4、LZO/LZ4、VLESS 明文回退等）。
- 绝不为第三方内核历史配置语法保留核心解析分支或兼容开关（所有外部订阅差异统一隔离于 `src/app/provider/` 转换边界）。

---

## 三、上游对照台账

| 上游仓库 | 跟踪分支 | 当前水位 Commit | 已落地对照基线 | 待追踪候选项（验证稳定后直修接入） |
| --- | --- | --- | --- | --- |
| **SagerNet/sing-box** | `testing`（`v1.15.0-alpha.x` / dev） | [`cabe4b23`](https://github.com/SagerNet/sing-box/commit/cabe4b2386ce26fac20e9309bc1e59d45e84170d)（2026-12-20 复核） | 7 类顶层 `endpoints`、全平台 `system #true` TUN、Snell v6、VLESS/Hy2/TUIC/MASQUE、RFC 8305 并行错峰 Happy Eyeballs（300ms stagger）、陈旧池化连接单次重建重试、跨源 HTTPS 重定向（剥离鉴权头与防降级）、VLESS XUDP 有序路由与按用户 Vision `flow` 覆盖、REALITY+WS/HTTPUpgrade/gRPC 与客户端 WebPKI 伪装站回退校验、`url-test`/`fallback` 独立 TCP/UDP 选路、SSH RSA 与 `bcrypt_pbkdf` 加密私钥及随机 Banner、OpenVPN `P_DATA_V1` 回退、macOS/Windows 事件驱动网络监听与 ARP/NDP 邻居表、DERP 持久密钥/准入/内置 STUN、ACME SAN 续期校验与 TLS-ALPN-01/DNS-01、SSMAPI `/server/v1/` 与 `0600` 统计持久化 | 后续 `testing` 增量演进 |
| **SagerNet/sing-tun** | `dev` | [`e96f28ab`](https://github.com/SagerNet/sing-tun/commit/e96f28ab2245d35dba8acb6b2ecef66ebd03caa8)（2026-12-20 复核） | 全平台 TUN、`ENOBUFS`/`ENOMEM`/`EINTR` 全链路可恢复读/写、`nftables` `NFT_EXPR_BITWISE` 掩码保留外部 `fwmark`、link-local 绕过与 `include_uids`/本机地址优先于 53 端口劫持、53 端口 DNS 劫持优先于 `route_exclude_address`/`route_address`（对照 `4a3549f4`）、UDP NAT 回包刷新超时（对照 `95a9e7c9`）、禁止伪造 FakeIP ICMP 回包、Linux `strict_route` 禁用协议族 `FR_ACT_UNREACHABLE` 防泄漏规则 | 后续 `dev` 增量演进 |
| **XTLS/Xray-core** | `main` | [`88227214`](https://github.com/XTLS/Xray-core/commit/8822721443495f2e03a5eb468924d522b87d6b7d)（2026-12-20 复核） | VLESS Vision（跨 chunk `>8 KiB` 内层 TLS 1.3 应用记录精确边界切直通、服务端 deadline 透传）/REALITY（`ML-DSA-65` 后量子签名/验签、CalVer `{26,11,9}` 兼容 `minClientVer`、43 字符 base64url 公钥）/VLESS 响应 `255B` addon 解析/XHTTP（`post_bytes=1,000,000`、大小写不敏感去端口 authority、`?x_padding=` referer 回退、base62 padding、H1/H2/H3 `text/event-stream`、H2/H3 无 `content-length` 流式 `packet-up`）/XUDP `Kind::end` 路由表清理、出站 TLS 分片（`UnifiedStreamSocket` stagger、`TCP_NODELAY`、`offsetof(tcp_info, tcpi_unacked)`）、`VLESS Encryption`（无硬上限票据重放集、FIFO 淘汰、0-RTT EOF 缓存失效、明文 HTTPUpgrade 支持）、`FinalMask`（默认 DNS `"www.baidu.com"` 31B、按 peer 噪声先于真实包发送、TCP 伪装头先于 `tlshello` 分片） | Xray-core 后续 XHTTP / FinalMask / 后量子增量演进 |
| **MetaCubeX/mihomo** | `Alpha` | [`4cd419e2`](https://github.com/MetaCubeX/mihomo/commit/4cd419e204b2a60b1ea28399983fce9403f42951)（2026-12-20 复核） | 嗅探器（HTTP 方法快速拒绝与 FQDN 末尾 `.` 去除、`TcpSniffer` 顺序协议放宽重评、QUIC 合并 Initial 提前退出、DNS `override-destination` 保护）、代理组健康检查（继承全局 `ca_file`、Clash 范围/列表状态码表达式）、Clash YAML/URI/Rule-Provider（区分证书 `fingerprint` 与 `client-fingerprint`、`v2ray-http-upgrade`/`ech-opts`/`smux`/Snell v6/Hy2 `ports` 与带宽单位/WG `peers:`/`include-all`+`filter`/`exclude-filter`、科学计数法 `subscription-userinfo`、`socks5h://`、`anytls://` `user:pass`+`hpkp`、`rules:` 与行内注释及 `DOMAIN-REGEX` 逗号保留）、FakeIP 抑制 Type 64/65 `SVCB`/`HTTPS` NODATA、全平台 OS/进程/DNS/TUN/系统代理（Windows FriendlyName 与双栈 UDP 绑定、macOS `KERN_PROCARGS2`/Windows 双栈 UDP 与 ESTAB TCP/Linux `AF_INET6` UDP 与 UID 回退、`/etc/resolv.conf` >6 search 截断、Windows 网关与 metric 排序 DNS、TUN UDP IPv4-mapped IPv6 回包与 Wintun 确定性 GUID、WinINet CIDR 转通配符与 KDE `XDG_CURRENT_DESKTOP` 优先检测） | `Alpha` 分支后续增量演进 |
| **tailscale/tailscale** | `main` | [`6f3a7a0d`](https://github.com/tailscale/tailscale/commit/6f3a7a0da92249fbf42880a18bb4649567fda9cb)（2026-12-20 复核） | 零静态 Pin `/key` 引导、动态 `DERPMap`（含自定义 `DERPPort`）、MagicDNS、DNS UDP 最小 TC 截断（对照 `581b1bda`）、DoQ IP-SAN、停机窗口拦截延迟 `MapResponse` / `Device::closed_` / 取消 `/key` 与退避定时器、DERP `CallMeMaybe` 与未知端点动态 NAT 穿透、多 Home DERP 抖动抑制（EWMA 平滑 + 最小绝对差值 + 驻留窗口）、ACME P-384 密钥与 CSR 轮换 | 后续 `tailscale/tailscale` 增量演进 |
| **HyNetworks/hysteria** | `master` | [`9e099131`](https://github.com/HyNetworks/hysteria/commit/9e099131c474a699d2c310bab676d0d717c497f0)（2026-12-20 复核） | Salamander、`ngtcp2` / `nghttp3` 承载、端口跳跃、UDP 255 分片硬上限校验与带宽解析溢出防护、无端口方括号 IPv6 URI 默认 443 端口、TUN 普通/FakeIP UDP 多包 `QuicProbe` 重组队列、直连 UDP 按流有界域名缓存 | 后续 MTU/PMTU 上游演进 |

### 2026-12-20 复核范围

表中提交标记本次检查到的分支位置。sing-box 的 `testing` 与 sing-tun 的 `dev` 均改写过历史，旧水位分别为 `d1abdf6e` 和 `587e0212`，重排的提交按行为核对。

- **sing-box** 对照 `986559c5` 增加 WireGuard 和 Tailscale Disco 的 UDP 识别。按 `731fba60` 将 DNS 反向映射限制在 A/AAAA 应答，移除 ECH 公共名称缓存及外层 SNI 过滤。HTTPS 地址提示仍供 DNS 响应规则使用。
- **Xray-core** 对照 `d0a99089`，Darwin TUN 直连及 FakeIP 直连在通配地址临时端口与来源端口相同时保留旧套接字并重新绑定一次。对照 `6298aebd` 增加 HTTP 首部结束后正文含 Host 行的回归测试。
- **Mihomo** 按 `4cd419e2` 在订阅转换层解析 Naive 的 `protocol` 与 `sni`。本次未引入隧道定时轮换。
- **Hysteria 2** 核对 `2c6e7e6f` 与 `3e4b6059`。现有连接池已单独处理流容量不足，UDP 拨号也已按对端地址族建套接字。
- **sing-tun / Tailscale** 继续跟踪按对端路径 MTU、隧道在线变更和分流 DNS。Tailscale 能力版本 154 依赖系统解析器回退语义，暂不提升声明版本。

---

> 历史四轮（Round 1–4，2026-12-03 至 2026-12-09）已完成并合入 `main` 的全部缺陷直修与特性落地摘要见根目录 [CHANGELOG.md](../../CHANGELOG.md) 与 Git 提交记录；本文仅维持当前上游基线水位与后续持续追踪台账。
