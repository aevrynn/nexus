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

## 三、首批上游对照台账

| 上游仓库 | 跟踪分支 | 当前水位 Commit | 已落地对照基线 | 待追踪候选项（验证稳定后直修接入） |
| --- | --- | --- | --- | --- |
| **SagerNet/sing-box** | `testing`（`v1.15.0-alpha.x` / dev） | `d1abdf6e`（2026-12-14 复核） | 7 类顶层 `endpoints`、全平台 `system #true` TUN、Snell v6、VLESS/Hy2/TUIC/MASQUE、FakeIP 瞬时写入重试与 TUN FakeIP UDP 代理、EDNS0 标准选项与并发双栈 DNS、`RuntimeRouteMode` 隔离、默认 PQ 浏览器指纹与 pin-only 叶证书验证、Windows Wintun 事件唤醒与即时关闭唤醒、Apple NE `sleep`/`wake` 与 Android Doze 退眠唤醒恢复、Tailscale 交互式登录/重认证（`needs_login`/`auth_url` 透出至 `/v1/endpoints`）、Linux `/proc` 进程扫描并发串行化与短 TTL inode 缓存、WireGuard 失败启动/切换后自动清理重试、HTTP/3 复用连接短超时回退建链 | 后续 `testing` 增量演进 |
| **SagerNet/sing-tun** | `dev` | `587e0212`（2026-12-14 复核） | 全平台 TUN、`ENOBUFS`/`ENOMEM`/`EINTR` 全链路可恢复读/写、`nftables` `NFT_EXPR_BITWISE` 掩码保留外部 `fwmark`、link-local 绕过与 `include_uids`/本机地址优先于 53 端口劫持、53 端口 DNS 劫持优先于 `route_exclude_address`/`route_address`（对照 `4a3549f4`）、UDP NAT 回包刷新超时（对照 `95a9e7c9`）、禁止伪造 FakeIP ICMP 回包、Linux `strict_route` 禁用协议族 `FR_ACT_UNREACHABLE` 防泄漏规则 | 后续 `dev` 增量演进 |
| **XTLS/Xray-core** | `main` | `ea4ba94d`（2026-12-14 复核） | VLESS Vision/REALITY/XHTTP/XUDP、出站 TLS ClientHello 分片、REALITY `ML-DSA-65` 后量子证书签名/验签（`mldsa65-seed-file`/`mldsa65-verify` + `nexus generate mldsa65`）、`VLESS Encryption`（`mlkem768x25519plus` 1-RTT/0-RTT/`native`/`xorpub`/`random` + `nexus generate vless-enc`）、`FinalMask` 正交 TCP/UDP 流量遮罩全协议接入（VLESS 入/出站、Trojan、AnyTLS、TUIC QUIC）与 Provider URI/Clash/sing-box/Workspace v2 适配 | Xray-core 后续 XHTTP / FinalMask / 后量子增量演进 |
| **MetaCubeX/mihomo** | `Alpha` | `af0c8cd6`（2026-12-14 复核） | Clash YAML 导入、Provider 刷新、FakeIP 热重载保活、Linux `/proc` `ENOENT`/`ESRCH` 安全扫描、DERP WebSocket 101 严格校验、ShadowTLS v3 多记录 PQ ClientHello、TUIC ECH 重试、切网取消在途 DNS 查询、DIRECT UDP 出站源端口碰撞避让重绑、Hysteria2 IPv6 端口跳跃 URI 与百分号解码 userinfo（保留字面 `+`） | `Alpha` 分支后续增量与桌面代理绕过边角 |
| **tailscale/tailscale** | `main` | `d9010138`（2026-12-14 复核） | 零静态 Pin `/key` 引导、动态 `DERPMap`（含自定义 `DERPPort`）、MagicDNS、DNS UDP 最小 TC 截断（对照 `581b1bda`）、DoQ IP-SAN、停机窗口拦截延迟 `MapResponse` / `Device::closed_` / 取消 `/key` 与退避定时器、DERP `CallMeMaybe` 与未知端点动态 NAT 穿透、多 Home DERP 抖动抑制（EWMA 平滑 + 最小绝对差值 + 驻留窗口）、ACME P-384 密钥与 CSR 轮换 | 后续 `tailscale/tailscale` 增量演进 |
| **apernet/hysteria** | `master` | `503144aa`（2026-12-14 复核） | Salamander、`ngtcp2` / `nghttp3` 承载、端口跳跃、UDP 255 分片硬上限校验与带宽解析溢出防护、无端口方括号 IPv6 URI 默认 443 端口、TUN 普通/FakeIP UDP 多包 `QuicProbe` 重组队列、直连 UDP 按流有界域名缓存 | 后续 MTU/PMTU 上游演进 |

---

> 历史四轮（Round 1–4，2026-12-03 至 2026-12-09）已完成并合入 `main` 的全部缺陷直修与特性落地摘要见根目录 [CHANGELOG.md](../../CHANGELOG.md) 与 Git 提交记录；本文仅维持当前上游基线水位与后续持续追踪台账。
