# 0008：协议优先级与旧协议排除范围

状态：已采纳。

## 背景

代理生态协议众多，为保证代码体量、安全边界与长期可维护性，Nexus 聚焦现代安全协议与可组合传输架构，并明确划定不予支持的遗留协议范围。

## 决策

| 梯队 | 协议与能力范围 |
| --- | --- |
| 核心梯队（P0） | 自研 TUN、Shadowsocks 2022（`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`）、VLESS（含 Vision / REALITY + `ML-DSA-65` / VLESS Encryption `mlkem768x25519plus`）、正交 `FinalMask`（TCP/UDP）、Mixed（SOCKS5 / HTTP）、Direct / Block |
| 扩展梯队（P1） | WireGuard（含 WARP）、MASQUE（HTTP/3 CONNECT-IP / CONNECT-UDP）、Tailscale（Headscale / DERP）、Hysteria 2（含 Brutal 拥塞控制与 Salamander 混淆）、AnyTLS、Trojan、WebSocket / HTTPUpgrade / gRPC / XHTTP |
| 生态补充（P2） | TUIC v5、ShadowTLS v3、Snell、Naive（H2 / H3）、SSH、OpenVPN、OpenConnect 等按需裁剪的生态协议 |
| 明确排除 | VMess、SOCKS4 / SOCKS4a、经典 Shadowsocks AEAD 及旧式流加密版本 |

## 影响

- **安全与精简边界**：不提供 VMess 与经典 Shadowsocks AEAD / 流加密兼容，避免维护已知历史安全缺陷与冗余兼容逻辑。
- **SS-2022 抗重放与原语**：完整遵循 SIP022 规范，结合 Unix 时间戳窗口、TCP salt 防重放表、UDP 会话重放窗口及锁定的 `BLAKE3` 原语实现。
- **L3 Endpoint 独立建模**：7 类顶层 L3 端点（`wireguard`、`tailscale`、`openvpn-client`、`openvpn-server`、`openconnect`、`masque-client`、`masque-server`）均以独立所有权的 L3 Endpoint / 出站运行时建模，与用户态 TUN 栈共享路由与防环回边界。
- **QUIC 生态共用底座**：Hysteria 2、TUIC v5、Naive H3 与 MASQUE 共用锁定的无 I/O `ngtcp2`/`nghttp3` 核心与自研 TLS；Hysteria 2 Brutal 拥塞控制通过独立维护的 `ngtcp2` 拥塞控制钩子补丁集成。
- **编译裁剪**：所有协议通过 `mcpp.toml` 细粒度 feature 开关与三层发布 Profile 按需装配，完整支持范围以[代理内核支持矩阵](../planning/proxy-kernel-support-matrix.md)为准。

参见：[入站、出站与协议解耦](../architecture/protocols.md)、[VLESS / Trojan / SS-2022](../architecture/protocols/vless-trojan-ss.md)、[Hysteria 2](../architecture/protocols/hysteria2.md)、[WireGuard](../architecture/protocols/wireguard.md)。

SMUX v1 由独立 SMUX 传输插件提供，以便和仍使用该帧格式的 sing-box `testing` 互通。宿主通过通用多路复用角色装配。
