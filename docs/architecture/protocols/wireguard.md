# WireGuard、WARP 与 Tailscale 架构边界

本文说明 WireGuard、Cloudflare WARP 和 Tailscale 的插件边界。各平台启用的端点和协议选项见[支持矩阵](../../planning/proxy-kernel-support-matrix.md)与[配置规范](../../configuration/spec.md)。协议依据为 [WireGuard 官方协议](https://www.wireguard.com/protocol/)。

## 职责、报文与加密路由

每个 peer 持有静态公钥、可选 32 字节 PSK、允许的内部地址前缀（AllowedIPs）、当前/上一代会话密钥、接收端索引、单调发送计数器、已认证外部 endpoint 及协议定时器。发包按目的地址最长前缀匹配 peer；收包解密后强制校验内部源地址落在对应 peer 的 AllowedIPs 内，否则丢弃。该映射属于 WireGuard cryptokey routing，与宿主路由及 Nexus 业务分流清晰分层。

所有外层 UDP 报文前 4 字节为 1 字节类型加 3 字节保留位（索引与计数器使用小端序）：

| 类型 | 长度 | 字段顺序（不含首 4 字节） | 接收处理要点 |
| --- | --- | --- | --- |
| 1 Initiation | 148 字节 | sender index 4、ephemeral 32、encrypted static 48、encrypted timestamp 28、MAC1 16、MAC2 16 | 校验长度与 MAC，完成认证后按 peer 严格检查 TAI64N 递增，再更新握手状态 |
| 2 Response | 92 字节 | sender index 4、receiver index 4、ephemeral 32、encrypted empty 16、MAC1 16、MAC2 16 | 按 receiver index 定位挂起握手，校验 MAC 与认证空载后派生双向会话密钥 |
| 3 Cookie Reply | 64 字节 | receiver index 4、nonce 24、encrypted cookie 32 | 关联原握手 MAC1，以 XChaCha20-Poly1305 解密缓存 cookie 并重试 |
| 4 Transport Data | ≥ 32 字节 | receiver index 4、counter 8、密文及 16 字节认证标签 | 按索引检索有效会话，校验认证标签与防重放滑动窗口后交付内部 IP 包；空明文用于 keepalive / 密钥确认 |

解析统一使用有界字节视图，严禁直接将网络缓冲强转为 C++ 结构体；发送计数器严格单调递增，杜绝同密钥下 nonce 复用；滑动重放窗口仅在认证通过后推进。

## Noise 握手与 Peer 状态机

握手完整实现 `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`（未配置 PSK 时按规范使用 32 字节全零 PSK；密码原语由静态 BoringSSL `libcrypto` 与自研 `wireguard::blake2s` 模块提供）：

```text
空闲 → 发送 Initiation → [Cookie Reply → 重发 Initiation] → 验证 Response
     → 新密钥待确认 / 可发送 → Transport → 定时或阈值 rekey → 轮换 / 过期
响应方：认证 Initiation → 发送 Response → 收到发起方首个认证 Transport → 激活
```

- **TAI64N 防重放**：Initiation 携带 12 字节网络序 TAI64N 时间戳；响应方串行比较并记录每个 peer 的最新认证时间戳，拒绝不大于历史最大值的握手，所有密钥与 endpoint 更新均须在完整认证后执行。
- **高负载保护与漫游**：负载高时先验 MAC1 并按规范签发 Cookie Reply / 校验 MAC2，避免未认证流量耗尽状态。已认证报文允许触发合法 endpoint roaming；域名 endpoint 通过显式 bootstrap 路径解析并遵守防环回约束。
- **双模式接入**：
  - `endpoint-system-tun`（由 `wireguard-outbound` 自动引入）：作为顶层 `endpoints` 下的 L3 隧道端点（`system #true` 时可结合 `tun-host-dns`）直接桥接 Linux/macOS/Windows 系统 TUN；
  - `wireguard-outbound` 也能通过用户态 TCP/IP/UDP 栈作为普通代理出站，无需创建系统 TUN 设备。

## Tailscale 与 Mesh 宿主

[Tailscale 插件](../../../plugins/vpn/tailscale/plugin.cppm)声明对 [WireGuard 插件](../../../plugins/vpn/wireguard/plugin.cppm)的端点依赖，维护控制面快照、MagicDNS、直连探测、DERP 回退与出口选择。独立 [DERP 插件](../../../plugins/service/derp/)通过[具名服务](../../configuration/services.md#18-derp-与-stun-中继服务)提供中继和可选的 STUN 监听。

`tailscale` 特性同时选择 WireGuard 和[用户态 Mesh 宿主](../../../src/app/runtime/mesh/)。Linux 发行包另选 `mesh-system-tun` 以启用[系统态设备](../endpoint-system-tun.md)。Android ARM64 使用用户态端点，VPN 模式沿用系统 `VpnService` 交付的 TUN。

## Cloudflare WARP 兼容边界

WARP 以独立兼容参数叠加于标准 WireGuard peer 之上：本地私钥、对端公钥、分配的隧道 IPv4/IPv6、endpoint、AllowedIPs、MTU 与可选 3 字节 `reserved` 均来自外部显式配置，不硬编码静态凭据或伪造第三方注册协议。

- 标准 WireGuard peer 强制 `reserved = [0, 0, 0]`；
- 仅在显式配置非零 3 字节 `reserved` 时，发包生成后写入报文偏移 `1..3` 字节，收包交给标准解码器前先清零对应字节（同时保留 MAC 校验语义一致），默认关闭。

## 验证覆盖

回归与互通测试覆盖标准 WireGuard 已知答案向量（X25519 / BLAKE2s / ChaCha20-Poly1305 / XChaCha20-Poly1305 / TAI64N / Cookie）、与参考实现的双栈握手与数据转发、AllowedIPs 过滤、重放窗口、NAT 漫游、WARP `reserved` 字段、Tailscale DERP 回退及防环回边界。
