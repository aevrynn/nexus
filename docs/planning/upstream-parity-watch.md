# 上游内核对照

按当前跟踪分支的最新源码核对 Nexus。这里记录上游版本、适用范围和待验证事项。现有能力以[内核支持矩阵](proxy-kernel-support-matrix.md)为准，性能数据见[基准记录](../operations/benchmarks.md)。

## 2027-01-01 内核与传输

本轮先锁定 [sing-box testing](https://github.com/SagerNet/sing-box/tree/6ce13cc0689d78a035b90d350103a7a5ac3f592c) `6ce13cc0689d78a035b90d350103a7a5ac3f592c`。[Xray main](https://github.com/XTLS/Xray-core/tree/b1ed35bdafa1625a8764fe8df95009fc66df0841) 仍为 v26.12.31。两者与上轮相同。本轮复核 [Xray v26.12.22 至 v26.12.31](https://github.com/XTLS/Xray-core/compare/cb0b20ee851d7fd68a903756b0c6ae3cd6486349...b1ed35bdafa1625a8764fe8df95009fc66df0841) 的源码差异。下列项目中仅调整了 gRPC 导入，其余为后续建议，未新增互通结论。

**gRPC 导入**　[Xray](https://github.com/XTLS/Xray-core/tree/b1ed35bdafa1625a8764fe8df95009fc66df0841/transport/internet/grpc) 客户端改用 `common/http2`，服务端改用 `net/http`，仍可选择 `Tun`、`TunMulti` 和自定义方法。Nexus [传输层](../../src/net/transport/grpc/headers.cppm)固定使用 `/<服务名>/Tun`。[导入](../../src/app/provider/types.cppm)保留服务名大小写，接受等价的完整路径，对 multi、自定义方法及相互冲突的服务名和路径明确报错。

### UDP 回包与目标改写

建议优先处理回包来源。[Xray d58322b](https://github.com/XTLS/Xray-core/commit/d58322b5b82d05acbc155253b4a953b565caafda) 涉及 WireGuard 和 MASQUE。假设客户端的原目标为 IP A，嗅探将其改为域名并解析到 IP B。底层仅对来源为 B 的回包恢复域名，保留来源端口，外层再恢复 A。仅按嗅探结果选路时无需恢复。

| Nexus 路径 | 现状与建议 |
| --- | --- |
| [SOCKS5 / Mixed](../../src/relay/session/session_udp_tunnel.cpp)、[流内数据报](../../src/net/socket/stream_datagrams.cppm)、[Linux TProxy](../../src/relay/udp/tproxy_udp_linux.cpp) | 在非 FakeIP 路径上改写目标后，客户端可能看到来源 B。建议在宿主按流和出站隔离映射，仅在改写目标且发包成功后记录，避免多个原目标共用 B 时互相覆盖。先[校验](../../src/net/socket/udp_authorization.cppm)回包的真实地址与端口，再按路由策略恢复原目标。 |
| [普通 TUN](../../src/app/runtime/tun/tun_udp_proxy.cppm) | 已能对同地址族的 IP 改写恢复原目标。嗅探将目标改为域名时会在发送前被拒绝。 |
| [TUN FakeIP](../../src/app/runtime/tun/tun_fakeip.cppm) 经 WireGuard 或 MASQUE CONNECT-IP | [L3 隧道](../../src/relay/l3/l3_tunnel.cppm)只接受数值地址，封帧带域名时会在发送前失败。建议只为此类出站在宿主解析并传入 IP，保留其他出站的远端解析。固定目标 CONNECT-UDP 和原始 IP 包转发有各自独立的路径。 |

### 传输与配置的后续顺序

1. **HTTP/2**　[Xray](https://github.com/XTLS/Xray-core/tree/b1ed35bdafa1625a8764fe8df95009fc66df0841/common/http2) 中 Chromium、Firefox、Safari 默认客户端 SETTINGS 标识顺序分别为 `1,2,4,6`、`1,2,4,5`、`2,3,4,9`。Nexus [nghttp2 客户端](../../src/net/http2/session_core.cppm)固定提交 `3,4,1,5,6,2`，TLS 指纹不会改变这个顺序。先核对连接复用、流控耗尽和取消后的资源回收，再评估各浏览器的窗口更新与空闲后 PING 时机。
2. **WebSocket 和 XHTTP**　Xray 换用自有 WebSocket 实现。先对照 [WS 握手](../../src/net/transport/websocket/handshake.cppm)的 Host、Origin、早期数据和分片期间的控制帧。再核对 [XHTTP](../../plugins/proxy/vless/plugin_http.cppm) 和 MASQUE 的 HTTP/2 参数与 User-Agent。[Xray XHTTP](https://github.com/XTLS/Xray-core/blob/b1ed35bdafa1625a8764fe8df95009fc66df0841/transport/internet/splithttp/dialer.go) 仅在非 Chromium、非 HTTP/3 且未显式指定 User-Agent 时按指纹补充该头。
3. **VLESS**　Xray 的 [UUID 解析](https://github.com/XTLS/Xray-core/blob/b1ed35bdafa1625a8764fe8df95009fc66df0841/common/uuid/uuid.go)支持远端 `vlessRoute` 的四位十六进制后缀（如 `:abcd`），会改写 UUID 中的两个字节。Nexus [插件](../../plugins/proxy/vless/plugin_options.cppm)要求标准 UUID，保留拒绝行为，不能直接截掉后缀。

### mihomo 与其他依赖

[mihomo Alpha 4cb85144 至 65f95936](https://github.com/MetaCubeX/mihomo/compare/4cb85144ac6a58518806046f4caf80ea079bab9f...65f95936df2c2cb2db03b03f00ec435990b71488) 新增四个提交。三项优化 Tsubasa 的 FEC 系数表、接收缓冲区与输入块处理，一项修复 Hysteria 2 WebRTC-Obfs 握手并发读取，由单一读取者将 STUN 和 DTLS 包分发到有界队列。Nexus 未接入 Tsubasa，[Hysteria 2 导入](../../src/app/provider/detail.cppm)明确跳过 `webrtc`，两项仅跟踪。

Hysteria、sing-tun、Tailscale 和 Android 分支头同上轮。[Apple](https://github.com/SagerNet/sing-box-for-apple/tree/0adba2bc06378d3ce4a056949c70923cfb3d7125) 与 Android 版本均为 1.15.0-beta.8。以 [sing-box 的 go.mod](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/go.mod) 为依赖基线，另行跟踪 [sing-snell](https://github.com/SagerNet/sing-snell/compare/6be4ed9421fb5c03d4b34997373ddd77a41a71a8...1a96e315cfc1719a22ac4f14dbf60b67a80d67e3) 服务端连接复用和读取超时、[sing-shadowsocks](https://github.com/SagerNet/sing-shadowsocks/compare/c2a6315dad87046682d3bdf81b6b5ed64a4966f7...fe6915e413ab58d1991b10953bbc0a32d9dec9b8) 与 [sing-shadowsocks2](https://github.com/SagerNet/sing-shadowsocks2/compare/5a07ac6276e6750648e9b4698b562a8bb397307b...b7c6f2b799f399edb144a19af0978f755d3e062c) 的 TCP 半关闭。这些分支变化尚未纳入本轮 testing 依赖。

## 2026-12-31 插件、订阅和切网

本轮先取得 [SagerNet/sing-box testing](https://github.com/SagerNet/sing-box/tree/6ce13cc0689d78a035b90d350103a7a5ac3f592c) 的分支头 `6ce13cc0689d78a035b90d350103a7a5ac3f592c`，对比上轮 `1914b704` 的源码树、迁移文档、配置类型和依赖版本。迁移文档与弃用声明没有新增条目。互通使用同一份 Go 1.27.5、`CGO_ENABLED=0`、`with_quic,with_utls` 构建，SHA-256 为 `9e5a12af18aad90ee50a1fbfc82517b7beac44ecdbaa5df70ae8697cc07917dc`。Xray 采用 [v26.12.31](https://github.com/XTLS/Xray-core/tree/b1ed35bdafa1625a8764fe8df95009fc66df0841)，Linux x86_64 可执行文件 SHA-256 为 `ef3092f3fd22a027102a4bada7119a5e4741f8eccc3f182be44d30490cb8d956`。

| 对照范围 | 对 Nexus 的影响 |
| --- | --- |
| [sing-box Snell](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/option/snell.go)、[mihomo Alpha](https://github.com/MetaCubeX/mihomo/blob/4cb85144ac6a58518806046f4caf80ea079bab9f/adapter/outbound/snell.go) | [JSON 导入](../../src/app/provider/singbox_validate.cpp)只接受 v4 和 v6 出站。Clash 和 URI 中的 v5 客户端按 v4 处理。工作区保留用户密钥、复用和 UDP 开关。详见[导入限制](../architecture/config-boundary.md#7-客户端配置导入限制)。 |
| [Hysteria](https://github.com/HyNetworks/hysteria/tree/8dcf134363dfbb333ad7c312a745d463aa8f5218)、[sing-quic](https://github.com/SagerNet/sing-quic/tree/dcf9ddea54eaaf2280b9ef29ee0b4191f8929042) | Hysteria 2 保留 Salamander 和显式无混淆。转换前检查不可表示的混淆和 Mimic。TUIC v5 后续片可接受空目标或一致的重复目标，发送端仍逐片带目标。 |
| [sing-tun](https://github.com/SagerNet/sing-tun/tree/d68d7f3ac45dee9d7ba2994f570057e6493918a7)、[Android](https://github.com/SagerNet/sing-box-for-android/tree/176cc080b440283b41133efaecd086ff4e3f34c3)、[sing-wireguard](https://github.com/SagerNet/sing-wireguard/tree/60c18057d1a08c37660874a4e5e8ffdd09b3238f) | Linux 严格路由对从当前 TUN 回注的包先查旁路表，失败时终止，避免再次捕获。[恢复逻辑](../../src/net/packet/tun_policy_recovery.cpp)兼容设备消失后的接口标记。双栈套接字、网络切换和移动端保护仍由宿主管理。 |
| [sing-tailscale](https://github.com/SagerNet/sing-tailscale/tree/4f42be399a899bb75461b189411970e22bf09a56)、[Tailscale](https://github.com/tailscale/tailscale/tree/b3c6c81757947c70eb17104a2c5403dfbf3580a5) | 拓扑更新可唤醒退避中的 DERP 连接。探针接受查询串，服务密钥接受上游的 `PrivateKey`。不提供 Fast Start 和门户挑战应答。 |
| [sing-openvpn](https://github.com/SagerNet/sing-openvpn/tree/4465ea6075778335bd6b693e210bb1e75b182cce)、[sing-mux](https://github.com/SagerNet/sing-mux/tree/9441b211b848ed8a9526cbfc9ac7d5c4bde579db)、[sing-shadowtls](https://github.com/SagerNet/sing-shadowtls/tree/84bf1aa59bd272cd7261df4c7f686c424f172583) | OpenVPN 分别计算各控制帧的重传时间。DNS 与监听生命周期由宿主按配置代次管理。保留复用流半关闭和 ShadowTLS 握手失败清理。 |
| [Xray-core](https://github.com/XTLS/Xray-core/compare/cb0b20ee851d7fd68a903756b0c6ae3cd6486349...b1ed35bdafa1625a8764fe8df95009fc66df0841) | [VLESS 出站票据](../../plugins/proxy/vless/plugin_tickets.cppm)同时检查单调和系统时钟期限，覆盖设备休眠及系统时钟回拨。Vision 保留直通条件和分片回退。MASQUE 的默认认证与可靠数据报处理仍有差异，不能据此推断所有模式互通。 |

## 2026-12-28 DNS 与 QUIC

对照 [sing-box testing 1914b704](https://github.com/SagerNet/sing-box/tree/1914b7044e237153661c19205a4f9f9fc525354d)，与上一轮 20061654 按源码树比较。分支重写过历史，提交数不能直接反映功能增量。

- [上游 QUIC 修复](https://github.com/SagerNet/sing-box/commit/2b19530ce)覆盖 DoQ、DoH3 和 HTTP/3 客户端。Nexus 在 [DoQ 建连](../../src/net/dns/quic_query_runtime.cppm)时显式选择 ngtcp2 BBR，与已有 DoH3 连接池、规则下载和抓取工具一致。两端的 BBR 实现及参数不保证相同。TUIC 和 Hysteria 2 仍按配置选择。
- [端点设备](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/transport/device/device.go)默认走用户态。Nexus 同样要求显式启用系统接口。Linux 上收到空的路由建议时，WireGuard 和 OpenConnect 不再自动添加默认路由。显式路由的作用范围仍以[宿主路由计划](../architecture/endpoint-system-tun.md)为准。
- [mDNS](https://github.com/SagerNet/sing-box/blob/1914b7044e237153661c19205a4f9f9fc525354d/dns/transport/mdns/mdns.go)调整了网卡选择和缺少接口监视器时的回退。Nexus 仍使用显式接口或系统默认路由，没有引入跨接口广播。
- 上游移除了 Tailscale 认证通知，Nexus 没有相应的通知入口。PTR 地址匹配已具备，Realm 自动端口映射和 NetBird 不在本次接入范围内。

## 2026-12-28 连接与切网

该轮复核使用 [sing-box testing 20061654](https://github.com/SagerNet/sing-box/tree/20061654e0aa2892c59952fe3eaa64dac67214a6)。该分支重写了历史，按源码树与上一轮记录比较。

- [WireGuard](https://github.com/SagerNet/sing-box/blob/20061654e0aa2892c59952fe3eaa64dac67214a6/protocol/wireguard/endpoint.go) 跟踪指定接口及网络命名空间，接口变动时重新绑定。Nexus 已统一[手动与自动切网通知](../../src/app/runtime/outbounds/proxy_selector_state.cppm)，包含当前监听器、重载后仍有会话的旧监听器、端点和 TUN。绑定接口的出站按[前后两份网络快照](../../src/relay/outbound/outbound_context.cpp)判断是否需要清理上下文。独立网络命名空间内的接口变化需要单独观测。
- [Hysteria 2](https://github.com/SagerNet/sing-box/blob/20061654e0aa2892c59952fe3eaa64dac67214a6/protocol/hysteria2/portmap.go) 调整 Realm 的端口映射和拨号选项。该能力与 Nexus 的端口跳跃不同，暂未引入自动端口映射。
- 本轮在回环环境核对配置导入、分享、Xray 与 sing-box 互通、多路复用、SS-2022 UDP 和 TUN。以上测试不覆盖真实网卡热插拔。

## 2026-12-28 导入格式与互通

CI 从 sing-box 的 `testing` 分支构建 Linux 对端，并在运行摘要和 `sing-box.commit` 中保存实际提交。本轮核对 [364ff31c 的弃用清单](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/experimental/deprecated/constants.go) 和对应的解析器。字段迁移见[导入说明](../architecture/config-boundary.md#7-客户端配置导入限制)和 [DNS 配置](../configuration/dns-and-routing.md)。

- [TLS 分片](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/option/tls.go#L170)按方法字符串解析。工作区保留路由的 TLS 记录分片设置。
- [Naive](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/option/naive.go#L27) 使用 `quic` 选择 HTTP/3，接收窗口按字节导入。远程规则集要求显式指定 HTTP 客户端。
- [block 出站](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/include/registry.go#L88)仍然注册。自定义标签导入后映射到 Nexus 的拦截动作。
- [默认出站选择](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/adapter/outbound/manager.go#L198)遵循声明顺序。完整导入时若默认出站不可用，转换器会报错。
- [多服务器拨号解析](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/common/dialer/dialer.go#L106)需要明确的解析器。转换时分别保留普通 DNS 查询和出站拨号的默认服务器，在原始标签空间内解析所有引用。
- [PTR 规则](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/route/rule/rule_dns.go#L481)在查询阶段提取地址。Nexus 复用 FakeIP 反查解析器，支持内联条件和映射规则集。
- [HTTP/3 拥塞控制](https://github.com/SagerNet/sing-box/blob/364ff31cce3efa40cd19f273efda32d23be0bc76/transport/http/client_h3.go#L130)采用 BBR。Nexus 的 DoH3、规则下载和抓取工具选择 ngtcp2 的 BBR 实现，其他协议仍使用各自的传输配置。

## 2026-12-27 Linux TUN 与系统 DNS

[sing-box `744473e9`](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/go.mod) 锁定的 [sing-tun `302c4921`](https://github.com/SagerNet/sing-tun/blob/302c4921e72c/tun_linux.go#L1538-L1576) 和 [开发分支 `d50bfc2e`](https://github.com/SagerNet/sing-tun/blob/d50bfc2ed814a05b46bc8ab1083a89e778cd7a97/tun_linux.go) 通过 `resolvectl` 异步配置系统 DNS，关闭接口时执行 `revert`。这条路径没有持续监听 resolved 的进程更换，也无法据此保证重启后会重新写入设置。

Nexus 让 TUN 在 resolved 短暂重启时保持运行，使用 D-Bus 的 `NameOwnerChanged` 发现新进程并重新核对接口。仅在新进程上的配置为空且没有冲突时补写。隔离回归覆盖服务缺席、接口延迟出现、已有相同配置、其他程序改写和退出清理。详见 [Linux 服务运维](../operations/linux-service.md)。

## 2026-12-24 复核

| 上游 | 分支 | 当前提交 | 对照重点 |
| --- | --- | --- | --- |
| SagerNet/sing-box | `testing` | [`364ff31c`](https://github.com/SagerNet/sing-box/commit/364ff31cce3efa40cd19f273efda32d23be0bc76) | 默认出站、反向 DNS、HTTP/3、WireGuard 对端引用 |
| SagerNet/sing-tun | `dev` | [`44768507`](https://github.com/SagerNet/sing-tun/commit/44768507daecf2aac117332bbf88bf095c3ea3a0) | Go 协议栈的回环目标转发选项 |
| XTLS/Xray-core | `main` | [`cb0b20ee`](https://github.com/XTLS/Xray-core/commit/cb0b20ee851d7fd68a903756b0c6ae3cd6486349) | HTTP/2、Vision、MASQUE、TUN 与 UDP |
| MetaCubeX/mihomo | `Alpha` | [`d3dadabf`](https://github.com/MetaCubeX/mihomo/commit/d3dadabf36a8bc9b957f3b023e2b41d47cc17cd0) | Trojan 分享链接中的 Host、Mekya 轮询 |
| tailscale/tailscale | `main` | [`71dd0c84`](https://github.com/tailscale/tailscale/commit/71dd0c84df5ff1b85cbe07bf5bdcef1a51b48238) | DERP 握手失败时的连接回收、测试用 zstd 池 |
| HyNetworks/hysteria | `master` | [`9e099131`](https://github.com/HyNetworks/hysteria/commit/9e099131c474a699d2c310bab676d0d717c497f0) | Hy2 会话、分片、端口跳跃和路径 MTU |

## 对 Nexus 的影响

### 2026-12-27 传输与路由复核

本次重新核对了 sing-box `testing`，分支仍指向 `744473e9`。

- [UDP 连接路由](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/route/route.go#L256)在建立连接时保存嗅探结果。Nexus 的 [TUN 转发](../../src/app/runtime/tun/tun_udp_quic.cppm)需要在同一套接字上分别处理不同目标，因此只复用同一条流已确认的 QUIC 元数据，保留对每个包的规则检查。
- [VLESS 出站](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/protocol/vless/outbound.go#L87)默认使用 XUDP。Nexus 的 TUN 和 FakeIP 现在共用 [XUDP 客户端](../../plugins/proxy/vless/plugin_datagram.cppm)。[隔离网络测试](../../tests/tun_udp_policy_support.py)覆盖经该路径建立 QUIC 连接和双向传输。
- [双栈查询](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/dns/client.go#L455)并发请求 A 和 AAAA。Nexus 的[地址合并](../../src/net/dns/address_sequence.cppm)保留单个地址族临时失败时另一族的有效结果。取消、策略拒绝和冲突的规范名称仍按错误处理。

### 本轮适配

sing-box 的 `testing` 分支已改写历史。本轮按 `e4bce070` 和 `744473e9` 的源码树及 [go.mod](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/go.mod) 比较，WireGuard 和 Tailscale 的变化来自依赖升级。

- [sing-wireguard](https://github.com/SagerNet/sing-wireguard/commit/d60b035e83bc429bb657f9e7131bd70b1907390e) 扩展了 UDP GSO、GRO 和 Windows 注册式 I/O。[Nexus 多对端收包](../../src/relay/endpoints/ip_datagrams.cpp)在 Linux 上按套接字探测 GRO。启用后等待读就绪，用辅助数据中的段长拆包，处理完最后一个短段再归还缓冲区。不可用时保留原有批量读。发送队列允许不同对端和包长，继续按已发送的前缀确认。Windows 保留 IOCP，未接入 RIO。
- [sing-tailscale](https://github.com/SagerNet/sing-tailscale/compare/8ef88e000d82...7521a19e3e83) 修复无主机名及 DNS 不可用时的 DERP 拨号。Nexus [只解析一次地图](../../plugins/vpn/tailscale/plugin_map_session.cppm)。主机名缺失时可使用有效的显式 IP，保留证书名与证书校验。双栈地址先经过路由保护，首个 TCP 拨号给后续地址保留时间。地址族禁用规则也用于 STUN。只改探测地址或端口时清掉旧 RTT，保留连接失败冷却。见[选区用例](../../tests/support/tailscale_derp_selection.hpp)和[回环测试](../../tests/tailscale_zero_pin_loopback_unit.cpp)。
- [mihomo #3674](https://github.com/MetaCubeX/mihomo/pull/3674) 修复 Trojan 转换丢失 Host。Nexus 的 URI 解析已保留该字段，现补齐 [sing-box JSON](../../src/app/provider/singbox_json.cpp) 中大小写不同的 Host 与数组形式。[导入回归](../../tests/config_boundary_cli_e2e.py)分别检查 WebSocket、HTTPUpgrade 的连接地址、HTTP Host 和 TLS 服务器名。
- [sing-box SSM API](https://github.com/SagerNet/sing-box/commit/c2ccfd7e6e03e79361ed88fd182731bb772141d0) 保留用户插入顺序。[v1 规范 §4.1 和 §5](https://github.com/Shadowsocks-NET/shadowsocks-specs/blob/20b4952e8a54e696ebcabc5f91b5dad7f322f2da/2023-1-shadowsocks-server-management-api-v1.md#41-list-users)未规定数组顺序，客户端应按 `username` 关联用户与流量。Nexus 的 [SSMAPI 插件](../../plugins/service/ssmapi/)通过宿主的[监听用户目录](../../src/relay/listener/listener_users.cppm)管理账户。更新用户时沿用 [sing-box 的 `PUT`](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/service/ssmapi/api.go#L40)，规范 §4.4 使用 `PATCH`。升级时见[旧缓存迁移](../reference/control-api-streams.md#升级旧缓存)。
- WebSocket 来源限制已有[同源和显式许可检查](../../src/app/control_api/http_ws.cppm)。
- [sing-tun](https://github.com/SagerNet/sing-tun/commit/44768507daecf2aac117332bbf88bf095c3ea3a0) 新增 Go 栈回环转发选项，sing-box 仍锁定 `302c4921`。Nexus 使用自己的包交换层，未引入该开关。NetBird 涉及新的管理、认证与 DNS 生命周期，尚未接入。Mekya 轮询、Go SSH 算法注册和 Go HTTP 传输管理也没有直接对应的实现。
- Xray-core、tailscale 和 Hysteria 跟踪分支与上次复核相同。

### 此前适配

- [sing-tailscale 的 STUN 调整](https://github.com/SagerNet/sing-tailscale/compare/90dd15ba6454...8ef88e000d82)减少了丢包引起的区域切换。Nexus 的[中继探测](../../plugins/vpn/tailscale/plugin_paths.cppm)沿用每轮两秒的异步截止时间，先探测当前区域，再轮换其余目标的起点。一次探测只生成一份目标列表。其他区域的地图更新保留当前区域的最短驻留时间。[回归测试](../../tests/tailscale_bootstrap_unit.cpp)覆盖探测顺序、驻留与故障切换。
- [mihomo 的短缓冲区处理](https://github.com/MetaCubeX/mihomo/commit/6256b432152f755f39b1dbecc2f7d79c14f7fa2d)会读完当前帧。Nexus 的[报文流套接字](../../src/net/socket/packet_stream_socket.cppm)丢弃超出接收缓冲区的整包，返回 `message_size` 和零字节，后续帧仍可读。[测试](../../tests/packet_stream_socket.cpp)覆盖短缓冲区后的普通包与空包。Naive 发布路径和 Go 的 H2Mux 依赖更新无需迁移。

### Xray-core [v26.12.22](https://github.com/XTLS/Xray-core/releases/tag/v26.12.22)

- [XHTTP/2 内存使用](https://github.com/XTLS/Xray-core/pull/7613)。Nexus 在接纳流时按完整窗口计费，首个非空 DATA 帧到达时才分配[接收缓冲区](../../src/net/http2/client_types.cppm)。只收到响应头的流省去一次窗口分配。XHTTP 连接池在维护时回收已关闭的流，无需等到下一次请求。
- [Vision 跨写入记录](https://github.com/XTLS/Xray-core/pull/7452)。[发送端](../../plugins/proxy/vless/plugin_vision.cppm)跟踪拆开的 TLS 记录头和剩余载荷，写入成功后才提交进度。[测试](../../tests/protocol/vision.cpp)覆盖逐字节输入、连续记录和跨大小块写入。
- [MASQUE 临时错误](https://github.com/XTLS/Xray-core/pull/7705)。CONNECT-IP、CONNECT-UDP 和测速共用[地址尝试逻辑](../../src/relay/http3_datagrams/client.cppm)。每次握手按剩余地址数分配可用时间，临时故障可切换地址。取消、证书拒绝和协议错误终止尝试。单个地址只尝试一轮可用接口。
- [TUN 地址过滤](https://github.com/XTLS/Xray-core/pull/7618)。[包交换层](../../src/net/packet/switch.cpp)在分片重组前丢弃组播与 IPv4 受限广播，覆盖 IPv4 映射的 IPv6 地址。仅以 `.255` 结尾的地址仍按正常路由处理。
- [Shadowsocks 超长数据报](https://github.com/XTLS/Xray-core/pull/7600)。现有[编码器](../../plugins/proxy/shadowsocks/plugin_packets.cppm)在写入前校验整包长度，地址、填充和协议开销均计入上限。mKCP 与 TURN 的上游改动未纳入本轮。

### 已有适配

- [FakeIP](../../src/net/dns/message_fakeip.cppm) 已对 IN 类 HTTPS 和 SVCB 查询抑制真实地址提示，[DNS 消息处理](../../src/net/dns/message_ecs.cpp) 已解析和移除逐跳 TCP Keepalive。上游还调整了证书文件监视和 Tailscale SSH 用户切换，这两项没有移植到本轮数据路径。
- mihomo 修复了双栈套接字上的 IPv4 进程匹配。Nexus 的 [Linux 进程查询](../../src/base/platform/process_owner_linux.cpp) 已在 IPv4 未命中时重试 IPv6，并对 UDP 通配绑定进行补查。

- [Xray-core 的 Windows UDP 修复](https://github.com/XTLS/Xray-core/commit/a9f182b3ddfb9c3c6fb933838bd0ba38705b72b5) 对应 Nexus 的 [数据报驱动](../../src/net/socket/datagram_driver.cppm)。接收时丢弃已截断的数据报，后续正常包仍交给协议。批量接收和 GRO 同样跳过超长项。发送时仍由路径 MTU 逻辑处理长度错误。[驱动测试](../../tests/datagram_driver.cpp) 覆盖系统错误码、长度越界和永久拒绝。
- [mihomo 的旧式 SS 链接修复](https://github.com/MetaCubeX/mihomo/pull/3649) 涉及带填充的 Base64。Nexus 解码器已接受该格式。[导入器](../../src/app/provider/uri_parser.cpp) 复用解码后的字符串，减少凭据复制。[转换测试](../../tests/config_boundary_cli_e2e.py) 覆盖外层订阅与内层链接分别编码的情况。
- sing-box 的入站 TLS 修复涉及内联证书与文件路径冲突。[Nexus 的 VLESS 入站](../../src/app/config/inbound.cpp#L441) 已区分证书文件、证书提供方和 Reality。[SSH 回环测试](../../tests/ssh_outbound_e2e.py) 覆盖并发、半关闭与重连。
- [XUDP 连接切换](../../plugins/proxy/vless/plugin_association.cppm) 支持同一入站、同一用户与相同套接字绑定下的非零 GlobalId。仅接管已断开的直连套接字，新会话重新检查路由与回包来源。显式关闭、超时或身份不同均不能续用。见[接管与过期测试](../../tests/protocol/xudp_server_direct.cpp)及[接管边界](../architecture/protocols/vless-trojan-ss.md#xudp-连接切换)。
- [通用流转发](../../src/net/socket/stream_relay.cppm) 在 EOF 与末尾数据同时到达时，先按当前方向的配额与计数规则写完数据，再执行半关闭。[XUDP](../../src/relay/udp/packet_routing.cppm) 在同一把异步锁下处理会话结束和回包写入。Linux 仅为新增或变更的套接字登记 epoll 监听，多会话收包每轮最多取 16 个就绪编号，再按编号查找当前套接字。关闭请求通知所属连接，空闲会话按活动顺序到期。会话关闭后复用描述符会重新登记。登记不完整时保留轮询。IP 字面量直接使用单个候选地址，域名保留多地址回退。
- [TUN 分片重组](../../src/app/runtime/tun/tun_udp_fragments.cppm) 允许 IPv6 固定头之外最多 65,535 字节，保留的扩展头也计入此限额。无扩展头时可重组 65,527 字节 UDP 数据。IPv4 仍按整包 65,535 字节限制。该边界由[重组测试](../../tests/tun_udp_fragments.cpp) 覆盖，Darwin 真实接口和路径 MTU 仍需验证。
- [DERP 客户端](../../plugins/vpn/tailscale/plugin_relay.cppm) 在启动失败时取消连接，重复取消不会再次关闭底层连接。[连接测试](../../tests/tailscale_derp_connection.cpp) 用真实 TCP 套接字和模拟连接结果覆盖失败、超时、可重试及缺少 TLS 应用层对象的场景。
- [Linux 自动重定向测试](../../tests/tun_auto_redirect_unit.cpp) 对 IPv4 和 IPv6 检查 TCP、UDP 的 prerouting 规则顺序。先放行本机监听端口，再处理受保护的目的地址，其余本机地址在 DNS 拦截之前放行。该测试检查 nftables 编码，Android 的 VPN 路径需要单独验证。

### WireGuard 与 Tailscale

[sing-box 的 Android 修复](https://github.com/SagerNet/sing-box/commit/1f3c4582af8e07f58a0f1a2fe6074598d8f6bcec) 延后非系统端点启动，避免外层流量回到 TUN。Nexus 的 [VPN 服务](../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/vpn/NexusVpnService.kt) 在建立 TUN 前启动套接字保护服务。[WireGuard](../../src/relay/endpoints/plugin_ip_io.cppm) 按需开启直连套接字，[UDP 初始化](../../src/net/socket/udp_connect.cppm#L42) 在绑定前应用配置的套接字选项。[物理网络监控](../../android/core-bridge/src/main/kotlin/org/nexus/android/bridge/net/DefaultNetworkMonitor.kt) 合并系统回调提供的网络能力和链路属性，按网络标识、MTU、DNS 和计费状态去重。Android 10 和 11 保留候选网络，当前网络丢失时立即选择可用链路。防抖期间回到原链路会取消未发布的变更。仍需 Android 真机覆盖网络切换后重建的双栈套接字和经其他出站转发的路径。

| sing-box 当前行为 | Nexus 当前行为 | 处理建议 |
| --- | --- | --- |
| [UDP 出口与批量读](https://github.com/SagerNet/sing-box/commit/cc9605359138bf9ee3e35419292d3f47f40f065e) 把 UDP 监听器传给 WireGuard 和 Tailscale。自动绑定且未指定网络命名空间时，拨号器可监听出口成员变化。系统 TUN 按设备能力选择批量读取。 | [多对端路径](../../src/relay/endpoints/ip_datagrams.cpp) 按地址族收发。启用 GRO 时按段长拆包，其余套接字在首包到达后批量读取已就绪数据报。[Mesh 系统 TUN](../../src/app/runtime/mesh/mesh_system_link.cppm) 通过单包接口读取。 | 保留显式绑定、单对端和经其他出站转发的路径。出口成员监听和 TUN 批读需按平台验证。 |
| [按引用选择对端](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/protocol/wireguard/peer.go#L22) 允许选择指定 WireGuard 对端。 | [导入器](../../src/app/provider/singbox_references.cpp)把额外引用的对端转换为独立拨号目标，同一引用复用同一目标。 | 共用固定监听端口或系统接口时拒绝拆分，避免端口冲突。 |
| [对端配置](https://github.com/SagerNet/sing-box/blob/744473e946427f6558e5c8a8422d51bc171f06a8/protocol/wireguard/endpoint.go#L133) 弃用 `allowed_ips`，未指定对端时使用首个对端。 | 导入 sing-box JSON 要求使用新格式。Nexus 原生 KDL 中的 `allowed-ips` 仍负责按目的前缀选路和接收来源校验。 | 不把前缀限制转换成无条件放行。 |

**发送完成和唤醒**。[多对端队列](../../plugins/vpn/wireguard/plugin_multi_peer_tx.cpp) 每轮默认输出最多 64 个数据报，每个对端最多一个待确认报文。套接字接受后才累计 `tx_datagrams`。批量发送部分成功时只推进已发送的部分，无法继续时对首个未发送的报文使用异步单包接口。最终失败计入 `tx_failed`，不会重放内层报文。地址变更、对端重建或关闭会使旧回执失效。空闲时按握手、保活、退避、休眠及 L3 定时器中最早的期限唤醒，无期限时只等事件。见[实际 UDP 套接字用例](../../tests/wireguard_udp.cpp)和[按需唤醒用例](../../tests/tailscale_wg_unit.cpp)。

### 优先验证

- **关闭与排空**。sing-box 和 sing-tun 都调整了对端关闭后的转发处理。Xray-core 让 XDNS 读取服从截止时间，并在关闭 DoH 解析器时释放 HTTP/2 连接。Tailscale 让已关闭的执行队列直接返回错误。核对 Nexus 的 TCP 半关闭、长时间无回包、DNS 关闭和任务取消，覆盖仍有待写数据的情况。
- **Naive 与 HTTP**。sing-box 修复了填充字节进入应用数据和读超时后丢数据的问题，统一了 Host 与 TLS 服务名回退。mihomo 增加 Naive 入站和 UDP over TCP，调整客户端回调与 QUIC 数据报调度。Nexus 已有 H2/H3 和 CONNECT-UDP，优先验证分段读取、超时恢复、IPv6 Host 及显式 Host 优先级。UDP over TCP 需单独确认线格式。
- **配置与路由**。mihomo 修复整数区间溢出和越界。核对订阅转换中的端口、范围端点与单位换算，避免先窄化再判定。
- **接入与重试**。继续核对 MASQUE 客户端通告路由的授权，验证多接口与多地址同时回退时的取消和超时。TUN 仍需验证流准入、突发 UDP 负载和队列配额。

### 性能与平台

- **批量收发**。sing-tun 增加直读帧、内存 TUN、接口路由、UDP 批量出口与成员变更通知，Windows 支持批量读包。Nexus 已有 UDP 批处理与 GRO，TUN 到端点仍应分别验证突发吞吐、公平性、网络切换和回退。
- **系统集成**。Nexus 在 Windows 和 macOS 已对进程名及路径做 ASCII 大小写折叠，Windows 还统一路径分隔符。Wintun 搜索已包含应用目录。后续检查非 ASCII 路径及多包读取的取消行为。
- **协议资源**。Xray-core 调整了 XHTTP 的 HTTP/2 内存使用、ALPN、握手期限与会话票据过期检查。复核连接池驻留、超时传播和休眠恢复，不直接套用其他实现的缓冲大小或超时值。Hysteria 当前跟踪版本未变。
- **客户端与诊断**。sing-box 更新网络质量采样计时与错误上报、停机超时诊断、Windows 报告及入站筛选。核对测速取消和网络切换时的结果归属，保留实际失败阶段。另有 Tailscale SSH 终端、Taildrop、USB/IP 与 F5 SAML 接口调整，按各自功能范围独立评估。
- **构建与测试**。mihomo 的 wazero 更新、测试监听重试，sing-box 的 F-Droid 镜像维护，以及 Tailscale 的 Nix 元数据与合并流程属于各自工程。Nexus 保留现有工具链和测试失败记录。

## 采用原则

优先处理可复现的互操作、正确性和资源回收问题。新能力需符合 Nexus 的配置与平台模型。订阅格式差异留在 `src/app/provider/`，不引入已淘汰的弱算法或明文降级。遵循[消除堆分配的边界](../design-principles/performance-and-datapath.md#消除堆分配的边界)，关联改动按[批次验证](validation.md#按批次验证)。
