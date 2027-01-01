# 通用物理 socket 绑定

物理 socket 绑定与 UDP 分片参数覆盖 Linux 及跨平台生产出站路径；字段定义与完整支持范围见 [支持矩阵](../planning/proxy-kernel-support-matrix.md) 与 [配置规范](../configuration/spec.md)。

## 参数与归属

物理拨号出站（`direct`、SS-2022、VLESS、Trojan、AnyTLS、Hysteria 2、TUIC、MASQUE、WireGuard 等，按承载协议区分 TCP/UDP 选项）支持以下绑定参数：

| KDL 字段 | 执行行为 |
| --- | --- |
| `bind-interface "lo"` | 物理 TCP/UDP 打开后设置 Linux `SO_BINDTODEVICE`；非空、最多15字节，无 NUL、空白、斜杠或冒号。 |
| `inet4-bind-address "127.0.0.2"` | 对 IPv4 候选的 socket 绑定对应数值源地址，端口由内核分配。 |
| `inet6-bind-address "fd42::2"` | 对 IPv6 候选绑定数值源地址；当前不接受 zone、括号、端口或 IPv4-mapped IPv6。 |
| `bind-address-no-port #true` | TCP 绑定源地址前设置 `IP_BIND_ADDRESS_NO_PORT`，明确 false 亦执行；UDP 无此选项。 |
| `routing-mark 16897` | 对物理 TCP/UDP 设置32位 `SO_MARK`，0亦是明确值。标记本身不创建策略路由。 |
| `reuse-addr #true` | TCP 设置 `SO_REUSEADDR`；UDP 同时设置 `SO_REUSEADDR` 与 `SO_REUSEPORT`，明确 false 亦执行。 |
| `udp-fragment #true` | 物理UDP准备时设置 IPv4/IPv6 PMTU discovery 为 `DONT`，允许内核分片；false 设置为 `DO`，超MTU发送返回 `EMSGSIZE`。省略保留内核默认值，TCP不设置该选项。 |

所有字段重复或类型错误都拒绝。带 detour 的节点拒绝自己的物理 socket 参数；最低物理节点执行参数，显式 `detour "direct"` 借用 direct 的完整设置。连接期限、来源元数据和业务 DNS 条件沿用原契约，bootstrap 不继承业务条件；物理 socket 绑定参数不隐式应用于独立 DNS transport。

Linux 边界通过 `setsockopt`/`getsockopt` 执行绑定选项。设置或 bind 失败会拒绝该次准备，返回真实系统错误并清理资源，不静默继续连接或发送。权限、接口存在与源地址是否配置由内核最终判定。各类承载的字段作用范围见下文矩阵。

## 严格路由与 DNS 空闲连接

Linux TUN 的严格路由会给物理出口自动添加绕行标记。独立 DNS 监听器沿代理链定位物理出口，按实际地址族比较默认网卡及地址变化。未显式绑定的连接和仅使用 TUN 自动绕行标记的连接都跟踪默认出口。单独调整路由 metric 不会强制重连。用户指定的标记、接口、源地址、网络命名空间和选路策略沿用各自的绑定语义。此处比较默认路由快照，无法识别每条目标专属路由变化。显式网络重置和严格路由的漂移保护独立生效。

## 共享实现与成本

`platform::SocketBinding`（`src/base/platform/socket_options.cppm`）集中承载接口名/索引、`routing-mark`、双栈源地址、可选 `network_namespace`/`protect_path`、`udp_bind_port`、`auto_detect_interface`、`network_strategy`、`network_type` 与共享 `InterfaceSelection` 视图，并内嵌于 `TcpSocketOptions`。平台函数先设置接口、mark、reuse；TCP 准备再设置 no-port/keepalive、绑定源地址并执行原候选连接流程。空策略无新增 socket option 系统调用，不因只有 binding 而启用 keepalive。

`net::UdpDialSockets` 直接持两个原 `UdpSocket`（单个 32 字节，内含 `cached_local_`）、借用稳定不可变 policy，无 heap owner 或虚分派。空策略使用原一个 dual-stack fd；只有配置了逐族源地址才按实际访问懒开两个 fd。64 位平台对象为 96 字节固定栈/内联布局。固定轮转保持两族公平；peek/consume 保持同一 fd，raw receive 保持默认每个 SS 包一个 recvfrom。设置失败关闭这组 fd 并保留原系统错误，授权仍在原协议层完成。

SOCKS UDP、UoT、Trojan、AnyTLS 和 XUDP 的直连套接字均使用这套绑定策略。Shadowsocks 2022 原生 UDP 经[宿主数据报过滤器](../../src/relay/udp/packet_filter.cppm)收发。直连时由宿主先绑定并完成套接字保护，经过 `detour` 时由下层出站准备物理套接字。插件负责报文编解码与认证，宿主检查来源、报文边界和回包授权。取消后先排空在途操作，再释放关联和配置。

## 验收覆盖

- **配置与组件单测**：覆盖全部 5 类出站（`direct`、SS-2022、VLESS、Trojan、AnyTLS）的默认/显式 `false`/`0`、非法类型/地址/范围/重复及 detour 参数归属；`tests/config_dial.cpp`、`tests/tcp_socket_options.cpp`、`tests/udp_socket.cpp` 及 `tests/tun_inbound_e2e.py` 覆盖双族 IPv4/IPv6 接口绑定、源地址、`SO_MARK`/`SO_REUSEADDR`/`IP_BIND_ADDRESS_NO_PORT` 与 `udp-fragment` PMTU discovery 开关。
- **轻量运行开销**：`UdpDialSockets` 保持 96B 固定内联布局，无新增堆分配 owner、转发协程或逐包选项 syscall，空绑定策略零额外 socket option 调用。

Linux 网络 CI 运行 `socket-binding-tcp`。合成快照覆盖接口规划、出口重置、IPv6 链路本地作用域和源地址前缀。并发用例覆盖[回退快照缓存](../../src/net/socket/tcp_network_snapshot.cpp)的唤醒与退出，不更改主机网络。

```sh
mcpp --offline --locked run --target x86_64-linux-gnu \
  -p nexus-fixtures --features profile-linux,test-bins socket-binding-tcp
```

设置 `NEXUS_SOCKET_BINDING_LIVE=1` 可额外验证真实接口、源地址、双栈 socket 和回环连接。Linux 上会检查 epoll，构建支持 io_uring 时也会检查该后端。

`SO_MARK` 在独立的 socket 上验证。只有在 socket 已打开且设置标记返回 `EPERM` 或 `EACCES` 时，测试才会打印 `SKIP SO_MARK` 并继续其他检查。标记回读不匹配或其他错误仍会使测试失败。生产拨号遇到权限错误时仍返回系统错误。

## 物理承载矩阵

| KDL 字段 | 物理 TCP | 直连 UDP | 物理 QUIC UDP | WireGuard 外层 UDP |
| --- | --- | --- | --- | --- |
| `bind-interface`、`routing-mark`、`reuse-addr` | 连接前设置 | 发送前设置 | 统一在 UDP 绑定前设置 | 由外层 socket 准备 |
| 双栈数值源地址 | 按实际候选分别绑定 | 按地址族使用各自源地址 | 按对端族绑定 | 按对端族绑定 |
| `udp-bind-port`、`udp-fragment` | 仅用于该出站的数据报路径 | 发送前执行 | QUIC 握手前执行 | 外层发送前执行 |
| TCP 保活、`bind-address-no-port`、MPTCP、TFO | 物理 TCP 路径执行，TFO 受协议和首发数据条件限制 | 仅用于该出站的 TCP 路径 | Hy2、TUIC、MASQUE 拒绝 TCP-only 选项 | 拒绝 TCP-only 选项 |
| `netns` | 创建前 | 创建前 | 创建前 | 具名出站外层创建前 |
| `protect-path` | 连接前 | 首包前 | 握手及迁移切换前 | 具名出站外层连接或首包前 |

`net.udp_connect` 统一 Hysteria 2、TUIC 和 MASQUE 打开与绑定物理 UDP 的路径，已有 detour 保持由底层承载准备 socket。普通 TCP 的准备沿用 `net.tcp_connect`。

## 按源地址前缀选择

`inet4-bind-address "192.168.1.0/24"` 和 `inet6-bind-address "2001:db8::/64"` 在每次建立物理套接字时查询网络快照。先满足显式网卡约束，再优先选默认出口，最后按接口索引和地址排序。没有匹配时返回 `address_not_available`。前缀匹配不能跨网络命名空间。IPv4 的 `/32` 和 IPv6 的 `/128` 等同于指定单个地址。

## 物理套接字保护

Linux 和 Android 通过本地流套接字传递文件描述符。只在配置了 `protect-path` 时，宿主才[异步等待保护确认](../../src/net/socket/socket_protection_linux.cppm)。接收 `0x00` 后才允许连接或发包。控制通道异常、非零响应或超时直接失败。等待上限是拨号剩余时间与 250 毫秒的较小值，取消操作会中断等待。同步发送路径拒绝未经确认的保护请求。

UDP 首发完成保护后复用套接字。QUIC 迁移在候选套接字上单独申请保护，成功后才切换端口。新的迁移、切网或关闭撤销待定请求，过期的确认不会替换当前套接字。验证入口见 [Android 套接字交接](../platform/android/non-root-integration-guide.md#62-保护套接字的握手)。
