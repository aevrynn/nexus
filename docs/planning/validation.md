# 验证体系与验收准则

按改动选择[协议回归](#1-网络协议栈tls-与-http-验证)、[DNS 和状态检查](#2-dns-与持久状态验证)、[Linux 集成测试](#3-linux-系统集成验证)或[性能对照](#4-性能验证准则与压测方法)。发布时完成[候选版本检查](#5-发布前检查)。生产支持范围见[支持矩阵](proxy-kernel-support-matrix.md)。命令在仓库根目录运行，`./nxd` 指待验证的独立内核。

## 1. 网络协议栈、TLS 与 HTTP 验证

在 Linux 上运行 `bash scripts/test-linux-network.sh` 可复现 CI 网络专项。脚本使用锁定依赖，先运行平台、HTTP/2、TUN 和协议单元测试，再从本次 mcpp 构建目录执行 UDP、QUIC 和 Tailscale 测试，覆盖嵌入式内核就绪通知和停止、GRO 跨批收包、TUN 分片组背压、Hysteria 2 与 TUIC 混合发送轮转及分片边界。每个独立程序有 90 秒超时。

[证书信任测试样本](../../tests/fixtures/tls-trust/README.md)说明了证书来源和预期结果。用 `python3 tests/xudp_handover.py ./nxd` 检查同一 XUDP 会话在连续切换连接时保持源端口，显式结束后释放。

发行内核的 UDP 回归分两组。用 `python3 tests/framed_udp.py ./nxd` 复现 SS2022 原生 UDP、UoT v2、VLESS fixed、packetaddr 和 XUDP 的边界收发，覆盖 16 KiB 缓冲刚好装满与多一个字节的情况。用 `NEXUS_BIN=./nxd python3 tests/snell_hopping_dashboard_rule_explain_e2e.py --transports-only` 验证固定 UDP 入站、Trojan 和 AnyTLS 的三种传输、Snell v4 到 v5 与 v6 到 v6 的双向收发以及 Hysteria 2 端口切换。两组都只使用回环地址，CI 日常验证选择 `epoll`。同机切换 `NEXUS_IO_BACKEND=io_uring` 可以复查另一后端。

用 `python3 tests/quic_active_migration.py ./nxd` 验证发行内核。分别设置 `NEXUS_IO_BACKEND=epoll` 和 `NEXUS_IO_BACKEND=io_uring`。回环中继先验证活跃流在两次 UDP 端口变化后仍能双向收发，另起连接在首个回显后连续丢弃三个大数据报，校验恢复后的内容。该测试只改变本地中继转发行为，未模拟真实蜂窝网络的时延与带宽变化。

- **自研 TUN 栈**：从内存包设备（单/多流 IPv4/IPv6 TCP 与 UDP、乱序、重传、MTU 分片、RST/半关闭、背压与流表淘汰）起步，再到隔离 Linux netns 的真实 TUN 设备与撤回验证。
- **自研 TLS 与 uTLS**：覆盖 BoringSSL `libcrypto` 密钥交换（X25519 / NIST / `X25519MLKEM768`）、浏览器指纹默认后量子 `X25519MLKEM768`（`tests/config_tunnels.cpp`）、TLS 1.3/1.2 认证握手、带有效期校验的 pin-only 叶证书 / SPKI SHA-256 验证及过期/错钉/中间证书负例（`tests/tls_certificate_trust.cpp`）、证书压缩（zlib/Brotli/Zstandard）、ALPS、ECH、1-RTT PSK 恢复与负例（错名、错 CA、非法记录、OOM 恢复）。浏览器指纹基线通过 `utls-dump` + [audit-utls.py](../../scripts/audit-utls.py) 离线对照上游 `refraction-networking/utls` 或真实浏览器抓包，严格区分数据漂移与能力缺口。
- **HTTP 与代理互通**：覆盖恶意 framing、请求走私边界、431 头超限、CONNECT 半关闭、HTTP/2 流控与 HTTP/3/QUIC 恢复；所有协议均需与独立第三方实现（OpenSSL、主流开源代理对端、OpenVPN/OpenConnect 对端等）实网互通验证，不以自连自测代替互操作。

### 用发行内核复现专项测试

分别核对 Linux glibc 构建的 `./nxd --help`、`./nxc --help`。桌面与服务使用相同的内核和协议模块，分别验证私有目录与服务目录中的文件。Linux 的 18 个 `nxd-*.so` 需放在[加载器可找到的目录](../../packaging/README.md#随包协议模块)。

```sh
python3 scripts/generate-protocol-manifest.py --check
python3 tests/ci_changes_test.py
python3 tests/runtime_entry.py ./nxd --tools ./nxc
python3 tests/plugin_sdk.py --require-modules --wireguard ./nxd
```

清单校验覆盖插件源文件、静态入口、平台打包、配置和运行时类型，以及离线表单。独立 SDK 检查在临时目录解包并构建随包插件。用 `NEXUS_IO_BACKEND=epoll` 和 `NEXUS_IO_BACKEND=io_uring` 分别执行 `python3 tests/protocol_plugin_e2e.py ./nxd`，检查每个选中协议的实际映射、直连、短表拒绝、依赖加载与回滚。

下表的 7 个脚本使用同一份 Linux 全协议内核和本机回环。使用分开的发行程序时，先执行 `export NEXUS_TOOLS_BIN="$PWD/nxc"`，让工作区和控制命令调用配套管理工具。开发版组合入口可省略该变量。用 OpenSSL 生成临时测试证书。ECH 用例需要支持服务端 ECH 的 Go 工具链，HTTP 测试需要 `/usr/bin/curl` 支持 `--proxy-http2`。

| 场景 | 命令 |
| --- | --- |
| 工作区合成、FakeIP 前缀与各平台配置 | `python3 tests/workspace_compose_cli_e2e.py ./nxd` |
| 工作区分享、托管文件恢复和 UDP 探测 | `python3 tests/workspace_share_sync_cli_e2e.py ./nxd` |
| TLS ECH 握手、DNS 发现、有无重试配置 | `python3 tests/tcp_tls_ech_e2e.py ./nxd` |
| DNS 反向映射、规则集 ETag 更新和离线启动 | `python3 tests/reverse_dns_ruleset_cache_e2e.py ./nxd` |
| ShadowTLS、TUIC 和 MASQUE | `python3 tests/protocols_e2e.py ./nxd` |
| HTTP/2、HTTP/3、CONNECT-UDP 与 NaiveProxy | `python3 tests/naive_h2_h3_connect_udp_e2e.py --nexus ./nxd` |
| 日志、连接排空和 TLS 分片 | `NEXUS_BIN=./nxd python3 tests/log_ring_drain_tls_fragment_e2e.py` |

系统 OpenVPN、ocserv 和 Linux WireGuard 对端在临时网络命名空间中运行。安装 OpenVPN 2.6 或更高版本、ocserv（含 ocpasswd）、OpenSSL、iproute2、iputils-ping、wireguard-tools 和 util-linux，并提供可用的 `/dev/net/tun`。脚本自行建立隔离网络。OpenVPN 测试轮换双方的客户和服务角色，检查 TCP 与 UDP、两种控制通道保护、实际租约、隧道收发计数及载荷。

OpenConnect 使用临时 CA，分别以用户名密码和双向 TLS 认证，核对 CSTP 内的 TCP、UDP 往返载荷、地址租约和 TUN 收发计数。每次运行都有独立的网络和 PID 命名空间。普通用户需要 `unshare --map-auto`、`newuidmap`、`newgidmap` 和已分配的下属 UID、GID 范围。此项关闭 DTLS，单独验证 CSTP。

```sh
python3 tests/interop_openvpn.py ./nxd
python3 tests/interop_openconnect.py ./nxd
python3 tests/wireguard_multi_peer_e2e.py ./nxd
```

## 2. DNS 与持久状态验证

执行 `python3 tests/rules_format.py ./nxc`，核对 BEVE 容器版本、数组长度、嵌套规则、KDL 双向转换和损坏文件拒绝行为。组合构建使用 `./nxd`。

- **可控测试优先**：使用可编程假上游、虚拟时钟与可注入故障的存储适配器验证 TTL、负缓存、并发请求合并（singleflight）与双栈并发 `A`/`AAAA`、RFC 6891 EDNS0 响应兼容、FakeIP 无 IPv6 池时的合成 `AAAA` `NOERROR/NODATA`、带作用域链路本地 IPv6 hosts 跳过、乐观刷新、视图隔离与清空屏障；再在隔离 netns / 临时目录验证真实 `local` / DoT / DoH / DoQ / DoH3 / `resolved` / `dhcp` / `mdns`。
- **原子落盘与崩溃恢复**：FakeIP WAL、DNS 缓存快照、规则集缓存与策略组状态均验证断电/写失败回滚、旧版兼容迁移与损坏文件降级恢复，确保故障时不破坏上次已提交状态。

## 3. Linux 系统集成验证

互通对端的获取方式见本节下方。运行 `NEXUS_BIN="$PWD/nxd" NEXUS_TOOLS_BIN="$PWD/nxc" python3 tests/interop_singbox_xray.py` 时，Snell 用同一份出站 JSON 分别启动 sing-box 和通过 `nxc convert-config` 导入的 Nexus 客户端，交换两端角色。v4 到 v5 覆盖无混淆、HTTP、TLS，v6 覆盖三种模式，每组依次执行 TCP、UDP 和第二次 TCP。每轮保留完整提交和对端摘要，见[上游记录](upstream-parity-watch.md)。

以下命令需要 Linux 网络命名空间。TUN 用例还需要 `/dev/net/tun`，WireGuard 用例需要 `iproute2`、`wireguard-tools` 和内核支持。CI 使用 `epoll`，本地可通过 `NEXUS_IO_BACKEND` 切换后端。

| 命令 | 检查内容 |
| --- | --- |
| `python3 tests/tun_hot_reload_e2e.py ./nxd` | IPv4 TUN 热重载、绑定回环或隧道地址时的 DNS 切换和严格路由 |
| `NEXUS_TOOLS_BIN="$PWD/nxc" python3 tests/tun_inbound_e2e.py ./nxd` | 双栈 TUN 入站、严格路由、崩溃恢复和转发。需将 `sing-box` 放入 `PATH`。使用 `sudo env` 时显式传入工具路径 |
| `python3 tests/wireguard_multi_peer_e2e.py ./nxd` | 与 Linux WireGuard 多个对端双向互通，覆盖双栈、IPv4 和 IPv6 单栈、512 KiB 连续写入及空闲后恢复 |
| `python3 tests/soak_handover_stability_e2e.py ./nxd --isolated --duration 60` | 同时运行 DNS、UDP、TCP 和控制流，检查切网、重载和资源回收 |

[跨平台 CI](../../.github/workflows/ci-cross-platform.yml) 的 Linux 常规检查和扩展测试并行下载同一份发行内核，分别核验构建任务记录的 SHA-256 后再执行。

| 触发条件 | 测试范围 |
| --- | --- |
| 常规 Linux 构建 | 发行内核回归、规则集摘要、TUN 热重载和 6 秒混合负载 |
| 修改互通覆盖的插件、sing-box 出站导入与 KDL 输出、TUN 及相关网络实现、扩展测试或辅助脚本，或手动运行 CI | 额外运行 [7 项回环测试](#用发行内核复现专项测试)、双栈 TUN、Linux WireGuard、OpenVPN、ocserv、sing-box 和 Xray 互通及 60 秒混合负载 |
| 每周运行 | 执行扩展测试，混合负载延长至一小时 |

[任务选择脚本](../../scripts/ci_changes.py) 中的 `LIVE_IMPLEMENTATION` 和 `LIVE_TESTS` 分别匹配实现和测试文件。本地执行互通测试前，运行 `bash scripts/install-interop-peers.sh "$PWD/target/peers"` 使用 Git 和 Go 拉取并构建最新的 sing-box `testing` 分支，下载并校验固定版本的 Xray。脚本在对端目录写入 `sing-box.commit` 和 `SHA256SUMS`，再执行 `export PATH="$PWD/target/peers:$PATH"`。

- **隔离环境要求**：在独立网络命名空间或专用测试机验证，保留操作前后属于本实例的 nftables 表、策略路由、DNS 与服务状态，绝不清空宿主规则。
- **核心场景**：
  - 无特权普通代理模式（不请求 TUN/nft 权限）；
  - `systemd` 启停、配置错误退出码、优雅停止与 `SIGHUP` 热重载多代次并存；
  - `auto-redirect`（TCP `redirect` / UDP `tproxy`、FakeIP 与 DNS 53 优先劫持、本地/绕行保护与防环回）；
  - `systemd-resolved` TUN 链路配置（含 `SetLinkDNSOverTLS("no")` 及退出恢复）与异常崩溃后清理；
  - 物理 socket 绑定（接口、双栈源地址、`routing-mark`、`netns`、`protect-path`、MPTCP、TFO 与候选回退）。

## 4. 性能验证准则与压测方法

### 先验证行为和容量边界

按照[消除堆分配的边界](../design-principles/performance-and-datapath.md#消除堆分配的边界)测试空输入、常见输入、恰好填满、超出一字节和协议最大合法值。超出内部容量的合法输入必须完整处理，违反协议或已配置配额时验证原有错误或背压。涉及动态配置时，覆盖扩容、缩容和旧会话排空。比较快慢路径的输出、计数、取消和关闭行为。

### 按批次验证

同一批优化保留一个可复现的基线，先完成关联改动和边界用例，再统一运行正确性检查、跨平台 CI 与产物对照。遇到回归时，按路径缩小范围，必要时拆分复测以定位原因。整批对照只能说明组合效果。

### 按问题选择产物

| 要验证的问题 | Linux x86-64 产物 | 证据范围 |
| --- | --- | --- |
| 开发时筛选改动 | 同工具链、同选项的本地构建 | 定位热点、检查正确性、筛选方案 |
| 主线提交是否回退 | 两次跨平台 CI 的 `nexus-linux-x86_64-glibc` 中的 `nxd` 和 18 个模块 | glibc 2.39 或更高版本，系统分配器，普通 Release 配置 |
| 发布版本的实际表现 | 发布工作流 `release-linux-bins` 或同一版发行包内的 `nxd` 和 18 个模块 | `-O3`、Full LTO，单阶段构建。用 `nxd.sha256` 核对程序和模块 |

比较同类产物，记录提交、工作流运行编号、编译器、特性、二进制和压测端 SHA-256。固定 CPU 亲和性、MTU、负载与后端，在同一台机器上交错运行新旧版本。分别报告 `epoll` 与 `io_uring` 的吞吐、短连接速率、尾延迟、每 GiB CPU 开销及 FD、RSS。加速路径和回退路径分别验证。

校验失败的轮次保留错误记录并排除整轮，正常慢样本保留。报告样本数、中位数、变化方向和波动，避免从单次运行或不同构建间的差值推断代码收益。仅将 Nexus 自身的实测数据归档到[内核性能基准记录](../operations/benchmarks.md)。

### WireGuard 双栈下载

在支持网络命名空间和内核 WireGuard 的 Linux 上安装 `iproute2`、`wireguard-tools` 和 `ethtool`。以下示例将驱动和内核分别绑核，请按本机可用 CPU 调整。

```sh
NEXUS_IO_BACKEND=epoll taskset -c 4,5,7 python3 tests/bench_wireguard.py ./new/nxd \
  --baseline ./old/nxd --core-cpu 6 --trials 5 > wireguard-epoll.json
```

每个样本在新的网络命名空间内预热两个对端，再并发下载四路各 2 MiB 数据，逐块校验。从首个请求发送到最后一块接收完成计时。按轮交替新旧顺序，默认覆盖固定延迟、随机乱序、每四包提前一包和随机丢包。`--scenario clean` 只测固定延迟，`--scenario loopback` 跳过流量整形，适合 CI 检查数据完整性。

`senders` 来自四条内层连接的 Linux `TCP_INFO`，包括各自的累计重传数和下载结束时对端通告的窗口字节数。旧内核未提供该字段时显示 `null`。`netns` 统计命名空间内的所有 TCP 连接，含回环 SOCKS。相同随机种子下两版实际丢包数仍可能不同，请同时核对 `drops`、`RetransSegs` 和 `TCPTimeouts`。

### 容量与稳定性

- 高并发流量排空后，活跃会话归零，FD 回到启动基线。
- 收紧文件描述符或内存配额，检查既有流量能否继续、新连接是否按配额拒绝、压力释放后能否恢复接入。
- 连续热重载多代配置，验证新连接采用新配置，旧会话正常排空。
- 长时间混合运行短流、长流和高并发 DNS 查询，比较两种后端的行为与资源占用。

## 5. 发布前检查

为候选提交记录实际检查结果。旧版本的通过记录仅作为历史基线。发布草稿由维护者确认后再公开。

- 核对候选提交的[跨平台 CI](https://github.com/aevrynn/nexus/actions/workflows/ci-cross-platform.yml)。推送可能只检查部分平台，完整验证使用手动运行或同一提交的每周计划。各档位见[构建说明](../build/mcpp-workspace.md#日常-ci-与完整验证)。
- 确认源码行数、依赖锁、架构检查、核心测试及安装包验证结果。结合变更复核[上游差异](upstream-parity-watch.md)，对照[性能基线](../operations/benchmarks.md)注明平台、后端、工具链和负载。
- 分支构建的草稿可能跟随分支前移。逐一核对标签、附件中的 `SOURCE_COMMIT`、签名、`SHA256SUMS` 和变更记录。提交不一致时重新构建，或将发布标签指向已验证的提交。

### 运行时和客户端回归

| 场景 | 预期行为 |
| --- | --- |
| Linux 服务与工具 | 仅安装 `nexus` 包即可用 `nxd` 校验和运行原生配置，检查 `nxd.service` 的启动和重载。管理清单须先由 `nxc provider sync` 或 `watch` 展开。检查 `--reload` 的成功确认、明确拒绝后的文件恢复和应答丢失时的结果提示。 |
| 连接管理与重载 | 按 ID 批量断开时区分空集合、重复、过期和部分失败。重载超时后跟踪原操作，忙碌或失败时保留可恢复的状态。 |
| 选路与流量 | 修改规则后检查既有 TCP 连接和后续 UDP 选路。用重名出站验证切换按标签生效，流量按实际出站累计。 |
| 网络变化与测速 | 检查超时、取消、切网、断线重连和迟到结果。旧结果不能覆盖新一轮测速。检查 DNS 和策略组刷新、WireGuard 重新握手、Tailscale 直连恢复与 DERP 回退。 |
| 安装与恢复 | 在目标设备验证[安装、升级和回退](../../packaging/README.md#安装升级和回退)、连接授权、系统休眠与唤醒，检查代理、路由和 DNS 恢复。 |
| 桌面 | 确认 `nxui` 启动随包的 `nxd`，并能显式连接本机 `nxd`。托盘隐藏后休眠、唤醒或退出托盘宿主，检查可恢复窗口、测速取消和速率基线。分数缩放下拔掉副屏，确认标题栏可操作。 |
| [桌面工作区](../../desktop/README.md#大型工作区实测) | 用另一条 SQLite 连接更改选中出站，重新打开出站页确认刷新。向测试副本写入损坏的记录，确认保留上次内容且无法覆盖原数据。修复后重新打开，确认可保存。 |
| Android | 首次启动检查添加出站和粘贴。直连、原始配置和自定义路由仍可启动。重启后首次解锁前检查磁贴不读取工作区。通知和 VPN 授权期间分别旋转设备，确认仍只有一次待处理操作。拒绝 VPN 授权后重试。Wi-Fi 和蜂窝双向切换时验证 DNS、双栈和旧测速取消。息屏、省电、Doze 期间核对通知停止采样，唤醒后核对恢复。 |
| Apple | 隧道启动中停止，再立即重连。验证就绪前失败和就绪后异常退出能区分。切换前后台或合上主窗口，核对系统状态和菜单栏订阅。 |
| Web | 用一万项出站和连接列表验证窄屏翻页、全量搜索和本页测速。模拟握手停滞、静默断线、自动重连 和恢复前台，确认旧连接的数据无法覆盖新会话。 |

将自动化结果与真机验证分开记录，注明设备、系统版本、观察到的异常和未覆盖的场景。
