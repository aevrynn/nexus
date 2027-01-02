# 协议插件迁移与验收

[决策 0010](../decisions/0010-protocol-plugin-boundary.md) 和 [0011](../decisions/0011-transport-plugins.md) 已移交代理、端点、服务和可选传输的协议实现。Linux 和 Android 同时发行 28 个模块。宿主和插件均用 C++26 命名模块实现，跨库边界使用公共 C ABI。随包与外部插件使用相同的角色接口和 SDK。旧插件需按 ABI v4 和对应扩展表的当前版本重新编译。[公共 SDK](../reference/protocol-plugins.md) · [本轮发行验证](#发行和体积归因)

## 体积对照

下表和单协议安装量记录共享签名服务及 Mesh 驱动整合前的基线。

2026-12-31 至 2027-01-01 在同一台 Linux x86_64 主机复现 `4bd99729e46d5d9fd7ea975475d236bb8897eae9`。使用 Clang 23.1.6、glibc、`-O3`、Full LTO、io_uring 和 epoll，无 PGO。按去符号的 `--split-tools` 产物计字节。服务合计不含 `nxc` 和 GUI。

| 阶段 | nxd | nxd 的 .text | 17 个库 | 服务合计 | nxc | 库导入宿主符号次数 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 迁移前 | 17,992,592 | 14,904,685 | 10,720,456 | 28,713,048 | 14,169,864 | 6,222 |
| 仅改为独立 C 库的首版 | 24,234,712 | 未记录 | 300,776 | 24,535,488 | 18,547,496 | 0 |
| 本计划起点 | 23,251,408 | 19,710,349 | 447,072 | 23,698,480 | 18,064,176 | 0 |
| 首批 C++26 插件 | 17,634,768 | 14,902,773 | 7,880,208 | 25,514,976 | 14,492,512 | 0 |
| 目录迁移与优化完成 | 17,611,024 | 14,882,101 | 6,283,952 | 23,894,976 | 14,487,632 | 0 |
| 最终较迁移前 | −381,568 | −22,584 | −4,436,504 | −4,818,072 | +317,768 | −6,222 |

相较迁移前，宿主减少 2.12%，17 个库减少 41.38%，服务合计减少 16.78%。独立工具增大 2.24%。同一目录内的服务与工具共用一套库，合计 38,382,608 字节。独立安装的服务、工具和桌面包各有自己的库目录，安装包之间的副本另计。

相较本计划起点，宿主减少 5,640,384 字节（24.26%）。该起点的宿主已经包含协议实现。协议回到独立插件后，库合计增加 5,836,880 字节，服务合计增加 196,496 字节（0.83%）。首批 C++26 插件完成后的优化又为服务节省了 1,620,000 字节。

### 独立工具的增量

迁移前与本轮的 `nxc` 分别用原链接输入保留符号重链，两次都与对应发行产物的 `.text` 摘要一致。机器码从 11,564,725 增至 11,980,301 字节。展开信息和异常表合计增加 107,836 字节，动态重定位表合计减少 211,576 字节，计入其他节和对齐后文件净增 317,768 字节。

[规则抓取](../../src/app/tools/rule_fetch.cpp)会创建[具名 HTTP 客户端](../../src/app/runtime/http/named_http_client.cpp)，由配置选择出站。独立安装时也要能经插件访问远端。按地址去重后，本轮 `nxc` 中归于 `relay::http_channel`、`relay::endpoints` 和 `relay::multiplex` 的函数字节分别为 108,870、102,310 和 59,200。迁移前同类逻辑分散在其他符号中，不能按新名字的合计推算可删除体积。[独立工具用例](../../tests/standalone_tools.py)覆盖了无服务安装、直连、经插件抓取和模块缺失。

### 迁移前到本计划起点的归因

旧主程序和 17 个库分别保留符号重链，逐件核对 `.text` 摘要与旧发行产物一致。按同一地址合并别名，控制重叠区间，再把本计划起点的函数名与迁移前的主程序和旧库比对。新增的 4,805,664 字节机器码中，3,724,928 字节具备仅在旧库出现的同名函数。名称匹配含共享模板，不能直接当成可删除字节数。

| 原来只在这个库出现 | 在本计划起点宿主中的同名函数字节 |
| --- | ---: |
| VLESS | 1,006,709 |
| Hysteria 2 | 407,074 |
| TUIC | 374,927 |
| Tailscale | 366,111 |
| Snell | 313,025 |
| MASQUE | 296,419 |
| AnyTLS | 260,281 |
| OpenVPN | 250,759 |
| OpenConnect | 155,510 |
| WireGuard | 123,396 |

仅按协程恢复、清理、析构符号归类增加 2,592,785 字节，其他有名函数增加 2,178,223 字节。两种归因有交集。旧库间的重复模板有合并收益，宿主仍编入具体协议的工厂、监听和会话。此前 SDK 独立编译和回环通过，证明了库的独立性，尚未证明宿主的独立性。

## 实施次序

每批记录已切换路径、已删除的旧入口和未迁移项。全部生产代码增删结束后，再编写 C++ 测试并集中构建和验证。先从共享边界着手，再让不同协议并行接入。专有工厂仍可从宿主链接到时，该角色保持未完成。

| 批次 | 交付 | 必须消除的依赖 | 验收 |
| --- | --- | --- | --- |
| 0 归因 | 保留迁移前、独立库和后续工作树的链接账目 | 只按库个数、扩展名或导入数结项 | 复现原产物机器码，主程序和集合分别记账 |
| 1 注册与 ABI | 统一入口、协议标识、角色、扩展目录、依赖和加载缓存。重做根描述符，公共头与各具体协议解耦 | 旧 ABI、两套动态加载器、根表里具名协议成员、全局按协议导入的预检 | 任意别名、同库多协议、同一文件只初始化一次。短表、错库、未提供的角色及依赖环在配置阶段拒绝 |
| 2 宿主运行时 | 合并字节流和数据报 I/O 协程，统一握手、读写、取消、网络代次和租约。共享 TLS、QUIC 及可复用的上层承载 | 按具体协议实例化收发循环、重复拷贝、不同角色重复启动事件循环 | 分片、背压、首次写、超时已完成前缀、半关闭、并发取消和切网 |
| 3 请求和过滤 | 先用 Trojan 和 Tor 出站贯通普通流工厂，再将 Shadowsocks、Snell、ShadowTLS、SSH 接入记录、池化连接和认证能力 | 专用请求握手、单独监听准入与重复转发、按协议重建连接池 | 公共入口替换、身份隔离、TLS 和底层链、首个 UDP 对端、回退、重放、复用和排空 |
| 4 复用与 HTTP | AnyTLS、VLESS、Naive 共用逻辑流、流量配额和 HTTP 流。协议模块保留协商、填充、帧和配对规则 | 各自复制的子流路由、HTTP/1/2/3 分支内重复会话调度、宿主特有协议选项 | Vision、XUDP、XHTTP 多承载、gRPC、WebSocket、HTTPUpgrade、H2/H3 双向与并发 |
| 5 QUIC | TUIC、Hysteria 2、MASQUE 消费 QUIC 连接、HTTP 和数据报操作。模块负责应用层会话、流准入、分片和地址租约 | 按代理类型分叉的监听器、连接驱动与工作线程，协议专属宿主钩子 | 0-RTT 策略、失效、UDP 并发、端口迁移、MTU、CONNECT-IP/UDP 和重连 |
| 6 IP 和控制 | WireGuard、OpenVPN、OpenConnect、Tailscale 使用同一 IP 端口接口，DERP 和 Tor 接入服务角色 | 宿主内的隧道状态、控制报文和服务私有入口，依赖特定身份的系统设备逻辑 | 两端同时发起、多出口、重协商、地址撤销、系统路由恢复和拒绝后的重试 |
| 7 删除与交付 | 清理已失去消费者的配置类型、协议专用扩展、构建参数和旧测试。各端使用同一 SDK | 由裁剪桩、内联或间接依赖带回的协议实现，常驻的协议集合库 | 完整链接图、包内容、独立模块回环、单模块映射、直连、网络回归与上游互通 |

## 执行约定

- 动态入口只返回带版本和大小的公共描述符。静态注册直接提供相同描述符。选项仅在配置阶段解析，发布时缓存角色与承载。加入能力要说明有哪些不同协议消费、谁持有资源、取消后何时释放。
- 将配置识别、能力声明、运行工厂和协议代码分开核对。不能为隐藏符号改名、打包压缩、挪到必装库或关闭特性。配置和控制副本也纳入计数。主程序的第一条对照线是同档迁移前的 17,992,592 字节。
- 直连不加载协议库。只选一个协议时，允许它显式声明的传递依赖。运行时检查实际加载文件。源码及链接图同时验证宿主不再引用已完成角色的实现。
- 用独立 C++26 命名模块消费 SDK 归档。模块只使用自己的源码、SDK 及声明的依赖，禁止隐式宿主导入。用第三方的声明方式接入随包库，并从相同角色入口验证包内与外部实现。
- 运行验证覆盖预检、重载回滚、真实对端、半关闭、重复启动与停止、部分完成、切网与资源回收。Linux 互通使用本轮固定的 sing-box `testing` 提交 `6ce13cc0689d78a035b90d350103a7a5ac3f592c`，另用 Xray v26.12.31、Linux WireGuard、OpenVPN 和 ocserv 补充。每轮开始时取分支头，轮内复用同一份二进制。构建选项、摘要和其他版本见[上游对照](upstream-parity-watch.md)。
- 移动端单独记录包内库和摘要、对齐、启动、切网和生命周期。禁用外部路径。GUI 查询能力和加载状态只读取静态信息。保留可信校验和单节点 KDL 编辑边界，表单和密钥存储由客户端实现。

## 执行记录

2026-12-31 完成批次 1 至 7 的生产源码迁移，删除旧 C 编解码单元及 C11 测试。2027-01-01 完成目录迁移、体积优化及本地集中验收。

- [插件源码](../../plugins/)分为 `proxy`、`vpn`、`service` 三组，共 187 个 `.cppm` 和 38 个 `.cpp`。宿主同步整理了 [relay](../../src/relay/) 的 197 个文件和 [TLS](../../src/net/tls/) 的 118 个文件。原工具目录调整的 243 个文件中，230 个移入[运行时](../../src/app/runtime/)，6 个移入 [CLI](../../src/app/cli/)，7 个在[工具目录](../../src/app/tools/)内重排。移动时保留命名模块、安装标识和库路径。
- [插件声明](../../plugins/plugins.toml)统一定义随包模块、构建特性、平台和类型。[生成脚本](../../scripts/generate-protocol-manifest.py)更新源码清单、安装清单、静态注册、配置类型、运行目录和 SDK 表单保留名。CI 用 `--check` 检查一致性。实际能力与依赖以加载时校验的插件描述符为准。
- 17 个随包插件的入口均为 C++26 命名模块。宿主通过公共 C ABI 提供网络 I/O、路由、TLS、HTTP、QUIC、IP 端口、计费和资源回收。插件持有握手、消息、认证、协议状态和租约策略。Tailscale 通过描述符声明 WireGuard 依赖，宿主不解释其私有表。
- [加载器](../../src/protocols/module_loader.cppm)按需解析安装名、显式库和静态注册，检查版本、长度、能力、角色、选择器和依赖环。两个别名指向同一映射时只初始化一次。控制查询只读静态目录、文件状态和加载记录。已加载库驻留到进程退出。
- Linux 发行版用 mcpp 2026.12.31.1 执行 `bash scripts/build-linux-glibc.sh --offline --split-tools --features io-uring`。按原链接输入保留符号重链，两个程序的 `.text` 分别与发行版相同。链接图和解码符号中未发现 `nx_builtin_*` 或 `plugin.*` 的实现单元。宿主仍有平台桥接、配置投影和展示元数据。
- 每个共享库只导出 `nexus_protocol`。宿主和库的 ELF 直接动态依赖均为 `libc.so.6`、`libm.so.6`、`ld-linux-x86-64.so.2`。无需常驻协议集合库。公共 SDK 归档可在独立目录编译这些模块，所需输入为本插件源码、公开 SDK、构建声明、工具链和显式依赖。

### Linux 单协议安装量

[按需加载验收](../../tests/linux_protocol_modules.py)分别以主选协议启动，通过 [进程映射](../../tests/linux_module_loader.py)核对文件身份。下表为去符号文件的磁盘字节，包含声明的传递依赖，不含系统库、配置、证书及其他进程。内存占用需另测。直连从干净进程启动，没有映射协议库。多协议时按文件去重。

| 主选协议 | 本库 | 额外协议库 | nxd 加所需库 |
| --- | ---: | --- | ---: |
| 直连 | 0 | 无 | 17,611,024 |
| `anytls` | 227,744 | 无 | 17,838,768 |
| `derp` | 225,472 | 无 | 17,836,496 |
| `hysteria2` | 258,080 | 无 | 17,869,104 |
| `masque` | 293,232 | 无 | 17,904,256 |
| `naive` | 205,272 | 无 | 17,816,296 |
| `openconnect` | 308,112 | 无 | 17,919,136 |
| `openvpn` | 435,920 | 无 | 18,046,944 |
| `shadowsocks` | 258,664 | 无 | 17,869,688 |
| `shadowtls` | 257,512 | 无 | 17,868,536 |
| `snell` | 272,536 | 无 | 17,883,560 |
| `ssh` | 1,533,584 | 无 | 19,144,608 |
| `tailscale` | 639,928 | wireguard | 18,683,160 |
| `tor` | 200,744 | 无 | 17,811,768 |
| `trojan` | 204,040 | 无 | 17,815,064 |
| `tuic` | 225,096 | 无 | 17,836,120 |
| `vless` | 305,808 | 无 | 17,916,832 |
| `wireguard` | 432,208 | 无 | 18,043,232 |

该批次 SSH 单库最大，当时还单独链接了 BoringSSL 密钥解析与签名实现。Tailscale 加 WireGuard 的库合计 1,072,136 字节。整库大小仅用于确定排查次序。

### 验证范围

| 环境 | 共享签名服务和 Mesh 驱动整合前的验收结果 |
| --- | --- |
| Linux C++ | 根包 79 项、扩展配置 9 项、独立程序 194 项通过。网络专项通过平台 3 项、HTTP/2 1 项、TUN 28 项、协议 43 项、指纹 1 项及 39 个程序。另有 TLS 10 项和 25 个程序、DNS 2 项。部分集合重叠，不合计。1,454 个编译单元通过项目的 clang-tidy 插件检查 |
| 公共边界 | epoll 和 io_uring 通过 17 个模块的独立映射、直连、文件替换、短表与错库拒绝、选择器和重载回滚。两种后端都跑过 aioquic。从 SDK 归档独立编译、安装、渲染 KDL 与回环通过 |
| 互通 | 固定版本的 sing-box 和 Xray 通过[跨实现用例](../../tests/interop_singbox_xray.py)。其中 Snell 由 v4 客户端接入 v5 服务端，另测 v6 双端，六种模式双向共 12 组，覆盖 TCP、UDP 和第二次连接。另测系统 SSH、Linux WireGuard、OpenVPN 2.7.10 双向 8 种组合。ocserv 1.3.0 在两种后端均通过密码及双向 TLS 认证和 CSTP 内 TCP、UDP 往返，未启用 DTLS |
| 资源与交付 | 60 秒并发切网、重载期间文件描述符 34 → 82 → 34。两种后端的发行基准快速检查通过。桌面 16 项和 GUI 发布构建通过。服务、工具和桌面 tar.gz、Arch、Debian、RPM 均解包核对，程序和 17 个插件与原始产物一致。独立嵌入程序覆盖 SOCKS5、端口冲突、TUN 描述符借用、接管与复用 |
| Android arm64 | 发布内核 8,533,232 字节，14 个库合计 2,197,152 字节。JVM 145 项、截图 16 项、调试 APK 构建和包内文件、摘要、导出与 16 KiB 对齐检查通过。用户态 QEMU 下运行 ARM64 产物，覆盖网络变更、双栈 TUN、套接字保护、WireGuard、OpenVPN、OpenConnect 及 TCP、UDP、DNS。未覆盖真机的 VPN 授权、切网与进程生命周期 |
| Windows x64 | 清单列 12 个 DLL。检查管理入口与仅运行时配置的文件选择。Windows 上的 Argon2 私有依赖使用 Clang 可见性声明。原生构建与加载由 [Windows 作业](../../.github/workflows/ci-cross-platform.yml)检查 |
| Apple | 通过构建参数预演和部分 C++ 源文件的可移植性检查。iOS 通过公开的 packetFlow 读写包，网络变更回调未传递主接口索引，默认出口仍按可用接口选择。Apple 原生构建、加载与运行须在对应平台核对 |

Android 运行检查使用 API 29 的 Bionic 动态加载器和运行库，搭配 QEMU 10.2.0 用户态和隔离的 Linux 网络命名空间。为验证套接字保护，本地 QEMU 将 `SO_MARK` 转发给 Linux 内核。该环境没有 Android 系统服务与真实无线接口。

Swift 6.4.4 在 Linux 容器内完成 iOS 和 macOS 目标的语法分析、桥接层与 C 头文件的类型检查及 86 个 XCTest 用例。临时副本引入 FoundationNetworking 和 SQLite3 模块映射，并让 App Group 容器查询走现有回退分支。检查范围不含 Apple SDK 类型、真实 App Group 和 Network Extension 运行环境。

复现入口见[专项验证](validation.md)。以上结果覆盖列出的组合。部分协议仍依赖本项目回环或独立夹具，不能据此宣称每个版本、角色和平台均已同外部产品互通。

### 本轮消除的工作与代价

- 连接建立共用一份 TCP 候选地址竞争协程，重链中的恢复函数从 4 份降到 1 份。条件只在候选准入时借用，单地址和地址列表都由发起协程持有到操作完成。数据转发不追加这次间接调用。
- 字节流、数据报和 QUIC 握手复用实际相同的特化。HTTP/2、HTTP/3 连接池去掉仅转交结果的外层协程，保持取消、半关闭、流量回调及 HTTP/1 回退。HTTP/3 直转按每次操作设置超时，接收缓冲仍按协商上限惰性增长。
- [用户限额](../../src/relay/session/principal_limits.cppm)按入口复用仍存活的策略索引。配置阶段建立临时名字索引，乱序时排指针，避免反复移动持有配额的对象。新策略从最近的活动或排空中策略查找计数器，成本随仍存活的代次数增长。连接查找保持二分，旧连接占用和拒绝计数跨代保留。
- [本机控制命令](../../src/app/runtime/control/proxy_control.cppm)只选择一页 96 个连接指针和一个后续标记。仍要采集活动快照。批量关闭按注册表扫描一次并唤醒工作线程，保留单条连接的可关闭性及回调。[DNS hosts](../../src/app/runtime/dns/dns_extra_transports.cpp)按精确、含根后缀和通配分表，按域名标签查找，避免排序和逐规则扫描。代价是额外的哈希表容量和后缀哈希计算。
- [TLS 建连](../../src/net/tls/io/connector.cppm)由普通转发和 mesh 共用 `UnifiedTransport::start`。引导解析、前置链路和连接阶段回报在连接建立时按需调用。数据收发继续用原有流接口。保留动态 SNI、证书检查、ECH 重试、Fast Open 首包约束和失败清理。
- [安装模块](../../src/protocols/module_bindings.cppm)使用固定目录和一次初始化，重复读取已知随包模块的根描述符免去动态注册表查找与加锁。显式路径、命名选择器和复杂依赖仍使用注册表。已加载的文件持续映射，替换模块文件后需要重启进程。[数据报缓冲池](../../src/relay/plugin/plugin_udp.cppm)按槽位和代次校验租约，释放时直接定位槽位。分配时最多检查 32 个保留块。批量释放先校验全部编号，失败不改变任何一项的所有权。
- SSH、Tailscale、OpenVPN 和 Hysteria 2 对固定格式的报文与文本直接追加字段或转换整数，避免在各库重复链接格式化实现。四个库较首批 C++26 产物分别减少 395,912、405,592、411,808 和 396,384 字节。数值包含同期改动，不能全归因于格式化。
- [监听冲突检查](../../src/app/config/listener_conflicts.cpp)按网络命名空间、端口、地址族和地址排序后检查重叠，单独处理 TCP、UDP、通配地址、描述符、Unix 路径和 TUN 接口。用临时索引和排序空间换取大配置下更少的两两比较。
- [QUIC 流队列](../../src/net/quic/stream_slots.cppm)按编译期下标选择发送、请求或重置队列。每条流仍内嵌三对前后索引，无需额外分配或运行时分派。这样避开了 Clang 23 在 Microsoft ABI 下为跨模块成员指针模板生成符号名时的崩溃。Linux 与 Android 对应的发行产物在此改动前后逐字节相同。

### 配置解析与内存

[只读选项](../../src/app/config/plugin_options.cpp)接收当前角色所需的子树，同时记录布局和凭据文件路径。配置副本共享选项，释放原始文档时无需保留整棵树。结构化角色按原顺序投影参数、属性和子节点。文本接口与 mesh 指纹仍可按需编码。共享对象增加引用计数和路径索引，最后一个持有者释放时清除字符串值。浮点选项按位比较，重复读取同一 `#nan` 不触发重启，`0.0` 与 `-0.0` 的变化可被识别。

同机运行 `nxd check`，比较首批 C++26 插件与本轮收尾产物。每份配置含一个 SOCKS5 入站、一个直连出站和一个选择全部 TUIC 节点的策略组。各节点引用同一对凭据文件，启用 TLS 校验和 UDP over stream。

| TUIC 节点 | 完整 KDL 解析次数 | 分配调用次数 | 同时存活的请求字节峰值 | 进程峰值 RSS 中位数（KiB） |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 2 → 1 | 166 → 146 | 89,198 → 89,022 | 6,596 → 6,484 |
| 257 | 258 → 1 | 17,117 → 12,489 | 1,586,840 → 1,137,416 | 7,980 → 7,584 |
| 4,096 | 4,097 → 1 | 270,514 → 196,784 | 18,925,944 → 15,582,864 | 25,612 → 24,708 |

完整解析次数用保留符号的重链产物在 `read_kdl_document` 入口计数。分配跟踪覆盖 glibc 的 `malloc`、`calloc`、`realloc`、`aligned_alloc`，按成功请求的大小记账，不包含分配器内部开销。峰值 RSS 来自另起的未插桩进程，取三次 `wait4` 结果的中位数。这批数据只反映指定配置的预检成本，不能推算流量吞吐或所有配置的内存变化。

## 2027-01-01 宿主复用

- [签名服务](../../src/protocols/plugin_signing.cppm)按特性编入提供动态协议或 SSH 的宿主。SSH 取消私有 libcrypto 链接，AES-GCM 复用上下文并原地处理报文。ChaCha20 的包头、正文和认证操作增加了跨表调用。每个执行器预留 256 字节按批获取填充随机数，减少逐包取随机数的次数。体积对照要同时计入宿主增加的签名代码和插件减少的链接输入。
- [Mesh 宿主](../../src/app/runtime/mesh/)和 IP 驱动共享地址、租约检查、用户态三层链路与系统 TUN 配置。Linux 可启用系统设备，Android 只启用用户态链路。身份文件锁、控制通道、DNS、证书和出口视图保留在 Mesh 层。协议状态由 [Tailscale 插件](../../plugins/vpn/tailscale/)维护。
- 控制面先将兼容路由与用户目录分开，随后把 [SSMAPI](../../plugins/service/ssmapi/) 迁到独立服务插件。TCP、UDP 与重载的新监听器共享目录。

### Linux CI 文件大小

比较 [aaf4dcdf](https://github.com/aevrynn/nexus/actions/runs/53074048390) 和 [231a8139](https://github.com/aevrynn/nexus/actions/runs/53086143007) 的 `glibc-build-nxd`。两次均为 Linux x86_64 glibc Release、`-O3`、Full LTO、io_uring 和 `--split-tools`。按产物目录中的未压缩文件字节数计，服务合计只计一次每个插件。

| 文件 | aaf4dcdf | 231a8139 | 变化 |
| --- | ---: | ---: | ---: |
| `nxd` | 17,611,000 | 17,616,184 | +5,184 |
| `nxd-ssh.so` | 1,533,536 | 261,048 | −1,272,488 |
| `nxd` 与 SSH | 19,144,536 | 17,877,232 | −1,267,304 |
| 17 个插件 | 6,283,904 | 5,011,240 | −1,272,664 |
| 服务合计 | 23,894,904 | 22,627,424 | −1,267,480 |
| `nxc` | 14,487,544 | 14,533,048 | +45,504 |

SSH 插件缩小 82.98%，服务合计缩小 5.30%。OpenVPN 减少 176 字节，其余 15 个插件的大小未变。主程序和工具的增量包含同期配置、控制面和网络代码变化。仅凭文件大小无法拆出签名服务的独立成本或推算吞吐变化。

### 共享服务的验证范围

- [Linux 回环](https://github.com/aevrynn/nexus/actions/runs/53086143007/job/164390980484)通过 OpenSSH 的 Ed25519、P-256、ChaCha20-Poly1305、AES-GCM、指纹拒绝、并发与重连。Tailscale 覆盖注册、网络映射、MagicDNS 和 DERP 双向 UDP。
- [跨实现回环和切网](https://github.com/aevrynn/nexus/actions/runs/53086143007/job/164390980591)使用 sing-box `testing` 提交 `6ce13cc0689d78a035b90d350103a7a5ac3f592c` 和 Xray `v26.12.31`。对端版本见[上游记录](upstream-parity-watch.md)。
- [Android ARM64](https://github.com/aevrynn/nexus/actions/runs/53086143007/job/164386967468)通过 JVM 单元测试、截图检查和调试 APK 构建。包内内核和 15 个协议库与原始文件逐一比对，包含 Tailscale 和 WireGuard。真机仍需覆盖 VPN 授权、浏览器登录、切网和服务重启。

## 控制面服务插件

[共享控制面](../reference/protocol-plugins.md#共享控制面-http)用宿主配置的前缀匹配请求。未挂载时不加载处理器，内置管理路径直接走原分派逻辑。第 18 个 Linux 插件 SSMAPI 只持有协议实现。旧配置、v1 缓存和 `/v1/ssmapi` 的迁移见[配置说明](../configuration/services.md#12-listener-users-与-ssmapi)。本节之前的 Linux 体积对照均为 17 个插件的历史数据。

[监听用户目录](../../src/relay/listener/listener_users.cppm)保留一份凭据和累计计数。转发每次更新字节数只写一个原子计数器，报表按上次清零时的累计值做差。控制线程负责清零快照和定时持久化。插入时追加记录，删除后按需压紧，读者使用按原顺序生成的连续快照。全量清零需要暂存本期读取结果，普通查询按用户访问。

### 迁移后的发布体积与验证

Linux x86_64 glibc Release 沿用上表的构建参数。数值单位为字节，服务合计包含 `nxd` 和随包插件。[拆分前 844c0b8c](https://github.com/aevrynn/nexus/actions/runs/53088340737) · [拆分后 4a6652a5](https://github.com/aevrynn/nexus/actions/runs/53096377268)

| 文件 | 844c0b8c | 4a6652a5 | 变化 |
| --- | ---: | ---: | ---: |
| `nxd` | 17,616,184 | 17,620,536 | +4,352 |
| `nxd-ssmapi.so` | — | 200,168 | +200,168 |
| 全套插件 | 5,011,256（17 个） | 5,211,136（18 个） | +199,880 |
| 服务合计 | 22,627,440 | 22,831,672 | +204,232 |
| `nxc` | 14,533,048 | 14,534,184 | +1,136 |

仅启用 SSMAPI 服务时，`nxd` 和该插件共 17,820,704 字节。与共享签名和 Mesh 整理前的 `aaf4dcdf` 相比，全套服务仍少 1,063,232 字节（4.45%）。[Linux 产物与模块映射](https://github.com/aevrynn/nexus/actions/runs/53096377268/job/164422491905)

- epoll 和 io_uring 均确认 18 个插件按需加载。SSMAPI 检查覆盖缺库、显式挂载、Bearer、CORS、目录操作和缓存恢复。网络专项覆盖轮换保留配额、流量清零及旧缓存拒绝。[发布验收](https://github.com/aevrynn/nexus/actions/runs/53096377268/job/164422491905) · [网络专项](https://github.com/aevrynn/nexus/actions/runs/53096377268/job/164419332009)
- 自动 CI 共 16 项通过，包括 Windows、Android ARM64 和 Linux。Apple 工作流跳过。Android 还需在真机上验证 VPN 授权、Tailscale 登录和切网。[跨平台 CI](https://github.com/aevrynn/nexus/actions/runs/53096377268)

### Android ARM64 文件大小

从 `4a6652a5` 的 `app-debug.apk` 读取 `lib/arm64-v8a/` 下未压缩的 ELF 字节数。该作业将 Release 配置的 Bionic 内核与插件装入调试 APK。上文保留 14 库时期的历史基线。[Android CI 与 APK 产物](https://github.com/aevrynn/nexus/actions/runs/53096377268/job/164419331993)

| 文件 | 字节 |
| --- | ---: |
| `libnxd.so` | 8,665,072 |
| `libnxd-tailscale.so` | 348,488 |
| `libnxd-ssh.so` | 98,608 |
| 全套插件（15 个） | 1,913,056 |
| 内核与全套插件 | 10,578,128 |

## 设计优化与维护计划

| 范围 | 已落实 | 后续核对 |
| --- | --- | --- |
| 统计与连接阶段 | [复用子流](../../src/relay/mux/mux_inbound.cppm)继承入口标签。[公共拨号](../../src/net/tls/io/connector.cppm)在解析、套接字、握手、协议和数据报操作处更新阶段 | SMUX、H2Mux 的身份、配额和统计一致。单次超时不取消其他查询。日志、控制面和指标中的超时阶段一致 |
| 角色准备与生命周期 | [配置预检](../../src/app/runtime/validate_config.cppm)与实际装配共用 [QUIC](../../src/relay/quic/quic_application_profile.cppm) 和 [HTTP/3](../../src/relay/http3_datagrams/binding.cppm) 的角色绑定。候选持有自己的配置和监听资源 | 预检不监听、不拨号。中途失败要释放完整候选并保留旧代连接。保持按监听器隔离认证和重放状态，覆盖凭据原路径替换、删除和恢复 |
| 目录、清单与边界 | [源码清单](../../plugins/plugins.list)、[平台文件](../../packaging/protocol-modules.list)、[静态注册](../../src/protocols/module_adapters.inc)和[运行目录](../../src/app/runtime/protocol_catalog.inc)由同一声明生成 | 新插件要能独立使用 SDK。检查短表、错误角色、同库多协议、依赖环、平台特性裁剪与直连零映射。新增公共能力前核对现有角色表、消费者、所有权与取消时机 |
| 体积与性能 | 已记录[共享签名服务前后](#linux-ci-文件大小)的主程序、SSH 与整套库大小。传输复用以相同所有权和错误恢复语义为前提 | 保留热路径的同步完成和批量发送。合并 Linux 命令入口后分别跟踪程序与安装总大小。工具链或功能集变化时重建可比基线 |
| 上游与平台 | 本轮[源码对照](upstream-parity-watch.md)记录了版本、迁移说明和互通边界 | 新一轮先固定 sing-box `testing` 分支头和对端摘要，再检查配置变更、弃用项和真实互通。单独跟踪 Windows 原生加载、Apple 扩展和 Android 真机生命周期 |

### C ABI 与发行入口收尾

#### 配置收敛与旧入口迁移

- **配置工厂。** 会话握手、准入和密钥工厂使用各自的 v2 表。通用角色经 `nexus.configure` 接收 `nx_options_v1`。原文本工厂和 `NX_KDL_OPTIONS` 已移除，保留 Mesh 指纹所需的序列化。根表保留 v4 布局，旧配置槽位要求为空。[结构化工厂](../../include/nexus/protocol_plugin.h) · [选项 ABI](../../include/nexus/protocol_options.h)
- **协议配置。** Tor 的出站和控制服务、DERP 的监听服务通过现有库别名选择，移除宿主专用投影。端点角色由配置类型派生，OpenVPN 与 OpenConnect 共用 TLS IP 配置并按应用隔离 DNS 租约。Mesh DNS 和证书引用采用通用角色，Tailscale 插件提供默认控制地址。[Tor 与 DERP 配置](../configuration/services.md) · [端点类型](../../src/app/config/endpoint_types.cppm)
- **库声明。** `libraries` 内用 `-` 声明别名，`module` 按 ID 查找随包库或静态注册描述符，`path` 继续接收绝对路径。SDK 编辑器按同一语法生成配置。[库声明](../reference/protocol-plugins.md#使用) · [SDK 编辑器](../../tools/plugin-sdk/README.md)
- **共享身份端点。** 旧 `nx_endpoint_v2` 和独立宿主适配器移除。数据面统一使用 `nx_ip_port_v1`，可选的 `nx_endpoint_control_v1` 支持控制快照、命令和逻辑出口。普通 IP 端点构建解除对 Mesh 驱动的依赖。[端点控制 ABI](../../include/nexus/protocol_endpoint.h) · [IP 宿主](../../src/relay/endpoints/plugin_ip.cppm)

#### 有明确消费者的扩展

- **SSH 整包密码操作。** OpenSSH ChaCha20-Poly1305 通过可选的 `seal_packet` 和 `open_prefix` 操作就地处理完整包，发送和接收各调用宿主一次。刷新密钥、分片和多路复用留在插件。AES-GCM 继续使用已有 AEAD。通用裸 ChaCha20 回调已无调用方，保留原槽位的布局。[SSH 密码 ABI](../../include/nexus/protocol_keyed.h) · [插件包处理](../../plugins/proxy/ssh/plugin_cipher.cppm)
- **Mesh 外层直连 UDP。** 使用可选的批量表经 Mesh 宿主和 WireGuard 依赖协商。就绪即处理，批量发送只提交成功前缀。DERP 沿用原有中继路径。单包和不可批处理的套接字继续使用标量回调。[批量 ABI](../../include/nexus/protocol_udp_batch.h) · [WireGuard 依赖](../../include/nexus/protocol_wireguard.h) · [Mesh 宿主](../../src/app/runtime/mesh/mesh_device.cppm)
- **按实际消费者扩展。** 控制面只读运行快照、具名用户目录及额外签名方案等出现对应消费者后再协商版本、表长和授权。Snell 继续持有自己的 Argon2 依赖。[控制面 ABI](../../include/nexus/protocol_control_http.h) · [签名 ABI](../../include/nexus/protocol_keyed.h)

#### 热路径与产物体积

- **共享发布与编码。** TCP 和 UDP 监听器共享宿主目录凭据视图。仅调整配额时复用插件认证索引，UDP 仍重新检查准入。缓存把 Base64 直接写入已预留的擦除缓冲。DERP 和 OpenConnect 共用定长十六进制解码，DERP 同时复用 Base64。[用户目录](../../src/relay/listener/listener_users.cppm) · [缓存](../../src/app/control_api/listener_user_cache.cpp) · [SDK 字节工具](../../include/nexus/bytes.cppm)
- **裁剪链接依赖。** 分别记录 `nxd` 本体、`.text`、模块和安装总大小。只有在能力可选且实际解除链接引用时才拆分宿主密钥服务。[密钥服务表](../../src/protocols/plugin_keys.cppm)

#### 合并 `nxd` 命令入口

该轮 Linux 发行版交付一个 `nxd` 和一套协议插件，包含规则、订阅、工作区、配置转换、系统代理、服务管理、Dashboard、状态维护、密钥生成与证书续期命令。在线运维通过控制接口，配置检查由 `nxd check` 执行。ACME 和订阅监视各自按配置运行，`nxd run` 只初始化本次转发所需的能力。后续职责调整见[收敛计划](#收敛-nxd-与协议适配)。[命令入口](../../src/app/cli/main.cpp) · [管理命令](../../src/app/cli/management.cpp)

桌面端启动前用所选的 `nxd` 完成完整配置校验。在线重载复用控制接口，等待操作返回应用结果后更新界面。配置编辑、工作区同步和离线导入继续共享 C++ 配置库。Android 和嵌入式侧按自身平台特性构建。[桌面校验](../../desktop/src/core_supervisor.cpp) · [控制操作](../../desktop/src/gui/control_operation.cpp) · [配置边界](../architecture/config-boundary.md)

- Linux 构建、安装包和补全统一到 `nxd`，模块加载只查找服务目录与随包目录。证书续期由 `nxd-acme.service` 调用 `nxd acme watch`。旧单元及自定义覆盖按升级说明迁移。[构建配置](../../mcpp/linux-glibc/mcpp.toml) · [升级说明](../../packaging/README.md#从旧命令和服务名迁移)
- 插件 HTTP 回包先完成头部，再填入正文，避免插入 CORS 头时移动正文。[HTTP 回包](../../src/app/control_api/http_format.cppm)
- 具名 HTTP 客户端和 `tools fetch` 共用出站上下文装配。普通出站链按已选成员及底层依赖准备插件，复杂 DNS 和端点图沿用完整装配。用同一发行配置比较 `nxd` 本体、`.text` 与安装总大小，以可比产物评估净变化。[出站装配](../../src/app/runtime/outbounds/outbound_config.cpp) · [既有 Linux 基线](#linux-ci-文件大小)

#### 合并后的本地构建记录

Linux x86_64 使用 Clang 23.1.6、glibc 2.44、`-O3`、Full LTO，编入 io_uring 和 epoll。文件大小按去符号后的 ELF 计，不含 GUI 和安装元数据。对照列来自 `4a6652a5` 的 CI，使用的 glibc 不同，差值表示两组实际产物的大小变化。

| Linux 文件 | `4a6652a5` CI | 当前本地 | 变化（字节） |
| --- | ---: | ---: | ---: |
| `nxd` | 17,620,536 | 20,280,912 | +2,660,376 |
| `nxc` | 14,534,184 | — | −14,534,184 |
| 18 个插件 | 5,211,136 | 5,221,056 | +9,920 |
| 程序及一套插件 | 37,365,856 | 25,501,968 | −11,863,888 |

当前 Linux `nxd` 的 `.text` 为 17,102,229 字节，SSH 插件为 260,248 字节。Android ARM64 的 `nxd` 为 8,666,288 字节，15 个插件合计 1,917,744 字节。

- Linux epoll 和 io_uring 通过 18 个插件的装载、角色和通信测试。io_uring 首轮在 Mesh 凭据轮换用例的进程启动阶段超时，随后连续五次独立运行和全套重试通过。新库声明通过外部路径、包内模块、静态注册和 SDK 编辑器生成的配置检查。管理命令、Debian 和 tar 包验收通过。[插件验收](../../tests/protocol_plugin_e2e.py) · [管理命令](../../tests/runtime_entry.py)
- 本轮重新确认 sing-box `testing` 为 `6ce13cc0689d78a035b90d350103a7a5ac3f592c`，Xray `main` 为 `b1ed35bdafa1625a8764fe8df95009fc66df0841`，复用与记录一致的构建。新版内核通过两套上游回环用例，也通过 OpenSSH 的 ChaCha20-Poly1305、AES-GCM、并发、半关闭和断线重连。[上游版本和摘要](upstream-parity-watch.md#2026-12-31-插件订阅和切网) · [OpenSSH](../../tests/ssh_outbound_e2e.py)
- Linux 桌面 Release 构建成功，16 项现有桌面测试通过，包含连接实际 `nxd` 的集成用例。[桌面集成](../../desktop/README.md)
- Android ARM64 完成内核和 15 个插件的交叉构建。145 项 JVM 测试通过，调试 APK 内的内核、插件、摘要和对齐检查通过。在 QEMU 用户模式下，两个 Bionic Tailscale 端点分别通过原生配置和 `module` 加载，连到 Linux DERP，验证注册、网络映射、MagicDNS 和 UDP 双向收发。Android VPN 授权、真实账号登录和切网仍需真机验证。[APK 检查](../../tests/android_protocol_modules.py) · [Mesh 回环](../../tests/sdk_mesh.py)

### 维护期首轮 nxd 体积优化

以 `f855d0b7` 为基线，两份 Linux x86_64 产物使用同一台主机、Clang 23.1.6、glibc 2.44、同一功能集和 Full LTO，均未使用 PGO。转发路径使用 `-O3`，导入和工作区库及指定的管理命令改用 `-Oz`。[构建档位](../build/mcpp-workspace.md#优化档位)

| 项目 | 基线（字节） | 本轮（字节） | 变化（字节） |
| --- | ---: | ---: | ---: |
| `nxd` | 20,280,912 | 19,645,712 | −635,200 |
| `.text` | 17,102,229 | 16,421,381 | −680,848 |
| 18 个插件 | 5,221,056 | 5,221,056 | 0 |

工具抓取与具名 HTTP 客户端共用 TLS 连接器和 HTTP/2 驱动。诊断路径少一层解析协程，成功后只格式化实际连接地址一次。诊断连接借用现有的流操作表，复用同一套 HTTP/2 收发代码。18 个插件的 SHA-256 逐一一致。[HTTP 解析与拨号](../../src/app/runtime/http/rule_fetch_connection.cppm) · [诊断抓取](../../src/app/tools/fetch/tools_fetch.cpp)

在 epoll 和 io_uring 上检查了诊断抓取的 HTTP/1.1、HTTP/2、直连和 Trojan 链，以及具名 HTTP/2 订阅源。Linux 插件回归、管理命令、配置导入、工作区和 Dashboard 用例通过。体积变化包含编译策略和代码合并两项，未分别测量其占比或吞吐影响。

### 共用发布构建与宿主请求开销

Linux 和 Android 共用单阶段 Release 构建步骤，转发核心和随包插件采用 `-O3` 与 Full LTO。Android 保留 API 29、Bionic、APK 模块清单和 16 KiB 对齐。发布流程移除 Android 专用的 PGO 训练和 Linux 对端依赖。[共用构建步骤](../../scripts/build-nxd-release.sh) · [Android 构建](../../android/README.md#转发内核发布构建)

JSON 转义共用一个实现，连续普通 ASCII 字符一次追加，控制字符直接输出固定的转义字节。控制面校验未知 JSON 字段时跳过字符串内容的分配和复制。HTTP/2 具名客户端的默认五个请求头在栈上构造，附加请求头只分配一次。[JSON 编码](../../src/base/encoding/json.cpp) · [控制面解析](../../src/app/control_api/http_format.cppm) · [HTTP/2 请求](../../src/app/runtime/http/rule_fetch_h2.cpp)

| 发行文件 | 前值（字节） | 本轮（字节） | 变化（字节） |
| --- | ---: | ---: | ---: |
| Linux `nxd` | 19,645,712 | 19,644,752 | −960 |
| Linux `.text` | 16,421,381 | 16,420,533 | −848 |
| Android ARM64 `nxd` | 8,666,288 | 14,775,792 | +6,109,504 |
| Android 15 个插件 | 1,917,744 | 2,312,896 | +395,152 |

Linux 自维护前累计减少 636,160 字节，18 个模块的摘要一致。Android 对照使用原来的 `-Oz` 非 PGO 本地产物。两次 Android 构建的优化档位不同，体积差值包含编译策略和源码变化。这轮没有测量吞吐变化。

Linux 管理命令、REST、WebSocket、Dashboard、插件回归和发行布局通过。epoll 与 io_uring 下的 HTTP/1.1、HTTP/2 诊断抓取及具名 HTTP/2 订阅源通过。Android 145 项 JVM 测试、调试 APK 和 15 个包内库的检查通过。Android ARM64 Tailscale 在 Bionic 用户态回环通过注册、网络映射、MagicDNS 和 DERP 双向 UDP。

### 统一发行角色与控制面序列化

Linux、Android、Windows、macOS 和 iOS 的发行内核选用同一组通用入站、出站、端点、服务和管理能力。Linux、Android 和 Windows 的清单各包含 18 个动态模块，Apple 使用静态注册。Linux 另启用依赖系统能力的集成，Android 继续通过 VpnService 接入 TUN。[发行配置](../build/mcpp-workspace.md#3-发布-profile-与跨平台构建入口) · [模块清单](../../packaging/protocol-modules.list)

健康和状态响应把组件及重载状态直接写入同一个 JSON 缓冲，省去各组件的临时字符串和嵌套格式化。REST 和 WebSocket 共用同一编码。[控制面响应](../../src/app/control_api/http_format.cppm)

| 发行文件 | 前值（字节） | 本轮（字节） | 变化（字节） |
| --- | ---: | ---: | ---: |
| Linux `nxd` | 19,644,752 | 19,641,616 | −3,136 |
| Linux `.text` | 16,420,533 | 16,417,573 | −2,960 |
| Linux 18 个插件 | 5,221,056 | 5,221,056 | 0 |
| Android ARM64 `nxd` | 14,775,792 | 16,890,608 | +2,114,816 |
| Android ARM64 `.text` | 12,163,660 | 13,682,980 | +1,519,320 |
| Android 插件（15 → 18 个） | 2,312,896 | 2,514,056 | +201,160 |

两轮均使用同一 Release 优化档位。Linux 主程序自维护前累计减少 639,296 字节，18 个模块摘要逐一一致。Android 内核增长来自新增的通用服务端和管理能力。原有 15 个 Android 模块的摘要一致，模块增量来自 DERP、SSMAPI 和 Tor。这轮未测量吞吐。

Linux 的管理命令、REST、WebSocket、协议插件和流量回归通过。Android 145 项 JVM 测试和 APK 的 18 个协议模块校验通过。Android ARM64 在 QEMU 中与 Linux 报告相同协议角色，已验证 MASQUE 入站转发、DERP 和 SSMAPI 加载、SSMAPI 用户目录请求，以及 Tailscale 注册、MagicDNS 和 DERP 双向 UDP。Windows 和 Apple 原生构建及 Android 真机 VPN 生命周期待验证。[APK 检查](../../tests/android_protocol_modules.py) · [Mesh 回环](../../tests/sdk_mesh.py)

### 配置代码体积与 WebSocket、DERP 接收

发行构建对 KDL 解析、归一化和出站装配的指定源文件使用 `-Oz`。这部分代码主要在启动、配置检查和重载时调用。转发路径和官方插件继续采用 `-O3`。[配置编译选项](../../src/app/config/build.mcpp) · [出站装配](../../src/app/runtime/outbounds/outbound_config.cpp)

控制面 WebSocket 直接在输入缓冲中解掩码，完整帧借用该缓冲。同一次读取中的多帧处理完后才移动未收齐的尾部，并擦除已消费空间。分片消息继续在单独的缓冲内组装。Tailscale DERP 即使帧头跨读取，也能直接借用连续载荷。载荷真正分段时才复制已到达的字节，并复用分片缓冲容量。[WebSocket 处理](../../src/app/control_api/http_ws.cppm) · [DERP 解码](../../plugins/vpn/tailscale/plugin_derp.cppm)

| 发行文件 | 前值（字节） | 本轮（字节） | 变化（字节） |
| --- | ---: | ---: | ---: |
| Linux `nxd` | 19,641,616 | 19,529,296 | −112,320 |
| Linux `.text` | 16,417,573 | 16,306,381 | −111,192 |
| Linux 18 个插件 | 5,221,056 | 5,220,496 | −560 |
| Android ARM64 `nxd` | 16,890,608 | 16,798,320 | −92,288 |
| Android ARM64 `.text` | 13,682,980 | 13,585,668 | −97,312 |
| Android 18 个插件 | 2,514,056 | 2,513,768 | −288 |

两端各有 17 个插件摘要一致，库体积变化来自 Tailscale。Linux 主程序自维护前累计缩小 751,616 字节。本轮未测量吞吐和配置重载耗时。

通过 Linux 的 18 个插件装载及通信回归、配置检查和重载、WebSocket 分片及 DERP 分段测试。复核 sing-box `testing` 为 `6ce13cc0689d78a035b90d350103a7a5ac3f592c`，Xray `main` 为 `b1ed35bdafa1625a8764fe8df95009fc66df0841`，使用摘要一致的构建通过回环互通。Android 通过 145 项 JVM 测试、APK 内 18 个库的校验和 QEMU 的 Tailscale DERP 双向 UDP。[上游构建](upstream-parity-watch.md#2026-12-31-插件订阅和切网) · [插件回归](../../tests/protocol_plugin_e2e.py) · [DERP 分段用例](../../tests/tailscale_derp_connection.cpp)

### 端点能力下一阶段

实施按宿主、SDK、插件的依赖顺序推进。宿主阶段完成接口、运行实现、配置约束及代码路径优化，之后接入对应插件。公共扩展单独协商版本和表长，保留根描述符 v4。同一能力由 Linux 和 Android 共用源码，Android 沿用 VpnService 交付的设备和套接字保护。所有关联生产代码完成后，集中新增或调整用例、构建、验证和量体积。[目标契约](../architecture/endpoint-system-tun.md#5-端点能力扩展设计)

| 顺序 | 交付项 | 完成条件 |
| --- | --- | --- |
| 1 | **宿主与 SDK**。逐 UDP 对端状态及重绑、显式按需生命周期、Mesh 承载分配与实例状态、可选证书能力及路径快照 | UDP 子表直接升级到 v2；配置能明确拒绝能力不符的组合；故障、取消、晚到完成和租约回滚可推导；默认转发路径保留同步完成和批量收发 |
| 2 | **WireGuard**。接入逐对端恢复 | 一个地址族或对端离线时其余对端仍转发；恢复后只更新受影响的路径；原先所属的前缀在失败时不会转交给不同对端 |
| 3 | **Tailscale**。接入按需启停、Peer Relay 客户端及路径状态 | 配置导入与工作区保留 `on_demand`；MagicDNS、证书、活动流、共享出口和发布路由在使用中保活；具备直连、Peer Relay 和 DERP 三条可观测路径；切网和超时恢复 |
| 4 | **NetBird** 独立 Mesh 插件 | 复用通用 IP、DNS、出口视图和状态能力；实现注册、管理、信令及中继客户端；与上游服务实测，按实现范围声明角色并对无法转换的配置明确报错 |
| 5 | **集中验收** | 对比同架构、同特性发行产物的 `nxd` 文件和 `.text`、单插件及依赖闭包。覆盖 Linux 两种事件循环、Android 真机单栈和切网、各端加载或静态注册、独立 SDK 插件、休眠及异常退出。对照实际调用次数、分配、复制和唤醒，性能数字分别记录实测条件 |

参考 sing-box `testing` 提交 `6ce13cc0689d78a035b90d350103a7a5ac3f592c`。该轮修复 WireGuard 地址族与重绑恢复以及 Tailscale Peer Relay。按需端点的依赖来源可以借鉴其路由引用管理。NetBird 的协议范围由该提交锁定的实现及其互通用例确认。[WireGuard 重绑](https://github.com/SagerNet/sing-box/commit/32bc77ac6b19252011428ef430c16e46127b2d6d) · [Peer Relay](https://github.com/SagerNet/sing-box/commit/e4020452f9324402702a8acce09dbb7fb02a84e6) · [按需引用](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/route/reference.go#L145) · [NetBird](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/protocol/netbird/endpoint.go)

NetBird 的依赖基线为 `sing-netbird 6569766d03f49fd6869bf071bce67d3eee587b94`。互通范围包括管理和信令 gRPC、ICE/STUN/TURN、QUIC 或 WebSocket 中继，以及网络图下发的 DNS 和路由。管理、信令和中继复用宿主的分路拨号和 TLS 策略，协议数据与认证由插件持有。需要核查按需、控制面断连、静态和动态 DNS、注册恢复、直连和中继切换。按配置明确报告无法转换的选项。[锁定版本](https://github.com/SagerNet/sing-box/blob/6ce13cc0689d78a035b90d350103a7a5ac3f592c/go.mod) · [NetBird 承载](https://github.com/SagerNet/sing-netbird/tree/6569766d03f49fd6869bf071bce67d3eee587b94)

当前变更迁移了 UDP、Mesh 端口、Mesh HTTP 和服务监听子表。WireGuard 接入地址族独立恢复。Tailscale 接入按需、路径快照及通过当前 DERP 区域发现的 Peer Relay，已选 Peer Relay 端点随当前工作代次失效。

NetBird 接入原生端点和发行清单，支持 setup key、OAuth 设备授权、管理与信令 gRPC、ICE/STUN、UDP TURN、主中继 QUIC 与 WebSocket 回退，以及管理服务下发地址范围内的跨实例 WebSocket 中继。网络图投影覆盖静态路由、出口视图、DNS 分流和本地记录。动态域名路由经 Mesh DNS 交付，在回复 A 或 AAAA 记录前等待路由发布。WireGuard 更新路由时保留现有密钥与对端路径。会话授权到期会撤回网络代次。sing-box 导入覆盖端点和 Mesh DNS，无法转换的选项会返回错误。[插件源码](../../plugins/vpn/netbird/plugin.cppm) · [导入回归](../../tests/provider_singbox_references.cpp)

Linux 的 epoll 和 io_uring 通过 19 个插件的 ABI 装载和通信回归。NetBird 与固定提交的 sing-box 对端和本地管理服务完成设备授权、身份恢复、WebSocket 中继、动态 DNS 和 TCP 转发。Linux 系统 TUN 检查了动态地址写入系统路由、流量转发和 TTL 到期撤回。Android ARM64 在 QEMU 中通过 NetBird 用户态和 Tailscale DERP 回环，以及 VPN 描述符交接和双栈 UDP 验证。Android 的 145 项 JVM 测试和 APK 内 19 个插件检查通过。Android 真机和 Windows、Apple 原生发行构建待验证。[协议插件回归](../../tests/protocol_plugin_e2e.py) · [Tailscale 回环](../../tests/sdk_mesh.py) · [VPN 描述符](../../tests/tun_mobile_e2e.py) · [APK 校验](../../tests/android_protocol_modules.py)

发行内核和官方插件使用 `-O3`、Full LTO、隐藏 C++ 符号和关闭 RTTI。Corosio 通过调度器类型标记配置后端。Proxy 固定到 `feature/v5`，借用回调内联单个分发指针，拥有型回调直接构造目标，多操作转发对象按目标类型共享分发表。回归覆盖借用回调的两个指针布局，以及其复制、析构和调用约定。[构建与第三方依赖](../build/third-party-modules.md) · [回调实现](../../src/base/functional/functional.cppm) · [回调回归](../../tests/containers_utility_process_owner_unit.cpp)

本地两轮产物均含 19 个插件。体积变化包含优化档位、编译选项和源码变化。这轮没有测量吞吐。

| 产物 | 切换前（字节） | 本轮发行（字节） | 变化（字节） |
| --- | ---: | ---: | ---: |
| Linux x86_64 `nxd` | 19,628,584 | 20,356,584 | +728,000 |
| Linux 19 个插件 | 6,198,904 | 6,190,456 | −8,448 |
| Android ARM64 `nxd` | 16,886,320 | 17,549,936 | +663,616 |
| Android 19 个插件 | 3,290,832 | 3,281,552 | −9,280 |

## 收敛 nxd 与协议适配

目标是所有发行端使用同一套转发功能和角色装配。无界面部署继续独立运行，桌面与移动客户端通过配置文件和运行控制接口协作。协议插件继续独立分发，系统 TUN、QUIC 和通用流/报文执行器在宿主共享。以 [转发内核职责](../decisions/0009-forwarding-core.md) 和 [协议插件边界](../decisions/0010-protocol-plugin-boundary.md#masque-服务端的迁移) 为验收依据。

本地 Bloaty 和 LLD map 对照显示，Linux x86_64 `nxd` 为 19.41 MiB，Android ARM64 为 16.74 MiB。Linux/Android 的 `relay-runtime` 各占约 3.86/3.40 MiB 的 `.text`，`app-provider` 各占约 1.10/0.95 MiB。后者承担工作区和配置导入，优先从转发依赖图移出。Full LTO 会跨包内联，实际减量以重新链接后的发行文件为准。转发层后续按通用热路径与协议私有适配核算。

| 阶段 | 生产改动 | 验收 |
| --- | --- | --- |
| 1. 客户端配置库独立 | 保留桌面和 Android 已有的直接调用，macOS App 加载独立配置库，iOS App 和 Network Extension 只使用运行接口。将仍在用的导入能力放到客户端库。删除 `nxd workspace`、`convert-config`、`provider sync/watch`、provider 展开脚本入口和仅供它们使用的构建开关。把 `app-provider` 从转发目标依赖中移除。 | 桌面和 Android 从客户端库发布原生 KDL，iOS 可直接导入原生 KDL。运行时加载发布后的配置与资源。确认 `app-provider`、工作区导出和转换器均未进入 `nxd` 或 Apple 转发框架。拒绝旧的 provider 清单，保留原生 KDL 和规则集远程刷新。 |
| 2. 清理部署与诊断工具 | 移除 ACME 签发、命令、挑战接线、证书提供器中的 ACME 分支和发行续期单元。保留通用证书加载、验证和热换。系统代理由应用的平台适配层处理。删除独立 STUN 与 UDP 诊断命令，已被 GUI 使用的 UDP 探测留在客户端。同步清理补全、控制入口、脚本、跨平台打包与引用文档。 | 证书轮换失败时保留旧凭据，签发器不可用时转发继续运行。桌面系统代理可恢复，移动 VPN 保留套接字保护和路由回滚。验证 STUN 嗅探、Tailscale/NetBird 直连探测和 DERP 自有 STUN 服务仍可用。 |
| 3. MASQUE 角色装配 | 用现有 QUIC 配置、应用、转发和 IP 附着能力统一 H3 监听装配，迁移 CONNECT-UDP 和 CONNECT-IP。插件解析自己的网络选项和访问策略，宿主解析通用绑定和系统权限。删除专用 server runtime、重复的证书装配及仅供旧路径的驱动。 | 通过同一工厂装载随包与独立 MASQUE 描述符。覆盖 CONNECT-UDP、CONNECT-IP 用户态及平台支持的系统 TUN，核对部分接受、停机排空、租约撤销、切网和错误回滚。Android 与 Linux 使用同一角色，按平台报告能否申请系统设备。 |
| 4. 完成其余协议适配 | 按角色逐个追踪结构化选项、工厂绑定、协议收发与生命周期。先消除为协议保留的宿主参数和专有入口，再处理只服务单个协议的继续执行、认证或状态代码。新增 ABI 用现有监听、流、数据报、池、HTTP、Mesh 或 IP 用例说明缺口。 | 新插件仅靠公开 SDK 与声明接入，`relay/` 无协议专有解析、状态机或工厂分支。用动态符号、链接 map 和独立构建检查宿主、共享传输和插件的代码归属。 |

每一阶段先完成生产代码，再集中验证。保留全量 `-O3`、Full LTO 及相同平台特性作为体积对照。分别报告去符号后的 `nxd`、强制随包库、插件依赖闭包及移到客户端的库。把热路径上的 I/O、分配、复制和调度变化按执行路径写明，同时检查旧代次和异常恢复。

### 客户端与运维组件的拆分

`nxd` 不再链接 `app-provider`。工作区编译、订阅导入、分享和同步由 Slint、macOS 和 Android 客户端各自调用。iOS 的使用入口是原生 KDL 导入与运行时校验。独立配置库的操作在 [workspace_c_api.h](../../include/nexus/workspace_c_api.h) 声明。原生远程规则集刷新仍由内核执行。旧订阅管理清单及策略组 `use` 明确报错。

独立 ACME 签发、系统代理、STUN 和 UDP 诊断命令已删除。外部续期器发布 PEM，经内核现有的热更新接入。桌面系统代理及客户端 UDP 探测沿用自己的平台路径。动态凭据替换检查覆盖新凭据、无效替换及旧连接继续使用旧凭据。[TLS 回归](../../tests/cert_reload_unit.cpp)

与完成 H3 流回收后的同档位发行对照。均使用全量 `-O3` 和 Full LTO。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件 | 18,087,656 B（−2,269,632 B） | 15,618,864 B（−1,932,352 B） |
| `nxd` 的 `.text` | 15,295,037 B（−1,944,776 B） | 12,919,664 B（−1,634,200 B） |
| 随包 20 个模块 | 6,382,696 B（不变） | 3,332,360 B（不变） |
| 独立客户端配置库 | 5,006,504 B（Linux 上构建的 macOS 布局对应库） | 4,215,832 B（JNI） |

Linux 和 Android 的实际链接输入均无工作区、订阅展开和 ACME 签发对象。独立配置库通过合成、分享、同步和无效输入检查。Linux 原生 KDL 校验、重载、远程 HTTP 抓取和 20 个模块装载通过。Android 调试 APK 中 20 个模块及内核摘要一致，QEMU 跑通 XHTTP H1/H3 的 TCP 与 UDP。Apple 原生发行及 Android 真机待验证。[配置库检查](../../tests/workspace_library.py) · [配置边界检查](../../tests/config_boundary_cli_e2e.py) · [APK 校验](../../tests/android_protocol_modules.py)

### 共用 QUIC 监听与 HTTP 流 I/O

MASQUE 的独立服务端运行类已移除。QUIC 应用入口共用角色表和 TLS 凭据装配，启动和退役通过同一个工作线程管理器。HTTP/3 数据报载体继续以固定 UDP、IP 链路能力区分行为，插件控制 CONNECT 协议、认证和租约。现有连接的收发沿用各载体的具体类型，共用管理器只在工作线程的启动和退出时调用其接口。HTTP/3 数据报监听维持单工作线程，QUIC 原生流的多工作线程分流继续独立验证。[QUIC 工作线程](../../src/relay/quic/quic_listener_workers.cpp) · [监听装配](../../src/app/runtime/listeners/quic_application_cli.cpp)

XHTTP 和 HTTP CONNECT 共用 H2 服务端的流票据、响应发送、流信用和取消。提交 DATA 之后调用方等待发送消费，取消会在唤醒前撤销借用。响应正文省掉了 HTTP/2 流内的复制和独立发送缓冲，nghttp2 仍把数据写入外层连接缓冲。Linux 的 CONNECT、Naive、XHTTP 池及 Xray 互通通过，QUIC 专用回归覆盖 MASQUE CONNECT-IP 用户态、CONNECT-UDP、错误认证、地址租约与 Capsule 回退，以及 TUIC 多工作线程与空闲停机。[H2 字节流](../../src/relay/http/http_h2_stream_io.cppm) · [QUIC 回归](../../tests/quic_host_eventloop_unit.cpp) · [MASQUE 回归](../../tests/masque_endpoints_loopback_unit.cpp)

相对客户端拆分后的发行基线，Linux `nxd` 减少 6,912 B（`.text` 减少 7,800 B），Android 减少 3,520 B（`.text` 减少 4,112 B）。

### 可选传输插件化

[ADR 0011](../decisions/0011-transport-plugins.md) 细化原路线图中 HTTP 和流复用的职责。先交付独立 XHTTP 角色和装配期选表，再收敛 H1/H2/H3 通用载体。接下来按 gRPC 与 HTTP 升级、REALITY 与 FinalMask、SMUX 与 H2Mux 的顺序迁移。每批删除对应的宿主专用路径，使用前一批的真实调用方验证宿主能力。Workspace、ACME 和 MASQUE 仍按上表推进。传输能力通过显式依赖或已绑定句柄复用，禁止把可选协议再静态拉入 TLS、QUIC 或通用入站。

配置迁移以单一语法和单一装配路径为准。插件包缺失应在校验期报告角色与模块。发布记录包括出站与入站的承载组合、无插件直通路径、取消与半关闭、回收背压，以及实际 ELF 装载和体积。仅把 C++ 源码换目录视为中间步骤。

#### XHTTP 独立装载

XHTTP 以 `NX_TRANSPORT` 描述符和 `nx_http_channel_v2` 独立发布。VLESS 普通流仅装载 VLESS，配置 XHTTP 时分别装载两个模块。宿主绑定时缓存函数表。插件在准备阶段检查并保存上传和下载路径，后续请求直接使用结果。请求、填充、配对规则、上传序列与 XMUX 策略均由插件实现。H1/H2/H3 请求执行和队列仍由宿主提供。链接 map 可归因到当前 HTTP 通道载体的 `.text` 在 Linux 约 329 KiB，在 Android 约 295 KiB，下一步以共享 HTTP 驱动和池替代这里的重复实现。[XHTTP 入口](../../plugins/transport/xhttp/plugin.cppm) · [通道契约](../../include/nexus/protocol_http_channel.h)

与 `99521a59` 的同档位产物比较，两端继续使用 `-O3` 和 Full LTO。不同的加载组合分别计算实际 DSO 文件大小。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件变化 | +1,088 B | +1,088 B |
| `nxd` 的 `.text` 变化 | +1,056 B | +752 B |
| VLESS 模块文件变化 | −29,848 B | −32,144 B |
| 独立 XHTTP 模块 | 221,648 B | 81,880 B |
| 随包模块总变化 | +191,800 B | +49,736 B |

Linux 通过 20 个模块的装载和通信回归，包含普通 VLESS 的映射检查和缺 XHTTP 模块的配置拒绝。XHTTP H1、H2、H3 均通过回环转发。H2 池复用和替换通过 epoll 与 io_uring。Xray `b1ed35bdafa1625a8764fe8df95009fc66df0841` 通过 XHTTP 双向 stream-one 和 Nexus 客户端 packet-up 互通。sing-box `testing` 的 `6ce13cc0689d78a035b90d350103a7a5ac3f592c` 用于现有协议回归。Android 在 QEMU 通过 XHTTP 池回环，调试 APK 校验了内核和 20 个模块。Windows、Apple 原生发行及 Android 真机待验证。[Linux 装载回归](../../tests/protocol_plugin_e2e.py) · [池回归](../../tests/relay_http_pool_e2e.py) · [Xray 互通](../../tests/interop_xray.py) · [APK 校验](../../tests/android_protocol_modules.py)

XHTTP 和 HTTP CONNECT 共用 H3 字节流状态、响应提交、等待及退役。关闭后回收的服务端流会归还 QUIC 并发信用。提交失败会释放已取得的原生流。XHTTP 的 H2/H3 请求头转换使用共用的小缓冲，8 个及以下字段省一次堆分配，较长的头列表保留堆回退。相对上表，Linux `nxd` 增加 384 B，Android 增加 768 B。Linux 的 HTTP CONNECT、CONNECT-UDP、Naive 和 XHTTP 回环通过。池装配和 gRPC 接入仍是后续工作。[H3 流 I/O](../../src/relay/http/http_h3_stream_io.cppm) · [HTTP CONNECT 回归](../../tests/naive_h2_h3_connect_udp_e2e.py)

XHTTP 和 HTTP CONNECT 共用 H2 入站流票据、提交响应、写入等待和释放路径。转发写入的 DATA 在 nghttp2 消费或同步取消前借用调用方缓冲，省去一份逐流发送缓冲。相对工作区移除后的基线，Linux 和 Android 的 `nxd` 分别减少 6,912 B 和 3,520 B。Linux 通过 CONNECT、Naive、XHTTP 连接池和固定 Xray 对端验证，Android 通过发行构建与 QEMU 池回环。[共用 H2 流 I/O](../../src/relay/http/http_h2_stream_io.cppm) · [池回归](../../tests/relay_http_pool_e2e.py)

#### gRPC 独立装载

gRPC 隧道使用独立的 C++ 传输模块。记录前缀、载荷定位、初始元数据、请求超时和结束状态由插件处理。首部视图由宿主在同步提交时使用，解析后的记录通过偏移引用接收缓冲。语义表在配置绑定时获取。缺少模块的配置在校验时失败，转发过程中无需重新查找描述符。[gRPC 模块](../../plugins/transport/grpc/plugin.cppm) · [HTTP 记录与隧道契约](../../include/nexus/protocol_http_record.h)

同档位的 Linux 和 Android `nxd` 分别为 18,074,216 B 和 15,609,200 B，独立 gRPC 模块分别为 201,552 B 和 59,912 B。Linux 检查了模块缺失、按需装载、代理转发和两个事件后端的池回归。Android QEMU 通过 gRPC 和 XHTTP 池回归。下一阶段把 gRPC 的 H2 会话与流信用迁到共用载体，并复用池的装配路径。[独立模块回归](../../tests/protocol_plugin_e2e.py) · [池回归](../../tests/relay_http_pool_e2e.py)

gRPC 入出站改用共用 H2 驱动，出站和 CONNECT 共用连接池获取路径。HTTP/2 状态表按流记录写入完成，单个流等待自身最后一帧提交。宿主借用两个发送片段，并允许插件直接解析接收环形缓冲的两段。流票据归还由驱动回收，XHTTP 和 CONNECT 移除了各自的待回收列表。gRPC 配置作为 `nx_options_v1` 交给插件，`relay/` 按通用 HTTP 隧道角色消费计划。旧 gRPC 会话只用于现有帧级回归。固定提交的 Xray 和 sing-box 双向通过绝对库路径装载的 gRPC 隧道。Linux 的两个事件后端均通过池复用回归，Android QEMU 通过 gRPC 与 XHTTP 池回环。[隧道计划](../../include/nexus/protocol_http_record.h) · [宿主绑定](../../src/relay/http/http_tunnel_profile.cppm)

#### HTTP Upgrade 独立装载

HTTP Upgrade 插件生成和检查完整 H1 首部。宿主扫描首部边界并将预读内容移交给后续流。Linux 对 22 个模块逐个检查运行时映射，HTTP Upgrade 覆盖缺模块、入站、出站、TCP 半关闭及 UDP。Android 调试 APK 验证了随包内核和 22 个模块。[模块](../../plugins/transport/httpupgrade/plugin.cppm) · [升级契约](../../include/nexus/protocol_http_upgrade.h)

| 发行文件 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` | 18,082,024 B | 15,615,728 B |
| HTTP Upgrade 模块 | 201,752 B | 61,624 B |
| 22 个模块合计 | 6,793,080 B | 3,460,960 B |

相对 gRPC 元数据阶段，Linux 增加 7,808 B，Android 增加 6,528 B。Linux 链接输入已无旧 gRPC 会话和 `app-provider`。还需要在后续批次继续核对可选传输的宿主开销。

#### WebSocket 与流、报文变换

WebSocket 的客户端与服务端共用 H1 首部读取及预读移交。插件处理握手、帧和掩码，DERP 和 Mesh 从同一角色取得握手与帧表。FinalMask 的选项、TCP 前置首部与分片、UDP 封包与附加报文均由独立模块处理。TCP 接收原地扫描前置字节，完成后直接读取下层。TLS 分片发送借用记录头和原始载荷，物理 TCP 可用一次向量写。UDP 在配置期确定报文头尾空间，QUIC 在已预留的缓冲内直接输出，无变换仍使用原有批量收发。[WebSocket 契约](../../include/nexus/protocol_websocket.h) · [流变换](../../include/nexus/protocol_stream_transform.h) · [报文变换](../../include/nexus/protocol_datagram_transform.h)

| 发行阶段 | Linux x86_64 `nxd` | Android ARM64 `nxd` |
| --- | ---: | ---: |
| WebSocket、UDP 变换、共用 H2 入站循环 | 18,015,528 B | 15,553,648 B |
| 加入 TCP 变换 | 17,985,320 B | 待本批发行复测 |

WebSocket 与 UDP 变换阶段相对 HTTP Upgrade 基线分别减少 66,496 B 和 62,080 B。Linux 的 Bloaty 显示 `.text` 减少约 56.2 KiB，链接 map 中 `relay-runtime` 为 4,066,915 B，其中协程恢复、销毁和清理为 2,260,687 B。加入 TCP 变换后 Linux 再减少 30,208 B，FinalMask 模块为 233,704 B。真实转发检查覆盖 Linux 模块装载、WebSocket 早期数据、DERP/Tailscale、TCP 头部和 TLS 记录分片与 TUIC 报文。Android 包验证了 24 个模块，QEMU 通过现有池回归。固定 Xray 提交通过 HTTP Upgrade 与 XHTTP 用例，固定 sing-box testing 提交通过现有代理互通集。[Linux 模块回归](../../tests/protocol_plugin_e2e.py) · [FinalMask 回归](../../tests/vless_pq_finalmask_e2e.py) · [Android 包验证](../../tests/android_protocol_modules.py)

#### TLS 握手认证

REALITY 的选项、会话 ID 认证、重放策略、证书证明和回落请求已由独立模块实现。宿主通过通用 TLS 角色重组输入，借出已解析的 SNI、会话 ID 和公钥，保持签名密钥、TLS transcript 校验、记录层和回落拨号的归属。已认证的入站使用每条握手独占的证书字节。出站校验状态随物理连接，普通 TLS 不创建插件状态。Linux 安装验证了 25 个模块，现有 ML-DSA-65 正反向回归和固定 Xray 提交的双向流量通过。[TLS 认证契约](../../include/nexus/protocol_tls_auth.h) · [REALITY 模块](../../plugins/transport/reality/)

| 发行文件 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` | 17,956,520 B | 15,503,088 B |
| REALITY 模块 | 226,824 B | 88,752 B |

相对加入 TCP 变换的 Linux 产物，`nxd` 减少 28,800 B，其中 `.text` 约减少 26.5 KiB。相对上一轮 Android 产物，TCP 变换与 TLS 认证合计减少 50,560 B，其中 `.text` 约减少 43.8 KiB。Linux 链接 map 中 `relay-runtime` 为 4,048,628 B，旧 FinalMask 和 REALITY 源码均已移出宿主链接输入。

#### 逻辑流复用

SMUX 与 H2Mux 各自独立装载。宿主按载体目标和有限前缀选择已注册角色，通用子流驱动负责租约、选路、额度、计量与并发。H2Mux 将 HTTP/2 的帧解析、流票据和信用更新交给宿主已有的 nghttp2 会话。插件负责 sing-mux 头部和填充、子流目标和结果，单流发送完成由其票据确认。GOAWAY 停止新流准入，旧流保留到结束并允许新会话接替。[复用角色](../../include/nexus/protocol_multiplex_transport.h) · [HTTP/2 会话](../../include/nexus/protocol_http2_stream.h)

Linux Release 下 SMUX 阶段的 `nxd` 为 17,827,240 B，迁移 H2Mux 后为 17,681,192 B，较 TLS 认证阶段合计减少 275,328 B。两个模块分别为 221,864 B 和 213,224 B。Linux 的回环和固定 sing-box testing 提交 `6ce13cc0689d78a035b90d350103a7a5ac3f592c` 已通过两种事件后端，覆盖双向、填充、并发、UDP、GOAWAY 替换及旧流半关闭。[回归](../../tests/mux_e2e.py)

#### HTTP 通道、升级与 IP 接线收口

XHTTP 共用 H1/H2/H3 载体，物理连接使用通用 `ConnectionPool` 和 `PoolReaper`。旧 XHTTP 租约表和回收循环已删除。插件保有请求配对、上传次序、填充及 XMUX 配额，宿主执行已绑定的请求计划、归还流信用和跨代次排空。并发请求通过同一个池租约路径等待物理连接，H2 和 H3 仍各自复用原有会话驱动。[HTTP 通道表](../../include/nexus/protocol_http_channel.h) · [宿主通道](../../src/relay/http_channel/)

`relay/` 按配置传来的模块引用与描述符装配。WebSocket、HTTP Upgrade、SMUX 和 H2Mux 的默认模块引用由配置层生成。HTTP 升级模块从结构化选项解析路径、首部与早期数据，成功后交付底层流或帧能力。WebSocket 在解析帧首部的同一次回调中校验续帧并决定控制响应。宿主在连接创建时绑定函数表，热路径沿用已有缓冲与回调次数。仅握手的 HTTP Upgrade 上层继续使用直通流。[通用装配](../../src/relay/transport/transport_helpers.cppm) · [升级角色](../../include/nexus/protocol_http_upgrade.h) · [帧操作](../../include/nexus/protocol_websocket.h)

入站流量统计按通用流、数据报与 HTTP/3 角色记录。WireGuard、OpenVPN 和 OpenConnect 按相同的端点角色绑定，DNS 租约按端点标识、配置代次和执行器隔离。MASQUE 服务端共用 QUIC 应用监听和 IP 端口。新设备附着失败时先恢复旧设备，恢复失败后终止对应链路。CONNECT-UDP 用包内引用和绝对路径分别验证入站与出站。Linux 网络命名空间中的系统 TUN 验证了 CONNECT-IP、旧地址撤回、租约再用和停机，故障注入覆盖附着回滚。[IP 端点](../../src/relay/endpoints/plugin_ip.cpp) · [MASQUE 回归](../../tests/masque_endpoints_loopback_unit.cpp)

混合 HTTP/3 CONNECT 通过 `datagram-library "module:masque"` 显式选择 HTTP 数据报角色，装配时可替换为实现同一 C ABI 的库。该角色负责 CONNECT-UDP 目标、请求、成功响应及上下文 ID，独立 MASQUE 端点与混合 HTTP CONNECT 监听复用同一目标和路径实现。请求路径写入装配借出的缓冲，省去路径堆分配。普通 TCP CONNECT 无需配置数据报角色。Linux 用包内 ID 和绝对路径验证了混合 TCP/UDP，Android ARM64 QEMU 通过同样的包内模块回环。CONNECT-IP 客户端通过通用 HTTP/3 角色发布网络快照。Linux 两个网络命名空间中的客户端和服务端 TUN 完成地址租约、实际转发和退出清理。[公开数据报表](../../include/nexus/protocol_http_datagram.h) · [HTTP/3 回归](../../tests/naive_h2_h3_connect_udp_e2e.py)

QUIC 应用和 HTTP/3 数据报监听通过同一个 Proxy v5 接口装配工作线程。线程启动、关闭和探测通过接口调用，收发使用各工作线程的具体类型。SMUX、H2Mux、REALITY 和 FinalMask 共用 SDK 的平坦哈希表。流和会话表使用连续存储，扩容时移动记录，已经借出的报文缓冲仍由各自的容器持有。宿主与静态插件复用同一份实现，独立插件按 SDK 模块的导入关系构建。[QUIC 装配](../../src/relay/quic/quic_listener_workers.cppm) · [SDK 哈希表](../../include/nexus/flat_hash_map.cppm)

控制面 `/v1/ws` 也使用随包 WebSocket 模块。只有收到升级请求才装载模块，随后每个连接缓存帧表。握手、帧和掩码从控制面删除，鉴权、同源校验、订阅和日志写入仍由控制面执行。Linux 和 Android ARM64 QEMU 通过首帧鉴权和订阅回归。Linux 还核对了缺模块时返回 HTTP 503、普通 REST 可用且升级前进程没有映射该库。[控制面回归](../../tests/core_control_e2e.py)

#### 遗留协议接线

| 现状 | 边界与验收 |
| --- | --- |
| Shadowsocks、AnyTLS 的 UDP-over-TCP v2 建链前言已迁出宿主 | 两插件共用 SDK 编解码，通过通用数据报流前言能力表接入。只有建立承载时跨表，宿主借出有界缓冲并保留前言之后的报文。协议测试覆盖分片和连帧，Linux TUN 通过 Shadowsocks UDP。AnyTLS 修复将端口 0 的 UoT 标记误判为普通 TCP 目标的兼容问题，与固定 sing-box testing 提交的 TCP 和 UDP 双向转发通过。 |
| SOCKS5 入站和出站的协商、用户名密码、CONNECT 与 UDP ASSOCIATE 线格式在同一个 C++ 模块。宿主负责本地认证、路由、控制流与套接字生命周期。数据报首次准入时解码一次，保留解析结果用于等待和重试。`mixed` 通过绑定模块识别首字节 | 配置层把 SOCKS5 语法糖绑定到交互式请求模块，宿主缓存模块能力表。原生 SOCKS5 出站使用通用地址与载荷传递。本地监听、出站、UDP 源地址绑定、IPv6 与 GUI 入口沿用同一模块装配。[交互式请求](../../include/nexus/protocol_proxy_request.h) · [数据报套接字角色](../../include/nexus/protocol_packet_stream.h) |
| 原生报文路径移除内部 UoT 封帧 | SOCKS5、Shadowsocks 原生 UDP、IP、QUIC 和 HTTP/3 传递地址及借用载荷。共享路由按发送结果提交回包授权，接收缓冲保留到下次读取。出站过滤器采用 `nx_packet_filter_v2`，入站采用 `nx_packet_listener_v2`。实际使用字节流的协议保留各自的线格式。[数据报边界](../decisions/0010-protocol-plugin-boundary.md#剩余适配的边界) |
| 反向隧道已迁入 `reversetunnel` C++ 服务插件 | 同一个执行器范围绑定控制和暴露两个 TCP 端口，复用宿主运行时监听、拨号、缓冲与定时。注册、鉴权、帧处理、心跳、重连、流 ID 和队列在插件内。启动期验证绑定冲突并回滚，切网保留端口与排空旧任务。Linux 服务回归覆盖并发、TCP 半关闭和切网重连。[服务配置](../configuration/services.md#15-反向隧道) · [主动服务契约](../../include/nexus/protocol_services.h) |
| SNTP 的请求、校验、采样和重试通过 `sntp` 模块实现。顶层 `ntp`、专用线程和进程级偏移已移除 | 服务复用直连数据报、套接字保护、解析和定时。TLS、QUIC、加密 DNS 和报文校验读取所属实例的时钟。验收无服务冷启动、响应校验、超时、切网、停止及多个实例隔离。[服务配置](../configuration/services.md#2-certificate-与时钟服务) · [上游对照与时钟边界](../decisions/0010-protocol-plugin-boundary.md#剩余适配的边界) |

#### 发行和体积归因

Release 使用全量 `-O3` 与 Full LTO，无 PGO。`nxd` 与随包库均按去符号文件计字节，服务合计不含 GUI、客户端配置库和系统库。对照[主程序扩张阶段](#收敛-nxd-与协议适配)本地复现的审计修复提交 `99521a59`。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件 | 17,671,720 B（−2,684,096 B，−13.19%） | 15,226,992 B（−2,322,368 B，−13.23%） |
| `nxd` 的 `.text` | 14,924,853 B（−2,313,480 B） | 12,576,228 B（−1,976,284 B） |
| 随包 27 个模块 | 7,907,616 B | 3,862,856 B |
| 服务合计 | 25,579,336 B（−967,376 B） | 19,089,848 B（−1,742,136 B） |

Bloaty 记录 Linux `.text` 减少 2.21 MiB，`.rodata` 减少 150 KiB，`.eh_frame` 减少 118 KiB。Android 对应减少 1.88 MiB、143 KiB 和 98.7 KiB。用发行对象重新链接生成 map，两端 `.text` 与发行文件逐字节一致。Linux `relay-runtime` 归因 3,718,865 B，其中可识别的协程恢复、销毁和清理函数占 1,999,007 B。Android 对应为 3,266,848 B 和 1,763,664 B。Full LTO 内联后的代码按输出函数归因，共享定义及未匹配符号单列。两端动态宿主的链接输入均未包含协议插件实现或 `app-provider`，宿主二进制也没有 MASQUE 的 URI 模板。

Linux 用包内 ID 与外部库路径检查独立装载，观察到 27 个模块各自的真实进程映射。按文件体积计，直连为 17,671,720 B，VLESS 加 XHTTP 为 18,167,256 B，Tailscale 加 WireGuard 为 18,775,832 B，MASQUE 为 17,965,184 B。升级回归覆盖结构化选项、预读、半关闭、WebSocket 分片及交错 Ping、Pong。固定 sing-box `testing` 提交 `6ce13cc0689d78a035b90d350103a7a5ac3f592c` 和 Xray 提交 `b1ed35bdafa1625a8764fe8df95009fc66df0841` 用于本轮互通。两种 Linux 事件后端均通过复用与池回归。安装布局、配置重载、ABI 拒绝和 SDK 归档也已核对。[装载回归](../../tests/protocol_plugin_e2e.py) · [Xray 互通](../../tests/interop_xray.py) · [sing-box 互通](../../tests/interop_singbox_xray.py)

移出 UDP-over-TCP 建链前言和默认 SNTP 后，使用相同档位重做两端发行归因。两端链接 map 的 `.text` 与发行文件逐字节一致。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件 | 17,642,344 B（−13.33%） | 15,200,944 B（−13.38%） |
| `nxd` 的 `.text` | 14,898,669 B | 12,553,684 B |
| `relay-runtime` 的 `.text` | 3,718,357 B | 3,266,900 B |
| 随包 27 个模块 | 7,909,488 B | 3,864,664 B |
| 服务合计 | 25,551,832 B | 19,065,608 B |

通用目的地解耦和反向隧道插件迁移后，两端重新以相同档位生成发行文件和链接 map。`.text` 与发行文件逐字节一致。两个宿主的链接输入均已删除旧反向隧道实现，也没有新模块的对象。Linux 通过包内 ID 装载模块并检查实际进程映射，绝对路径通过配置校验。Android ARM64 QEMU 通过注册、转发、半关闭和重连。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件 | 17,570,536 B | 15,139,824 B |
| `nxd` 的 `.text` | 14,839,165 B | 12,500,660 B |
| 反向隧道模块 | 236,984 B | 96,488 B |
| 随包 28 个模块 | 8,146,488 B | 3,961,168 B |
| 服务合计 | 25,717,024 B | 19,100,992 B |

Bloaty 记录 Linux 反向隧道迁移使宿主 `.text` 减少约 59.5 KiB。Android 相对表中上一个发行阶段减少约 51.8 KiB。链接 map 中两端 `nexus/services` 的 `.text` 分别为 168,729 B 和 142,648 B。

Android 调试 APK 核对了同一组模块的摘要、导出和 16 KiB 对齐。ARM64 QEMU 通过 XHTTP H1/H2/H3 的 TCP 与 UDP、gRPC 和 XHTTP 池回收、SMUX、H2Mux、DERP 和 Tailscale 的注册、MagicDNS 及双向 UDP。TUN 描述符回归覆盖双栈 UDP、套接字保护和退出。Android 实体设备的 VPN 切网和生命周期，以及 Windows 和 Apple 的原生发行构建待对应环境验证。[APK 校验](../../tests/android_protocol_modules.py) · [Mesh 回归](../../tests/sdk_mesh.py) · [移动 TUN 回归](../../tests/tun_mobile_e2e.py)

SOCKS5 出站迁移后，同档发行的 Linux x86_64 和 Android ARM64 宿主分别为 17,566,440 B 和 15,135,600 B。Bloaty 对照上表记录 `.text` 分别减少 3,200 B 和 3,460 B。两端链接 map 的 `.text` 与发行文件逐字节一致，链接输入未包含新模块。新增随包模块分别为 187,792 B 和 24,136 B。含 29 个随包模块的服务合计为 25,900,800 B 和 19,120,904 B。

Linux 在两种后端通过包内 ID 和绝对路径装载，Android ARM64 QEMU 通过包内装载。回环覆盖匿名与用户名密码认证、双栈 TCP 和 UDP、空 UDP 报文及 25,100 B UDP 载荷。固定提交的 sing-box 对端通过双栈 TCP 和 UDP，UDP 样本最大 10,040 B。25,100 B 样本在新旧宿主上都收到同样的截断回复。

继续迁出入站后，旧 SOCKS5 解析器与封帧路径已删除，通用 UDP 关联移入 `net-core`。Linux 和 Android 同档宿主分别为 17,562,664 B 和 15,132,272 B，`.text` 相对仅迁出出站的版本分别再减少 3,280 B 和 3,176 B。Linux 两种后端与 Android ARM64 QEMU 验证了 SOCKS5 入站、`mixed`、用户名密码与双栈数据报。Linux 库绝对路径入站、29 个模块的实际装载、SDK 安装以及 sing-box 的双向互通也通过。

迁移 SNTP 后，Linux x86_64 的 `nxd` 为 17,577,768 B，Android ARM64 为 15,140,080 B。与上一轮 SOCKS5 入站版本相比，宿主 `.text` 分别增加 12,848 B 和 7,268 B。新增体积包含服务作用域的时钟权限、到期撤销和转发时钟接线，采样实现随包独立发布，分别为 202,016 B 和 62,144 B。两端链接 map 与发行文件的 `.text` 逐字节一致，采样实现未进入动态宿主的链接输入。Linux 观察到 30 个模块的实际进程映射。Linux 的 epoll、io_uring 及 Android ARM64 QEMU 均验证了域名解析、连接 UDP、无权限拒绝、无效应答丢弃和切网重采样。Linux 回环通过实测确认 TLS 读取所属实例时钟，时钟测试覆盖到期和实例间隔离。

原生 UDP 路径移除内部 UoT 封帧后，两端重新以 `-O3` 和 Full LTO 生成发行文件。Bloaty 对照 SNTP 版记录 Linux 与 Android 的 `.text` 分别增加 22,824 B 和 26,372 B。链接 map 的 `.text` 与发行文件逐字节一致。原生路径省去逐包的流封帧与解析，接收侧复用缓冲或移交已有报文。Shadowsocks 入站在认证后一次解出目的地址，宿主直接将该地址交给路由、DNS 和嗅探。等待中的报文以结构体保留地址，省去独立的地址缓冲分配。

| 产物 | Linux x86_64 | Android ARM64 |
| --- | ---: | ---: |
| `nxd` 文件 | 17,603,688 B | 15,169,520 B |
| `nxd` 的 `.text` | 14,868,357 B | 12,527,664 B |
| 随包 30 个模块 | 8,539,416 B | 4,050,336 B |
| 服务合计 | 26,143,104 B | 19,219,856 B |

Linux 两种后端通过独立 C++ 过滤器的直接与嵌套 UDP、零载荷、32,000 B 载荷、错误来源和窗口越界检查。双栈 TUN 通过原生 Shadowsocks，其中 io_uring 同时启用有序选路。发行包解包后通过插件装载与流量回归。Android ARM64 QEMU 通过 SOCKS5、Shadowsocks、HTTP/3、Tailscale MagicDNS 和 DERP、TUN 描述符与双栈 FakeIP。Shadowsocks 原生 UDP 与固定的 sing-box `testing` 和 Xray 提交通过三种算法的双向互通。[插件回归](../../tests/protocol_plugin_e2e.py) · [TUN 回归](../../tests/tun_inbound_e2e.py) · [上游互通](../../tests/interop_ss2022_udp.py)

macOS 原生服务及桌面打包已通过。iOS 框架使用与 LLVM 同版本的私有 libc++，以 iOS 17.0 为最低部署版本。包装脚本校验 Mach-O 部署版本、C ABI 导出与运行库依赖。此变更的 iOS 框架和 Packet Tunnel 正等待原生 CI 验收。[原生 Apple 验证](https://github.com/aevrynn/nexus/actions/runs/53279579552) · [Apple 框架构建](../../scripts/build-apple-xcframework.sh)
