# 原生协议插件

官方 SDK 只维护 C 和 C++。两者使用同一套 C ABI。其他语言的绑定和示例不属于官方维护范围。

`nxd` 可以从本地 KDL 配置加载可信的入站和出站协议。Linux 使用动态链接 glibc 的发行包，Windows 使用 x64 DLL，macOS 使用动态库。Android 和 iOS 只允许应用预先注册的内置协议，禁止通过配置加载外部代码。

**插件拥有宿主进程的全部权限。** 只加载自己审核过的库，确保配置、库及其父目录不可由非授权用户修改。`nxd check` 也会加载库，执行入口、配置与释放回调。远程订阅、托管 provider 和工作区导入不能指定本地插件。管理工具不会为了转换配置执行插件代码。

## 独立 SDK

发布工作流生成 `nexus-plugin-sdk-<版本>.zip`。解压后可以直接使用 C11 和 C++20 头文件。安装工具会校验用户提供的 SHA-256，写入新的版本目录。离线表单读取同目录的 `plugin.json` 生成 KDL 片段。安装和编辑均无需执行插件。详见[安装与字段格式](../../tools/plugin-sdk/README.md)。

## 使用

顶层 `libraries` 统一声明受信任的本地库，名称必须唯一，`path` 必须是绝对路径。入站、出站、端点和服务直接用库名作为节点名，后跟实例名。多协议库用 `库名.协议名` 选择实现。库名不能含点或占用内置类型名。声明顺序不限，未引用的库不会加载。下面是两台主机的配置片段。入站从握手中取得目标，再由正常路由规则转发。

```kdl
libraries { library "example" path="/opt/nexus/example-v3.so"; }
inbounds {
    example "entry" {
        listen host="127.0.0.1" port=8300
        options "server"
    }
}
outbounds { direct "direct"; }
routing { final "direct"; }
```

客户端在出站指定对端和同一协议的客户端实现。

```kdl
libraries { library "example" path="/opt/nexus/example-v3.so"; }
inbounds {
    socks5 "local" {
        listen host="127.0.0.1" port=1080
        authentication "none"
    }
}
outbounds {
    direct "direct"
    example "upstream" {
        server host="127.0.0.1" port=8300
        options "client"
        udp #true
    }
}
routing { final "upstream"; }
```

同一文件中只写一个 `libraries` 块。节点内直接填写路径会报错。`options` 是可选的 UTF-8 字符串，避免在其中内联秘密。出站默认只提供 TCP，设置 `udp #true` 时要求插件声明 `NX_DATAGRAMS`。两端都以 TCP 流为载体。UDP 使用流内数据报，地址和长度格式见 [DatagramFraming](../../src/net/socket/datagram_frame.cppm) 的 UoT 默认值。插件可将此格式转换成自身的线缆格式。原生 UDP 监听使用任务域接口。系统 TUN 仍由宿主管理。

## 同库多协议和内置注册

嵌入应用在启动或检查配置前调用 `nexus_core_register_protocol("demo", descriptor)`，传入在进程生命周期内有效的描述符。检查返回值，成功为 0。每个库声明只能选择 `builtin` 或 `path` 之一。下例要求应用已注册 demo，且该库支持名为 block 的协议。

```kdl
libraries { library "local" builtin="demo"; }
outbounds {
    local.block "upstream" {
        server host="127.0.0.1" port=8300
        options { mode "client"; }
        tls { server-name "localhost"; alpn "nx-test"; verify #true; }
    }
}
```

省略协议后缀使用入口表，否则由 `select_protocol` 选择具名描述符。结构化 `options` 要求 `NX_KDL_OPTIONS`，宿主把子节点序列化成 KDL 文档交给插件。字符串形式原样传递。启用出站 TLS 后，宿主先完成证书验证和 ALPN 协商，再把字节流交给插件握手。官方模块可复用宿主 HTTP、QUIC、连接池、日志和流量统计，公共 C 接口尚未开放任意 QUIC 流或连接池。

## 实现

协议 ABI v3 通过 `configure` 的首个参数传入只读的 `nx_host_v1`。旧插件需重新编译并适配签名。检查表的版本和所需字段大小后，可在任一工作线程调用，最迟在 `release` 返回时停止使用。宿主新增工具只在表尾追加字段。

- `monotonic_ms()` 返回单调时间的毫秒数，可计算间隔，不表示日期，也不阻塞等待。
- `secure_random(out, length)` 使用系统安全随机源填充调用方缓冲区。成功返回 0，失败返回负数并需丢弃全部输出。只有长度为零时才允许空指针。

### 宿主加密服务

通过 `host->crypto` 使用可选的 `nx_crypto_v1`。先检查 `host->size >= offsetof(nx_host_v1, crypto) + sizeof(host->crypto)`，仅创建和释放上下文时用 `nx_crypto_v1_has_keys` 检查到 `destroy` 为止的字段。使用全部 v1 服务时用 `nx_crypto_v1_valid` 检查表长、版本与所有必需回调。宿主复用 BoringSSL，插件无需链接它。

- `create` 创建可复用的密钥上下文。AES-128-GCM 使用 16 字节密钥，AES-256-GCM、ChaCha20-Poly1305 和 XChaCha20-Poly1305 使用 32 字节密钥。用完必须调用 `destroy`，且要在插件释放配置前完成。
- `seal` 和 `open` 直接改写 `nx_buffer` 的负载和长度。加密需留 16 字节尾部空间。XChaCha 使用 24 字节 nonce，其他算法使用 12 字节。协议负责确保同一密钥下每次加密的 nonce 唯一。认证失败时丢弃整块数据。
- `hkdf_sha256` 按 RFC 5869 派生 1 到 8160 字节，输入和输出不得重叠。用 `cleanse` 清除插件持有的临时密钥材料。

### 协议描述符

[公共 C 头文件](../../include/nexus/protocol_plugin.h) 定义函数表。每个平台需分别编译。导出 `nexus_protocol`，返回在库加载期内有效的只读表，宿主校验版本、大小、方向和回调。Windows 使用 `NX_PROTOCOL_EXPORT` 导出函数。每次配置调用 `configure`，同一配置可跨工作线程共享。每条连接独立调用 `open` 和 `close`。同一路径的库只初始化一次。配置释放时调用 `release`，动态库保留至进程退出。升级时使用新的带版本文件名，排空并重启进程，切勿原地覆盖活动映射。

- 握手返回 `NX_READ` 或 `NX_WRITE` 时在 `count` 中给出所需长度。宿主按连接期限异步完成指定字节数的操作，成功后继续回调。可用表尾的 `handshake_capacity` 和 `result_capacity` 分别声明握手与应答的最大缓冲区大小。字段缺省或为 0 时使用 65,536 字节，超过此值会拒绝加载。成功返回 `NX_READY`，失败返回负值。
- 编解码回调报告实际消费和写入长度。输出空间不足时返回 `NX_MORE`，每次必须有进展。只在已消费全部输入时返回 `NX_READY`。输入结束时 `final` 为 1，可输出最后一批数据或拒绝残缺帧。
- 若解码可在原缓冲区完成，可声明 `NX_DECODE_IN_PLACE`。此模式下输入和输出共用内存，每次必须消费全部输入并返回 `NX_READY`，输出不得超过本次输入长度，EOF 时不得追加数据。需要跨块输出或在 EOF 刷新数据的插件继续使用普通解码。
- 未设置编解码回调的方向直接传递字节。回调只能同步处理内存，不得阻塞等待、保留缓冲区指针或跨 ABI 抛异常。库负责销毁自身分配的对象。网络 I/O、取消、路由、统计和背压由宿主管理。

[测试插件](../../tests/fixtures/protocol_plugin.c) 仅用于本机回环，不提供安全保护。用 `NEXUS_IO_BACKEND=epoll python3 tests/protocol_plugin_e2e.py /path/to/nxd` 验证 Linux 动态库、两端握手、TCP、流内 UDP 和错误处理。

## 多角色与用户态端点

同一个库可同时声明 `NX_INBOUND | NX_OUTBOUND | NX_ENDPOINT`。宿主按配置实例传入角色，每个实例有独立的配置句柄。库可在内部共享不可变资源。入站的 `principal` 回调返回认证后的用户名，内核将其交给现有 `user-limits` 和流量统计。入站的 `result` 回调可以在目标拨号后生成原始应答。启用嗅探的路由可能先等待首包。流内 UDP 可通过 `NX_SOCKS_ADDRESS` 与 `NX_TRAILING_CRLF` 选择地址格式与帧尾。

```kdl
libraries { library "example" path="/opt/nexus/example-v3.so"; }
endpoints {
    example "mesh" {
        options "mesh"
        mtu 1420
    }
}
```

可在路由或选择器中直接引用 `mesh`。端点通过 `nx_endpoint_v2` 报告 IPv4、IPv6 和网络代次，收发完整 IP 数据报。MTU 取值 1280 到 1500。网络变动后必须递增代次并通知所有工作线程。注销线程前必须撤销唤醒回调并等待在途回调结束。端点表的 `version` 必须是 `NX_ENDPOINT_ABI`。接收回调 `receive_batch` 直接向宿主提供的连续缓冲区写入完整 IP 包，第 i 个包从 `data + i * mtu` 开始，长度写入 `lengths[i]`。返回实际包数，空队列返回 0，永久错误返回负数。无需等待凑满一批，后续到包需唤醒工作线程。此接口只支持用户态网络，插件无法通过该接口修改系统路由。

## 可选数据面扩展

- 检查表的 `size` 是否覆盖所需字段。使用 `nx_stream_v1` 的 `encode_block` 时，宿主将只读输入复制到可复用的可写块。插件可以在头尾预留区原地封装，只能修改内容、偏移和长度。不得保留、释放或替换底层存储。写半关闭时处理最终块。
- `nx_stream_v1.encode_into` 适合用只读输入直接生成帧的编码器。宿主加载配置时按表长选择回调，优先级为 `encode_into`、`encode_block`、`encode`。使用 `nx_stream_v1` 至少要提供前两者之一。每次输入最多 16384 字节，输出区与输入分离，容量为输入长度加 `headroom` 和 `tailroom`，从偏移零开始写入。回调应设置 `written` 并返回 `NX_READY`。宿主等待发送完成再复用输出区。
- 两种块编码器均按会话维护状态。半关闭写端时宿主传入空输入和 `final=1`，可写出尾帧。编码错误、输出超长、发送失败或取消会关闭该写方向，避免再次提交已推进状态的数据。正常半关闭后仍可继续读取。
- 握手返回 `NX_WAIT` 时将等待毫秒数写入 count，必须大于零并小于剩余握手期限。宿主异步计时，取消或超期会终止握手。插件无需创建线程。
- `nx_datagram_v1` 的 `send_batch` 按顺序接收一批借用的 IP 包，返回已接受的连续前缀长度。返回零表示背压，负值表示失败。宿主只推进已确认部分，单包无需等待下一包。

### 按帧接收

固定长度头加可变正文的流可在 `nx_protocol_v3.records` 提供 `nx_record_v1`，与 `decode` 和 `NX_DECODE_IN_PLACE` 互斥。插件在 `configure` 检查 `host->size` 覆盖 `record_abi` 且值等于 `NX_RECORD_ABI`，否则拒绝配置，避免旧宿主直接透传密文。

1. 宿主收齐 `header_bytes` 字节后调用一次 `header`。插件校验头并给出准确的正文长度和输出长度。正文必须非空，输出允许为空。两者不得超过描述符声明的 `max_body` 和 `max_plain`。上限应按协议和实际可用内存设置。
2. 宿主收齐正文后调用一次 `decode`。插件必须完整验证并写满指定长度，成功返回零。输入、输出只在当前调用内有效。接收状态保存在会话中。
3. 完整帧直接借用输入，分片按实际到达的字节扩容。本次读取已有输出且余量不足时，先交付已有数据，下一次读取直接解码保留的帧体。只有新输出区也放不下整帧时才暂存明文，排空之前不再读取套接字。帧间 EOF 正常结束，帧内 EOF 或回调失败终止读取。同一批中已成功解码的数据先交付。

### 端点状态

`nx_endpoint_v2` 可在表尾提供 `status`。宿主调用时传入当前网络代次，无网络时传入 0。插件只读取线程安全的本地快照，不发起网络请求或改变登录状态。检查输出表的版本和长度，设置有效字段的标志。返回 1 表示数据有效，0 表示暂无数据或代次已改变。负值只影响状态报告，不关闭现有流。宿主始终从已验证的网络信息读取地址，状态表不接受任意文本或密钥。详见[控制接口](control-api.md)。

### 端点控制

`nx_endpoint_v2` 末尾追加 `actions` 位掩码与 `command` 回调。只声明实际支持的操作。宿主先检查管理员权限、实例和代次。回调接收单个操作位和预期网络代次，必须在提交前重新核对代次，立即返回 `NX_ACTION_ACCEPTED`、`NX_ACTION_BUSY`、`NX_ACTION_STALE` 或 `NX_ACTION_UNAVAILABLE`。不可等待网络或用户交互。

异步操作期间可通过状态回调报告 `NX_STATUS_PENDING`。取消只作用于当前配置实例的在途操作。宿主在工作线程解绑后、释放配置前调用一次可选的 `stop`，包括仅检查配置而未启动的实例。插件负责取消并回收任务，网络变更时唤醒已注册的工作线程。无操作回调的旧表继续提供只读查询。

### 共享身份和出口

`derive_exit` 接收父配置及长度限定的出口 ID。返回独立配置指针，失败时返回空指针。检查配置时也会调用，禁止在此阶段发起登录或拨号。每个视图复用父实例的运行时，单独解绑工作线程并释放视图配置。宿主保证最后释放父实例。禁止以视图为父再次派生。

```kdl
outbounds {
    reference "east-vpn" endpoint="mesh" exit-node="east"
    reference "west-vpn" endpoint="mesh" exit-node="west"
}
```

`exits` 使用回调同步枚举本地出口和选中状态，不能保留回调指针。通过 `target_command` 接受 `NX_ENDPOINT_SELECT_EXIT` 和 `NX_ENDPOINT_PING`，目标是借用的字符串，异步执行前必须复制并检查其属于当前身份。探测使用原有的取消、等待状态和延迟字段。网络变化时先清理旧队列，再推进网络代次并唤醒工作线程。通过 `NX_ENDPOINT_CLOSE_IDLE` 回收闲置连接，保留活动流和身份。

### 工作线程和异步任务

参见 [protocol_runtime.h](../../include/nexus/protocol_runtime.h)。检查宿主表的大小、运行时指针与版本。按工作线程接收生命周期事件，定时与本地引导 DNS 请求从所属执行器提交。每个被接受的任务都有非零 ID，最终回调一次。取消后仍须保留用户上下文至回调结束。切网后丢弃旧代次结果，停止时不再提交新任务，排空后释放工作线程状态。

## Linux 发行包中的协议模块

### 公共请求头接口

`nxd-trojan.so` 采用 [nx_request_v1](../../include/nexus/protocol_plugin.h)，仅导出 `nexus_protocol`。沿用原生 Trojan 入站、出站及 KDL 配置。宿主按需从发行目录加载模块，无需再声明 `libraries`。其他平台在编译时注册同一份 C 实现。

模块声明 `NX_REQUEST_CODEC`，宿主校验描述符版本、表长、协议名、密钥长度和请求头上限。此接口供已有宿主传输适配器使用。仅提供请求头表的库不能作为任意协议的通用流插件加载。C++ SDK 的 `request_codec` 只做表长、版本和缓冲区边界校验，不引入额外虚调用。

- `derive` 在配置加载时派生用户密钥，宿主提供 SHA-224 回调、密码视图和输出空间。密钥表及用户查找留在宿主。
- `write` 将完整请求头写入宿主缓冲区。TCP 和流内 UDP 共用接口。宿主在异步发送完成后清除缓冲区。
- `read` 每次接收从请求头起点开始的连续前缀。返回 `NX_READ` 时等待更多数据。返回 `NX_READY` 时给出目的地址、消耗长度及借用的密钥视图。宿主在覆盖输入前完成认证，保留同批到达的首段载荷。负值拒绝请求，已配置的回落路径仍可读取原始输入。

C++ 的 `request_codec::read` 只返回已消费前缀内长度为 `key_bytes` 的密钥视图。读取未完成或失败时，视图为空且 `used` 为零。达到 `max_header` 后仍要求更多输入会返回 `NX_REQUEST_BAD_FRAME`。

TLS、WebSocket、HTTPUpgrade、gRPC、回落和转发继续由宿主管理。模块不持有套接字或协程。更新模块后重启进程，配置重载继续使用已加载的描述符。

### 会话与原生数据报编解码

`nxd-shadowsocks.so` 只导出 `nexus_protocol`。宿主按原生 Shadowsocks 2022 配置加载它，检查 `NX_SESSION_CODEC`、角色、表长、版本、名称和全部回调。其他平台编入同一份 C11 实现。仅提供会话编解码表的插件需要对应的宿主适配器。

- `nx_session_v1` 的固定头回调处理方向、时间戳和长度。宿主在认证后调用解析器，核对响应所绑定的请求盐。请求通过固定头检查后，宿主按用户密钥在共享重放表登记盐，再处理可变请求头。
- `write_request` 和 `read_request` 负责目的地址、填充和首段载荷。解析返回偏移，宿主在借用或复制前检查范围。
- `write_packet` 只写 16 字节独立头和正文前缀，宿主可以直接使用原始载荷。`read_packet` 在认证后返回包号、时间戳与地址和载荷偏移。客户端会话 ID 只在服务端回复中出现。回调不持有借用的内存。
- `nx_session_v1.channel` 是按方向创建的有状态接口。检查字段大小和 `nx_channel_valid` 后，将 `nx_channel_state` 清零并填写版本和大小。`start` 绑定宿主持有的密钥上下文和同步 AEAD 回调。状态只能独占转移，不得复制或重新初始化。宿主负责在最后一次回调后销毁上下文。
- `begin` 一次写入两个握手块，输出区不包含盐与身份链。`accept` 验证固定头并通过一次性回调登记请求盐。回复由宿主核对原请求盐。失败后丢弃整个通道。身份链按宿主索引调用变换函数，原始密钥不会传给编解码器。
- `frame` 编码整帧，`records` 使用宿主按帧读取器。模块推进每方向的 nonce，宿主执行加解密。套接字、DNS、用户表、密钥上下文和重放窗口继续由宿主管理。

### 复用与过滤接口

`nx_protocol_v3.mux` 和 `filter` 均为可选尾字段。先用 `nx_protocol_v3_has` 判断字段可见，再调用 `nx_mux_valid` 或 `nx_filter_valid`。这四个模块的编解码器可独立编译，随包传输工厂仍需匹配同一构建。

| 模块 | 公共接口 | 处理范围 |
| --- | --- | --- |
| AnyTLS | `mux.frames` | 管理子流编号、准入、释放、帧头和批量 PUSH |
| VLESS | `mux.requests` | 解析或生成 TCP、UDP、Mux 与 Vision 请求头，借用认证字段和地址 |
| Snell | `filter.snell` | 记录头、长度、填充、正文、EOF 与连接复用 |
| ShadowTLS | `filter.shadowtls` | 整批记录、签名和验证回调、切换探测 |

### 已连接流的公共工厂

`nx_protocol_v3.transport` 是可选尾字段，读取前使用 `nx_protocol_v3_has` 检查长度。存在时按角色调用 `nx_transport_valid`。不支持的版本、表截断或缺少必需操作会使配置失败。旧的同步编解码接口仍可单独使用。

- 转发型入站和出站由宿主驱动。底层流就绪后调用 `open`，传入配置、角色、借用的出站目标和宿主单调时钟的绝对截止毫秒。入站目标为空。握手和收发沿用现有表。工厂返回空指针表示拒绝。每个成功创建的状态仅由模块的 `destroy` 释放一次。可选 `interrupt` 只用于通知中断，不能释放状态。
- 使用工厂时，握手返回 `NX_READY` 可以通过 `count` 交付缓冲区开头已经解码的业务数据。长度不得超过握手容量。宿主在下一次底层读取前按顺序消费这段数据，支持小输出区分次读取。身份、路由、结果反馈与半关闭沿用现有流程。
- 本地服务可通过 `accept_local` 接收宿主已经接受的 TCP 流。必须声明 `NX_INBOUND`、`NX_LOCAL_SERVICE` 和生命周期表。每个工作线程使用自己的作用域和网络代次。只在该回调及已有的生命周期、完成回调内使用运行时。返回 `NX_READY` 后服务负责通过 `runtime.tcp.close` 关闭句柄，其他返回值由宿主关闭。切网和停止时宿主统一回收。
- 本地接管保留连接配额，不提供普通转发的用户识别或路由反馈。不能同时配置用户限额、流编码、解码或握手。需要这些能力的协议应使用转发型工厂。

### Snell 传输参数

通过 `nx_snell_planner(api->filter)` 取得可选的 `prepare_snell`。只有记录编解码表的模块仍能通过 `nx_filter_valid`，但不能用于随包 Snell 传输。调用前将 `nx_snell_options` 和 `nx_snell_plan` 清零，两者的 `version` 均填 `NX_SNELL_PLAN_ABI`，`size` 填各自的结构大小。

- `direction` 取 `NX_OUTBOUND` 或 `NX_INBOUND`。出站支持线路版本 4 和 6，入站支持 5 和 6。4 和 5 使用 `NX_SNELL_LEGACY`，6 显式选择整形、非整形或原始帧，禁用混淆。
- 凭据路径、用户名和服务器字段均为以 NUL 结尾的借用字符串。单用户的 `user_file` 与多用户数组互斥。准备阶段不读取文件，不保留输入指针。成功返回空指针，失败返回静态错误字符串，输出保持不变。
- 入站的 `replay_seconds` 为 1 至 86400 秒。省略容量时主表和探测表分别使用 262144 和 65536。显式设置 `has_capacity=1` 且容量为 0 时两表按需增长。其他容量范围为 16 到 2147483647，探测表使用四分之一且至少为 16。
- 宿主完成参数准备后，在借用数据仍有效时同步绑定原生工厂。模块持有后续所需的数据。TCP 套接字选项、工厂返回值和协程仍依赖宿主的 C++ 实现，必须使用同批构建。

### 配置阶段的资源工厂

`nx_protocol_v3.resource` 是可选的 `nx_resource_v1`。通过 `nx_protocol_resource(api, scope)` 检查版本、字段长度、作用域和创建与销毁回调。返回空指针表示该能力不可用。回调不得阻塞或抛出异常。创建失败返回空指针。创建成功后，宿主必须使用同一张表的 `destroy` 释放一次。

- `NX_RESOURCE_BATCH` 只在创建线程有效，嵌套时按创建顺序的逆序释放。VLESS 用它在同批出站间复用 UUID 与证书文件读取结果，缓存不可用时仍逐项加载。
- `NX_RESOURCE_LISTENERS` 可供同一实例的多个监听器和重载候选共享。Snell 用它保留重放窗口。创建失败时拒绝配置。宿主负责引用计数，工厂仅在构建入站时借用句柄，模块内的监听器持有各自所需的缓存引用。

此表只管理配置资源。仅有资源表的库不能直接作为流入站或出站使用。两个混合模块需与本次宿主一起更新。

### 仍使用内部工厂的模块

VLESS、TUIC 和 Hysteria 2 模块提供双向工厂，桌面与服务使用同一实现。DERP 服务由 nxd-derp.so 提供。共享 QUIC 传输仍在宿主。WireGuard 模块处理用户态和系统模式的协议工厂，系统 TUN 与路由由宿主管理。

`nxd-anytls.so` 提供 AnyTLS 双向工厂，`nxd-naive.so` 提供 Naive 出站与 HTTP/2 入站工厂，`nxd-masque.so` 提供 MASQUE 双向工厂，`nxd-tor.so` 提供 Tor 控制服务与出站。

同一构建的 `nxd-snell.so` 提供 Snell v4/v6 出站与 v5/v6 入站，包括共享的重放检测。`nxd-ssh.so` 提供 SSH 出站，`nxd-shadowtls.so` 提供 ShadowTLS 入站和出站。`nxd-openconnect.so` 和 `nxd-openvpn.so` 分别提供 OpenConnect 和 OpenVPN 客户端会话。两个客户端都支持用户态出站和原始 IP 包收发。系统 TUN 的创建、路由更新和回收由宿主负责。OpenVPN 服务端与客户端共用 `nxd-openvpn.so` 中的控制通道、数据帧和会话实现。服务端监听、地址租赁与重协商也由模块处理。配置继续使用各自的协议名。桌面与服务共用同批次的 `nxd-*.so`。包管理器把服务模块安装到 `/usr/lib/nexus`，私有客户端和压缩包从可执行文件所在目录加载模块。这些发行模块按原生协议名加载，无需在 `libraries` 中声明。它们目前使用同一构建的内部工厂，暂时不能作为第三方 C ABI 插件混用。该限制是迁移阶段的实现状态，不是长期接口设计。更新后需重启服务。

仍依赖内部工厂的模块在打包时校验构建标记和动态符号，不可在不同主程序或版本之间交换。

### 服务与原生数据报

同一个库可同时声明 `NX_SERVICE` 和其他角色。宿主在配置检查时只调用配置和释放回调。运行时在管理执行器调用 `start`，成功后可选调用 `poll`，销毁前调用一次 `stop`。启动失败时插件自行清理本次部分初始化的资源，宿主停止之前启动成功的服务。诊断回调只接收数值，事件 127 记录服务名、事件号和值。

声明 `NX_LOCAL_SERVICE` 的入站可以用 `NX_READ` 和 `NX_WRITE` 在握手期限内完成本地请求，再返回 `NX_FINISH` 关闭连接。这条路径不会进入出站路由。插件出站可使用宿主提供的 WebSocket、HTTPUpgrade，或经 detour 复用 HTTP/2、HTTP/3 CONNECT。

[运行时接口](../../include/nexus/protocol_runtime.h) 提供直连 UDP、批量收发和缓冲区租约。每个通道允许同时挂起一次读和一次写。操作结束前不得释放正在使用的租约。启用套接字保护路径时必须使用异步打开接口。该接口与流内数据报独立。

`udp.dial` 异步创建绑定到单一远端的 UDP 套接字，继承宿主绑定和保护策略。发送时可省略目标，显式目标必须与已连接对端一致。内核过滤其他来源。多对端监听使用 `listen` 或带本地地址的 `open_async`。发送批次可混合普通报文和多个 GSO 块，每块最多 64 段。部分完成只会出现在已完成前缀的最后一块，按回调返回的字节数继续。

### 移动端分发

官方协议在各平台沿用同一套 KDL 类型名。使用 VLESS 等官方协议无需声明库。可用协议取决于应用构建时选定的功能。

| 平台 | 分发方式 | 扩展更新 |
| --- | --- | --- |
| Android ARM64 | `profile-android` 和 `android-sidecar` 将协议编入 `nxp`。APK 将这个 Bionic PIE 程序打包为 `libnxp.so`，启动前校验摘要 | 随签名应用更新 |
| iOS ARM64 | `profile-embedded` 将选定协议编入 XCFramework 的 iOS 产物，由应用签名并嵌入 | 随应用和网络扩展一起更新 |

两端均不分发 Linux 的独立协议模块，拒绝 `library` 的 `path`。使用内嵌 C API 的应用可以在检查配置前注册内置描述符，再通过 `builtin` 选择。注册只在当前进程生效，Android 管理进程的注册不会传给独立的 `nxp`。应用未编入的协议不能通过订阅补装。

### 宿主任务域中的 TCP 与批量缓冲区

从 `nx_runtime_v1` 表尾读取 `pool`、`tcp` 和 `udp` 的扩展前先校验字段末尾偏移、子表版本和大小。只在当前工作线程的任务域回调中使用。插件无需保存 C++ 对象或管理事件循环。

- `nx_pool_v1` 一次租借或归还 1 到 32 个缓冲区。单块最多 65536 字节。批次失败时没有任何所有权转移。提交后直到完成回调开始前禁止访问或归还。UDP 与 TCP 共用租约。
- `nx_tcp_v1` 提供本地监听、接收、直连 IP 拨号、分散读写、写半关闭与关闭。一个监听器最多挂起一个接收，每个流可同时挂起一次读和一次写。拨号沿用宿主直连套接字策略，配置保护路径时异步等待系统确认，超时或拒绝时关闭连接。
- 读入各块尾部的可用空间，写出有效载荷。回调的字节数是已完成前缀，即使出错也要推进视图。遇到 `NX_TASK_EOF` 仍可向对端发送。切网时旧代次的监听器和流关闭，未完成任务返回 `NX_TASK_STALE`。
- `nx_udp_v1.listen` 接收明确的本地 IP 和端口，不能覆盖宿主已指定的源地址或端口。传入端口 0 可由系统分配。现阶段仅提供无 scope ID 的地址。

### 按策略拨号与保护

`tcp.route` 接收域名或二进制 IP，复制目标后使用当前路由快照、DNS 和出站。规则需要嗅探时，此时还没有首包，按无载荷处理。拒绝规则、回到发起插件自身的出站或其绕行链都会令拨号失败。路由流沿用宿主流量统计。隧道每次可以只处理第一个块，按完成字节数推进。写入失败时关闭隧道，不要重发可能已经送出的前缀。需要发送协议结束帧时使用异步 `tcp.finish_write`，写侧关闭后仍可读。

`tcp.dial` 使用与原生流相同的物理拨号流程，继承宿主直连的接口选择和套接字保护。目标端口为零、未指定地址及映射到 0.0.0.0 的 IPv6 地址会在提交时被拒绝。已接受的 TCP 建连任务只回调一次。切网导致的 `NX_TASK_STALE` 优先于主动取消的 `NX_TASK_CANCELLED`，两者都不会发布流句柄。连接完成时已超过期限也不会交付新句柄。读写完成仍需处理实际传输的字节数。

Linux 与 Android 的 `protect-path` 使用异步 Unix 套接字握手，等待时间取剩余期限和 250 毫秒中较短者。只有收到成功确认后才连接或交付 UDP 句柄。配置保护时使用 `udp.open_async` 或 `udp.dial`，同步 `open` 和 `listen` 会拒绝请求。调用前按字段末尾偏移检查表长。

### 共享出站、认证与统计

插件配置中的 `host-stream "carrier"` 绑定名为 `carrier` 的具体出站。放在与 `options` 同级的位置。仅支持声明 `NX_HOST_STREAM` 且提供生命周期回调的入站、出站或端点插件。不能引用组、拒绝出站或形成依赖环。

- `tcp.connect` 只用指定出站。它跳过普通分流规则，适合插件自身的上游连接。未绑定时提交返回零。连接失败不会回退直连。需要按规则转发流量时用 `tcp.route`。
- TLS 和代理认证沿用该出站配置。通过 HTTP/2 或 HTTP/3 CONNECT 拿到的是字节流，TLS 保护范围到代理为止。需要验证最终目标时，配置下文的 `host-tls`。插件不能从流句柄提取 QUIC 会话或发原生 QUIC 数据报。
- 声明 `NX_HOST_AUTH` 的插件可配置 `host-password-file` 绝对路径。宿主按配置读取密码并提供只读 `host.auth`，未配置时为空。插件调用 `verify` 校验候选密码，返回 1 才表示通过。插件负责拒绝未认证请求。此接口不会向插件返回密码，也不能隔离同进程原生代码。
- `runtime.snapshot` 在所属执行器回调内读取当前任务域的 TCP 和 UDP 载荷字节、句柄与待完成任务数。包含本次完成的有效前缀，TCP 句柄包含监听器，待完成数不含当前回调。切网保留累计值，新任务域从零开始。它与全局流量统计可能覆盖同一连接，不能相加。

访问新增表尾前检查表大小和指针，验证器还要检查 `NX_AUTH_ABI`。不要跨配置保存认证对象。

### 目标端 TLS

插件同时声明 `NX_HOST_STREAM` 与 `NX_HOST_TLS` 时，可在 `host-stream` 同级配置 `host-tls`。这个块描述最终目标的 TLS 身份，出站本身的 TLS 配置仍然只管到代理的连接。即使连接目标是 IP，宿主也始终使用配置中的 `server-name` 验证证书。

- 必须配置 `server-name` 和 `verify #true`。可使用 `ca-file`、`certificate-sha256`、`alpn`、`key-exchange`、`fingerprint` 和 `tls-fragment`。当前不接受 ECH。构建缺少 `http-connect-tls` 时会拒绝该配置。
- 检查 `nx_tcp_v1` 的大小和函数指针后调用 `connect_tls`。宿主在同一截止时间内完成出站连接和目标握手，验证成功后才返回流句柄。带 `host-tls` 的配置拒绝普通 `connect`，未配置则拒绝 `connect_tls`。独立的 `dial` 和 `route` 不使用这组配置。
- `alpn` 成功时返回 1，长度为零表示未协商协议。插件若要求特定协议，须在首次读写前检查。结果借用至关闭或切网。失效句柄和非 TLS 流返回 0。
- 沿用流读写和缓冲区租约。写方向结束时调用异步 `finish_write` 发送 TLS 关闭通知。同步 `shutdown_write` 会被拒绝。超时或 I/O 失败后关闭流，不要重放可能已发送的数据。

### QUIC 客户端

在插件的入站、出站或端点节点中配置 `host-quic`。它与 `options` 同级，独立于 `host-stream`。插件需声明 `NX_HOST_QUIC` 并提供生命周期回调。构建需包含 `plugin-quic`。配置要求 `server-name`、`verify #true` 和一个 `alpn`，可指定 CA、证书指纹、密钥交换和客户端指纹。只支持 TLS 1.3，拒绝 ECH 和 TCP 分片配置。

读取 `runtime.quic` 前检查表大小、指针及 `NX_QUIC_ABI`。仅在当前任务域的执行器回调中操作。一次 `create` 绑定一个固定的本地地址与远端地址，成功返回非零连接编号。它占用宿主会话额度。插件自行选择数据报路径，单对端可用 `udp.dial`，多对端可用 `udp.open_async` 并核对源地址和端口。

1. 提交 `NX_QUIC_FLUSH` 产生首包。按顺序发送 `produced` 指示的完整报文。输出缓冲区至少 1500 字节，与输入分离。提交异步 UDP 后等完成回调再复用该缓冲区。
2. 用 `NX_QUIC_INPUT` 传入单个完整 QUIC 数据报。每次 `step` 可批量处理多个操作，先处理到期事件，然后按数组顺序执行。及时刷新待发包，遇到背压等待输入或定时回调。用返回的毫秒数更新执行器定时任务，`UINT32_MAX` 表示没有定时任务。到期时可直接提交刷新操作。
3. `NX_QUIC_READY` 代表验证成功，`code` 是对端允许的最大 DATAGRAM 帧长度。双向流与单向流分别用 `OPEN_BIDI`、`OPEN_UNI`。流编号 0 有效。`accepted` 表示该操作被接受，即使没有接受应用数据，也可能有控制包需要发送。
4. `SEND` 和 `SEND_FIN` 按 `consumed` 推进，直到整个输入被接受才算提交 FIN。已接受的流数据由插件保持不变，收到 `ACK` 后释放对应区间，或在 `CLOSED`、销毁连接时释放剩余部分。发送数据报只借用到本次调用结束。事件中的接收视图只在回调内有效。消费流数据后用 `CONSUME` 归还流控额度，不能超过已交付字节数。
5. 事件随 `step` 同步交付，回调内不能重入 QUIC 表。单流中止用 `ABORT`。`step` 失败后先调用 `close` 再释放发送数据。切网与排空前宿主销毁连接，旧编号失效。`close` 只释放本地状态，插件仍需管理单独的 UDP 任务和租约。

当前不支持路径迁移和 0-RTT。HTTP/3 CONNECT 仍使用 `tcp.connect`，它只交付字节流。

### QUIC 服务端与连接关闭

入站或端点插件声明 `NX_HOST_QUIC_SERVER`，提供生命周期回调，并在 `options` 同级配置 `host-quic-server`。块内必须提供 `certificate-file`、`private-key-file` 和一个 `alpn`。证书与私钥为绝对路径，由宿主加载并检查是否匹配。同一实例可同时配置客户端 `host-quic`。两种身份分别加载。

服务端沿用异步 UDP 监听或插件提供的数据报路径。读取 `nx_quic_v1.accept` 前检查子表大小和指针。

1. 对每个完整报文调用 `accept`，传入同一任务域代次、本地和对端地址及报文视图。返回零时丢弃该报文。未知短包和地址变化不会分配会话。
2. 若 `created` 为 1，宿主已为 QUIC v1 Initial 注册连接 ID、占用会话额度并绑定回调上下文。已知连接返回原句柄，忽略新传入的回调和上下文。重复查找不会推进握手。
3. 成功后将同一个报文作为 `NX_QUIC_INPUT` 提交一次，再按客户端相同的方式刷新输出、更新定时任务和管理流。握手失败或超时后调用 `close` 释放连接和所有关联 ID。当前接口采用固定路径，不处理地址迁移、无状态 Retry 或跨工作线程转发。
4. 主动关闭时将 `NX_QUIC_SHUTDOWN` 放在本批最后，提供至少 1500 字节的报文缓冲区。握手完成后 `value` 为应用错误码，握手前使用传输层 NO_ERROR。发送生成的 CONNECTION_CLOSE 报文后调用 `close`。关闭状态不再接受后续操作。若只结束子流，使用 `SEND_FIN` 或 `ABORT`。

回调上下文、未确认的流发送缓冲区和异步 UDP 租约的生命周期各自独立。销毁 QUIC 连接不会提前解除 UDP 在途报文的固定。

### QUIC 认证与会话复用

读取 `nx_quic_v1` 的表尾前检查大小和函数指针。以下接口都在所属工作线程调用。QUIC 事件及 HTTP/3 头字段回调内不能重入 QUIC 表，需在 `step` 返回后操作。

- `export32` 使用已完成握手的 TLS 1.3 exporter，接受二进制标签和上下文，成功时写入 32 字节。只在返回 1 时使用结果，使用后由插件清除。主密钥留在宿主。TUIC 的标签是 UUID 的 16 个原始字节，上下文为密码字节。
- `enable_h3` 仅用于配置 ALPN 为 `h3` 的连接。在 `create` 或首次 `accept` 后、首次 `step` 前启用。宿主管理 HTTP/3 控制流和 QPACK，保留单向流和双向流 0。其他双向流和数据报仍可直接传递协议载荷。
- `submit_h3` 用于一次无正文的请求或响应。客户端握手成功后发请求，服务端收到请求头后发响应。每次最多 64 个字段，名称和值合计最多 16 KiB，字段名小写。宿主复制提交的字段，禁止动态索引。收到的字段只在回调内有效。提交后使用 `FLUSH` 发送。Hysteria 2 的身份校验、状态码、速率和 UDP 协商由插件处理。
- `publish` 将已认证客户端加入当前工作线程的复用池。非零组号由插件分配，每种身份和传输策略应使用独立组号。不要直接使用密码、令牌或截断的身份散列。宿主会检查握手及已启用的 HTTP/3 请求与响应进度，插件负责检查认证结果。
- `acquire` 按当前任务域、网络代次、组号和远端地址端口匹配，成功时返回已有连接编号并打开一条新的双向流。流编号 0 有效。原连接的回调、数据报路径和定时任务继续生效。返回零时由插件选择等待可写或建立新连接。
- 用组号零调用 `publish` 可停止接收新请求，已有流继续运行。连接失败、关闭或切网时移除复用记录。连接所有者仍负责驱动超时、发送关闭报文、释放连接及归还租约。未发布的连接不参与共享。

### 端点、拥塞控制和故障恢复

同一端点的多个出口视图共用基础身份的工作线程任务域。将 `host-stream`、`host-quic` 和 `host-quic-server` 配在基础端点上。指定出站不能经派生出口回到本端点。切网时旧句柄全部失效，插件在新代次回调中重建所需连接。

客户端和服务端配置块各自接受一次 `congestion-control`，取值为 `cubic`、`bbr` 或 `reno`，默认 `cubic`。握手完成且应用层已确认带宽策略后，在上一次发包完成与下一次生成报文之间提交 `NX_QUIC_RATE`。其 `value` 为每秒字节数。非零值启用或调整 Brutal，`NX_QUIC_RATE_NO_COMPENSATION` 关闭丢包补偿。零值恢复本连接配置的拥塞控制器。通过操作的 `accepted` 确认变更是否生效。

检查 QUIC 表尾大小后可以调用 `state`。握手中和已完成分别返回 `NX_QUIC_HANDSHAKING` 和 `NX_QUIC_ACTIVE`，后者不表示应用认证通过。主动关闭后返回 `NX_QUIC_CLOSING`。若 `step` 失败，在释放句柄前可区分 `NX_QUIC_PEER_CLOSED`、`NX_QUIC_HANDSHAKE_TIMEOUT` 和 `NX_QUIC_FAILED`。无效、过期或重入查询返回 `NX_QUIC_UNKNOWN`。失败连接不会再接收复用请求。插件仍需释放句柄、根据协议决定是否重拨，并避免重放已发送的数据。
