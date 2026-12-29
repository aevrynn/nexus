# 原生协议插件

`nxd` 和 `nxp` 可以从本地 KDL 配置加载可信的入站和出站协议。Linux 使用动态链接 glibc 的发行包，Windows 使用 x64 DLL，macOS 使用动态库。Android 和 iOS不接受插件。

**插件拥有宿主进程的全部权限。** 只加载自己审核过的库，确保配置、库及其父目录不可由非授权用户修改。`nxd check` 也会加载库，执行入口、配置与释放回调。远程订阅、托管 provider 和工作区导入不能指定本地插件。管理工具不会为了转换配置执行插件代码。

## 使用

顶层 `libraries` 统一声明受信任的本地库，名称必须唯一，`path` 必须是绝对路径。入站、出站和端点通过 `library` 引用名称。声明顺序不限，未引用的库不会加载。下面是两台主机的配置片段。入站从握手中取得目标，再由正常路由规则转发。

```kdl
libraries { library "example" path="/opt/nexus/example-v3.so"; }
inbounds {
    plugin "entry" {
        listen host="127.0.0.1" port=8300
        library "example"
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
    plugin "upstream" {
        server host="127.0.0.1" port=8300
        library "example"
        options "client"
        udp #true
    }
}
routing { final "upstream"; }
```

同一文件中只写一个 `libraries` 块。节点内直接填写路径会报错。`options` 是可选的 UTF-8 字符串，避免在其中内联秘密。出站默认只提供 TCP，设置 `udp #true` 时要求插件声明 `NX_DATAGRAMS`。两端都以 TCP 流为载体。UDP 使用流内数据报，地址和长度格式见 [DatagramFraming](../../src/net/socket/datagram_frame.cppm) 的 UoT 默认值。插件可将此格式转换成自身的线缆格式。原生 UDP 监听、系统 TUN 和连接复用尚未开放给第三方插件。

## 实现

协议 ABI v3 通过 `configure` 的首个参数传入只读的 `nx_host_v1`。旧插件需重新编译并适配签名。检查表的版本和所需字段大小后，可在任一工作线程调用，最迟在 `release` 返回时停止使用。宿主新增工具只在表尾追加字段。

- `monotonic_ms()` 返回单调时间的毫秒数，可计算间隔，不表示日期，也不阻塞等待。
- `secure_random(out, length)` 使用系统安全随机源填充调用方缓冲区。成功返回 0，失败返回负数并需丢弃全部输出。只有长度为零时才允许空指针。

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
    plugin "mesh" {
        library "example"
        options "mesh"
        mtu 1420
    }
}
```

可在路由或选择器中直接引用 `mesh`。端点通过 `nx_endpoint_v2` 报告 IPv4、IPv6 和网络代次，收发完整 IP 数据报。MTU 取值 1280 到 1500。网络变动后必须递增代次并通知所有工作线程。注销线程前必须撤销唤醒回调并等待在途回调结束。端点表的 `version` 必须是 `NX_ENDPOINT_ABI`。接收回调 `receive_batch` 直接向宿主提供的连续缓冲区写入完整 IP 包，第 i 个包从 `data + i * mtu` 开始，长度写入 `lengths[i]`。返回实际包数，空队列返回 0，永久错误返回负数。无需等待凑满一批，后续到包需唤醒工作线程。此接口只支持用户态网络，插件无法通过该接口修改系统路由。

## Linux 发行包中的协议模块

同一构建的 `nxd-snell.so` 提供 Snell v4/v6 出站与 v5/v6 入站，包括共享的重放检测。`nxd-ssh.so` 提供 SSH 出站，`nxd-shadowtls.so` 提供 ShadowTLS 入站和出站。`nxd-openconnect.so` 和 `nxd-openvpn.so` 分别提供 OpenConnect 和 OpenVPN 客户端会话。两个客户端都支持用户态出站和原始 IP 包收发。系统 TUN 的创建、路由更新和回收由宿主负责。OpenVPN 服务端与客户端共用 `nxd-openvpn.so` 中的控制通道、数据帧和会话实现。服务端监听、地址租赁与重协商也由模块处理。`nxp-openvpn.so` 只包含客户端。配置继续使用各自的协议名。桌面客户端使用独立匹配的 `nxp-*.so`。包管理器把服务模块安装到 `/usr/lib/nexus`，私有客户端和压缩包从可执行文件所在目录加载模块。这些发行模块按原生协议名加载，无需在 `libraries` 中声明。它们使用同一构建的内部接口，不能作为第三方 C ABI 插件混用。更新后需重启服务。

这些随包模块直接使用同一构建的内部工厂和协程类型，与公共插件 ABI 分开。构建标记和动态符号在打包时校验，不可在不同主程序或版本之间交换。其他平台保留内置实现。
