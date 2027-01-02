# 原生协议插件

协议插件使用 **C++26 命名模块**实现，宿主通过[公开 C ABI](../../include/nexus/protocol_plugin.h)调用。随包动态库、用户声明的共享库和应用静态注册的描述符共用这套接口。代理、端点和服务可以组合角色。独立传输使用专用描述符。

**只加载审核过的本地代码。** 插件拥有宿主进程的全部权限。保护配置文件、库文件和父目录，防止未经授权的修改。对受信配置运行 `nxd check` 也会执行库的初始化、入口、配置和释放回调。远程订阅、托管 provider 和工作区导入不能安装或指定本地代码。查看静态元数据和编辑配置无需加载插件。

## 独立 SDK

`nexus-plugin-sdk-<版本>.zip` 的 `include/nexus/` 提供公共 ABI 头文件、[C++ 辅助函数](../../include/nexus/protocol_plugin.hpp)和可选的公共模块源码。安装工具按用户提供的 SHA-256 核对文件，写入新的版本目录。离线表单使用同目录的 `plugin.json` 生成 KDL 片段。字段格式见[安装与编辑工具](../../tools/plugin-sdk/README.md)。

每个目标平台单独编译。使用支持 C++26 命名模块和 `import std;` 的工具链，向编译器提供 SDK 的 `include` 目录。插件可以引用自己的模块、标准库、选用的 SDK 单元和显式声明的第三方库。所需的 C++ 运行库与第三方依赖由插件构建和分发方负责。不要引入宿主私有头文件、编译器模块文件、对象文件或未公开的链接符号。

[随包模块声明](../../plugins/plugins.toml)生成源码和平台清单。仓库中的[随包构建脚本](../../scripts/build-protocol-modules.py)从[平台清单](../../packaging/protocol-modules.list)选取目标，从[构建声明](../../plugins/plugins.list)取得源码目录、静态构建功能名以及 SDK 模块和第三方依赖。SDK 模块 `plugin.sdk.bytes` 提供 Base64、定长十六进制和敏感缓冲区工具。Snell 声明 `argon2`。插件需要在运行时使用另一个协议模块时，另通过 `requires_modules` 声明。[SDK 字节工具](../../include/nexus/bytes.cppm)

### 编写入口

随包模块把入口放在 `plugin.cppm`，模块名为 `plugin.<标识>`。其他接口单元为 `plugin_*.cppm`，名称在同一模块名前缀下。实现单元为 `plugin_*.cpp`。在全局模块片段包含 SDK 头文件，再声明模块并导入所需单元。独立作者可用自己的构建系统完成相同的编译与链接。

下面摘取[SSH 入口](../../plugins/proxy/ssh/plugin.cppm)的描述符写法。示例假定本模块已定义持有配置的 `ssh::Configuration` 和实现复用工厂的 `ssh::multiplex`。该出站由复用表的 `prepare` 创建配置，根表负责释放配置。

```cpp
module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_multiplex.h>
export module plugin.ssh;
import std;

// 本模块在此定义配置类型、回调和 nx_multiplex_v1 表。

NX_PLUGIN_ENTRY(ssh) {
    static constexpr nx_extension extension{NX_MULTIPLEX_EXTENSION, &ssh::multiplex};
    static constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI,
        .size = sizeof(nx_protocol_v4),
        .capabilities = NX_OUTBOUND,
        .release = [](void* config) noexcept {
            delete static_cast<ssh::Configuration*>(config);
        },
        .extensions = &extension,
        .extension_count = 1,
        .name = "ssh"
    };
    return &descriptor;
}
```

动态库只导出 `nexus_protocol`。宏 `NX_PLUGIN_ENTRY(id)` 提供 C 链接和平台导出属性。编译时定义 `NEXUS_STATIC_PLUGIN` 后，同一个宏生成 `nx_builtin_<id>`，使多个静态入口可以共存。宏参数要能构成 C++ 标识符。根表中的 `name` 给出实际的模块标识。

### 选择角色与工厂

先确定角色，再按数据语义和宿主提供的承载选接口。角色位声明了允许的用途。还需要提供该用途对应的工厂、运行回调和清理回调。具体功能受宿主构建和所选承载限制。

| 场景 | 角色 | 工厂或能力 |
| --- | --- | --- |
| 普通有序流，握手后可继续编解码 | `NX_INBOUND`、`NX_OUTBOUND` | `nx_configure_v1.configure` 创建配置，根表提供 `open`、`handshake`、`close`，或使用 `nx_transport_v1` 创建已连接流上的状态 |
| 只做出站握手，或在已认证承载上准入 | `NX_OUTBOUND` 或 `NX_INBOUND` | [`nx_setup_v2`](../../include/nexus/protocol_plugin.h)、[`nx_admission_v2`](../../include/nexus/protocol_admission.h) |
| 持续过滤、顺序复用或利用 TLS 握手 | 流角色 | [`nx_keyed_v3`](../../include/nexus/protocol_keyed.h)、[`nx_stream_pool_v1`](../../include/nexus/protocol_pool.h)、[`nx_exchange_v1`](../../include/nexus/protocol_secure_stream.h) |
| 同一物理连接上的并发子流或 HTTP 交换 | 流角色 | [`nx_multiplex_v1`](../../include/nexus/protocol_multiplex.h)、[`nx_http_stream_v1`](../../include/nexus/protocol_http.h) |
| 加密流中的可复用子流承载 | `NX_TRANSPORT` | [`nx_multiplex_transport_v1`](../../include/nexus/protocol_multiplex_transport.h) |
| 一个或多个 HTTP 请求承载逻辑字节流 | `NX_TRANSPORT` | [`nx_http_channel_v3`](../../include/nexus/protocol_http_channel.h) |
| QUIC 应用、逻辑流和带地址数据报 | 按角色和承载选择 | [`nx_quic_profile_v1`](../../include/nexus/protocol_quic_profile.h)、[`nx_quic_application_v1`](../../include/nexus/protocol_quic_application.h)、[`nx_quic_tunnel_v1`](../../include/nexus/protocol_quic_forward.h) |
| IP 包端口或用户态端点 | `NX_ENDPOINT` | [`nx_ip_port_v1`](../../include/nexus/protocol_ip.h)，共享身份另加 [`nx_endpoint_control_v1`](../../include/nexus/protocol_endpoint.h) |
| 长期服务、管理命令或监听 | `NX_SERVICE` | 根表 `nx_service_v1`，按需组合 [`nx_control_v1`](../../include/nexus/protocol_control.h)、[`nx_service_listener_v2` 或 `nx_service_active_v1`](../../include/nexus/protocol_services.h) |
| 控制面 HTTP 子路径 | `NX_SERVICE` | [`nx_control_http_v1`](../../include/nexus/protocol_control_http.h) 扩展表，按挂载显式授予 `nx_listener_users_v1` |

宿主在绑定时按角色选择工厂。普通流入口中，出站握手、密钥过滤、复用和 TLS 交换这几种配置工厂不能同时命中。控制服务和被动监听服务也有各自的准备入口。同一库需要两个不同的实现时，可用具名选择器返回不同的描述符。[Trojan](../../plugins/proxy/trojan/plugin.cppm) 展示了同一个描述符分别提供出站握手和入站准入，[Tor](../../plugins/service/tor/plugin.cppm) 展示了出站与服务组合。

流的 `transport "xhttp"` 通过模块 ID 绑定独立的 XHTTP 描述符。宿主负责 HTTP 版本、对端、TLS 和 HTTP 会话，插件在准备阶段检查路径和协议选项，并负责请求、配对、上传序列与池策略。配置中使用此传输的流仍单独选择代理模块。带有旧 HTTP 通道表的代理描述符会在装载时被拒绝。

## 使用

顶层 `libraries` 每个配置文件只声明一次。每项用 `-` 开头，带一个本地别名和一个来源。`module` 通过模块 ID 选择随包共享库或已注册的静态描述符，`path` 通过绝对路径选择外部共享库。别名不能重复、包含点或占用内建类型及保留名。以 `default-` 开头的名称也保留。宿主和 SDK 表单使用同一份保留名声明，裁剪某项功能后仍保留对应名称。别名可与描述符的 `name` 不同。同一路径可有多个不同别名。仅声明未引用的库不会加载。

迁移配置时，将条目开头的 `library` 改为 `-`，将来源属性 `builtin` 改为 `module`。原有的别名和 `path` 可原样保留。

下面是 Linux 本地配置片段，假定已安装与上述 SSH 描述符相符的共享库。实例的公共拨号参数交给宿主，`options` 里的字段由模块校验。请用从可信渠道取得的 SSH 主机密钥指纹替换示例占位符。

```kdl
libraries {
    - "gateway" path="/opt/nexus/modules/nxd-ssh.so"
}
outbounds {
    gateway "upstream" {
        server host="gateway.example" port=22
        options {
            user "operator"
            password-file "/run/nexus/gateway.password"
            host-key-sha256 "SHA256:REPLACE_WITH_THE_TRUSTED_HOST_KEY_FINGERPRINT"
        }
    }
}
```

### 同库多协议和静态注册

嵌入应用在启动或检查配置前调用 [`nexus_core_register_protocol(descriptor)`](../../include/nexus/core_c_api.h)，传入进程生命周期内有效的描述符并检查返回值，成功为 0。注册只在当前进程生效。库已被使用、名称重复或保留、根表无效时不能用新描述符覆盖。

省略协议后缀使用入口表。`库别名.协议名` 调用一次 `select_protocol` 选择具名描述符。下例假定嵌入应用已注册 `acme_transport`，该库为 `relay` 选择器提供结构化配置工厂。

```kdl
libraries { - "local" module="acme_transport"; }
outbounds {
    local.relay "upstream" {
        server host="gateway.example" port=443
        options "client"
        tls { server-name "gateway.example"; alpn "relay"; verify #true; }
    }
}
```

启用出站 TLS 后，宿主先完成证书验证和所需的 ALPN 协商。出站默认提供 TCP。`udp #true` 要求描述符提供 `NX_DATAGRAMS` 以及适用于所选承载的数据报路径。支持原生数据报的密钥过滤出站可改用 `udp-mode "native"`，不能同时设置 `udp` 或套用流 TLS。流内数据报和原生 UDP 分别保留各自的地址、边界和零长度语义。

### 装载与更新

- 支持外部插件的 Linux glibc、macOS 和 Windows 构建允许显式绝对路径。动态库需匹配目标平台和架构。Android 只加载签名包内的库，iOS 通过静态描述符接入。两端都拒绝外部路径。
- [加载器](../../src/protocols/module_loader.cppm)缓存文件、加载句柄、安装名与协议选择结果。系统加载器把两个路径解析到同一映射时，宿主只调用一次入口。选择失败和装载失败也会缓存。插件回调期间不持有注册表锁。
- 升级时使用新的版本目录，排空并重启受影响的进程。不要原地覆盖活动映射。配置释放时只销毁该实例的资源，库保持加载至进程退出。仅更改配置时要允许旧会话和新候选配置同时存在。

## 配置与凭据

宿主解析实例名、监听或拨号、公共承载、上游依赖和路由。协议的参数、身份规则、握手和状态机由模块负责。先看所用配置工厂的函数签名，再决定如何读取 `options`。

| 工厂形参 | 插件看到的输入 |
| --- | --- |
| `const nx_options_v1 *`，或 `nx_http_config.options` | 在本次回调有效的结构化视图。没有配置时节点数为零。通用转换将非空原始文本映射为一个无名节点的唯一字符串参数。要求结构化输入的角色可提前拒绝文本 |
| `nx_configure_v1.configure`、`nx_setup_v2.prepare`、`nx_admission_config.options` | 统一借用 `nx_options_v1`。同一张根表可为不同角色声明独立的配置工厂 |
| `nx_keyed_v3.configure` | 除结构化选项和资源句柄之外，可按 `max_keys` 要求宿主提供有序的 `nx_key_view` 密钥视图。宿主读取 `options` 外声明的 `host-key-file`，去掉一个末尾 LF 或 CRLF，再严格解码 Base64 |

### 结构化选项

通用流、通用服务和需要通用配置的受管端点用 `NX_CONFIGURE_EXTENSION` 发布配置工厂。将表加入该描述符的扩展目录，并提供对应的根表 `release`。下面的片段假定插件已定义返回配置指针的 `configure` 函数。

```cpp
void* configure(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options) noexcept;
static constexpr nx_configure_v1 factory{NX_CONFIGURE_ABI, sizeof(nx_configure_v1), configure};
static constexpr nx_extension extensions[]{{NX_CONFIGURE_EXTENSION, &factory}};
```

迁移旧插件时保留 `nx_protocol_v4`，将 `reserved_configure` 留空，删除旧的选项格式能力位。宿主会拒绝仍填写旧文本回调的描述符。仅握手、请求准入和密钥过滤扩展分别升级到 `nx_setup_v2`、`nx_admission_v2` 和 `nx_keyed_v3`，需要用新头文件重新编译。宿主会在装载时校验扩展版本和必需回调。

[`protocol_options.h`](../../include/nexus/protocol_options.h) 声明节点、属性、值和文件访问接口。先调用 `nx_options_valid(options)`，再遍历 `nodes[0..count)`。每个 `nx_option_node` 包含名称、可选类型标注、位置参数、属性及子节点。节点有序，同名节点可以重复。参数和属性各自保留顺序。KDL 解析器对同一节点的同名属性保留最后一个值，需要重复表达时使用多个节点。

通用 TCP 出站工厂可在 `nx_options_has_server(options)` 为真时读取 `server_host` 和 `server_port`。两者来自出站的 `server`，主机名保留解析前的写法，端口使用宿主字节序。主机名仅在本次配置调用期间有效。每条流的实际目标由握手接口另行提供。依赖此信息的插件在缺少字段时应拒绝配置。

`nx_option_text` 用 `data` 和 `size` 表示长度限定的字节序列。不得依赖末尾 NUL。没有类型标注时 `tag.data` 为空。读取联合体前检查 `kind`。字符串和超出原生范围的数字分别用 `NX_OPTION_STRING` 和 `NX_OPTION_NUMBER` 标记，两者都使用 `text`。其余类型为 `NX_OPTION_NULL`、`NX_OPTION_BOOL`、`NX_OPTION_INT`、`NX_OPTION_UINT` 和 `NX_OPTION_FLOAT`。

按协议规则拒绝未知字段、非法标注、参数个数错误和不允许的重复项。只报告字段名，例如 `nx_options_error(options, "password-file")`。用 `nx_options_error_at(options, node.name)` 可传长度限定的字段名。共享凭据的策略发生冲突并要求重启时用 `nx_options_conflict`。这些辅助函数返回 -1，返回指针的工厂还要显式返回空指针。不要把路径、值、完整 KDL、远端文本或凭据传入诊断。

### 文件和密码

KDL 节点名或属性名以 `-file` 结束时，结构化选项中的字符串值会获得文件编号。用该值的 `file` 定位授权，缺少授权时为 `NX_OPTION_NO_FILE`。宿主按需读取本地绝对路径的常规文件。模块不能给文件回调传入自选路径。KDL 原值仍可能包含路径，切勿记录。配置回调返回后，文件内容、选项节点及其上下文全部失效。

- `nx_options_file(options, &value, &bytes)` 成功返回 0，借用 1 至 1,048,576 字节，保留所有行尾与二进制内容。
- `nx_options_password` 使用相同参数，接受 1 至 255 个可打印 ASCII 字节。去掉一个末尾 LF，Windows 还会去掉末尾 CR。二进制密钥或采用其他行尾约定的协议应使用原始字节接口。
- `nx_passwords_v1.digest` 用编号读取分配的密码文件。去掉一个末尾 LF 或 CRLF 后，输入须为 1 至 4096 字节。`NX_SHA224` 的输出为 28 字节，`NX_SHA256` 为 32 字节。仅摘要来源不提供原始内容。模块须在所有退出路径清除临时派生值。
- `host-password-file` 位于 `options` 外。出站握手的 `NX_SETUP_PASSWORD` 请求准备期摘要。使用 `NX_HOST_AUTH` 的通用配置可通过宿主长期持有的 `host->auth->verify` 校验候选密码，只有返回 1 才表示通过。按工厂声明选取凭据来源。
- 需要跨会话递增的持久化计数器时，`nx_options_counter` 可为已分配的可读文件取得独立 `nx_counter_v1`。名称只允许 ASCII 字母、数字、下划线和短横线。打开时取初始值和持久化值的较大者，不递增。调用 `try_next` 成功写入下一值后返回 0 并交付原值，1 表示锁忙，负数表示失败。文件 I/O 为同步操作。排空使用者后调用一次 `release`，后续配置失败时也需释放。

## 实现

### 描述符、依赖和内存所有权

宿主要求版本为 `NX_PROTOCOL_ABI` 且长度至少为 `sizeof(nx_protocol_v4)` 的完整根表。描述符、扩展目录、名称和回调必须在进程生命周期内保持有效。检查每个可选表的版本、覆盖到目标字段末尾的长度和必需回调。例如，读取 `host->keys` 前可以使用 `nx_host_keys(host)`。需要新增兼容字段时在表尾追加，改变既有字段语义或布局时变更版本。

根表的 `name`、具名选择器和运行时依赖名均为 1 至 255 个 ASCII 字母、数字、下划线或短横线。随包模块的根标识须与安装名相符，选择器返回的描述符须与所选协议同名。`requires_modules` 指向 `requirement_count` 个 `nx_requirement`，每项给出安装名和非零能力掩码。依赖不能指定文件路径。宿主检查根表和所选描述符的依赖，拒绝缺失能力、重复声明和依赖环。

配置阶段可用 `host->dependency(self, name, required)` 获取显式声明且已绑定的依赖，`self` 为声明依赖的描述符。请求的能力须包含在声明中。例如 [Tailscale](../../plugins/vpn/tailscale/plugin.cppm) 通过 `{"wireguard", NX_ENDPOINT}` 声明所需端点。对方提供的协议私有扩展仅由明确依赖它的模块消费。宿主只需理解公共角色和能力。

扩展目录条目为 `nx_extension{name, table}`。名称区分大小写，建议使用发布者前缀。表的前两个成员为 `uint32_t version` 和 `uint32_t size`。同名不同版本可以共存。用 `nx_protocol_extension(api, name, version)` 查找后调用对应校验器，或使用适用于单参数校验器的 `nexus::plugin::extension`。在配置时缓存选定的表，避免逐帧检索。

| 对象 | 有效期和释放责任 |
| --- | --- |
| 选项、输入报文与同步缓冲视图 | 默认只在提供它的回调内有效。保留内容时复制必要字节，只有明确约定的租约和跨调用视图可以延长有效期 |
| 配置和宿主能力表 | 配置可由多个工作线程共享。成功创建后由创建它的模块按对应工厂的 `release` 或 `destroy` 约定释放。宿主服务表最迟用到配置释放完成 |
| 物理会话、逻辑流与工作线程状态 | 在所属执行器上操作。先停止准入并排空在途操作，再释放子流、物理会话、工作线程状态和配置 |
| 异步任务、租约与回调上下文 | 非零任务编号对应一次延迟完成。即使请求取消也须保持用户上下文有效至完成，按实际完成前缀推进，最后归还租约 |
| 不透明句柄 | 只交回创建者提供的回调。调用方不得解引用、猜测对象布局或跨库释放 |

跨界仅使用 SDK 定义的 C 类型和函数表。模块内部可以用 RAII 和协程管理自己的对象。不要跨界传递 STL 容器、C++ 引用、宿主执行器、协程句柄或异常。回调内捕获可能抛出的异常并按表的错误约定返回。只有成功交付的对象才转移相应的释放责任。配置和准备阶段不启动网络流量，失败时逆序撤销本次已获取的资源。

通用工厂接收只读的 `nx_host_v1`。`monotonic_ms()` 用于计算时间间隔。`secure_random(out, length)` 成功返回 0，失败时丢弃整个输出。需要运行时或实例认证时使用本配置收到的宿主表。密钥服务的基础宿主表只提供进程级能力。

### 宿主加密服务

通过 `host->crypto` 使用可选的 `nx_crypto_v1`。先检查 `host->size >= offsetof(nx_host_v1, crypto) + sizeof(host->crypto)`，仅创建和释放上下文时用 `nx_crypto_v1_has_keys` 检查到 `destroy` 为止的字段。使用全部 v1 服务时用 `nx_crypto_v1_valid` 检查表长、版本与所有必需回调。宿主复用 BoringSSL，插件无需链接它。

- `create` 创建可复用的密钥上下文。AES-128-GCM 使用 16 字节密钥，AES-256-GCM、ChaCha20-Poly1305 和 XChaCha20-Poly1305 使用 32 字节密钥。用完必须调用 `destroy`，且要在插件释放配置前完成。
- `seal` 和 `open` 直接改写 `nx_buffer` 的负载和长度。加密需留 16 字节尾部空间。XChaCha 使用 24 字节 nonce，其他算法使用 12 字节。协议负责确保同一密钥下每次加密的 nonce 唯一。认证失败时丢弃整块数据。
- `hkdf_sha256` 按 RFC 5869 派生 1 到 8160 字节，输入和输出不得重叠。用 `cleanse` 清除插件持有的临时密钥材料。

需要共用密钥操作时，包含 [`protocol_keyed.h`](../../include/nexus/protocol_keyed.h)。`nx_key_services_base_valid` 检查基础前缀，`nx_key_services_valid` 检查到 `tls10_prf` 的必需字段。会话密钥、分组密钥和流式摘要等句柄在插件内部可由 RAII 对象托管，析构器必须调用创建它的表提供的销毁函数。模块也可使用显式链接的第三方库，库内的私有密钥对象不能跨过 ABI。

宿主可在表尾提供签名服务。准备配置时用 `nx_key_signing` 取得经过版本、长度和函数指针检查的 `nx_signing_v1`。旧宿主或裁剪构建可以不提供该字段。缺少必需操作时，插件应拒绝该配置并说明原因。

签名表接受 PEM、Ed25519 种子、P-256 标量或 RSA 参数。导入后插件可立即清除输入。私钥句柄支持并发签名，最后一个使用者通过同一张表的 `destroy` 释放它。传入原始消息，Ed25519 的摘要参数为 0，P-256 使用 SHA-256 和 64 字节的 IEEE P1363 签名，RSA 使用 SHA-256 或 SHA-512 和 PKCS#1 v1.5。SSH 的 OpenSSH 容器、算法协商、消息编码和主机指纹策略由 [SSH 插件](../../plugins/proxy/ssh/)处理。

准备配置时用 `nx_key_openssh_chacha20_poly1305(keys)` 获取可选的 `nx_openssh_chacha20_poly1305_v1`。它检查密钥表尾字段是否存在、子表版本是否为 `NX_OPENSSH_CHACHA20_POLY1305_ABI`、表长和两个回调。返回空指针时，SSH 默认仅协商 AES-GCM，显式指定 `chacha20-poly1305@openssh.com` 会报告 `cipher` 配置错误。

两个操作都借用当前方向的 64 字节密钥（正文密钥在前，长度密钥在后）和主机字节序的 32 位包序号。密钥、可写报文与输出长度的存储范围须互不重叠。插件管理填充、包序号和换钥，同一密钥下不得重复使用发送序号。

- `seal_packet` 接收恰好一个包。先写入 4 字节大端正文长度和包含填充的正文，末尾预留 16 字节认证标签。成功时就地加密长度和正文，写入标签并返回 `NX_READY`。
- `open_prefix` 接收连续输入及正文长度上下限。返回 `NX_READ_PREFIX` 时，`*packet_size` 是所需总长度，头部未齐时为 4，读齐头部后包含头部、正文和标签。保留已有输入和序号，补齐后再调。返回 `NX_READY` 时仅首包正文已就地解密，按 `*packet_size` 消费首包，保留其后数据。认证失败返回 `NX_KEY_AUTH_FAILED`，长度越界等错误返回 -1。未读齐和失败均保持输入原样。

认证标签与密文分开存放时，在准备配置时调用 `nx_key_services_has_detached` 检查可选的 `seal_detached` 和 `open_detached`。两个函数都使用 `host->crypto` 创建的上下文，负载输入和输出等长，可以原地处理。16 字节标签缓冲区必须与其他缓冲区完全分离。认证失败时 `open_detached` 返回 `NX_KEY_AUTH_FAILED`。

### 流握手与编解码

宿主建立底层流后创建会话，首次握手的 `received` 为零。出站读取目标，入站填写目标。所有步骤共用一次握手期限。每次回调都应重新读取当前缓冲区地址和容量。

| 握手结果 | 宿主下一步 |
| --- | --- |
| `NX_READ` | 从缓冲区起点读满 `count` 个字节，再调用握手 |
| `NX_READ_PREFIX` | 保留已有的 `received` 字节，追加一次非空读取，总长度上限为 `count`。必须满足 `received < count` |
| `NX_WRITE` | 从缓冲区起点发送 `count` 个字节，长度须为正且不能超过当前容量。写完再以空输入继续 |
| `NX_WAIT` | 按 `count` 毫秒异步计时，之后以空输入继续。需要已有截止时间，延迟须为正且小于剩余时间 |
| `NX_READY` | 完成握手。已连接流工厂可以用 `count` 交付已解码的前缀。纯握手出站要求 `count == 0` |
| `NX_FINISH` | 只用于声明了 `NX_LOCAL_SERVICE` 的入站。此前可用 `NX_WRITE` 回应，结束后不再创建出站 |
| 负数 | 拒绝握手，进入取消和清理流程 |

根表的 `handshake_capacity` 和 `result_capacity` 分别指定初始握手缓冲区与应答缓冲区大小，零表示 65,536 字节，最大为 65,536。可用 `handshake_limit` 允许读取时增长，非零值至少等于有效初始容量且不超过 131,072。增长后的缓冲区在下一次回调交付。写请求不能触发扩容。

编解码回调通过 `nx_io` 报告实际消费和写入长度。输出空间不足时返回 `NX_MORE`，每次必须有进展。消费全部输入后可返回 `NX_READY`。输入结束时 `final` 为 1，插件可输出尾帧或拒绝残缺输入。没有编解码回调的方向可直接转发。声明 `NX_DECODE_IN_PLACE` 时输入和输出共用独占缓冲，每次必须消费全部输入并返回 `NX_READY`，输出不得超过输入长度，EOF 时不得追加数据。

## 多角色与用户态端点

同一个库可同时声明 `NX_INBOUND | NX_OUTBOUND | NX_ENDPOINT`。宿主按配置实例传入角色，每个实例有独立的配置句柄。库可在内部共享不可变资源。以下端点示例假定外部库提供共享身份，并在结构化选项中读取 `mode`。入站的 `principal` 回调返回认证后的用户名，内核将其交给现有 `user-limits` 和流量统计。入站的 `result` 回调可以在目标拨号后生成原始应答。启用嗅探的路由可能先等待首包。流内 UDP 可通过 `NX_SOCKS_ADDRESS` 与 `NX_TRAILING_CRLF` 选择地址格式与帧尾。

```kdl
libraries { - "example" path="/opt/nexus/example-v4.so"; }
endpoints {
    example "mesh" {
        options { mode "mesh"; }
        mtu 1420
    }
}
```

可在路由或选择器中直接引用 `mesh`。普通用户态和系统端点都用 [`nx_ip_port_v1`](../../include/nexus/protocol_ip.h) 收发 IP 包。需要在首次拨号前报告状态、接收控制命令或派生出口时，在同一描述符上声明以下三个扩展。

| 扩展名 | 表 | 职责 |
| --- | --- | --- |
| `NX_CONFIGURE_EXTENSION` | `nx_configure_v1` | 通过 `configure(host, NX_ENDPOINT, options)` 创建身份，根表 `release` 释放配置 |
| `NX_IP_EXTENSION` | `nx_ip_port_v1` | `create` 接收身份或出口配置，`poll` 发布地址和接收数据，`send_ip` 提交一批完整 IP 包 |
| `NX_ENDPOINT_CONTROL_EXTENSION` | [`nx_endpoint_control_v1`](../../include/nexus/protocol_endpoint.h) | `network` 报告当前身份的地址与修订号，按需提供状态、命令和出口回调 |

共享身份仅支持用户态，MTU 为 1280 到 1500 字节。此时 `nx_ip_port_v1.prepare` 和 `udp` 都留空，`nx_ip_host_v1.io` 为空。需要宿主流、TLS 或 QUIC 的端点继续使用身份的生命周期任务域。每个工作线程独立发布 IP 租约，撤销也要递增租约修订号。身份的控制修订号可在离线期间对外显示为零，重新上线时必须大于上次在线的修订号。

共享身份可以从其他线程调用 `host->wake(host->context, generation)`。队列收到新包时唤醒对应工作线程，地址、可用性变化或永久失败时唤醒所有工作线程。先丢弃旧数据，再推进修订号，未完成切换的工作线程提交旧包时返回零。仅在所属线程的 `poll` 中发布新租约或用 `emit_ip` 交付收到的包。`create` 失败或 `stop(worker)` 返回前必须撤销唤醒并等所有在途唤醒结束。

迁移旧插件时将 v4 根表的 `reserved_endpoint` 和 `reserved_datagram` 留空。把旧的绑定和解绑逻辑移入 `create` 和 `stop`，释放工作线程状态放在 `destroy`。`send_ip` 统一接收单包和批量发送，`emit_ip` 直接借用接收队列的包视图。宿主在加载时拒绝仍提供旧数据包回调的描述符。

## 可选数据面扩展

- 检查表的 `size` 是否覆盖所需字段。使用 `nx_stream_v1` 的 `encode_block` 时，宿主将只读输入复制到可复用的可写块。插件可以在头尾预留区原地封装，只能修改内容、偏移和长度。不得保留、释放或替换底层存储。写半关闭时处理最终块。
- `nx_stream_v1.encode_into` 适合用只读输入直接生成帧的编码器。宿主加载配置时按表长选择回调，优先级为 `encode_into`、`encode_block`、`encode`。使用 `nx_stream_v1` 至少要提供前两者之一。每次输入最多 16384 字节，输出区与输入分离，容量为输入长度加 `headroom` 和 `tailroom`，从偏移零开始写入。回调应设置 `written` 并返回 `NX_READY`。宿主等待发送完成再复用输出区。
- 块编码器与流式 `encode` 均按会话维护状态。半关闭写端时宿主传入空输入和 `final=1`，可写出尾帧。编码错误、输出超长、发送失败或取消会关闭该写方向，避免再次提交已推进状态的数据。正常半关闭后仍可继续读取。

### UoT 数据报

[`protocol_datagram.h`](../../include/nexus/protocol_datagram.h) 为每帧携带目标地址的 UoT 流提供三个内联函数。它们不分配内存，也不依赖宿主符号。地址族 0 表示域名，4 和 6 表示二进制 IP，端口使用主机字节序。载荷可以为空，最长 65,535 字节。

带专用建链前言的数据报流通过 `nx_packet_preface_v1` 提供读写回调。宿主在装配时验证表，建立流时借出缓冲，并把未消费的尾部继续交给报文收发。Shadowsocks 和 AnyTLS 独立编译 SDK 的 UoT v2 前言，前言完成后沿用通用报文路径。[前言能力表](../../include/nexus/protocol_packet_stream.h)

- `nx_uot_read` 返回第一帧占用的字节数。返回零时保留前缀继续接收，负值表示格式错误。成功时 `nx_uot_view` 的地址和载荷都借用输入。单帧调用须确认返回值等于输入长度，批量调用按返回值逐帧推进。
- `nx_uot_size` 返回含地址和长度字段的完整帧大小。无效视图返回零。
- `nx_uot_write` 写入与输入不重叠的缓冲区。成功返回写入长度，视图无效或空间不足时返回零，保持目标区不变。批量输出空间不足时保留下一帧供后续读取。

这些函数只处理完整的非连接模式 UoT 报文。连接模式、SOCKS 地址格式、带 CRLF 的帧及 PacketAddr 仍使用各自的流解析路径。

### 按帧接收

固定长度头加可变正文的流可在 `nx_protocol_v4.records` 提供 `nx_record_v1`，与 `decode` 和 `NX_DECODE_IN_PLACE` 互斥。插件在 `configure` 检查 `host->size` 覆盖 `record_abi` 且值等于 `NX_RECORD_ABI`，否则拒绝配置，避免旧宿主直接透传密文。

1. 宿主收齐 `header_bytes` 字节后调用一次 `header`。插件校验头并给出准确的正文长度和输出长度。正文必须非空，输出允许为空。两者不得超过描述符声明的 `max_body` 和 `max_plain`。上限应按协议和实际可用内存设置。
2. 宿主收齐正文后调用一次 `decode`。插件必须完整验证并写满指定长度，成功返回零。输入、输出只在当前调用内有效。接收状态保存在会话中。
3. 完整帧直接借用输入，分片按实际到达的字节扩容。本次读取已有输出且余量不足时，先交付已有数据，下一次读取直接解码保留的帧体。只有新输出区也放不下整帧时才暂存明文，排空之前不再读取套接字。帧间 EOF 正常结束，帧内 EOF 或回调失败终止读取。同一批中已成功解码的数据先交付。

### 端点状态

`nx_endpoint_control_v1` 的必需前缀截至 `network`。该回调返回 1 时应提供至少一个有效地址和非零修订号，返回 0 表示暂时离线，返回负值表示永久失败。可选的 `status` 报告延迟、对端数、待登录和操作中状态。宿主调用时传入当前网络代次，无网络时传入 0。插件只读取线程安全的本地快照，不发起网络请求或改变登录状态。检查输出表的版本和长度，设置有效字段的标志。返回 1 表示数据有效，0 表示暂无数据或代次已改变。负值只影响状态报告，不关闭现有流。宿主始终从已验证的网络信息读取地址，状态表不接受任意文本或密钥。详见[控制接口](control-api.md)。

### 端点控制

`nx_endpoint_control_v1` 可同时提供 `actions` 位掩码与 `command` 回调。只声明实际支持的操作。宿主先检查管理员权限、实例和代次。回调接收单个操作位和预期网络代次，必须在提交前重新核对代次，立即返回 `NX_ACTION_ACCEPTED`、`NX_ACTION_BUSY`、`NX_ACTION_STALE` 或 `NX_ACTION_UNAVAILABLE`。不可等待网络或用户交互。

异步操作期间可通过状态回调报告 `NX_STATUS_PENDING`。取消只作用于当前配置实例的在途操作。宿主在工作线程解绑后、释放配置前调用一次可选的 `stop`，包括仅检查配置而未启动的实例。插件负责取消并回收任务，网络变更时唤醒已注册的工作线程。只提供状态查询的端点无需声明操作位。

### 共享身份和出口

`derive_exit` 接收父配置及长度限定的出口 ID。返回独立配置指针，失败时返回空指针。检查配置时也会调用，禁止在此阶段发起登录或拨号。每个视图复用父实例的运行时，单独解绑工作线程并释放视图配置。宿主保证最后释放父实例。禁止以视图为父再次派生。

```kdl
outbounds {
    reference "east-vpn" endpoint="mesh" exit-node="east"
    reference "west-vpn" endpoint="mesh" exit-node="west"
}
```

`exits` 使用回调同步枚举本地出口和选中状态，不能保留回调指针。`command` 接受 `NX_ENDPOINT_SELECT_EXIT` 和 `NX_ENDPOINT_PING` 时，目标是借用的字符串，异步执行前必须复制并检查其属于当前身份。其余操作的目标为空指针，长度为零。探测使用原有的取消、等待状态和延迟字段。网络变化时先清理旧队列，再推进网络代次并唤醒工作线程。通过 `NX_ENDPOINT_CLOSE_IDLE` 回收闲置连接，保留活动流和身份。

### 工作线程和异步任务

[`nx_lifecycle_v1`](../../include/nexus/protocol_runtime.h) 在配置检查时不会启动。运行时每个身份在每个活动工作线程上有一个任务域。不同工作线程可以并发。只在该域所属执行器的生命周期或完成回调内调用运行时，避免阻塞或重入。启用时调用 `start`，按给定网络代次提交工作。

- 异步提交返回零表示拒绝，不会有完成回调。每个非零任务编号恰好完成一次，完成回调不会在提交栈内同步执行。取消请求不转移用户上下文的所有权。
- 网络变化后旧代次先失效，宿主请求取消旧任务，再调用 `network_changed`。晚到的完成仍带提交时的代次。先处理实际完成前缀、归还租约、释放旧资源，禁止把旧连接交给新代次或重发已送出的数据。
- 停止时调用 `stop` 关闭准入并取消在途任务。等所有完成交付后，`drained` 是该任务域的最后一次回调。归还剩余租约并释放该工作线程状态。此后不能再使用任务域指针。

## 角色扩展

各类工厂都可以从公开头文件取得。以下引用的随包源码仅说明接口的用法。绑定时以实际描述符、所选平台、宿主功能和配置角色为准。

### 仅握手的出站

`NX_SETUP_EXTENSION` 返回 `nx_setup_v2`。出站用 `prepare(host, options)` 创建不可变配置，结束时调用描述符的 `release`。同一个出站不再提供 `open`、`handshake`、`transport` 或持续编解码回调。可同时提供下述入站准入接口。

协商后使用独立 UDP 套接字的出站可以提供 `nx_datagram_socket_v1`。宿主以无目标地址的 `NX_UDP` 开启关联，从握手暂存区取得远端数据报地址。宿主拥有控制流、受保护套接字和来源过滤。模块只写入可借用的首部缓冲，接收时报告来源与载荷偏移。TCP 握手结束后，应用数据沿宿主的流转发路径传输。[数据报套接字角色](../../include/nexus/protocol_packet_stream.h)

明文监听器可以通过 `nx_proxy_request_v2` 交替读取请求前缀、写回握手结果或提交目标。混合监听先把首字节交给模块的 `matches`，命中后按交互式请求处理。宿主提供凭据核验和用户配额，保留握手后预读的字节。路由或绑定结束时，插件将宿主结果编码成线格式。UDP 编解码与出站共用，宿主持有套接字和来源授权。[交互式请求角色](../../include/nexus/protocol_proxy_request.h)

- `requirements` 中的 `NX_SETUP_TLS` 要求通过验证的 TLS 承载。设置 `NX_SETUP_PASSWORD` 时需要 `host-password-file`。宿主通过 `options->passwords` 提供一个仅可取摘要的密码来源，此时 `options` 不能再声明其他文件。只能在准备期间调用，不能保存上下文或路径。宿主去掉最后一个 LF 或 CRLF，再校验 1 到 4096 字节的长度。模块必须清除临时摘要和配置中持有的派生值。
- `step` 使用 `NX_READ`、`NX_READ_PREFIX`、`NX_WRITE` 和 `NX_WAIT`，共享一个连接截止时间。`NX_SETUP_REMOTE_DOMAIN` 表示路由允许时可把尚未解析的域名交给对端。`words` 以 64 位字计，最多 8192。每次尝试从清零的交换区开始，仅允许存放值。每个 gRPC 子流有独立的状态和取消范围。流内 UDP 的 `destination` 在首个对端已知时包含其地址和端口，未知时地址长度和端口均为零。
- 返回 `NX_READY` 时 `count` 必须为零。宿主清除请求和临时区，直接转发底层流。Tor 出站与 Trojan 出站共用这个接口。

### 已认证流上的入站准入

对使用请求前缀准入的 TLS 入站，配置 `tls` 和 `authentication` 后，宿主从 [NX_ADMISSION_EXTENSION](../../include/nexus/protocol_admission.h) 取得 `nx_admission_v2`。`settings->options` 提供结构化选项，`settings->options->passwords` 仅支持取摘要，索引与 `settings->names` 一致。宿主另传入承载、ALPN 和回退配置。模块构造可跨工作线程共享的监听器，提供 ALPN 偏好。只有 `prepare` 成功才会调用 `destroy`，且恰好一次。

模块在 `step` 中解析从头开始的连续前缀。`NX_READ_PREFIX` 追加一次读取，`NX_READY` 给出认证后的用户索引、目标和消费长度。宿主按用户执行配额和路由，将同批到达的未消费数据优先交给业务。返回 `NX_ADMISSION_FALLBACK` 时，只有普通 TLS 连接可以回放原始前缀。目标索引必须属于配置中的回退列表或指向已配置的默认目标。超时、取消和读错误不会触发回退。

以下配置片段使用同一库的两个角色。假定该库提供以上 TLS 准入与纯握手接口，入站的用户密码文件和出站的对端密码文件相互独立。

```kdl
libraries { - "demo" path="/opt/nexus/example-v4.so"; }
inbounds {
    demo "entry" {
        listen host="127.0.0.1" port=8300
        authentication { user "local" password-file="/run/nexus/user.secret"; }
        tls { certificate-file "/run/nexus/server.crt"; private-key-file "/run/nexus/server.key"; }
    }
}
outbounds {
    direct
    demo "upstream" {
        server host="127.0.0.1" port=8400
        host-password-file "/run/nexus/upstream.secret"
        tls { server-name "proxy.example"; ca-file "/run/nexus/ca.crt"; verify #true; }
        udp #true
    }
}
routing { final "upstream"; }
```

所选角色支持时，可使用普通 TLS、WebSocket、HTTPUpgrade 或 gRPC 承载。选择 gRPC 时使用 `transport "grpc" { service-name "rpc"; authority "proxy.example"; }`，并协商 `h2`。握手和准入回调只处理其承载已经交付的字节。自带双向 HTTP 隧道的库使用 `transport "http-tunnel" library="/absolute/path/module.so"`。宿主把子树通过 `nx_options_v1` 交给插件，采用其返回的有界 HTTP 会话计划，在共享 H2 上提交首部、转发记录与结束元数据。插件可同时提供记录和隧道角色，通过公开 SDK 独立编译。[HTTP 隧道与记录契约](../../include/nexus/protocol_http_record.h)

### 密钥过滤、用户目录与数据报

`max_keys = 0` 表示不接受宿主解码的密钥，工厂通过 `options` 处理自己的字段。正值要求宿主借出 1 到 `max_keys` 份密钥，超限时在读取文件前拒绝。工厂返回后视图失效，保留的密钥须复制到配置拥有的存储并在释放时擦除。

Shadowsocks 的第一份密钥是用户密钥，后续身份密钥按从外到内排序。出站至多接受八份身份密钥，入站与 ChaCha20 均只接受一份主密钥。显式库配置可以使用标量方法名或 `options { method "2022-blake3-aes-128-gcm"; }`。带 `host-key-file` 的凭据监听器只接受一个方法名，宿主以该值、描述符和密钥共同标识 UDP 重放历史。

[`nx_keyed_v3`](../../include/nexus/protocol_keyed.h) 以 `configure(services, role, mode, options, resource, keys, count)` 准备配置。流状态由 `transport.open` 创建。工厂在配置阶段接收 `mode`，零表示只处理 TCP，`NX_PACKET_STREAM` 表示流内数据报，`NX_PACKET_NATIVE` 表示原生数据报。支持何种方式由表的 `modes` 指明。采用 `first_record` 时第一条记录的头部与解码回调单独提供。

- 原生数据报过滤器 `nx_packet_filter_v2` 每个关联有独立的 `open` 和 `destroy`。`encode` 借用目的地址及载荷，并将线格式写入宿主缓冲。宿主按地址字节数、载荷大小与 `overhead` 之和预留空间，上限 65535 字节。`decode` 原位解密，分开返回源地址及缓冲内的载荷窗口。两种回调都只可调整缓冲的偏移与长度。`NX_PACKET_DROP` 丢弃当前报文，负值终止关联。
- [`nx_listener_v1`](../../include/nexus/protocol_listener.h) 提供静态用户目录和动态覆盖层。静态用户优先，更新失败时旧快照继续生效。`nx_packet_listener_v2` 返回结构化的目的地址与明文窗口内的借用载荷。包监听器维护身份、重放历史、对端与流编号，宿主保管配额和租约。退役旧代次时不得把过期关联交给新用户。
- [`nx_packet_stream_v1`](../../include/nexus/protocol_packet_stream.h) 在双向字节流上区分共享通道、固定对端和逐包地址。只有 `NX_ASSOC_PAYLOAD` 标记表示交付数据报，长度为零依然是一个有效数据报。仅有 `NX_ASSOC_OPEN` 时只创建关联。非零发送事务须在整次写操作结束后通过 `finish` 完成一次，短写终止该流。
- 同一头文件的 `nx_stream_constraints_v1` 在绑定时给出 TLS、可移交流或其他承载要求。模块不能假定每种承载都能交出原始字节流。

### 顺序复用与并发子流

[`nx_stream_pool_v1`](../../include/nexus/protocol_pool.h) 用于按顺序承载多个逻辑会话的连接。逻辑 EOF 用 `NX_STREAM_EOF` 表达，物理 EOF 由 `final=1` 表达。只有双向逻辑会话结束且 I/O 排空后才调用 `park`。返回 1 表示能复用。下一次握手从 `received=0` 开始，继续使用原物理会话。模块保留认证和顺序状态，宿主按配置、工作线程、拨号策略、承载与网络代次隔离池。空闲状态也必须允许直接销毁。

[`nx_multiplex_v1`](../../include/nexus/protocol_multiplex.h) 用于同一物理会话上的并发子流。工厂给出连接池策略，宿主按 `worker`、`create`、`open` 或 `accept` 的层次取得工作线程、物理会话和子流。模块处理协议帧和通道控制。

1. `poll` 返回待写数据、已提交的最大票号、状态和下一次唤醒时间。模块须保持待写字节不变，直至 `commit` 或 `destroy`。宿主完整写出才调用 `commit`，写失败时排空并销毁连接。
2. `feed` 返回 `NX_READY` 表示消费全部输入，`NX_MORE` 表示消费非空前缀。返回 `NX_WAIT` 时宿主保留未消费后缀，等待空间或写完成。不可保存输入指针。
3. `open` 可以预留子流编号后等待确认。重试时重用已有编号。提交非零票号后，须等 `committed` 到达该票号。取消只影响指定子流，排空后调用 `release`。只有发生在业务数据发送前的失败才可按表的 `retry` 策略重试。
4. 使用可选的 `attach` 时，宿主保证从绑定到解绑期间读缓冲独占可写，插件只能追加到 `filled` 位置。传入空指针解绑后，不能保留读取器或其缓冲区。

### HTTP 流

外部插件出站将 `http-version "h2"` 或 `http-version "h3"` 和经过验证的 `tls` 放在 `options` 外，关闭 UDP。HTTP 流使用本承载的认证与连接设置。不要在此路径组合 `host-stream` 等任务域设置。提供选项时使用非空 KDL 块。

[`nx_http_stream_v1`](../../include/nexus/protocol_http.h) 的 `prepare` 接收版本集合、HTTP 认证能力、结构化选项与容量约束，输出头部和正文所需空间、超时及流控参数。只保留明确允许跨调用使用的宿主能力。配置由该表的 `release` 释放。

`nx_http_message` 单独表示伪头字段，普通头按到达顺序保留重复项。客户端从目标 authority 开始，服务端从完整头部开始。模块可以请求认证与配额检查、拨号、回复、转发或直接用有限正文结束。一个逻辑流的失败不应终止其他流。提供正文过滤时同时实现 `encode` 和 `decode`，读取支持原地操作和 EOF 最终调用。单个方向返回 `NX_HTTP_PASSTHROUGH` 后，宿主可绕过该方向的后续过滤。

### HTTP/1.1 升级传输

`transport "http-upgrade" library="module:websocket"` 可配置在流入站或出站上。允许使用外部库的平台也可指定绝对路径。`transport "websocket"` 与 `transport "httpupgrade"` 是内置模块 ID 的简写。

`NX_TRANSPORT` 描述符提供一种升级角色。直通升级实现 `nx_http_upgrade_v2`。带帧升级实现 `nx_websocket_upgrade_v2` 和 `nx_websocket_v3`。两种工厂都从 `nx_http_upgrade_options.options` 同步读取 `nx_options_v1`，并按各自的 `release` 回收实例。直通升级成功后交付底层流及预读字节。带帧代理传输通过 TLS 运行。检查一次完整帧首部即可根据调用方的容量和分片状态给出帧类型与后续操作。控制面和服务监听也可使用同一组表。[HTTP 升级表](../../include/nexus/protocol_http_upgrade.h) · [WebSocket 升级表](../../include/nexus/protocol_websocket_upgrade.h) · [帧表](../../include/nexus/protocol_websocket.h)

### 已连接流的公共工厂

`nx_protocol_v4.transport` 是可选的已连接流工厂指针。存在时按角色调用 `nx_transport_valid`。不支持的版本、表截断或缺少必需操作会使配置失败。没有连接工厂时，普通流角色使用根表的 `open` 和 `close`。

- 转发型入站和出站由宿主驱动。底层流就绪后调用 `open`，传入配置、角色、借用的出站目标和宿主单调时钟的绝对截止毫秒。入站目标为空。握手和收发沿用现有表。工厂返回空指针表示拒绝。每个成功创建的状态仅由模块的 `destroy` 释放一次。打开成功后，握手失败、超时或被取消时，宿主在销毁之前调用一次可选的 `interrupt`。该回调只通知中断，不能释放状态。
- 使用工厂时，握手返回 `NX_READY` 可以通过 `count` 交付缓冲区开头已经解码的业务数据。长度不得超过握手容量。宿主在下一次底层读取前按顺序消费这段数据，支持小输出区分次读取。身份、路由、结果反馈与半关闭沿用现有流程。
- 本地服务可通过 `accept_local` 接收宿主已经接受的 TCP 流。必须声明 `NX_INBOUND`、`NX_LOCAL_SERVICE` 和生命周期表。每个工作线程使用自己的作用域和网络代次。只在该回调及已有的生命周期、完成回调内使用运行时。返回 `NX_READY` 后服务负责通过 `runtime.tcp.close` 关闭句柄，其他返回值由宿主关闭。切网和停止时宿主统一回收。
- 本地接管保留连接配额，不提供普通转发的用户识别或路由反馈。不能同时配置用户限额、流编码、解码或握手。需要这些能力的协议应使用转发型工厂。

### TLS 交换

[`nx_exchange_v1`](../../include/nexus/protocol_secure_stream.h) 与根表的 `open`、`close`、块编码器及 `decode` 配合。宿主保管 TLS 实现对象和底层连接。客户端通过 `client_hello` 处理首个握手消息，证书验证和握手完成后才收到 `verified`。服务端用 `probe` 请求更多输入、透明转发至后端或进入双向交换。每次拨号前可用 `allow` 检查候选地址。

`transfer` 对当前方向的输入报告已消费长度，返回的帧可借用此调用的输入或模块持有的内存。宿主在同一方向下一次调用前处理完该帧。切换到最终目标后，`decode` 可能先收到一次空的非最终输入，用于交付提前到达的数据。

### 配置阶段的资源工厂

`nx_protocol_v4.resource` 是可选的 `nx_resource_v1`。通过 `nx_protocol_resource(api, scope)` 检查版本、字段长度、作用域和创建与销毁回调。返回空指针表示该能力不可用。回调不得阻塞或抛出异常。创建失败返回空指针。创建成功后，宿主必须使用同一张表的 `destroy` 释放一次。

- `NX_RESOURCE_BATCH` 只在创建线程有效，嵌套时按创建顺序的逆序释放。
- `NX_RESOURCE_LISTENERS` 可供同一实例的多个监听器和重载候选共享。Snell 用它保留重放窗口。创建失败时拒绝配置。宿主负责引用计数，工厂仅在构建入站时借用句柄，模块内的监听器持有各自所需的缓存引用。

此表只管理配置资源。仅有资源表的库不能直接作为流入站或出站使用。

### QUIC 应用与转发

[`nx_quic_profile_v1`](../../include/nexus/protocol_quic_profile.h) 从结构化选项产生共享配置和传输设置。[`nx_quic_application_v1`](../../include/nexus/protocol_quic_application.h) 每条物理连接创建一个应用状态。宿主在交付早期流之前提供 `nx_quic_port_v1`，随后传递握手、早期数据、超时、流事件、头字段和数据报。

- 端口 `write` 复制已接受的前缀。写入阻塞时等待可写或终止通知。`NX_QUIC_END` 只有在操作成功且输入全部被接收时才生效。接收时用 `credit` 表示已消费量，其余字节在消费后通过 `consume` 归还额度。不要保留借用的流描述符地址。
- [`nx_quic_forward_v1` 和 `nx_quic_tunnel_v1`](../../include/nexus/protocol_quic_forward.h) 在宿主转发与应用协议之间交付目标、子流或数据报关联。`NX_QUIC_BLOCKED` 表示未接受数据。数据报返回 `NX_QUIC_PENDING` 时，保持载荷有效直至 `accepted` 确认或 `cancel_send` 取消。同一物理连接同时最多持有一个这样的租约。
- 使用 [`nx_quic_ip_v1`](../../include/nexus/protocol_quic_tunnel.h) 时，模块把逻辑流绑定至 IP 链路，并按代次和地址租约修订号交付 IP 包。收到 `NX_QUIC_STOPPING` 后关闭准入，等待子流 I/O 和最后一批流通知完成再销毁物理连接状态。

此处由宿主驱动 QUIC 连接。下文任务域里的 `nx_quic_v1` 则由调用者负责数据报路径和连接推进，两种表的发送缓冲区有效期不同。

### IP 端口与链路代次

普通 [`nx_ip_port_v1`](../../include/nexus/protocol_ip.h) 端口通过 `prepare` 创建配置，[共享身份](#多角色与用户态端点)通过 `nx_configure_v1` 创建配置。两种工厂都禁止在准备阶段执行网络 I/O，由根表 `release` 负责释放。每个端口用 `create` 创建工作线程状态，第一次 `poll` 或 `udp.peers_changed` 后才能启动 I/O。`poll` 返回纳秒单位的下一次绝对单调截止时间，`UINT64_MAX` 取消计时。端口的 `stop` 先关闭准入，已接受的操作完成后再 `destroy`。

宿主用 `generation` 隔离工作线程的网络代次，模块用 `revision` 管理每次地址发布。`publish` 复制完整地址、路由和 DNS 快照。修订号从 1 开始，每次替换或撤销时递增。`NX_IP_WITHDRAWN` 撤销当前租约，旧修订号的数据包随即失效。设备、套接字保护、系统路由变更与恢复由宿主负责。

`send_ip` 和 `emit_ip` 返回已接受的连续包数。零表示背压或修订号已过期，负值表示永久错误。接收方不能重入反方向的包回调。可选的 `nx_ip_udp_v2` 将外层 UDP 包视图固定到对应的 `complete`，每个索引按顺序完成一次。`peers_changed` 依照配置中目标的固定顺序返回物理地址，地址族为零表示暂不可用。插件应保留该对端的前缀归属。使用旧版 UDP 子表的插件须迁移到这一回调后重新编译。需要异步读写时，`nx_ip_io_v1` 的调用者须将读写存储保留到完成回调。

服务端可用 [`nx_ip_listener_v1`](../../include/nexus/protocol_ip_listener.h) 管理对端租约和重协商。流编号零表示有对端地址的数据报，非零流编号对应宿主接受的 TCP 连接。通过 [`nx_tls_memory_v1`](../../include/nexus/protocol_tls_memory.h) 处理嵌入控制帧中的 TLS 时，模块负责控制帧分片和重传，宿主负责 TLS 握手、证书校验和记录层。参见 [OpenVPN 服务端配置](../configuration/endpoints.md#24-openvpn-server多客户端服务端端点)。

监听器用 `peer_id` 关联连接通知和在线控制。宿主用 `resolve` 返回的完整租约修订号排队发送 IP 包，地址重新分配后旧修订号立即失效。`deliver` 可以依次执行本地处理和 TUN 转发。需要在两者之间进行对端路由时，先请求 `NX_IP_DELIVER_LOCAL`，本地未消费且对端路由失败时再请求 `NX_IP_DELIVER_FALLBACK`。

### Mesh 端点

[Mesh 宿主](../../src/app/runtime/mesh/)要求同一 `NX_ENDPOINT` 描述符提供 [`nx_ip_port_v1`](../../include/nexus/protocol_ip.h) 和 [`nx_mesh_v2`](../../include/nexus/protocol_mesh.h)。启用 `mesh-endpoint` 后，第三方端点可在 `type="plugin"` 下选择 `transport "mesh"`。宿主负责监听、引导解析、身份文件锁与 TLS 信任设置，插件通过 `options` 接收协议字段。系统态另需 `mesh-system-tun`，默认接口名为 `nx0`。随包的 `type="tailscale"` 在系统态继续使用 `ts0`。

`nx_mesh_udp_batch` 检查宿主表的长度并取出可选 `nx_udp_batch_v1`。它在同一个已绑定且受保护的 UDP 套接字上就绪即处理。发送只提交返回的成功前缀，接收的空数据报及截断条目均占一个返回项。Tailscale 在 WireGuard 依赖提供 `NX_WIREGUARD_BATCH_EXTENSION` 时借给该端口批量表，缺任一能力时保留标量路径。[批量 ABI](../../include/nexus/protocol_udp_batch.h) · [WireGuard 依赖](../../include/nexus/protocol_wireguard.h)

`prepare` 后、`create` 前调用一次 `identify`。插件在 `create` 时从 `nx_ip_host_v1.extensions` 取得 `nx_mesh_host_v1`。通道使用 `channel` 和 `event` 声明计划并处理完成通知。共享身份的出口按配置顺序获得从 1 开始的索引，宿主用 `send_view` 发送指定出口的数据，默认路径继续使用 `send_ip`。切网时清理旧租约和未提交的数据，旧通道的完成通知不能更新新通道。

插件通过 `nexus.mesh.activity` 声明支持按需托管，并在配置要求持续在线时报告该约束。`nexus.mesh.state` 可在配置阶段恢复一个有界的私有注册记录。运行时通过 Mesh 宿主的可选 `state` 表将记录交给宿主原子写入。通过表长和 `NX_MESH_HOST_TLS_H2` 检查 TLS 通道的 h2 能力。证书操作 `cert_get`、`cert_store`、`set_txt` 成组提供。仅配置证书提供者时才要求该组操作。

可选的 `nx_mesh_quic_v1` 在宿主保护过的 Mesh UDP 套接字上创建 QUIC 客户端。插件提供 TLS 身份、ALPN 和拨号角色，驱动连接并按序发送产出的 UDP 数据报。宿主拒绝要求流式 detour 的角色创建直连 QUIC。流数据须保留到确认或连接销毁，数据报输入只在调用期间借用。

可选的 `nexus.mesh.dns-routes` 允许插件为匹配当前策略的 DNS 应答安装路由。插件校验提交时携带的策略代次，将记录交给端点线程并报告发布结果。宿主交付应答前等待该结果，系统 TUN 模式还会检查生效路由。DNS 取消、超时和配置撤回都会关闭应答票据。

`nx_mesh_http_v2` 复用宿主 HTTP/2 状态机。用 `submit` 和 `provide` 写入一个有限请求或分段上传，通过 `tx_consumed` 判断何时可释放借出的分段。用 `fields` 读取响应头和尾部字段，通过 `consume` 归还接收额度。读写半关闭各自独立。使用 gRPC 的插件负责消息分帧、压缩策略和应用状态码。旧 HTTP 子表须迁移到 v2 后重新编译。

`NX_MESH_TLS | NX_MESH_WEBSOCKET` 请求宿主通过 TLS 启动二进制 WebSocket，计划提供 `authority`、`path` 和消息长度上限。宿主处理分片、遮罩和 WebSocket 控制帧。可选 `nx_mesh_quic_v1` 复用任务域的 `nx_quic_op` 和缓冲区契约，插件通过受保护的 Mesh UDP 套接字推进指定对端的连接。

`nexus.mesh.dial-roles` 声明可独立配置 detour 的流通道角色。宿主在配置阶段验证 `channel-detour "<role>" outbound="<tag>"`，通道计划通过 `dial_role` 选择角色。未配置覆盖时沿用端点默认 detour。插件迁移到 `nx_mesh_v2` 后重新编译。

`nexus.mesh.paths` 提供按已选路径分类的计数。控制面在读取时只拷贝快照，插件不发起探测，也不输出对端身份。休眠或撤销路由后令快照代次为零。

### 服务

同一个库可同时声明 `NX_SERVICE` 和其他角色。带独立生命周期的服务用通用扩展 `nx_configure_v1.configure`、控制表 `prepare` 或监听表 `prepare` 创建配置。配置检查只准备和释放配置。运行时在管理执行器上调用 `start`，返回 `NX_READY` 后可选调用 `poll`，销毁前调用一次 `stop`。启动失败时插件自行撤销本次启动中取得的资源，宿主仍会释放已经成功创建的配置。诊断回调只接受数值，禁止输出凭据。

`nx_service_listener_v2` 在 `plan` 中声明需要查询的 Mesh 端点。宿主在监听器存续期间保活这些端点，只允许查询已声明的标签。旧监听子表须迁移并重新编译。

`nx_service_active_v1` 为一个服务实例提供一个管理执行器上的任务范围。`bind` 可绑定 TCP 监听句柄或检查时钟发布权限。全部服务准备完成后，描述符的生命周期 `start` 才允许接收、直连拨号和启动计时。需要本地解析的主动服务声明 `NX_SERVICE_NEEDS_LOCAL_DNS`，宿主按需初始化同一套本地 DNS 基础设施。切网保留监听句柄，等旧代次任务完成后调用 `network_changed`。停机关闭准入并取消任务，等 `drained` 返回后销毁范围，再调用服务根表的 `stop`。同时只选用主动、被动和管理命令三种服务表中的一种。

需要发布时钟偏移的主动服务声明 `NX_SERVICE_NEEDS_CLOCK_SOURCE`。配置通过 `clock-source` 显式授权。发布前检查 `nx_runtime_v1` 的表尾大小，使用当前任务范围和代次调用 `publish_wall_offset`。读取协议时间时用 `nx_key_wall_seconds`，宿主仅为自己的转发实例应用当前有效的偏移。[主动服务契约](../../include/nexus/protocol_services.h) · [运行时能力表](../../include/nexus/protocol_runtime.h) · [校时配置](../configuration/services.md#2-certificate-与时钟服务)

| 类型 | 运行约定 |
| --- | --- |
| [主动控制](../../include/nexus/protocol_control.h) | `open` 为每次管理操作创建独立状态。宿主按 `step` 返回的 `NX_WRITE` 或 `NX_READ_PREFIX` 处理 I/O。写完才能继续，收到完整响应时返回 `NX_READY`。失败诊断使用固定文本。无论成功、失败还是取消，排空后调用一次 `close` |
| [被动监听](../../include/nexus/protocol_services.h) | `plan` 给出监听、升级、容量与定时参数。`attach` 接收现有状态，`attached` 允许清除临时身份数据。`step` 返回 `NX_WAIT` 请求 HTTP 操作时保留请求的存储，直至恢复或关闭。每个成功的 `open` 对应一次 `close` |
| 本地接管入站 | 声明 `NX_INBOUND`、`NX_LOCAL_SERVICE` 和生命周期表，经 `accept_local` 接收流，或者在转发型握手中以 `NX_FINISH` 结束。该实例按入站角色绑定 |

### 共享控制面 HTTP

[`protocol_control_http.h`](../../include/nexus/protocol_control_http.h) 定义同步的 `NX_CONTROL_HTTP_EXTENSION`。服务描述符声明 `NX_SERVICE`，省略根表的 `service` 及主动控制表。无状态处理器只实现 `dispatch`。需要配置时，`prepare` 接收 `nx_options_v1`，成功后由同库的根表 `release` 释放配置。预检与启动共用这条路径。预检不启动服务，也不创建缓存。

用 [`control-http`](../configuration/services.md#12-listener-users-与-ssmapi) 在一个或多个前缀上挂载实例。宿主在路径段边界匹配，保留 `/v1` 和 `/metrics`，并在分派前处理 Host、Origin、CORS、Bearer 和请求大小限制。插件收到方法、去掉挂载前缀的原始路径、查询串和正文。根路径为 `/`，查询串不带问号。HTTP 请求头和缓存路径留在宿主。服务或挂载配置变更需要重新启动，普通监听器重载继续使用原有目录。

处理器在控制线程同步运行，先调用 `nx_control_http_request_valid`。需要严格解析 JSON 对象时，`json` 按 `nx_service_scalar` 读取具名字段，拒绝未知项、重复项、类型错误及溢出。`NX_OPTION_UINT` 使用 `unsigned_number`，字符串写入调用方的 `nx_buffer`。成功时调用一次 `reply`，传入状态码和 JSON 正文，待其返回零后返回 `NX_READY`。204 响应正文须为空。`max_reply_bytes` 为包含响应头的字节上限，零表示未设上限。所有视图、回调和目录指针仅在当前请求期间有效。

需要管理监听用户时，同时声明 `NX_CONTROL_HTTP_USERS`、配置 `users=#true` 和宿主的 `listener-users`。未授权的实例收到空指针，授权与能力不匹配则启动失败。用 `nx_listener_users_valid` 检查目录表。

| 操作 | 约定 |
| --- | --- |
| `upsert` | 用户名为 1 至 255 个可打印 ASCII 字节，排除空格与斜线。宿主复制 1 至 32 字节原始凭据。模式零允许创建或替换，`NX_USER_CREATE` 仅创建，`NX_USER_UPDATE` 仅更新。更新可按位指定保留启用状态和配额。换密钥使旧准入令牌失效，保留已有计量 |
| `remove` | 删除指定用户。用户不存在时返回 `NX_USER_NOT_FOUND` |
| `scan` | 空名称列出全部用户，具名查询只访问一个。访问器只读，不能重入目录。结果含启用状态、配额、本期流量和当前会话数。凭据只写。请求清零时，宿主暂存每个已读计数，仅在访问完成、响应未超限、分派成功且状态为 2xx 时提交。期间新增流量留到下一期，已用配额继续累计 |

[SSMAPI 插件](../../plugins/service/ssmapi/plugin.cppm)展示了完整的无状态实现。[宿主目录](../../src/relay/listener/listener_users.cppm)处理并发计量，[缓存](../../src/app/control_api/listener_user_cache.cpp)负责启动恢复、定时写入和排空后保存。原生库与宿主在同一进程内运行，仍需审核插件来源和权限。

## 运行时与分发

### 移动端分发

平台清单决定随包的协议范围。Android 的 `libnxd-<名称>.so` 由签名 APK 分发，宿主从应用原生库目录按需加载。iOS 将选定的描述符静态编入应用。模块更新随签名应用发布。管理进程中注册的静态描述符不会传递给另一个进程中的 `nxd`。

### 原生 UDP

[`nx_udp_v1`](../../include/nexus/protocol_runtime.h) 支持直连 UDP、批量收发和缓冲区租约。每个套接字可同时挂起一次读和一次写。操作完成前不得访问或归还正在使用的租约。启用套接字保护时使用异步打开接口。

`udp.dial` 创建绑定到单一远端的套接字，继承宿主绑定和保护策略。发送时可省略目标，显式目标必须与已连接对端一致。多对端监听使用 `listen` 或带本地地址的 `open_async`。发送批次可混合普通报文和多个 GSO 块，每块最多 64 段。只有已完成前缀的最后一块可能部分完成，按回调返回的字节数推进。接收遇到截断应报告失败，已就绪的单个报文无需等待凑满一批。

### 宿主任务域中的 TCP 与批量缓冲区

从 `nx_runtime_v1` 表尾读取 `pool`、`tcp` 和 `udp` 的扩展前先校验字段末尾偏移、子表版本和大小。只在当前工作线程的任务域回调中使用。插件无需保存 C++ 对象或管理事件循环。

- `nx_pool_v1` 一次租借或归还 1 到 32 个缓冲区。单块最多 65536 字节。批次失败时没有任何所有权转移。提交后直到完成回调开始前禁止访问或归还。UDP 与 TCP 共用租约。
- `nx_tcp_v1` 提供本地监听、接收、直连 IP 拨号、分散读写、写半关闭与关闭。一个监听器最多挂起一个接收，每个流可同时挂起一次读和一次写。拨号沿用宿主直连套接字策略，配置保护路径时异步等待系统确认，超时或拒绝时关闭连接。
- 读入各块尾部的可用空间，写出有效载荷。回调的字节数是已完成前缀，即使出错也要推进视图。遇到 `NX_TASK_EOF` 仍可向对端发送。切网时旧代次的监听器和流关闭，未完成任务返回 `NX_TASK_STALE`。
- `read` 和 `write` 允许部分完成。需要整批读写时先用 `nx_tcp_has_exact_io` 检查扩展，再调用 `read_exact` 或 `write_all`。一次提交只触发一次完成回调，整批共享一个截止时间。读满所有块的尾部空间或写完所有有效载荷后返回 `NX_TASK_OK`。提前 EOF 返回 `NX_TASK_EOF` 和已读长度，失败时只确认已完成的前缀。隧道写失败时必须关闭连接，不能重试未确认的部分。两类接口共用读写槽和缓冲区租约。
- `nx_udp_v1.listen` 接收明确的本地 IP 和端口，不能覆盖宿主已指定的源地址或端口。传入端口 0 可由系统分配。现阶段仅提供无 scope ID 的地址。

### TCP 独占复用

配置时通过 `nx_tcp_has_reuse` 检查 `nx_tcp_v1` 的可选尾字段。宿主保管流，插件保管协议状态，按身份、目标、底层出站和网络代次隔离。只能在协议确认一个逻辑会话完整结束后归还。多个并发子流继续由协议层复用。

- `park` 接收当前代次、活动流编号、正数空闲毫秒数、可选回收回调及上下文。成功时返回一次性凭据，原编号立即失效。失败返回零，所有权不变。监听器、尚未完成接管的本地流、存在在途读写、已半关闭、已见 EOF 或发生过操作错误的流不能归还。
- `resume` 消耗凭据并返回新的流编号。失效或过期时返回零。成功时插件继续使用原有协议状态，宿主不重放数据。借回时对端仍可能已断开，必须处理下一次读写错误。
- `discard` 主动丢弃空闲流。丢弃、到期、切网、内存回收和停止都会让未取回的凭据失效。宿主对每个未成功取回的有效凭据调用一次已注册的 `retire`。回调可同步发生，仅用于释放插件状态，不得调用宿主。空闲期间仍占用连接配额并计入 `tcp_handles`。

### 按策略拨号与保护

`tcp.route` 接收域名或二进制 IP，复制目标后使用当前路由快照、DNS 和出站。规则需要嗅探时，此时还没有首包，按无载荷处理。拒绝规则、回到发起插件自身的出站或其绕行链都会令拨号失败。路由流沿用宿主流量统计。隧道每次可以只处理第一个块，按完成字节数推进。写入失败时关闭隧道，不要重发可能已经送出的前缀。需要发送协议结束帧时使用异步 `tcp.finish_write`，写侧关闭后仍可读。

`tcp.dial` 使用与原生流相同的物理拨号流程，继承宿主直连的接口选择和套接字保护。目标端口为零、未指定地址及映射到 0.0.0.0 的 IPv6 地址会在提交时被拒绝。已接受的 TCP 建连任务只回调一次。切网导致的 `NX_TASK_STALE` 优先于主动取消的 `NX_TASK_CANCELLED`，两者都不会发布流句柄。连接完成时已超过期限也不会交付新句柄。读写完成仍需处理实际传输的字节数。

Linux 与 Android 的 `protect-path` 使用异步 Unix 套接字握手，等待时间取剩余期限和 250 毫秒中较短者。只有收到成功确认后才连接或交付 UDP 句柄。配置保护时使用 `udp.open_async` 或 `udp.dial`，同步 `open` 和 `listen` 会拒绝请求。调用前按字段末尾偏移检查表长。

### 共享出站、认证与统计

使用通用任务域时，插件配置中的 `host-stream "carrier"` 绑定名为 `carrier` 的具体出站。放在与 `options` 同级的位置。仅支持声明 `NX_HOST_STREAM` 且提供生命周期回调的入站、出站或端点插件。不能引用组、拒绝出站或形成依赖环。

- `tcp.connect` 只用指定出站。它跳过普通分流规则，适合插件自身的上游连接。未绑定时提交返回零。连接失败不会回退直连。需要按规则转发流量时用 `tcp.route`。
- TLS 和代理认证沿用该出站配置。通过 HTTP/2 或 HTTP/3 CONNECT 拿到的是字节流，TLS 保护范围到代理为止。需要验证最终目标时，配置下文的 `host-tls`。插件不能从流句柄提取 QUIC 会话或发原生 QUIC 数据报。
- 除上文 `NX_SETUP_PASSWORD` 的准备期摘要外，声明 `NX_HOST_AUTH` 的插件还可配置 `host-password-file` 绝对路径。宿主按配置读取密码并提供只读 `host.auth`，未配置时为空。插件调用 `verify` 校验候选密码，返回 1 才表示通过。插件负责拒绝未认证请求。此接口不会向插件返回密码，也不能隔离同进程原生代码。
- `runtime.snapshot` 在所属执行器回调内读取当前任务域的 TCP 和 UDP 载荷字节、句柄与待完成任务数。包含本次完成的有效前缀，TCP 句柄包含监听器，待完成数不含当前回调。切网保留累计值，新任务域从零开始。它与全局流量统计可能覆盖同一连接，不能相加。

访问新增表尾前检查表大小和指针，验证器还要检查 `NX_AUTH_ABI`。不要跨配置保存认证对象。

### 目标端 TLS

插件同时声明 `NX_HOST_STREAM` 与 `NX_HOST_TLS` 时，可在 `host-stream` 同级配置 `host-tls`。这个块描述最终目标的 TLS 身份，出站本身的 TLS 配置仍然只管到代理的连接。即使连接目标是 IP，宿主也始终使用配置中的 `server-name` 验证证书。

- 必须配置 `server-name` 和 `verify #true`。可使用 `ca-file`、`certificate-sha256`、`alpn`、`key-exchange`、`fingerprint` 和 `tls-fragment`。当前不接受 ECH。宿主构建须包含插件 TLS 能力。
- 检查 `nx_tcp_v1` 的大小和函数指针后调用 `connect_tls`。宿主在同一截止时间内完成出站连接和目标握手，验证成功后才返回流句柄。带 `host-tls` 的配置拒绝普通 `connect`，未配置则拒绝 `connect_tls`。独立的 `dial` 和 `route` 不使用这组配置。
- `alpn` 成功时返回 1，长度为零表示未协商协议。插件若要求特定协议，须在首次读写前检查。结果借用至关闭或切网。失效句柄和非 TLS 流返回 0。
- 沿用流读写和缓冲区租约。写方向结束时调用异步 `finish_write` 发送 TLS 关闭通知。同步 `shutdown_write` 会被拒绝。超时或 I/O 失败后关闭流，不要重放可能已发送的数据。

### QUIC 客户端

本节及后续服务端、认证和复用操作都针对任务域的 [`nx_quic_v1`](../../include/nexus/protocol_runtime.h)。

在插件的入站、出站或端点节点中配置 `host-quic`。它与 `options` 同级，独立于 `host-stream`。插件需声明 `NX_HOST_QUIC` 并提供生命周期回调。构建需包含 `plugin-quic`。配置要求 `server-name`、`verify #true` 和一个 `alpn`，可指定 CA、证书指纹、密钥交换和客户端指纹。只支持 TLS 1.3，拒绝 ECH 和 TCP 分片配置。

读取 `runtime.quic` 前检查表大小、指针及 `NX_QUIC_ABI`。仅在当前任务域的执行器回调中操作。一次 `create` 绑定一个固定的本地地址与远端地址，成功返回非零连接编号。它占用宿主会话额度。插件自行选择数据报路径，单对端可用 `udp.dial`，多对端可用 `udp.open_async` 并核对源地址和端口。

1. 提交 `NX_QUIC_FLUSH` 产生首包。按顺序发送 `produced` 指示的完整报文。输出缓冲区至少 1500 字节，与输入分离。提交异步 UDP 后等完成回调再复用该缓冲区。
2. 用 `NX_QUIC_INPUT` 传入单个完整 QUIC 数据报。每次 `step` 可批量处理多个操作，先处理到期事件，然后按数组顺序执行。及时刷新待发包，遇到背压等待输入或定时回调。用返回的毫秒数更新执行器定时任务，`UINT32_MAX` 表示没有定时任务。到期时可直接提交刷新操作。
3. `NX_QUIC_READY` 代表验证成功，`code` 是对端允许的最大 DATAGRAM 帧长度。双向流与单向流分别用 `OPEN_BIDI`、`OPEN_UNI`。流编号 0 有效。`accepted` 表示该操作被接受，即使没有接受应用数据，也可能有控制包需要发送。
4. `SEND` 和 `SEND_FIN` 按 `consumed` 推进，直到整个输入被接受才算提交 FIN。已接受的流数据由插件保持不变，收到 `ACK` 后释放对应区间，或在 `CLOSED`、销毁连接时释放剩余部分。发送数据报只借用到本次调用结束。事件中的接收视图只在回调内有效。消费流数据后用 `CONSUME` 归还流控额度，不能超过已交付字节数。
5. 事件随 `step` 同步交付，回调内不能重入 QUIC 表。单流中止用 `ABORT`。`step` 失败后先调用 `close` 再释放发送数据。切网与排空前宿主销毁连接，旧编号失效。`close` 只释放本地状态，插件仍需管理单独的 UDP 任务和租约。

这个任务域接口采用固定路径，未提供 0-RTT 操作。通过 `tcp.connect` 使用 HTTP/3 CONNECT 时，只取得字节流。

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

- `export32` 使用已完成握手的 TLS 1.3 exporter，接受二进制标签和上下文，成功时写入 32 字节。只在返回 1 时使用结果，使用后由插件清除。主密钥留在宿主。
- `enable_h3` 仅用于配置 ALPN 为 `h3` 的连接。在 `create` 或首次 `accept` 后、首次 `step` 前启用。宿主管理 HTTP/3 控制流和 QPACK，保留单向流和双向流 0。其他双向流和数据报仍可直接传递协议载荷。
- `submit_h3` 用于一次无正文的请求或响应。客户端握手成功后发请求，服务端收到请求头后发响应。每次最多 64 个字段，名称和值合计最多 16 KiB，字段名小写。宿主复制提交的字段，禁止动态索引。收到的字段只在回调内有效。提交后使用 `FLUSH` 发送。应用层身份校验和策略由插件处理。
- `publish` 将已认证客户端加入当前工作线程的复用池。非零组号由插件分配，每种身份和传输策略应使用独立组号。不要直接使用密码、令牌或截断的身份散列。宿主会检查握手及已启用的 HTTP/3 请求与响应进度，插件负责检查认证结果。
- `acquire` 按当前任务域、网络代次、组号和远端地址端口匹配，成功时返回已有连接编号并打开一条新的双向流。流编号 0 有效。原连接的回调、数据报路径和定时任务继续生效。返回零时由插件选择等待可写或建立新连接。
- 用组号零调用 `publish` 可停止接收新请求，已有流继续运行。连接失败、关闭或切网时移除复用记录。连接所有者仍负责驱动超时、发送关闭报文、释放连接及归还租约。未发布的连接不参与共享。

### 端点、拥塞控制和故障恢复

同一端点的多个出口视图共用基础身份的工作线程任务域。将 `host-stream`、`host-quic` 和 `host-quic-server` 配在基础端点上。指定出站不能经派生出口回到本端点。切网时旧句柄全部失效，插件在新代次回调中重建所需连接。

客户端和服务端配置块各自接受一次 `congestion-control`，取值为 `cubic`、`bbr` 或 `reno`，默认 `cubic`。握手完成且应用层已确认带宽策略后，在上一次发包完成与下一次生成报文之间提交 `NX_QUIC_RATE`。其 `value` 为每秒字节数。非零值启用或调整 Brutal，`NX_QUIC_RATE_NO_COMPENSATION` 关闭丢包补偿。零值恢复本连接配置的拥塞控制器。通过操作的 `accepted` 确认变更是否生效。

检查 QUIC 表尾大小后可以调用 `state`。握手中和已完成分别返回 `NX_QUIC_HANDSHAKING` 和 `NX_QUIC_ACTIVE`，后者不表示应用认证通过。主动关闭后返回 `NX_QUIC_CLOSING`。若 `step` 失败，在释放句柄前可区分 `NX_QUIC_PEER_CLOSED`、`NX_QUIC_HANDSHAKE_TIMEOUT` 和 `NX_QUIC_FAILED`。无效、过期或重入查询返回 `NX_QUIC_UNKNOWN`。失败连接不会再接收复用请求。插件仍需释放句柄、根据协议决定是否重拨，并避免重放已发送的数据。

### WebSocket 流半关闭

启用 WebSocket 传输时，宿主与同类 Nexus 端点会协商 `X-Stream-Fin`。出站在写端半关闭时发送空的最终二进制帧，入站将它转换为流 EOF，同时保持反向数据继续传输。未协商该字段的普通 WebSocket 对端继续使用标准 Close 帧语义。该扩展只用于 Nexus 流转发，控制面和外部 WebSocket 客户端不会主动添加它。


### Linux 随包模块位置

可执行文件位于 `<prefix>/bin` 时，`nxd` 按模块依次查找 `<prefix>/lib/nexus`、`<prefix>/lib64/nexus`、程序所在目录。其他布局只查找程序所在目录。发现文件后若加载失败直接报告错误。首次加载的结果会保留至进程退出。补装或替换模块后重启 `nxd`，或重新运行 `nxd`。

### 故障定位

| 现象 | 优先排查 |
| --- | --- |
| 找不到库或 `nexus_protocol` | 检查目标平台、绝对路径、文件权限、第三方动态依赖和符号导出。动态库不要定义 `NEXUS_STATIC_PLUGIN` |
| 描述符、工厂或能力被拒绝 | 检查根表 ABI、`size`、标识、角色位、扩展版本和必需回调。确认该承载在当前构建可用 |
| 选项被拒绝 | 对照工厂的实际形参检查文本或结构化输入、字段类型、重复项和授权来源。避免把选项全文写入日志 |
| 配置检查成功，运行时启动失败 | 配置检查不会启动服务或工作线程。另查监听冲突、资源限制、套接字保护和上游连通性 |
| 更新库后行为未变化 | 载入的映射和失败记录在当前进程中保留。排空旧连接后重启 `nxd`，或重新运行 `nxd` |

查看控制面[能力与状态](control-api.md)时，`present` 仅表示文件存在。`loaded` 和 `failed` 是进程已记录的装载状态。静态查询不会启动插件，也不能替代真实配置的角色绑定和流量验收。
