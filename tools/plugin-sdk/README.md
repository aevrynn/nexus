# Nexus 插件 SDK

在源码树中直接将仓库根目录下的 `include/` 加入编译器头文件路径。使用发行 ZIP 时，该目录位于归档内。插件与宿主之间使用 `<nexus/protocol_plugin.h>` 声明的公开 C ABI。动态库只导出一个入口 `nexus_protocol`，返回由插件持有且在进程内一直有效的只读描述符。插件无须链接内核。

## 编译与接入

随包插件使用 C++26 命名模块。在全局模块片段中包含 SDK 头，在模块声明后写 `import std;`。入口用 `NX_PLUGIN_ENTRY(id)` 定义，参数为 C++ 标识符。在动态库中，默认生成带 C 链接的导出函数。其他符号保持隐藏。每个插件独立编译自己的接口和实现单元，跨边界只传递公开表、缓冲区视图和不透明句柄。禁止跨库传递 C++ 对象、协程或异常。

| SDK 文件 | 使用方式 |
| --- | --- |
| `protocol_plugin.h`、`protocol_*.h` | 根描述符、能力表和可选扩展。只包含所用接口的头文件。 |
| `protocol_plugin.hpp` | 可选的 C++ 辅助函数，提供借用缓冲区视图、由宿主回调释放的 AEAD 密钥句柄和描述符初始化。 |
| `box.cppm`、`stun.cppm`、`bytes.cppm` | 可选的 C++26 模块源码，分别声明 `plugin.sdk.box`、`plugin.sdk.stun` 和 `plugin.sdk.bytes`。用插件的目标工具链和标准库编译所需单元，导入相应名称并将模块对象链接进插件。 |
| `core_c_api.h` | 嵌入宿主的静态注册接口。只为静态插件单元定义 `NEXUS_STATIC_PLUGIN`，用生成的 `nx_builtin_<id>` 取得描述符，在启动前交给 `nexus_core_register_protocol`。 |

## 选择接口

使用 `nx_protocol_v4` 的完整根表，设置 `version = NX_PROTOCOL_ABI`、`size = sizeof(nx_protocol_v4)`、`name` 和所需角色。模块标识和具名选择器接受 1 到 255 个 ASCII 字母、数字、下划线或短横线。依赖在 `requires_modules` 中按安装名和所需能力声明，填写 `requirement_count`。配置阶段通过 `nx_host_v1::dependency` 取得已绑定的依赖，缓存所需的函数表。

通用插件可以在一张描述符中同时提供入站、出站、端点和服务，也可通过 `select_protocol` 选择协议。宿主对每个角色分别检查表长、版本、能力位和必需回调。控制面读取本地元数据时不会执行库代码。

- 通用工厂通过 `NX_CONFIGURE_EXTENSION` 发布 `nx_configure_v1`，回调签名为 `configure(host, role, options)`。根表 `reserved_configure` 必须留空。旧文本工厂需要重新编译并迁移到[结构化选项](../../docs/reference/protocol-plugins.md#结构化选项)。
- 密钥过滤器使用 `nx_keyed_v2.configure`。设置正数 `max_keys` 可要求宿主提供按顺序解码的密钥视图，零表示只使用插件选项。所有密钥视图在工厂返回后失效。

- 仅在出站建立时协商的协议可使用 `nx_setup_v2`。用 `prepare` 创建共享配置，按需申请已验证的 TLS 和配置期密码摘要。握手完成后直接转发底层流，模块无需为每条连接保留对象。
- TLS 承载上的请求准入可包含 `<nexus/protocol_admission.h>` 并提供 `nx_admission_v2`。模块返回用户索引、目标与消费长度或配置中的回退索引。
- 有状态传输可使用 `nx_transport_v1` 和流、按帧接收、批量数据报接口。宿主提供运行时、取消、异步定时、缓冲区租约和加密服务。内存由分配方释放。
- `nx_protocol_v4.extensions` 提供带名称和版本的扩展表。调用 `nx_protocol_extension` 后用对应类型的校验函数检查，或使用 `nexus::plugin::extension` 同时完成查找和校验。配置和角色绑定完成后，数据路径直接复用已验证的表。
- 工厂通过 `protocol_options.h` 的 `nx_options_v1` 借用有序节点、参数、属性和子节点。空选项的节点数为零，非空字符串选项投影成一个无名节点的唯一字符串参数。需要保留的数据在配置回调内复制。使用 `invalid_field` 报告字段名，避免回显凭据。
- 按角色和承载选择 `protocol_listener.h`、`protocol_multiplex.h`、`protocol_http.h`、`protocol_quic_application.h`、`protocol_ip.h` 或 `protocol_services.h`。每个声明的角色都需要提供相应的工厂和释放回调。异步操作须按接口约定保留租约，直到收到完成通知。

## 安装本地库

仅安装已审核的本机原生库。向发布者独立核实 SHA-256 和描述文件内容。使用 Python 3.10 或更高版本运行 `python3 install.py <库文件> <描述文件> <新目录> --sha256 <可信摘要>`。每个版本使用新目录，确保运行内核的账号能遍历目录和读取库。工具复制单个库并生成 `plugin.json`，不运行库，不验证 ABI，不修改服务。替换已加载的库时，先检查新配置，再重启宿主。Android 仅加载签名 APK 随包模块，iOS 使用签名内置模块。两端都不接受外部代码。

## 描述文件与配置

用浏览器打开同目录的 `index.html`，选择安装生成的 `plugin.json` 或内置库的描述文件。编辑、复制或保存 KDL 片段。按块合并到本地配置，同一库只声明一次。只对受信任的库运行 `nxd check -c <配置>`，检查会执行库代码。

- JSON 对象的 `library` 是本地库别名，使用字母或下划线开头，其后可用字母、数字、下划线和短横线。不要使用内置类型名。外部库安装后自动填入绝对路径 `path`。随包或静态注册的库使用 `module` 标识。编辑器生成 `libraries` 下的 `- "别名" path="绝对路径"` 或 `- "别名" module="模块标识"`。
- `protocols` 是非空数组。每个对象指定 `role`，取值为 `inbounds`、`outbounds`、`endpoints` 或 `services`。省略 `name` 使用默认入口，具名协议由 `select_protocol` 选择。每种角色和协议组合只声明一次。
- 无选项时省略 `fields`。字符串选项用 `"fields":"string"`。需要结构化选项的协议使用字段数组，每项包含 `name`、`type`，可选 `label` 和 `optional`。支持单层字符串 `string`、安全整数 `integer`、布尔值 `boolean` 和字符串枚举 `enum`。枚举的 `values` 是非空、无重复的字符串数组。`default` 使用字段对应的 JSON 类型，枚举默认值必须包含在选项中。可选字段手动清空后省略。结构化选项块至少保留一个值。
- 协议可声明 `common` 字符串数组。每项在表单中对应一个必填的宿主设置，输出在 `options` 之外。`host-stream` 选择宿主出站，`host-tls` 需要同时声明 `host-stream`，启用证书校验。`detour` 仅用于出站。`host-password-file` 只接受绝对路径。声明不能替代运行时能力检查。
- 控制面服务可用 `{"library":"panel","module":"ssmapi","protocols":[{"role":"services","common":["control-http"],"listenerUsers":true}]}`。输入挂载前缀，如 `/server/v1 /ssmapi`。只有显式授权后才生成 `users=#true` 与内存目录 `listener-users`。已有目录时合并到同一节点。按需添加宿主缓存和 `control http-listen`，建议配置 `bearer-token-file`。未申请目录的实例省略 `listenerUsers`。
- 离线工具会以明文显示、复制和保存配置。不要输入凭据。标记 `secret: true` 的描述文件会被拒绝。优先使用支持 `host-password-file` 的插件，复杂嵌套参数在本地 KDL 中补充。
