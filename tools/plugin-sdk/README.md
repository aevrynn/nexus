# Nexus 插件 SDK

解压后将 `include` 加入编译器头文件路径。C11 使用 `<nexus/protocol_plugin.h>`。C++20 使用 `<nexus/protocol_plugin.hpp>`，提供借用缓冲区视图、由宿主释放的 AEAD 密钥句柄和描述符初始化。两者都导出 C 入口 `nexus_protocol`。无须链接内核。静态注册仅供嵌入宿主使用，需要宿主实现 `core_c_api.h`。

## 安装本地库

仅安装已审核的本机原生库。向发布者独立核实 SHA-256 和描述文件内容。使用 Python 3.10 或更高版本运行 `python3 install.py <库文件> <描述文件> <新目录> --sha256 <可信摘要>`。每个版本使用新目录，确保运行内核的账号能遍历目录和读取库。工具复制单个库并生成 `plugin.json`，不运行库，不验证 ABI，不修改服务。替换已加载的库时，先检查新配置，再重启宿主。Android 和 iOS 只使用应用构建时内置的协议。

## 描述文件与配置

用浏览器打开同目录的 `index.html`，选择安装生成的 `plugin.json` 或内置库的描述文件。编辑、复制或保存 KDL 片段。按块合并到本地配置，同一库只声明一次。只对受信任的库运行 `nxd check -c <配置>`，检查会执行库代码。

- JSON 对象的 `library` 是本地库别名，使用字母或下划线开头，其后可用字母、数字、下划线和短横线。不要使用内置类型名。安装时自动填入绝对路径 `path`。内置库改用已注册的 `builtin`。
- `protocols` 是非空数组。每个对象指定 `role`，取值为 `inbounds`、`outbounds`、`endpoints` 或 `services`。省略 `name` 使用默认入口，具名协议由 `select_protocol` 选择。每种角色和协议组合只声明一次。
- 无选项时省略 `fields`。字符串选项用 `"fields":"string"`。声明了 `NX_KDL_OPTIONS` 的协议使用字段数组，每项包含 `name`、`type`，可选 `label` 和 `optional`。支持单层字符串 `string`、安全整数 `integer` 和布尔值 `boolean`。复杂嵌套、传输、认证和路由请在 KDL 中补充。不要输入凭据，表单输出为明文。
