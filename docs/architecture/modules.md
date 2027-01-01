# C++ 模块与可选功能

在[源码分层](source-tree.md)中确定代码归属，用 [mcpp 工作区](../build/mcpp-workspace.md)声明参与构建的源文件、特性和依赖。一个包对应一项可独立维护的职责，可以包含多个命名模块。

## 命名和依赖

- 仓库内部的包、模块和命名空间直接使用领域名称。例如 `containers.inplace_vector` 导出 `containers::` 下的类型，测试辅助模块使用 `test.*` 和 `test::`。省略重复的 `nexus` 前缀。对外的产品名称、C ABI 和已有兼容约定单独处理。
- 项目自有 C++ 接口通过命名模块导出。实现放在实现单元或私有模块片段中，保持依赖图无环。内部 C++ 依赖使用 `import`。宿主与协议插件统一使用 C++26 命名模块，在全局模块片段引入跨边界的 [C ABI 声明](../../include/nexus/)。[第三方桥接模块](../build/third-party-modules.md)负责隔离上游头文件和宏。
- 可失败操作优先返回 `std::expected`，正常缺失用 `std::optional`。重构模块边界时保留随机数来源、所有权、取消、排空和错误语义。

## 特性开关与接口

每个参与编译的 `import` 必须在同一构建图中有且只有一个提供者。源码中的导入保持无条件，在包清单里选择实现单元和依赖。避免用条件导入、重复扫描声明或复制包来解决提供者冲突。

| 情况 | 实现方式 |
| --- | --- |
| 调用方始终需要接口 | 各配置提供相同类型和函数签名。关闭特性时，未启用过的空生命周期操作可以成功，显式请求该功能必须返回不可用。保持接口统一无需增加虚函数、运行时分派或额外分配。 |
| 接口本身可选 | 将导出和所有调用方放在同一特性条件下，检查所需类型和依赖是否随配置一起加入或移除。 |

模块同名无法保证 API 相同。即使签名一致，不同配置的私有布局和 BMI 也可能变化。切换特性后重建受影响的依赖，分别验证关闭、开启和组合配置的模块图、对象、链接与运行行为。

## 单独构建与检查

在仓库根目录可以单独构建网络框架和规则引擎。

```bash
mcpp --locked build -p net-core --features tls,http2,quic-tls,http3-client,finalmask,quic-sniff,websocket,grpc-tls,h2mux
mcpp --locked build -p policy --features srs
```

[net-core 清单](../../src/net/core/mcpp.toml)的 `[defines.*]` 规定 `NEXUS_SNIFF_INLINE_BYTES`、`NEXUS_STREAM_RELAY_LARGE_BYTES` 和 `NEXUS_STREAM_RELAY_POOL_CAP` 的范围与平台默认值。三者仅在包内生效，用 `mcpp why defines` 可追溯来源。

随包插件的编译声明、平台清单和动态与静态选择方式见[随包协议模块](../build/mcpp-workspace.md#随包协议模块)。独立构建时，每个插件仅导入标准库、自己的模块及显式声明的 SDK 单元。跨库的运行时协作通过[描述符依赖](../reference/protocol-plugins.md)建立。

用[独立消费者](../../tests/net-core-consumer/)检查导出的接口。用[依赖隔离测试](../../tests/mcpp_sidecar_isolation.py)核对特性裁剪，确保网络层不依赖代理业务、各协议包之间没有横向依赖。
