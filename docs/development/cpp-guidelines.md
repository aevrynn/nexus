# C++ 编码与错误处理规范

适用于 Nexus 自有 C++26 Modules、组件 facade、协程边界及第三方适配层。手写代码文件的行数目标与上限见[代码文件行数规范](file-sizes.md)。

在外部输入、资源获取和并发边界验证实际可能失败的条件；内部已由类型或调用契约保证的不变量不要层层重复检查，也不要为假设中的故障增加回退分支或冗余包装层。检查应对应明确的风险和处理方式，保持正常路径简洁易读。

## 语言能力与风格

项目代码优先使用标准库命名模块 `import std;`。宏、平台 API 和需要以头文件接入的第三方库仍位于 global module fragment，模块声明后再导入 `std`；不把头文件单元当作命名模块替代品。

核心采用 **Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态链接 `libc++` + C++26 Modules**（Linux 桌面端对齐预编译 Slint SDK 使用 `libstdc++`），不为兼容旧工具链退回过时写法。项目不启用 `-freflection` / `<meta>`；配置与规则集的元数据映射统一采用显式静态表分发与 `aevrynn/glaze-kdl` 标准路径（`GLZ_REFLECTION26 = 0`）。

基础词汇与高性能容器收拢在独立叶子包中：
- `containers`（`src/base/containers/`）：`containers::inplace_vector`、`RingQueue` / `SpscRingQueue` / `BoundedRing`（`containers.ring_queue`）、`FlatHashMap` / `FlatStringMap`、`FlatHashSet`、`FlatIdMap`（`containers.flat_id_map`）、`LruSlab`（`containers.lru_slab`）、`ClockTable` / `IntrusiveLruTable`（`containers.cache_index`）（访问器使用 C++23 显式对象参数 `this Self&` 与 `std::has_single_bit` 去重）
- `functional`（`src/base/functional/`）：`functional::function_ref`、`functional::move_only_function`、`functional::copyable_function`
- `utility`（`src/base/utility/`）：跨平台通用基础工具与指纹解析辅助

函数优先使用后置返回类型：`auto function(...) -> Type { ... }`。公开接口显式写出返回类型，避免依赖实现体推导接口；构造、析构、转换函数等语法不适用处保留对应语言形式。

非静态成员函数优先使用 C++23 显式对象参数，例如 `auto size(this Buffer const& self) noexcept -> std::size_t`。按需求表达 `const`、引用与值类别，避免无必要地把每个成员都写成转发模板。显式对象成员通过 `self` 访问对象；构造、析构及必须覆写的第三方虚函数按语言或外部接口要求处理。

模板约束优先使用命名 concept 与 `requires`，不以 `enable_if`、返回类型 SFINAE 或深层模板错误代替可表达的接口约束。编译期不变量和实现内部检查使用 `static_assert`。

```cpp
struct Buffer {
    std::size_t size_ = 0;

    auto size(this Buffer const& self) noexcept -> std::size_t {
        return self.size_;
    }
};

template<class T>
concept Sized = requires(T const& value) {
    { value.size() } -> std::same_as<std::size_t>;
};

auto buffer_size(Sized auto const& value) -> std::size_t {
    return value.size();
}
```

## 多态与静态分发

项目自有的动态多态接口使用 `ngcpp/proxy` facade 或小对象函数指针表，明确所需能力、对象所有权、生命周期和异常保证。禁止在项目自有设计（涵盖 `src/`、`plugins/` 与 `desktop/src/`，CI 强制校验零虚派发、零 `struct/class Impl` Pimpl 与零 OS `#if`）中以虚函数和继承实现动态多态，包括自定义虚接口及其覆写实现（如桌面端已将 `AsyncWorker` 与 `NativeTraySession` 收敛为 48 字节 SBO 与非虚平台钩子）。对第三方已有虚接口进行必要适配时遵循外部接口要求。编译期可确定的能力优先用模板与 concept 表达，单签名回调按下文选择。

建模类型关系时先考虑组合，以成员对象表达持有和协作；当继承能清晰表达关系且不引入虚分派时，允许普通的非虚继承。不为了避免普通继承而引入不必要的类型擦除。

## 函数包装与回调

按调用、所有权与复制需求选择类型，不默认使用 `std::function`：

| 需求 | 优先选择 | 生命周期约定 |
| --- | --- | --- |
| 调用对象类型可在编译期确定 | concept 约束的模板参数或直接保存具体类型 | 避免无必要的类型擦除 |
| 同步借用可调用对象，无需取得所有权 | `functional::function_ref<Signature>` | 不延长目标寿命，严禁借用短命对象留待异步调用 |
| 拥有回调，允许仅移动 | `functional::move_only_function<Signature>`（32B SBO，基于 `proxy.v4`） | 适合持有唯一资源或异步任务回调 |
| 确实需要复制拥有的回调 | `functional::copyable_function<Signature>`（32B SBO，基于 `proxy.v4`） | 目标应满足复制要求，明确复制的业务含义 |

需要多种操作组成的动态能力接口时使用 `ngcpp/proxy`；单个函数签名的回调按上表选择。`std::function` 仅在既有外部接口约束下使用。

按调用需求保留 `const`、引用和 `noexcept` 签名约束；不为迎合包装类型而无依据地承诺不抛出。拥有型包装不等于闭包中借用的对象也被拥有，异步回调仍须保证捕获对象寿命覆盖整个调用周期。调用前须满足有效目标前提，不依赖空包装调用生成错误。

## 断言

能在编译期判定的内部条件优先使用 `static_assert`；运行期内部不变量优先使用 C++26 `contract_assert`，不将传统 `assert` 宏作为新代码的默认方案。

仅采用 `contract_assert` 语句形式，不使用函数级 `pre`/`post` 契约说明符，也不另建自研契约宏框架。契约断言表达式保持无副作用，严禁把必须执行的操作放进断言。

外部输入、配置错误和可恢复失败使用校验与 `std::expected`，不由断言代替。契约断言不得作为异常控制流使用。

## 返回值表达语义

| 场景 | 优先表达 | 约定 |
| --- | --- | --- |
| 必然产生一个值 | `T` | 不为普通返回值额外包一层 |
| 成功或有原因的失败 | `std::expected<T, Error>` | 错误携带可处理的结构化原因 |
| 无返回值的可失败操作 | `std::expected<void, Error>` | 成功返回空成功态 |
| 正常情况下可能没有值 | `std::optional<T>` | 缺失本身不是错误，无需提供失败原因 |
| 可失败且成功时可能无值 | `std::expected<std::optional<T>, Error>` | 仅在确有三种状态时使用，避免不必要的嵌套 |

例如：配置解析失败、连接失败和 TLS 握手失败使用 `std::expected`；可选配置项及正常的查询未命中使用 `std::optional`。必须存在的组件引用未找到属于校验错误，不能仅返回空值并继续启动。

不要用 `std::optional` 丢弃错误原因，也不要用默认对象、空字符串或 `bool` 加输出参数代替需要详细错误的结果。流结束、等待更多数据等协议状态应明确建模，不能一概归为失败。

## 异常与分配策略

业务流程和可预期失败不使用异常。配置错误、无效输入、I/O 失败、超时、取消和协议失败均通过 `std::expected`、`std::error_code` 或显式状态类型传播，避免以 `throw`/`catch` 组织普通控制流。

项目保留标准 C++ 异常支持以配合标准库（`libc++` / `import std;`）、Capy 协程运行时及第三方依赖，不采用全项目 `-fno-exceptions`。普通内存分配使用标准库与全局分配器行为，内存分配失败（OOM）导致进程终止是预期语义，无需将其转为可恢复业务错误或逐点重试。

如第三方 API 只能通过异常报告错误，应在明确的适配边界捕获可识别异常并转换为子系统错误；不要吞掉异常后返回成功，也不要在每一层堆叠宽泛的 `catch (...)`。

选择容器前先确定[容量上限的来源](../design-principles/performance-and-datapath.md#消除堆分配的边界)。如果只知道常见长度，可用内联存储加动态回退。运行时可配置的集合保持动态容量。

- 编译期确定容量上限的小列表与扩展集合，使用 `containers::inplace_vector<T, N>`，优先调用 `try_push_back` / `try_emplace_back` 以显式处理满容量而不分配堆内存。
- 固定容量环形有界队列，使用 `containers.ring_queue` 导出的 `containers::RingQueue<Capacity>`、`SpscRingQueue<Capacity>` 或 `BoundedRing<T, Capacity, HeapBacked>`，显式返回满队/背压结果；单所有者结构无需引入无锁并发队列。
- 需要高频增删与稳定查找的内部映射/LRU 结构，优先选用连续内存开放寻址的 `containers::FlatHashMap`、`containers::FlatStringMap`、`containers::FlatHashSet`、`containers::FlatIdMap`、`containers::LruSlab` 与 `containers::ClockTable` / `IntrusiveLruTable`（替代节点式 `std::unordered_map`）。

## 结果检查与错误类型

可失败接口标注 `[[nodiscard]]`。调用方必须检查结果、处理失败或向上传递；确需忽略时应有明确理由。

对 `std::expected` 和 `std::optional`，先检查状态再使用 `*`、`->`，避免未经检查调用 `.value()` 引入额外异常路径，也禁止未经检查解引用；`.value_or()` 仅用于存在明确业务默认值的场景。

各子系统按职责定义域内枚举错误码（`enum class ...Error`）或结构化失败类型，操作系统与 socket 边界直接使用 `std::error_code`。控制流判断始终基于强类型错误码而非匹配错误文本；底层保留原始错误，跨层传播时按需补充组件与操作上下文，日志在最终处理错误处输出，避免同一失败逐层重复记录。每次操作通过自身返回值携带错误，禁止跨并发会话共享可变“最后错误”。

## 构造、资源与关闭

需要读取文件、创建网络资源或执行其他可失败工作的对象，由返回 `std::expected` 的工厂函数创建；构造函数负责建立完整不变量，避免把部分初始化对象暴露给调用方。

资源采用 RAII 与明确所有权。析构函数不抛出，负责兜底释放；需要返回错误或等待异步排空的关闭逻辑，提供独立的显式关闭接口。关闭过程中的局部失败应保留诊断，但不能中断后续资源清理链。

### 共享所有权

`std::shared_ptr` 与 `std::weak_ptr` 仅在确实存在多个独立且无法通过单一所有权/作用域借用建模的生命周期方时才可使用。默认优先使用值语义、明确单一所有者、`std::unique_ptr`、作用域内借用以及“取消并排空所有子任务后再销毁”的结构化生命周期设计。协程挂起、回调捕获、跨线程传递或测试便利本身，均不构成引入共享所有权的理由。

引入共享所有权时，须明确所有者边界、引用环规避、并发访问约束、最终释放位置及取消/关闭顺序。`weak_ptr` 不能替代清晰的生命周期与同步契约。

`noexcept` 仅在整条调用链均满足不抛出约束时标注。返回 `std::expected`、移动操作或处于性能敏感路径都不是无条件标注 `noexcept` 的理由。

## 协程与 facade 边界

异步操作使用 `capy::task<T>` 建模，并显式表达成功与失败：底层 Corosio 传输边界使用 `capy::results<...>`（携带 `std::error_code`），协议与运行时边界转换为子系统 `std::expected<T, Error>` 或显式状态结构。拨号、半关闭复位与全量流读写统一使用 `corosio::connect`、`corosio::socket_option::linger(true, 0)` 与 `capy::read` / `write`；将 `corosio::timeout` / `async_event::wait()` 与 `std::stop_source` 组合时优先使用零协程帧 `net::OperationToken`（`src/net/socket/operation_token.cppm`）；密码学单次操作热路径优先使用栈分配 BoringSSL 上下文与 RAII 包装（`EVP_AEAD_CTX_init`、`CBB_init_fixed`、`ScopedEVP_AEAD_CTX`、`ScopedEVP_MD_CTX`、`ScopedHMAC_CTX`）。

任务取消与超时须明确区分，由调用场景决定是否记为业务错误。协程所有者在析构前须确保取消信号已传播且挂起任务已排空，避免悬垂借用。

`ngcpp/proxy` facade 须如实保留被包装操作的结果类型与异常保证；声明 `noexcept` 前核验所有目标实现，避免在类型擦除边界掩盖错误或触发意外 `std::terminate`。

## 构建与优化基线

- **工具链**：Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态链接 `libc++` + C++26 Modules（`import std;`；Linux 桌面端对齐预编译 Slint SDK 使用 `libstdc++`）。
- **发布优化**使用各入口的 [`release` 档位](../build/mcpp-workspace.md#优化档位)。Linux glibc 的内核、工具和随包模块采用 `-O3` 和 Full LTO。新增源码依赖时，核对实际编译命令，保持优化级别、断言和插桩设置一致，保留依赖要求的 ABI、宏和平台参数。
- Linux 的 `profile-linux` 支持 `io_uring` 自动回退到 `epoll`。`split-tools` 可联合构建服务与管理工具。Android 采用 `profile-sidecar`，iOS 扩展采用 `profile-embedded`。各平台的附加特性见[构建入口](../build/mcpp-workspace.md#3-发布-profile-与跨平台构建入口)。

## 静态检查与自定义 Clang-Tidy 插件

仓库根目录提供 [.clang-tidy](../../.clang-tidy) 与自定义 Clang-Tidy AST 插件 [tools/nexus-tidy/](../../tools/nexus-tidy/)（通过 [scripts/run-clang-tidy.sh](../../scripts/run-clang-tidy.sh) 自动编译 `target/nexus-tidy/libnexus-tidy.so` 并按 `mcpp` 生成的 `compile_commands.json` 并行扫描 C++26 模块与源码）：

- **内置高信噪比检查**：`bugprone-unchecked-optional-access`、`bugprone-use-after-move`、`bugprone-dangling-handle`、`bugprone-virtual-near-miss`、`cppcoreguidelines-avoid-capturing-lambda-coroutines`、`cppcoreguidelines-noexcept-destructor`、`cppcoreguidelines-noexcept-swap`。
- **自定义 `nexus-*` AST 规则**：`nexus-no-virtual-dispatch`、`nexus-no-pimpl-impl`、`nexus-no-std-function`（豁免 `desktop/src/`）、`nexus-no-node-hash-map`（默认 `HotPathOnly: true` 豁免 `src/app/`、`desktop/src/` 与 `src/base/state/`，可用 `HotPathOnly: false` 全量启用）、`nexus-no-c-assert`、`nexus-unchecked-expected-access`、`nexus-no-coro-nested-try`（拦截 `llvm/llvm-project#226735`）、`nexus-no-cross-module-member-ptr`（拦截 `llvm/llvm-project#167638`）。
- 运行方式：`./scripts/run-clang-tidy.sh --changed --warnings-as-errors`（增量检查）或 `./scripts/run-clang-tidy.sh --all --warnings-as-errors`（检查编译数据库中可用的 `src/`、`plugins/` 和 `desktop/src/` 源码）。插件回归测试见 [tests/nexus_tidy_plugin_test.py](../../tests/nexus_tidy_plugin_test.py)。

参见[决策 0003](../decisions/0003-cpp-error-handling.md)、[决策 0004](../decisions/0004-modern-cpp.md)、[Modules 组织](../architecture/modules.md)与[工作区构建](../build/mcpp-workspace.md)。
