# 0004：现代 C++26 能力与基础库边界

状态：已采纳。

## 背景

Nexus 以单一现代工具链构建核心引擎，旨在利用 C++26 模块化、静态约束与零开销抽象能力提升代码清晰度与热路径性能，同时避免依赖尚未稳定的实验编译开关。

## 决策

- **工具链基线**：核心采用 **Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态链接 `libc++` + C++26 Modules**（`import std;`；Linux 桌面端为匹配预编译 Slint SDK 使用 `libstdc++`）。
- **语法与静态约束**：
  - 函数优先使用后置返回类型（`auto fn(...) -> Type`）。
  - 非静态成员函数优先使用显式对象参数（`this Self& self`）。
  - 模板约束统一采用命名 `concept` 与 `requires`，编译期检查使用 `static_assert`，运行期内部不变量使用 C++26 `contract_assert`（不启用函数级 `pre`/`post` 说明符）。
- **零实验反射开关**：不启用 `-freflection` / `<meta>`；配置与规则集序列化及元数据分发统一采用显式静态表与 `glaze-kdl` 标准路径（`GLZ_REFLECTION26 = 0`）。
- **多态与回调**：自有动态多态接口采用 `ngcpp/proxy`（`proxy.v5`）或静态函数表（如 `UnifiedStreamSocket` 的 32 字节静态 `LowerOps` 表，满足 MSVC BMI 兼容与零开销调度），禁止自有虚接口继承；函数包装按借用/仅移动/可复制需求优先选用 `functional::function_ref`、`functional::move_only_function` 与 `functional::copyable_function`，不默认使用 `std::function`。
- **基础叶子包**：固定容量就地容器、有界队列、扁平哈希表、LRU Slab、函数包装、编解码、密码原语与 OS 适配收拢在 6 个独立叶子包 `containers`、`functional`、`utility`、`encoding`、`crypto` 与 `platform` 中。

## 影响

- 跨模块接口保持清晰边界与高增量构建效率，消除文本 `#include` 宏污染。
- 概念约束、契约断言与 `std::expected` 业务错误各司其职，不互相混用。

规范细节见[C++ 编码与错误处理规范](../development/cpp-guidelines.md)。
