# 0001：平台定位与基础技术栈

状态：已采纳。

## 背景

Nexus 定位为高性能通用代理平台，统一覆盖 `client` 与 `server` 角色，共享配置模型、协议实现、异步 I/O 与转发运行时。

## 决策

| 范围 | 决定 |
| --- | --- |
| 平台定位 | 通用代理平台，同时支持 `client` 与 `server` |
| 语言与模块化 | C++26，全面采用 C++ Modules（`import std;`） |
| 工具链 | Clang（`llvm@23.1.6`，macOS/iOS 固定 `llvm@23.1.3`）+ 静态链接 `libc++`（Linux 桌面端对齐预编译 Slint SDK 使用 `libstdc++`） |
| 构建系统 | `mcpp` 工作区，第三方依赖经 `3rdparty/mcpp-index` 与 `mcpp.lock` 离线锁定 |
| 配置格式与解析 | KDL 2.0，由锁定的 [aevrynn/glaze-kdl](https://github.com/aevrynn/glaze-kdl) 提供解析与 BEVE 编码能力 |
| 动态多态抽象 | [ngcpp/proxy](https://github.com/ngcpp/proxy)（`proxy.v4` facade）与热路径静态函数表（如 `UnifiedStreamSocket` `LowerOps`） |
| 协程与异步 I/O | [cppalliance/corosio](https://github.com/cppalliance/corosio) 与 [cppalliance/capy](https://github.com/cppalliance/capy) |

## 影响

- 所有核心协议、路由、DNS、TUN、控制面与工具命令均基于同一模块化工作区构建，并通过 feature 与三层发布 Profile（`profile-embedded` / `profile-sidecar` / `profile-linux`，以及 `profile-client-only`）按部署场景裁剪。
- 第三方库全部封装在独立模块边界后，通过固定归档校验和与精确补丁保证离线可复现构建。
- 如需调整基础技术栈，须新增独立架构决策记录并同步更新文档索引。
