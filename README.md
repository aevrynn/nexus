# Nexus

Nexus 是用 C++26 编写的代理内核和多端客户端。独立内核 `nxd` 使用 KDL 配置，可作为客户端或服务端运行。日常连接可以使用桌面、Android、Apple 客户端或 Web 控制台。

[下载发行版](https://github.com/aevrynn/nexus/releases/latest) · [文档导航](docs/README.md) · [配置示例](docs/configuration/examples/README.md) · [协议支持](docs/planning/proxy-kernel-support-matrix.md) · [构建与打包](docs/build/mcpp-workspace.md) · [变更记录](CHANGELOG.md)

## 在本机启动

以下命令从仓库根目录运行。将 `./nxd` 换成安装位置或解压目录中的程序路径。

解压后请保留完整目录。Linux 的 `bin/` 中有 `nxd` 和 18 个 `nxd-*.so`，Windows 的 `nxd.exe` 旁有 12 个 `nxd-*.dll`。Android 的 15 个模块随 APK 安装，包含[用户态 Tailscale](android/README.md#tailscale-端点和出口节点)。使用包管理器时，程序和模块会安装到[对应目录](packaging/README.md#随包协议模块)。

宿主和[随包协议插件](plugins/)都使用 C++26 命名模块。宿主通过公共 C ABI 提供网络 I/O、路由和连接生命周期管理，按配置加载插件。插件实现协议报文、认证和会话状态。常用协议直接使用已注册的协议名。[SSMAPI 管理服务](docs/configuration/services.md#12-listener-users-与-ssmapi)通过 `libraries` 别名挂载。各平台的发行内容见[随包模块表](packaging/protocol-modules.list)。

```bash
./nxd version --json
./nxd check -c docs/configuration/examples/socks5.kdl
./nxd run -c docs/configuration/examples/socks5.kdl
```

将应用的 SOCKS5 代理设为 `127.0.0.1:1080`。示例只监听本机，按[示例规则](docs/configuration/examples/paired/rules/blocked.kdl)拦截指定域名，其余流量直接出站。按 `Ctrl+C` 停止。需要同一端口接收 HTTP 和 SOCKS5 时，把上述两条命令中的 `socks5.kdl` 换成 [mixed.kdl](docs/configuration/examples/mixed.kdl)。

要连接远端服务器，请从[成对配置](docs/configuration/examples/README.md#3-客户端与服务端配对)开始，替换示例地址和凭据。复制配置时一并保留引用的规则文件和目录结构。

## 选择 Linux 安装包

| 用途 | 软件包 | 安装的程序 |
| --- | --- | --- |
| 独立运行或部署[系统服务](docs/operations/linux-service.md) | `nexus` | 全协议内核 `nxd`，提供 `run`、`check` 和 `version`。系统服务为 `nxd.service`。 |
| 导入配置、管理订阅或查询本地控制面 | `nexus-tools` | 可独立安装的[管理工具 `nxc`](docs/reference/cli.md)，自带按需加载的协议模块。 |
| 使用桌面应用 | `nexus-desktop` | 图形界面 `nxui` 和随包的转发内核 `nxd`。 |

从旧版升级时，先查看[服务迁移说明](packaging/README.md)。配置目录仍为 `/etc/nexus`。请将脚本、服务覆盖和监控中引用的旧命令改成上表中的名称。TLS 浏览器指纹使用 `chrome`、`firefox` 等[规范名称](docs/configuration/outbounds.md#22-utls-fingerprint-规范名称)，不再接受带版本号的 KDL 名称。

Linux 发布包动态链接 glibc 2.39 或更高版本，使用系统分配器。安装前可以用 `getconf GNU_LIBC_VERSION` 核对版本。自行构建见 [Linux 构建与发布](docs/build/mcpp-workspace.md#linux-glibc-构建与发布)。

[插件 SDK](tools/plugin-sdk/README.md) 提供公共 ABI 头文件、C++26 模块源码、安装工具和离线 KDL 表单。Linux、Windows 和 macOS 允许在本地原生配置中声明可信的[外部协议插件](docs/reference/protocol-plugins.md)。Android 和 iOS 仅使用应用签名包内提供的协议。

含 `proxy-providers` 或策略组 `use` 的清单先用 `nxc provider sync -c manifest.kdl -o config.kdl` 生成原生配置，再交给 `nxd check` 和 `nxd run`。macOS、Windows 独立命令行版和默认开发构建使用 `nxd` 执行管理命令。

## 选择客户端

原生客户端直接调用配置库处理工作区、导入、分享和同步。图形界面无需另装管理 CLI。Linux 与 Windows 桌面包各自复用该平台的独立内核。

| 平台 | 使用方式 |
| --- | --- |
| [Linux 与 Windows 桌面](desktop/README.md) | 启动 `nxui`，使用随包内核 `nxd`，或[连接本机服务](desktop/README.md#连接已有服务)。 |
| [Android](android/README.md) | 通过系统 `VpnService` 接管流量，支持快捷设置。 |
| [macOS 与 iOS](apple/README.md) | 使用 SwiftUI 客户端和系统隧道扩展。安装要求见平台说明。 |
| [Web 控制台](web/README.md) | 用 `nxc dashboard export <新目录>` 导出页面，将 `dashboard-root` 指向该目录。 |

## 配置和运维

| 任务 | 入口 |
| --- | --- |
| 编写配置 | [主配置](docs/configuration/spec.md) · [入站](docs/configuration/inbounds.md) · [出站](docs/configuration/outbounds.md) · [DNS 与路由](docs/configuration/dns-and-routing.md) |
| 部署与升级 | [安装包、升级和回退](packaging/README.md#安装升级和回退) · [Linux 系统服务](docs/operations/linux-service.md) · [跨平台路径](docs/platform/cross-platform-os-boundaries.md) |
| 接入控制面 | [命令行](docs/reference/cli.md) · [本地 IPC](docs/reference/ipc.md) · [HTTP API](docs/reference/control-api.md) · [事件与指标](docs/reference/control-api-streams.md) |
| 开发与验证 | [源码结构](docs/architecture/source-tree.md) · [跨平台 CI](https://github.com/aevrynn/nexus/actions/workflows/ci-cross-platform.yml) · [验证清单](docs/planning/validation.md) · [性能基准](docs/operations/benchmarks.md) |
