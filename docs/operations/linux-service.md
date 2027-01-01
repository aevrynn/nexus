# Linux 服务部署与运维指南

Linux 发布包需要 glibc 2.39 或更高版本。部署前运行 `getconf GNU_LIBC_VERSION` 核对宿主机版本。

`nexus` 包安装 `/usr/bin/nxd`、`/usr/lib/nexus/` 下的 17 个[协议模块](../../packaging/README.md#随包协议模块)和官方 systemd 单元 `nxd.service`。系统服务可独立运行。需要通过终端管理订阅、生成凭据或访问本地控制面时，另装 `nexus-tools` 包，使用其中的 `/usr/bin/nxc`。桌面包 `nexus-desktop` 提供 `nxui` 和私有内核 `nxd`。安装方式见[发行打包说明](../../packaging/README.md)，命令参数见 [CLI 参考](../reference/cli.md)。

## 1. 标准目录布局与多实例隔离

| 类别 | 默认系统服务路径 | 用途与清理边界 |
| --- | --- | --- |
| 主配置与配置目录 | `/etc/nexus/config.kdl`（多实例 `/etc/nexus/%i.kdl`）或 `/etc/nexus/conf.d/` | 声明式 KDL 2.0 配置，支持 `-C <dir>` 按字典序合并 |
| 持久状态 | `/var/lib/nexus/`（多实例平级目录 `/var/lib/nexus-%i/`，`StateDirectory=nexus-%i`） | 策略组手动选择（`selectors.state`）、FakeIP WAL/检查点等影响正确性的持久状态 |
| 服务缓存 | `/var/cache/nexus/`（多实例平级目录 `/var/cache/nexus-%i/`，`CacheDirectory=nexus-%i`） | DNS 磁盘快照（`NXDN04`）与远程规则集内容寻址缓存。清理前确认目录不含订阅生成的凭据 |
| 运行时目录 | `/run/nexus/`（多实例平级目录 `/run/nexus-%i/`，`RuntimeDirectory=nexus-%i`） | 本地 IPC 控制套接字（`control.sock`）、实例独占锁与运行期状态 |
| 凭据文件 | `/etc/nexus/secrets/`（权限由管理员配置） | 密钥、UUID、密码与控制面 Bearer Token，仅授权需要的账号读取 |
| 日志输出 | 默认继承 `stderr`（由 `journald` 收集） | 也可在 `log { ... }` 中显式配置轮转文件 sink 或原生 `journald` sink（`log-journald` 特性） |

仓库在 `packaging/systemd/` 提供标准单实例单元 [nxd.service](../../packaging/systemd/nxd.service) 与模板单元 [nxd@.service](../../packaging/systemd/nxd@.service)，以及 OpenWrt 的 [nxd.init](../../packaging/openwrt/nxd.init)。多实例部署时除隔离状态与运行目录外，还须确保监听端口、TUN 设备名、nftables 表名与 `fwmark` 不发生冲突（见[Linux 网络集成](../platform/linux/networking.md)）。

## 2. `systemd` 运行与重载模型

单实例使用 `/etc/nexus/config.kdl`，例如执行 `systemctl start nxd.service`。模板实例 `nxd@office.service` 读取 `/etc/nexus/office.kdl`。两者都使用系统账号 `nexus`。

使用 `systemctl stop nxd.service` 或 `nxc service stop` 停止系统服务。前台运行时可按 Ctrl+C 或发送 `SIGTERM`。Nexus 停止接入新连接，按 `shutdown-grace-ms` 排空现有会话，再撤销自己安装的转发规则、DNS 与策略路由并关闭设备。默认排空时间为零，最大为 30 秒。随包单元的 `TimeoutStopSec=45s` 给网络清理留出余量，进程退出后立即继续。

排查停机残留时，在启动前和停止后分别运行 `ip -4 rule`、`ip -6 rule`、`ip -4 route show table all` 和 `ip -6 route show table all`。核对物理出口和自定义路由，并确认 TUN 已从 `resolvectl status` 消失。Nexus 保留运行期间由其他程序改动的对象。若日志提示清理无法确认，先查 `journalctl -u nxd.service -b`，不要清空整张路由表。

- **前台单进程运行**：`nxd run` 以前台单进程模式运行，不自行 daemonize；默认随附单元直接执行 `/usr/bin/nxd run --config /etc/nexus/config.kdl`（或 `%i.kdl`，自定义相对路径部署时亦可按需追加 `-D <dir>`），确保信号、退出码与资源回收可由 `systemd` 直接追踪。
- **启动前静态校验**：通过 `nxd check --config <file>`（或 `--config-dir <dir>`）在启动或重载前验证 KDL 2.0 语法、组件引用、DAG 环、凭据权限与编译特性，防止将坏配置带入运行态。
- 官方单元重载时先执行 `/usr/bin/nxd check`，通过后执行 `/bin/kill -HUP $MAINPID`。也可用 `nxc control /run/nexus/control.sock reload` 或 `POST /v1/reload` 请求重载。收到 `pending` 后用操作 ID 查询最终结果。需要重启的变更会保留当前运行实例，详见[主配置规范 §5](../configuration/spec.md#5-热重载与重启边界矩阵)。
- 可通过 `nxc control /run/nexus/control.sock status`、`connections`、`diagnostics`、HTTP 控制面 `/v1/*` 和 OpenMetrics `/metrics` 查看运行状态。启用 `--traffic-stats` 后发送 `SIGUSR1` 可向 `stderr` 输出即时流量快照。
- **最小权限与默认单元能力**：随附的 `nxd.service` / `nxd@.service` 通过 `/usr/lib/sysusers.d/nexus.conf` 使用静态低权系统用户 `User=nexus` / `Group=nexus`（确保 `/etc/nexus/secrets/` 下 `0600` 凭据文件与运行期 `euid` 属主一致）、`ProtectSystem=strict`、`ProtectKernelTunables=no`（允许按需调整 `rp_filter`）并默认授予 `AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN`（及 `CapabilityBoundingSet` 同步收紧）以同时覆盖低端口监听、TUN、策略路由与 nftables `auto-redirect`，配套安装 polkit 规则 `50-nexus.rules` 以支持非 root 控制 `systemd-resolved`，且不启用会隔离宿主网络命名空间的 `PrivateNetwork`；仅运行普通高端口代理时可在 drop-in 中进一步清空上述 capabilities。

## 3. CLI 服务管理与 Shell 补全

用 `nxc service` 的 `install`、`uninstall`、`start`、`stop`、`restart`、`status` 子命令管理本机服务。服务包和工具包分别安装各自的 Bash、Zsh 与 Fish 补全。

### 用订阅生成服务配置

把含 `proxy-providers` 或策略组 `use` 的清单与服务配置分开保存。首次用 `nxc provider sync -c manifest.kdl -o config.kdl` 生成原生配置，检查后让服务直接读取该文件。清单中的 `cache-dir` 也可能保存生成的凭据，应为服务账号保留读取权限。

服务启动后，可用 [`provider sync` 或 `watch` 的 `--reload` 选项](../reference/cli.md#4-节点提供源-provider)请求应用更新。源清单中应声明服务使用的本机套接字，例如 `control socket="/run/nexus/control.sock"`。以服务的有效 UID 执行工具，确保原有输出是普通文件，且该账号可在输出目录中创建锁文件和原子替换输出。默认由 root 管理的 `/etc/nexus` 若不允许服务账号写入，可由管理员发布配置后执行 `systemctl reload nxd.service`。

`watch` 只在启动时读取清单，之后按每个来源的间隔刷新订阅。服务核对发布内容指纹，工具按操作 ID 和实例 ID 确认结果。服务明确拒绝时工具尝试恢复原文件。看到 `reload unconfirmed` 时请核实服务实际状态和磁盘配置，再决定如何处理。

## 4. Arch Linux 本机迁移与回退

以下示例适用于提供 `run0` 的 systemd 256 及以上版本。只在系统授权窗口或本机终端输入密码。发行包已安装服务单元和系统用户定义，无需再执行 `nxc service install`。

### 安装与预检

先[核对安装包与发布提交](../../packaging/README.md#安装升级和回退)。以下命令只安装服务包。若要执行后续的 `nxc` 命令，可在安装命令末尾追加同版本的 `./nexus-tools-0.1.0-1-x86_64.pkg.tar.zst`。升级时替换为实际文件名，保留上一版安装包和配置副本。

```sh
run0 pacman -U ./nexus-0.1.0-1-x86_64.pkg.tar.zst
pacman -Q nexus
getent passwd nexus
run0 install -d -o root -g nexus -m 0755 /etc/nexus
run0 install -d -o root -g nexus -m 0755 /etc/nexus/rules
run0 install -d -o nexus -g nexus -m 0700 /etc/nexus/secrets
```

顶层目录允许普通用户列出文件名。无内联凭据且允许本地用户查看的主配置和规则可使用 `0644`。含敏感信息时可用 `root:nexus`、`0640`。凭据文件权限由管理员设置，服务账号需有读取权限。`nxc generate` 将结果写到标准输出，重定向创建文件时由 shell 和 `umask` 决定权限。配置里的远程规则、缓存及状态目录应独立于旧服务。不要把旧服务的缓存数据库作为 Nexus 状态文件。

从 sing-box 迁移时，逐项核对入站、出站链、DNS、路由顺序和控制面。`nxc convert-config` 只能辅助导入，无法自动复现整套系统路由。特别注意以下几项。

- 当 `dns.listen` 绑定本机 TUN 的 IPv4 或 IPv6 地址时，Nexus 会等接口完成地址配置再启动 DNS 监听。此顺序也适用于自行管理系统 DNS 的部署。
- 开启 `host-dns "resolved"` 前确认 `systemd-resolved` 正在运行，并将 `dns.listen` 绑定到本机 TUN 地址的 53 端口。分别检查 UDP/53 和 TCP/53。若需劫持转发中的 TCP DNS 请求，还要设置 `dns-hijack-tcp #true`。
- 使用 `host-dns "resolved"` 时，`systemd-resolved` 短暂重启不必重建 TUN。Nexus 监听系统总线上的服务归属变化，最多给新进程 3 秒接管。确认仍是同一块 TUN 且没有冲突的路由域后，已有的相同设置会保留，空的服务器和域列表会重新配置。同一进程中手动清空设置会触发冲突保护。
- 遇到 `TUN host DNS conflict` 时检查 `resolvectl status` 的接口 DNS 和 `~.` 路由域，Nexus 保留外部修改。遇到 `TUN host DNS unavailable` 时检查 `journalctl -b -u systemd-resolved -u nxd.service` 中的服务状态和 D-Bus 错误。`TUN host DNS ownership changed` 表示设备或服务归属无法核实。
- 保留上游服务器所在的物理出口和 TUN 排除路由，避免把出站连接再次送回 TUN。域名分流同时核对嗅探结果和 DNS 反向映射。
- Linux 严格路由由主进程直接维护。正常停机请使用 `systemctl stop`。随包提供的服务单元在私有 `RuntimeDirectory` 中为每个 `INVOCATION_ID` 保留恢复记录，退出时运行 `ExecStopPost=/usr/bin/nxd --cleanup-tun`。正常回收后记录已删除，退出钩子直接返回。异常退出后只撤销仍匹配的策略规则、路由和接口 `rp_filter` 变更。手写服务单元需同时配置权限为 `0700` 的 `RuntimeDirectory` 和该退出钩子。直接运行 CLI 时，`SIGKILL` 会跳过用户态清理，可能残留策略规则、旁路路由和 `rp_filter` 设置。
- NetworkManager 为某个地址族的唯一默认路由先增后删地替换 metric 时，只要出口、网关和其他路由属性不变，现有连接会继续使用原路径。已用不可达规则隔离的地址族不依赖主表中的外部默认路由。正在使用的默认路由丢失、网关变化或多个默认路由之间的优先级变化仍会触发 `TUN strict-route policy changed`。排查时对照 `ip -ts monitor route` 和服务日志。
- 通过 `http-clients` 指定规则下载使用的解析器和出站。若仅下载使用 IPv4，可单独设置 [`domain-strategy "ipv4_only"`](../configuration/services.md)，同时保留全局 `prefer_ipv6`。
- `check` 可离线检查配置。首次下载、证书验证和实际规则内容要在运行时验证。可先用临时配置在回环地址上测试 SOCKS 和 DNS，使用独立端口、控制套接字和状态目录，退出后再切换 TUN。

```sh
run0 -u nexus -D / -- /usr/bin/nxd check -c /etc/nexus/config.kdl
systemctl is-enabled sing-box.service
systemctl is-active sing-box.service systemd-resolved.service
```

### 切换与验收

先保留旧包、配置和本地规则。两个服务接管同一主机路由时一次只运行一个。可用 `run0 systemctl edit nxd.service` 在本机写入以下互斥关系。

```ini
[Unit]
Conflicts=sing-box.service
After=sing-box.service
```

在本机终端切换。远程操作前应准备不依赖当前网络连接的回退通道。以下示例假设网卡名为 `nexus0`，并配置了本地控制套接字。

```sh
run0 systemctl stop sing-box.service
run0 systemctl start nxd.service
systemctl is-active nxd.service
# 已安装 nexus-tools 包时可再查询控制面
run0 -u nexus -D / -- /usr/bin/nxc control /run/nexus/control.sock status
ip link show nexus0
resolvectl status nexus0
resolvectl query example.com
curl -4 --noproxy '*' -I https://example.com/
curl -6 --noproxy '*' -I https://example.com/
run0 journalctl -u nxd.service -b -n 40 --no-pager
```

核对本地直连、代理链、拒绝规则和双栈解析，确认没有重启循环。原服务手动启动时，保持新服务手动启动即可。若原服务开机启动，验证通过后再执行 `run0 systemctl disable sing-box.service` 和 `run0 systemctl enable nxd.service`。二进制升级后执行 `run0 systemctl restart nxd.service`。仅变更可热更新的配置时使用 `run0 systemctl reload nxd.service`。

检查升级是否成功时，先核对 `systemctl show nxd.service -p MainPID -p ActiveState -p NRestarts`。对 `Type=simple` 的单元，看到新 PID 后还要确认 `/proc/<PID>/exe` 指向预期版本、控制套接字可响应，并逐一核对配置中的入站监听。单独运行 `ss -Hlntp` 时，本地地址是第 4 列，第 5 列为对端地址。只检查明确配置的 UDP 监听，出站临时端口会随连接变化。超时记录最后失败的检查项，回退后再次执行同样的核验。

### 恢复原服务

先确认旧配置及其凭据仍在，必要时从受保护的备份恢复并通过原内核的配置检查。若已删除旧配置和迁移备份，请使用保留的上一版 Nexus 包和现有配置回退，避免停服后无法启动旧服务。

```sh
run0 systemctl stop nxd.service
run0 systemctl start sing-box.service
systemctl is-active sing-box.service
resolvectl query example.com
```

若已变更开机启动设置，一并恢复。检查旧服务的 TUN、策略路由和 DNS 已恢复后，再决定是否卸载新包。只回退 Nexus 版本时，使用 `run0 pacman -U` 安装保留的旧包，恢复配套配置，重新预检并重启服务。

## 5. 运维验收要点

在隔离测试环境或网络命名空间中通过 `systemd-analyze verify` 核验单元文件，并结合[验证体系与实机基线](../planning/validation.md#3-linux-系统集成验证)验证无特权启动、坏配置退出码、`SIGHUP` 多代次热重载排空、`auto-redirect` 与 `systemd-resolved` 退出清理，以及强制 `SIGKILL` 后的残留识别与恢复。
