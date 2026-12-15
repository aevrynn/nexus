# 日志系统架构

Nexus 自研轻量级异步结构化日志系统（模块根与命名空间均为 `logging`），通过 `log { ... }` 配置块接入运行时，并支持通过控制面与 `SIGHUP` 动态调整日志级别。完整配置字段见[服务与基础设施配置详表](../configuration/services.md#3-log-结构化日志与环形缓冲)。

## 1. 核心设计结构

- **零外部重依赖**：直接基于标准库 `import std;` 的 `std::format_to_n` / `std::format_string`（编译期格式校验）与 `containers.ring_queue` 实现，不引入 `spdlog` 等重型第三方日志库。
- **分级与分域无锁短路**：定义 6 级（`trace < debug < info < warn < error < fatal` 及 `off`）与固定领域枚举（`core / net / tls / quic / dns / route / tun / proxy / control / state`）。全局域水位表采用缓存行对齐的 `alignas(64) std::array<std::atomic<std::uint8_t>, kDomainCount>`，热路径单次 `memory_order_relaxed` 加载即可短路过滤。
- **每生产者定长 SPSC 环形槽**：各 worker、DNS、TUN 与控制线程持有独立定长 `LogSlot` 环形缓冲（计入内存预算）。单槽承载单调/墙钟时间、级别、域、事件码、`worker_id`、`session_id`、`generation` 与定长消息区；调用点通过 `std::format_to_n` 原地格式化，热路径零堆分配、无全局锁，超长截断并置 `truncated` 标志。
- **分级背压保底**：队列剩余槽位低于 15% 时自动仅接收 `warn` / `error` / `fatal`，低级别日志直接丢弃并原子递增 `dropped[domain][level]`；专用单日志 Sink 线程以 POSIX `writev` 批量冲刷，并周期性汇总非零丢弃计数为 `log.dropped` 告警。
- **多 Sink 抽象与隐私脱敏**：多 Sink 抽象采用 `ngcpp/proxy` facade 而非虚函数。默认隐私模式为 `redacted`：凭据与密钥通过 `logging::Redacted<T>` 在编译期禁用 `std::formatter`；域名、用户名与完整客户端 IP 默认脱敏，仅在显式配置 `privacy "verbose"` 时输出。
- **输出格式与可选 journald**：支持单行文本与 `JSONL` 两种格式；原生 `systemd journald`（`sd_journal_sendv`）由独立编译特性 `log-journald` 控制，关闭时不链接 `libsystemd`。

```kdl
log {
    level "info"
    format "text"              // "text" | "jsonl"
    timestamp "rfc3339"        // "rfc3339" | "monotonic" | "none"
    privacy "redacted"         // "redacted" (default) | "verbose"
    domain-levels {
        dns "warn"
        route "info"
    }
    sink "stderr"
    sink "file" path="/var/log/nexus/nexus.log" max-size-mib=32 max-files=5
    // sink "journald"         // 仅 log-journald 特性开启时可用
}
```

## 2. 输出通道、文件安全与轮转

- **默认 `stderr` 策略**：未配置日志文件路径时默认输出至继承的标准错误流，将标准输出留给 CLI 命令结果与监听就绪协议；非 TTY 终端自动禁用颜色，不探测或隐式创建默认日志文件。在 `systemd` 托管下，`stderr` 自动由 `systemd-journald` 收集，亦可在开启 `log-journald` 特性后选用原生结构化 `journald` sink。
- **文件打开与轮转安全**：配置 `sink "file"` 时显式校验目标路径权限、属主与符号链接边界（Windows `sink_windows.cpp` 同步拒绝重解析点祖先并校验私有 DACL），打开失败直接令配置应用失败而不静默改写路径；日志文件与状态存储、配置及凭据目录严格隔离。支持基于 `max-size-mib` / `max-files` 的受控轮转及显式 reopen（排空旧 FD、安全打开新文件后再切换，失败保留旧 FD 并告警）。
- **异步排空与优雅停机**：专用日志线程通过 `writev` 批量消费所有生产者环形槽，隔离 `epoll` / `io_uring` 网络热路径与磁盘/管道阻塞，妥善处理部分写、`EINTR`、`EPIPE` 与 `SIGPIPE`。停机时先关闭新日志入队，在截止期限内排空队列与在途写入后退出。

## 3. 安全、控制字符转义与验收

日志编码层统一转义换行及控制字符，防止不可信输入伪造多行日志条目；默认禁止记录密码、私钥、token、原始 payload 与完整敏感地址。验收覆盖 TTY/管道/journald 重定向、文件权限与符号链接负例、磁盘满与短写、大小轮转、高并发饱和丢弃与 `log.dropped` 统计、停机排空以及 `log-journald` 关闭图的零 `libsystemd` 链接审计。
