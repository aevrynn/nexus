# 路由匹配流水线与配置代次

有序路由（`rules::RouteProgram`）与编译索引（`rules::Matcher` / `NXMM`）统一驱动 Nexus 生产数据面；谓词支持 AND/OR/NOT 及目标/来源/进程/协议/网络等全量条件，并为单条大型规则集、连续纯索引指令段及 `NXMM` 零拷贝规则集提供 $O(\log N)$ 零堆分配求值，详见[规则集说明](../configuration/rule-sets.md)。

## 有序路由（`RouteProgram`）编译优化

- **指令级合并区间索引（`local_any_index`）**：单条非 `mmap` 指令包含 $\ge 8$ 个顶层谓词（如内存内 GeoIP / GeoSite 规则集）时，编译期自动将 IPv4/IPv6 CIDR 合并为有序不重叠区间、将域名/后缀排序，使单 IP 与多候选 DNS IP（`input.candidates`）均以单次 $O(\log N)$ 二分完成，避免最多 33/129 次前缀分组查表。
- **跨指令纯索引段合并（`IndexedRun`）**：连续两条及以上同 `domain_source`、无未索引谓词的 `route` / `reject` 指令自动合并为一个索引段；`next()` 与 `preflight()` 通过单次全局 `first_indexed_match`（配合编译期字段位掩码 `idx_flags` 与 `root_to_instr_` 反查表）同时匹配数百条独立主规则，并在三态逻辑下精确保持首个 `unknown` 指令位置（满足 `OR(yes, unknown) == yes`）。
- **单次域名栈上归一化与零堆分配**：入口处对 4 个域名源一次性完成校验与栈上小写归一化（`domain_normalized`），后续指令与 `any_index` 直接复用规范 `std::string_view`；热路径由 `rules_patterns_allocation` 与 `route_program_perf_unit` 强制验证 0 次堆分配。

规则引擎设计原则见 [路由、DNS 与状态原则](../design-principles/routing-dns-and-state.md)；不同生态的条件名称接近不意味着配置或语义等价。

[反查、嗅探和动作时序](routing-metadata.md)记录元数据来源隔离、规则语义边界与验收步骤。

[配置规范](../configuration/spec.md)定义了有序主规则对具名规则集的引用语法；[控制面](control-api.md)负责展示已提交代次、策略组选择与运行期路由模式（`RuntimeRouteMode`），不改变本引擎在 `rule` 模式下的匹配顺序。

## 字段流水线与顺序

请求进入后经过以下**信息准备和索引筛选**，不是对不同规则类别分别做优先终止：

```text
入站/原始目标 → 进程或应用身份 → 入站标签 → 域名/GeoSite 索引
             → IP/GeoIP 前缀索引 → 端口与协议 → 有序规则判定 → 动作/默认出口
```

任一阶段可能缺失数据；进程信息可因权限、转发流量、PID 复用或平台不支持而不可得，必须表示 `unknown`，不能冒用其他进程身份。显式代理域名、Fake-IP 反查、嗅探域名和真实 IP 分别保留来源，条件声明自己使用哪种属性。若某规则需要 DNS 得到 IP，在独立异步阶段使用该请求的视图、预算和共同 deadline，不得在同步 matcher 内隐式阻塞、无限重试或绕开 DNS 路由。

每条规则分配单调 `rule_id`；索引返回可能命中的规则集合，再以原顺序执行完整条件和短路。不可让 GeoSite 命中自动优先于更早的进程规则、让更长 IP 前缀覆盖更早规则，或将“不确定/缺失”误删为不可能命中。域名可选反向标签 trie 支持精确/后缀；关键字和正则如启用需独立有界算法与预算。IP 可使用 IPv4/IPv6 前缀树或区间索引，最长前缀用于单一前缀表内查找，不覆盖不同规则的先后。多种条件索引相交、OR/NOT 和缺字段时必须保守地保留候选；简单顺序解释器是语义基准。

例：规则 1 为 `process=browser AND geosite=foreign → proxy`，规则 2 为 `geoip=local → direct`。即使目标同时命中本地更长前缀，也必须先判断规则 1；无法取得进程名时按该条件定义处理，而不是把浏览器归入其他用户进程。`final` 只在无规则命中后生效；目标出口不存在或不具备 TCP/UDP/L3 能力时返回错误，不隐式换出口。

## `rules::MatchInput` 与所有权

每次决策构建轻量 `rules::MatchInput`（`src/net/rules/types.cppm`），包含网络类型、入站标识、目标端口、IP、域名来源、进程身份和当前配置代次；字段可用显式 optional，字符串/地址列表用只读 `std::span` 或 `string_view` 借用。会话或请求拥有这些字节，snapshot 拥有规则/索引；**二者须活到所有借用和异步等待结束**。嗅探缓冲复用、DNS 结果移动、热重载或协程跨线程恢复时，禁止留下悬空 view。

目标是已准备好输入后的同步查找不分配堆内存：使用调用方提供的固定容量候选缓冲、预分配位集或分片内 scratch；溢出时以有界回退路径执行顺序匹配，不能丢规则。域名规范化、DNS 查询、正则、日志、共享指针获取及其他阶段可能分配；`span` 本身不提供线程安全或“全生命周期零分配”保证，须实测不同规则集和高水位。结果携带 rule ID、动作、出口及配置 generation，确保诊断与实际决策可关联。

## 原子发布与回收

加载 KDL/BEVE → 校验版本、引用与能力 → 编译不可变规则和索引 → 比较语义/预算 → 原子发布整份 snapshot。失败保留旧代并回报错误；新请求一次性获取单个代次，不能把旧规则与新索引混用。存量连接按既定策略持有创建时的决策与 snapshot，除非显式提供可取消的重评估机制；控制面状态显示已提交 generation，而不是只报告“开始加载”。

当前生产实现基于 `utility::atomic_shared_ptr` 发布不可变路由代次，并由每个 worker 维护本地 `WorkerRoutePin`（`src/relay/routing/routing_context.cpp`）以 aliasing `std::shared_ptr<RouteSnapshot const>` 承载同 worker 并发会话的引用计数，消除跨核引用计数缓存行争用（详见[并发与多线程架构](concurrency.md#4-热路径无锁与分片原语)）；旧代快照在最后一个存量会话与挂起协程排空后自动回收。

出站 selector 与运行期路由模式（`RuntimeRouteMode`）拥有独立的原子状态：`RuntimeRouteMode` 在 `select`、健康选路与热重载（含在线 TUN 重载）期间保持单一共享指针（仅全量监听器换代时新建代次）并同步挂载至 `endpoint_server`，跨模式切换/重启保留显式 `global-outbound`，在活动模式或全局出站变更时自动清空 DNS 与反查缓存；在启用 `hijack-dns` 的 `global`/`direct` 模式下，规则级 `route-options`、直连整形、地址/端口覆写、`sniff_override_destination` 与非劫持超时严格隔离，绝不泄漏到 `global`/`direct` 流量。配置代次发布时核验选择对象与成员仍有效，明确已建立连接是否保持原出口。规则快照与 selector 更新的线性化范围要定义，不能暗示所有控制面与网络配置一次全局原子提交。

## 验收

用顺序解释器生成同一输入的对照结果，覆盖规则顺序、重复前缀、最长前缀、后缀/精确、AND/OR/NOT、未知进程、DNS 延迟/失败及 Fake-IP；随机生成规则集验证索引不会漏掉首命中。并发测试加载失败保留旧代、持续流量下切换、协程挂起跨代、慢读者与关闭、内存预算及 selector 变化；分别测同步匹配分配次数、延迟与回收开销，不把设计目标写成现有性能数据。
