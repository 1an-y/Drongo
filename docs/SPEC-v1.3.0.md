# Drongo v1.3.0 增量契约

继承 v1.0.0 稳定契约与 v1.1.0、v1.2.0 增量契约。保留四项运行时依赖、十一模块 DAG、现有退出码、JSON-RPC 错误码与 SQLite Schema v3。`policy/` 保持纯函数。

## Linux 沙箱资源限制

已启用沙箱的本地 `stdio` 服务可在 `sandbox.resources` 声明以下正整数。省略整个块时使用既有启动契约和 L1 哈希。

| 字段 | 内核约束 | 范围 |
| --- | --- | --- |
| `max_pids` | cgroup v2 `pids.max` | 单实例同时存在的任务，包括线程和沙箱辅助进程 |
| `max_memory_mb` | `RLIMIT_AS` | 单进程虚拟地址空间，单位 MiB |
| `max_cpu_seconds` | `RLIMIT_CPU` | 单进程累计 CPU 时间，单位秒 |
| `max_file_size_mb` | `RLIMIT_FSIZE` | 单文件大小上限，单位 MiB |
| `max_open_files` | `RLIMIT_NOFILE` | 单进程文件描述符编号上限 |

`resources` 必须为非空映射。拒绝未知键、布尔值、非正数、超范围数值、非 Linux 平台、未启用沙箱或远程服务。MiB 字段换算为字节后必须在 JCS 安全整数范围内。其余数值最高为 `2147483647`。声明后的规范化值纳入 L1，变更服务级限额须按现有信任与锁定流程重锁该服务。

项目 `.drongo.yaml` 的 `extra_sandbox_resources.<server>` 仅能对 `per-session` 或 `per-workspace` 服务已声明的限制取同值或更低值。工作区覆盖不改变既有锁。守护进程自行读取覆盖并把有效限制纳入池键。活动池的工作区身份或有效配额漂移触发 `DRIFT_LOCKED` 和租约吊销。

`max_pids` 需要受委派的 cgroup v2 pids 控制器与 `cgroup.kill`。启动 Drongo 的进程位于委派单元的 `drongo-control` 子组，实例组创建为其同级。这一布局适用于 `systemd` 的 `Delegate=pids` 和 `DelegateSubgroup=drongo-control`。`doctor` 检查硬上限及该环境下创建、配置和清理 cgroup 的能力。沙箱实例由独立启动器先加入受限组，再设置软硬值相同的 `rlimit`，最后启动现有 `bwrap`。启动器和 Drongo 守护进程保持独立进程组。检查或施加限制失败返回配置错误 `3`。

回收沿用 `SIGTERM`、宽限期与 `SIGKILL`，实例拥有 cgroup 时还执行组级终止。上游派发后结果未知则记录 `UNKNOWN`，同参调用返回 `-32010` 直至人工核实处置。单进程限制独立于墙钟超时，无法约束进程树的总内存、总 CPU 和工作区磁盘占用。

## 追加出口脱敏

根级 `redaction.rules` 与 `servers.<name>.redaction.rules` 定义追加规则。每层最多 16 条，名称在本层唯一。规则声明 `name` 与 `pattern`、`fields` 二者之一，可另声明 `replacement`。`placeholder` 和 `replacement` 只影响追加规则，格式为 `[REDACTED]` 或 `[REDACTED:LABEL]`。标签为 1–32 位大写 ASCII 字母、数字或下划线。内置凭据、令牌和敏感路径过滤依照既有响应契约先执行。启用追加规则时，三类响应还统一经过内置结构化过滤。配置中没有禁用或豁免开关。

`fields` 按大小写无关的精确键名遮罩整个值。`pattern` 匹配文本，支持 ASCII 字面量、正字符类、简单字符转义、首尾锚点与有界重复。模式最多 256 个字符，匹配长度最多 512 个字符。拒绝空匹配、分组、分支、反向引用、环视和边界歧义的变长重复。规则在读取配置时编译，非法值退出 `3`。

响应保留 JSON-RPC 外壳、请求 ID 与错误码。深度、节点数、单字符串和累计扫描量有独立上限。超预算时遮罩整个值或发送固定内部错误。审计追加过滤扩展诊断字段，保留命令使用的固定索引和指标字段。SSE 落盘使用已过滤的响应，在验证会话及服务的归属后按当前规则重新过滤旧事件。Schema v3 与游标格式保留，历史磁盘数据遵循原留存策略。守护进程重载构建完整候选策略，HTTP 会话使用守护进程当前策略。独立 `drongo wrap` 与外部客户端会话从打开时的配置读取规则，修改后应重新开启。追加规则不参与 L1、L2、L3 或请求参数哈希。

## 验收

- M39、GT-113–GT-114 覆盖配置、L1、工作区单调限制、宿主预检、原生任务上限、进程树回收与在途状态。
- M40、GT-115–GT-116 覆盖强制基础过滤、追加遮罩以及响应、审计和 SSE 持久化。
- M41、GT-117–GT-118 覆盖真实沙箱及应急控制联动、1.2.0 原样升级和本地发布候选。
