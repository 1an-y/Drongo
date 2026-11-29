# Drongo 安全不变量清单（Security Invariants — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线）。本文定义全系统不可违背的 18 条安全与架构不变量（`INV-01` ~ `INV-18`），并与 [`THREAT_MODEL.md`](THREAT_MODEL.md)（`T-01` ~ `T-11`）及 [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md)（`GT-01` ~ `GT-30`）建立双向可追踪映射。
>
> `v0.2` 在此之上新增 5 条增量不变量（`INV-19` ~ `INV-23`，见 §3），并点名修订了其中 6 条 `v0.1` 条文；`v0.2` 的唯一事实来源是 [`SPEC-v0.2.md`](SPEC-v0.2.md)。
>
> `v0.3` 再新增 4 条增量不变量（`INV-24` ~ `INV-27`，见 §4），并点名修订 4 条既有条文；`v0.3` 的唯一事实来源是 [`SPEC-v0.3.md`](SPEC-v0.3.md)。

## 1. 安全不变量目录（`INV-01` ~ `INV-18`）

| 编号 | 名称 | 规范性约束（Normative Invariant） | 实施模块 | 违约信号（错误码/退出码） | 缓解威胁 | 关联验收项 |
| --- | --- | --- | --- | --- | --- | --- |
| **INV-01** | 默认拒绝与纯函数策略引擎 | `policy` **MUST** 为零磁盘/网络/可变状态依赖的纯函数引擎；判定顺序 **MUST** 为 `显式 deny → 显式 allow → 引擎内置默认 DENY`；`default` Profile 的 `deny` **MUST** 为空数组 `[]`；规则统一为精确 `"*"` 或 `"<server>.<tool_glob>"`（按首个 `.` 切分，`<tool_glob>` 中非回溯 `*` 与 `?` 均不跨 `.`） | `policy` | 拒绝动作 `DENY` / `-32003` | `T-02` | `GT-16` |
| **INV-02** | 工具双重过滤与锁清单强成员校验 | 放行 `tools/call` 前 **MUST** 先检生效策略 $P_{\text{eff}}$（不通过即返 `-32003`，不泄露隐藏工具是否存在），再验证目标工具存在于已锁定的 L3 工具清单中（不存在返 `-32004`）；不在 $S_{\text{eff}}$ 的已定义 Server **MUST** 进入零工具存根模式而不起上游进程；`tools/list` 返回结果 **MUST** 经同一 $P_{\text{eff}}$ 过滤；未放行/隐藏工具直调 **MUST** 使上游调用计数保持为 `0` | `runtime`, `policy`, `integrity` | `-32003` (`POLICY_DENIED`) / `-32004` (`UNKNOWN_TOOL`) | `T-02` | `GT-04` |
| **INV-03** | 可信工作区绑定与权限单调性 | 用户上限 $P_{\text{user}}$ 按 `--profile` > `DRONGO_PROFILE` > `trusted-workspaces.json`（基于 `realpath` 与 `Path.is_relative_to()` 最长目录组件前缀匹配）> `defaults.profile` 决定，任意显式指定不存在的 Profile 名 **MUST** Fail-Closed 报 Exit Code `3`；`.drongo.yaml` 仅允许 `schema_version`、`profile`、`extra_deny`，**MUST NOT** 包含 `allow`；省略 `profile` 时不额外收窄；最终生效权限严格计算为 $S_{\text{eff}} = S_{\text{user}} \cap S_{\text{workspace}}$ 与 $P_{\text{eff}} = (P_{\text{user}} \cap P_{\text{workspace}}) \setminus D_{\text{extra}}$ | `config`, `policy` | Exit Code `3`（含 `allow` 或未知 Profile 拒启） / `-32003` | `T-03` | `GT-05`, `GT-17` |
| **INV-04** | 严格配置解码与占位符白名单 | 配置字符串仅允许展开 `${HOME}`、`${WORKSPACE}`（`realpath(CWD)`）、`${XDG_CONFIG_HOME}`（回退 `${HOME}/.config`）、`${DRONGO_STATE_DIR}`（回退 `${XDG_STATE_HOME}/drongo` 再回退 `${HOME}/.local/state/drongo`）；未知占位符与未知 YAML 键 **MUST** 报错；`on_unknown_tool` **MUST** 固定为 `"deny"`、`on_drift` **MUST** 固定为 `"block"`；`secrets` 按目标 Server 延迟解析且缺失即 Exit Code `3` | `config` | Exit Code `3` | `T-03`, `T-04` | `GT-05`, `GT-06` |
| **INV-05** | 跨平台 L1 哈希与本机执行体分离锁定 | 跨平台 `l1_launch_hash` **MUST** 包含 `transport`、`command`（逻辑标识）、原始未展开 `args`、排序后的 `env_allowlist`、按键排序的完整 `env` 键值对、`secrets` 的目标键与引用名、以及 `integrity` 配置（`guarantee` + `package_manager` + 可选 `oci_digest`/`binary_digests`），且 **MUST NOT** 包含解析后的明文密钥值；宿主机 `realpath(command)` 与二进制 SHA-256 **MUST** 单独记录于本机 `${DRONGO_STATE_DIR}/local-exec-pins.json`（新机器空记录时不做静默 TOFU，须显式 `trust server` 或 `verify --trust-local-exec`） | `integrity`, `config` | 漂移 Exit Code `2` / `-32002` (`LOCK_DRIFT`)；缺锁 Exit `1` | `T-04` | `GT-06`, `GT-18`, `GT-19` |
| **INV-06** | L2 四级如实标注与探针执行信任门禁 | `drongo.lock` 与 CLI 输出 **MUST** 如实标注四级保障度之一（`dev_unpinned` / `version_pinned` / `artifact_pinned` / `environment_pinned`），严禁将版本锁定伪装为制品哈希；在线执行 `plan / lock / verify` 探测前，若目标 Server 当前 `l1_launch_hash` 既不在 `drongo.lock` 也不在 `trusted-servers.json` 中，**MUST** 中止探测并要求 `drongo trust server <name>` 或 `--trust-new` | `integrity`, `cli` | Exit Code `6`（未授权探针） | `T-05` | M03 Trust-Gate / L2 验收（见 `ACCEPTANCE_TESTS.md` §3） |
| **INV-07** | 全分页遍历、完整对象 JCS L3 哈希与启发式告警标注 | 探测与运行时 `tools/list` **MUST** 循环跟随 `nextCursor` 直至空游标（`max_pages = 100` 超限熔断）并按 `name` 字典序排列；`drongo.lock` **MUST** 采用确定性 JSON（`indent=2, sort_keys=True`）；L3 哈希 **MUST** 对上游返回的**完整单工具 JSON 对象**做 RFC 8785 JCS 序列化后取 `sha256:<hex>`，并在存在核心 6 键之外的扩展键时写入 `static_warnings`；L4 **MUST** 锁定协商后 `protocolVersion`、`capabilities` 与排序后的工具 L3 映射；投毒扫描器 **MUST** 明确标注为 Heuristic Warning；Token 指标 **MUST** 命名为 `Estimated Tool Definition Tokens`（`estimated_tool_def_tokens`）且离线公式固定为 `math.ceil(len(jcs_bytes) / 4)` | `integrity`, `runtime` | 漂移 `-32002` / Exit Code `2`；分页熔断 `4` / `-32005` | `T-01` | `GT-01`, `GT-02`, `GT-24` |
| **INV-08** | 协议版本白名单强制校验 | 握手协商的 MCP `protocolVersion` **MUST** 属于 `SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]`；落在该集合之外时 **MUST** 拒绝进入 `READY` 状态 | `protocol`, `runtime` | `-32009` (`UNSUPPORTED_PROTOCOL_VERSION`) | `T-08` | `GT-30` |
| **INV-09** | 全量双向默认拒绝 Method Policy Matrix | 任何未显式放行的客户端或服务端 JSON-RPC 方法 **MUST** 默认拒绝；客户端 `resources/*`、`prompts/*` 及未识别方法 **MUST** 在本地拦截；上游反向请求 `sampling/createMessage`、`elicitation/create`、`roots/list` 及未识别请求 **MUST** 由代理直接向其回复错误而绝不转发给客户端；`initialize` 响应回传客户端前 **MUST** 裁剪未授权能力声明（如 `resources`、`prompts`） | `protocol`, `runtime` | `-32008` (`METHOD_NOT_ALLOWED`) | `T-08` | `GT-25`, `GT-26` |
| **INV-10** | 全量双向 Request ID 物理防碰撞转译 | 所有发往上游的 JSON-RPC 请求（客户端请求与代理内部探针）**MUST** 经 `RequestRegistry` 分配全新单调递增 `upstream_id`；客户端映射与内部探针映射物理分表，收到响应后按 `origin` 还原原始 `client_id` 或唤醒内部 Future；`notifications/cancelled` 仅允许转译取消已登记的客户端 in-flight 请求 | `runtime` | 零串包保证 | `T-07` | `GT-23` |
| **INV-11** | `ServerRuntimeState` FSM 放行门禁与 `reverify_dirty` 串行化 | `tools/call` 放行 **MUST** 严格满足 `state == READY and integrity_verified is True and policy == ALLOW`；`STARTING` / `VERIFYING_INITIAL` / `REVERIFYING` 期间到达的 `tools/call` **MUST** 立即返回 `-32007`，而 `tools/list` **MUST** 等待当前在途校验 Future（受 `probe_timeout_ms` 限制）并在 `READY` 后一次性返回过滤结果（移除 `nextCursor`）；收到 `list_changed` **MUST** 先原子切入 `REVERIFYING`（或 `strict` 下直接进入 `DRIFT_LOCKED`），并发到达的通知通过 `reverify_dirty = True` 串行收敛直至平稳才回 `READY`；重检超时或任一层漂移 **MUST** 迁入本会话不可逆终态 `DRIFT_LOCKED` | `runtime` | `-32007` (`SERVER_NOT_READY`) / `-32002` (`LOCK_DRIFT`) / `-32005` (`UPSTREAM_TIMEOUT`) | `T-01`, `T-06` | `GT-03`, `GT-20`, `GT-21`, `GT-22` |
| **INV-12** | `stdio` 16 MB 硬帧上限、通知 1 MB 上限与 `stdout` 纯净性 | `stdio` 读写器通用单帧硬上限 **MUST** 设为 16 MB（严禁受限于默认 64 KB `StreamReader` 缓冲区），`notifications/progress` 与 `notifications/message` 单帧上限 **MUST** 为 1 MB，超限帧 **MUST** 拒绝并终止/丢弃；`stdout` **MUST NOT** 输出任何非 JSON-RPC 字节，所有诊断信息与上游 stderr 仅走 `stderr` 或 `AuditSink` | `transport` | 超限拒绝 / 帧解析不截断 | `T-07`, `T-09` | `GT-08`, `GT-23` (+ M02 帧长专项校验) |
| **INV-13** | 环境隔离与 POSIX 进程组两级回收 | 子进程环境变量 **MUST** 经 `env_allowlist` 净化，严禁隐式继承父进程无关变量；子进程启动 **MUST** 使用 `start_new_session=True`（**严禁使用 `preexec_fn`**）；超时或关闭时 **MUST** 按进程组执行两级回收（`SIGTERM` → 1s → `SIGKILL`），确保零孤儿进程 | `process` | Exit Code `4`（探针超时） / `-32005` | `T-09` | `GT-07`, `GT-08` |
| **INV-14** | 三端适配器格式无损性与最小注入原则 | 客户端配置中 **MUST** 仅写入 `drongo wrap <server>` 代理入口，严禁写入上游真实启动参数与明文密钥；Codex（`tomlkit` CST）、Claude Code（保序 JSON）、VS Code（JSONC 偏移补丁）**MUST** 完整保留非托管段、注释、尾随逗号与用户自定义键 | `sync` | 字节/语义无损 | `T-10` | `GT-09`, `GT-11`, `GT-12` |
| **INV-15** | 完整所有权矩阵与 CAS 并发冲突拦截 | `sync` **MUST** 完整实现 `InConfig × InState × Actual` 的全部 10 项所有权判定动作；写入前 **MUST** 校验目标文件 SHA-256 CAS（外部改写即报 `ERR_CONCURRENT_MODIFICATION`），托管条目遭外部篡改无 `--force` 时 **MUST** 阻断写入 | `sync` | Exit Code `5` / `ERR_CONCURRENT_MODIFICATION` | `T-10` | `GT-10`, `GT-13` |
| **INV-16** | 补偿事务 Journal 与崩溃安全恢复 | 多客户端同步 **MUST** 使用 `${DRONGO_STATE_DIR}/sync.lock`（`0600`、`fcntl.flock`）互斥并通过 `sync-journal.json` 维护状态机（`PREPARING` → `APPLYING` → `COMMITTED` / `ROLLING_BACK` → `ROLLED_BACK` / `RECOVERY_REQUIRED`）；存在未决状态时 **MUST** 阻断新 `sync`；`--recover` 专责恢复中断事务，`--rollback [--tx <id>]` 回滚最近或指定 `COMMITTED` 事务；任一目标失败自动回滚已写目标；`--recover` 时若发现外部后改写（既非 `before_sha256` 亦非 `after_sha256`）**MUST** 拒绝盲目覆盖并迁入 `RECOVERY_REQUIRED` | `sync` | Exit Code `5` / `RECOVERY_REQUIRED` | `T-10` | `GT-14`, `GT-27`, `GT-28` |
| **INV-17** | 私有状态权限强制与全链路密钥脱敏 | 创建或访问 `DRONGO_STATE_DIR` 与 `backups/` **MUST** 强制设权 `0700`，所有状态文件、备份与 `audit.jsonl` **MUST** 强制设权 `0600`；`plan`（含 `--json`）、`audit.jsonl` 与未捕获异常堆栈 **MUST** 对 `secrets`、`env` 与 `headers` 非白名单值统一掩码为 `"[REDACTED]"` | `storage`, `sync`, `config`, `cli` | `stat` 权限断言 / 文本脱敏断言 | `T-11` | `GT-15`, `GT-29` |
| **INV-18** | 十模块单向 DAG、`AuditSink/StateStore` 分离与极简依赖 | 源码严格落在 10 个规定模块，满足单向 DAG（`policy` 零 I/O、`runtime` 不导 `transport/cli/sync`、`sync` 不导 `runtime/transport/process`、`protocol/storage` 仅标准库）；`StateStore` 与 `AuditSink` 物理分离；第三方运行时依赖仅 `pyyaml` / `rfc8785` / `tomlkit`，测试仅 `pytest` / `pytest-asyncio` | 全仓库（由 `scripts/check_dependencies.py` 静态校验） | `check_dependencies.py` Exit Code `1` | 架构腐化与隐式耦合 | `scripts/check_dependencies.py`（M00–M06） |

## 2. 30 项 Golden Tests 反向映射总表（`GT-01` ~ `GT-30`）

下表逐条列出 30 项 Golden Tests 与不变量、威胁、里程碑的精确对应关系：

| 验收编号 | 验收名称 | 主不变量 | 关联威胁 | 里程碑 | 核心确定性断言 |
| --- | --- | --- | --- | --- | --- |
| **GT-01** | JCS 跨序一致性 | `INV-07` | `T-01` | `M03` | 随机打乱 `inputSchema` 键序与空白符，L3 哈希与 `drongo.lock` 一致 |
| **GT-02** | 静默投毒拦截 | `INV-07` | `T-01` | `M04` | 工具描述末尾追加 `U+200B`，检出 L3 漂移并返回 `-32002` |
| **GT-03** | 动态 Rug Pull 拦截 | `INV-11`, `INV-07` | `T-01` | `M04` | 运行中途收到 `list_changed` 且重检漂移，进入 `DRIFT_LOCKED` 拒访 |
| **GT-04** | 隐藏工具直调防护 | `INV-02` | `T-02` | `M04` | 跳过 `tools/list` 直调未放行工具，返回 `-32003` 且上游调用计数为 `0` |
| **GT-05** | `.drongo.yaml` 禁止 `allow` | `INV-03`, `INV-04` | `T-03` | `M01` | 工作区写入 `allow: ["*"]` 报 Exit Code `3`；合法 `extra_deny` 叠加生效 |
| **GT-06** | 跨平台 L1 无漂移 | `INV-05`, `INV-04` | `T-04` | `M03` | macOS / Linux 仅 `${HOME}` 与 `${WORKSPACE}` 不同时 `l1_launch_hash` 一致 |
| **GT-07** | 环境变量隔离 | `INV-13` | `T-09` | `M02` | 未在 `env_allowlist` 中的宿主机敏感变量对上游子进程不可见 |
| **GT-08** | 卡死探针回收 | `INV-13`, `INV-12` | `T-09` | `M02` | 上游阻塞且忽略 `SIGTERM`，`probe_timeout_ms + 1500ms` 内返回 `4` 且零孤儿进程 |
| **GT-09** | Claude Code 非 MCP 无损 | `INV-14` | `T-10` | `M05` | 增删托管项后账号信息、`projects` 子树与未托管 Server 字节语义不变 |
| **GT-10** | Claude Code 并发覆写拦截 | `INV-15` | `T-10` | `M05` | 读取与写入间外部改写文件，命中 CAS 失败报 `ERR_CONCURRENT_MODIFICATION` |
| **GT-11** | Codex TOML 注释保真 | `INV-14` | `T-10` | `M05` | 经 `ADD / UPDATE / REMOVE` 后全部注释、`[model_providers.*]` 与自定义键零丢失 |
| **GT-12** | VS Code JSONC 注释保真 | `INV-14` | `T-10` | `M05` | 含 `//`、`/* */`、尾随逗号与 `inputs` 经首/中/末位增删改后合法且注释完整 |
| **GT-13** | 外部篡改冲突保护 | `INV-15` | `T-10` | `M05` | 手动修改托管条目后 `plan` 报 Exit Code `5`，无 `--force` 时 `sync` 拒写 |
| **GT-14** | 批次同步失败自动回滚 | `INV-16` | `T-10` | `M05` | 模拟 `claude_code` 成功、`codex` 失败，自动还原 `.claude.json` 至原 SHA-256 |
| **GT-15** | `plan` 脱敏输出 | `INV-17` | `T-11` | `M05` | 未托管条目含明文密钥时，`plan --verbose` 与 `--json` 严禁泄露原文 |
| **GT-16** | Deny 优先与默认拒绝 | `INV-01` | `T-02` | `M01` | 显式 `deny` 覆盖 `allow`；均未命中时内置默认 `DENY`（`default` Profile 生效） |
| **GT-17** | 恶意工作区切换 Profile 提权 | `INV-03` | `T-03` | `M01` | 未信任仓库 `.drongo.yaml` 声明 `profile: admin`，生效权限仍不超 `defaults.profile` |
| **GT-18** | 普通 `env` 值修改触发 L1 漂移 | `INV-05` | `T-04` | `M03` | `MCP_FS_READONLY` 由 `true` 改为 `false` 立即检出 L1 漂移 |
| **GT-19** | Secret Reference 修改触发漂移 | `INV-05` | `T-04` | `M03` | `env:GITHUB_PAT` 改为 `env:OTHER_TOKEN` 立即检出 L1 漂移 |
| **GT-20** | 首次验证完成前禁调 | `INV-11` | `T-06` | `M04` | `VERIFYING_INITIAL` 阶段到达的 `tools/call` 返回 `-32007` |
| **GT-21** | 重检期间禁调 | `INV-11` | `T-06` | `M04` | `REVERIFYING` 阶段并发到达的新 `tools/call` 立即返回 `-32007` |
| **GT-22** | 连续 `list_changed` 并发串行化 | `INV-11` | `T-06` | `M04` | 重检中连续收到 3 次 `list_changed`，经 `reverify_dirty` 串行收敛，无竞态与泄漏 |
| **GT-23** | Request ID 冲突隔离 | `INV-10`, `INV-12` | `T-07` | `M02` | 客户端故意发送与内部序号相同或带 `__drongo` 前缀的 ID，全量转译零串包 |
| **GT-24** | 分页工具清单完整性 | `INV-07` | `T-01` | `M03` | 上游分 3 页返回工具并篡改第 3 页描述，探针与代理均完整遍历并精准报漂移 |
| **GT-25** | 未授权 `resources/read` 拦截 | `INV-09` | `T-08` | `M02` | 客户端发起 `resources/read` 或 `prompts/get`，返回 `-32008` 且上游零收到 |
| **GT-26** | 服务端反向请求拦截 | `INV-09` | `T-08` | `M02` | 恶意上游发出 `sampling/createMessage` 或 `elicitation/create`，代理直接拒回上游 |
| **GT-27** | Sync 崩溃与重启恢复 | `INV-16` | `T-10` | `M05` | 写入首端后模拟 `SIGKILL`，重启拒开新同步，`--recover` 成功还原并闭环 Journal |
| **GT-28** | 回滚期间外部修改冲突 | `INV-16` | `T-10` | `M05` | 崩溃后外部手动编辑目标文件，`--recover` 拒覆盖并迁入 `RECOVERY_REQUIRED` |
| **GT-29** | 备份权限与异常脱敏 | `INV-17` | `T-11` | `M05` | `DRONGO_STATE_DIR` 权限 `0700`、备份与审计 `0600`，异常堆栈与日志无明文密钥 |
| **GT-30** | 不兼容协议版本处理 | `INV-08` | `T-08` | `M02` | 上游协商返回白名单外版本（如 `2026-07-28`），代理拒入 `READY` 并返回 `-32009` |

> **注**：未被 `GT-01~30` 直接命名的两条横向不变量由对应阶段的专项验收门禁兜底：`INV-06`（探针信任门禁 Exit Code `6` 与 L2 四级输出）在 `M03` 专项测试验证；`INV-18`（10 模块边界与极简依赖）在 `M00–M06` 全程由 `scripts/check_dependencies.py` 自动验证（`M07–M11` 同样适用）。

## 3. `v0.2` 增量不变量（`INV-19` ~ `INV-23`）

> 唯一事实来源：[`SPEC-v0.2.md`](SPEC-v0.2.md)（v0.2.0，`M07` 冻结）。威胁编号 `T-12` ~ `T-15` 见 [`THREAT_MODEL.md`](THREAT_MODEL.md) §5，验收项 `GT-31` ~ `GT-45` 见 [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md) §2.6。

### 3.1 增量不变量目录

| 编号 | 名称 | 规范性约束（Normative Invariant） | 实施模块 | 违约信号（错误码/退出码） | 缓解威胁 | 关联验收项 |
| --- | --- | --- | --- | --- | --- | --- |
| **INV-19** | 三态策略与工作区单调收紧 | `policy` 仍为零 I/O 纯函数，判定扩展为 `ALLOW` / `REQUIRE_APPROVAL` / `DENY`；单 Profile 判定顺序 **MUST** 为 `显式 deny → 显式 require_approval → 显式 allow → 引擎内置默认 DENY`；跨 $P_{\text{user}}$ 与 $P_{\text{workspace}}$ **MUST** 逐工具取更严格的一侧（`DENY` ≻ `REQUIRE_APPROVAL` ≻ `ALLOW`）；`extra_require_approval` **MUST** 只把 `ALLOW` 收紧为 `REQUIRE_APPROVAL`；`.drongo.yaml` **MUST NOT** 包含 `allow` 或工作区级 `require_approval`；不含审批规则的配置，判定 **MUST** 与 `v0.1` 逐一相同 | `policy`, `config` | Exit Code `3`（非法字段或模式）/ `-32003`（过渡期按拒绝处理） | `T-03`, `T-12` | `GT-31`, `GT-32`, `GT-33` |
| **INV-20** | 一次性审批强绑定与看门狗默认拒绝 | 审批 **MUST** 默认且仅支持 `once`，审批单绑定会话、Server、工具名、当前已验证的 L3 工具哈希与参数的 RFC 8785 哈希；`expires_at` 在创建时固定，到期 **MUST** 以 CAS `PENDING → EXPIRED`；人工决策与超时共用同一组 CAS 条件，同一审批单 **MUST** 至多派发一次；进入 `REVERIFYING` / `DRIFT_LOCKED` / 关闭时 **MUST** 批量作废在途审批；落库 **MUST NOT** 含工具参数原值与密钥值；等待审批 **MUST NOT** 阻塞 `ping` 与 `tools/list` | `runtime`, `storage`, `cli` | `-32006`（`APPROVAL_DENIED` / `APPROVAL_TIMEOUT`） | `T-11`, `T-12` | `GT-37`, `GT-38`, `GT-39`, `GT-40` |
| **INV-21** | 派发台账与 `UNKNOWN` 盲目重试阻断 | 每条转发给上游的 `tools/call` **MUST** 在写入 `stdin` 之前以事务提交 `DISPATCHED`（带审批单时在同一事务内 CAS 为 `CONSUMED`）；回包 **MUST** 收口为 `COMPLETED` 或 `FAILED`；会话已关闭或 PID 已不存在的 `DISPATCHED` 记录 **MUST** CAS 为 `UNKNOWN`；同键 `(server, tool, args_jcs_sha256)` 存在未解决的 `UNKNOWN` 时，同参调用 **MUST** 返回 `-32010`，直到人工 `drongo state resolve` | `runtime`, `storage`, `cli` | `-32010`（`EXECUTION_STATE_UNKNOWN`） | `T-13` | `GT-35`, `GT-41`, `GT-42` |
| **INV-22** | 出口密钥值脱敏 | 转发 `tools/call` 响应之前，**MUST** 对响应中所有字符串扫描该上游本次注入的 `secrets` 值及其 Base64、URL 编码变体，命中 **MUST** 替换为 `[REDACTED:SECRET:KEY_NAME]` 并记入审计；审计 **MUST NOT** 含密钥值 | `runtime` | 审计事件 `EGRESS_REDACTED` | `T-14` | `GT-43` |
| **INV-23** | SQLite 权威状态的私有权限与 Fail-Closed | `state.db` 固定位于 `DRONGO_STATE_DIR`（`0700`），主库与 `-wal` / `-shm` 文件 **MUST** 为 `0600`；每次连接 **MUST** 设置 `journal_mode = WAL`、`synchronous = FULL`、`foreign_keys = ON`、`busy_timeout = 5000`，无法建立时 **MUST** 拒绝工作；所有状态推进 **MUST** 是事务内的条件更新（CAS）；损坏或不支持的 Schema **MUST** 拒绝工作，**MUST NOT** 覆盖、重建、降级或退回内存实现；`sqlite_state.py` 与 `audit.py` **MUST** 互不导入 | `storage` | `wrap` Exit Code `3`；`approve` / `state` Exit Code `5`；`GT-34` 的 `stat` 权限断言 | `T-15` | `GT-34`, `GT-36` |

### 3.2 对 `v0.1` 不变量的修订

以下 `v0.1` 条文自 `v0.2` 起按 [`SPEC-v0.2.md`](SPEC-v0.2.md) 修订，其余条文原样继续适用：

| 不变量 | 修订内容 | 依据 |
| --- | --- | --- |
| `INV-01` | 判定顺序由 `显式 deny → 显式 allow → 内置默认 DENY` 修订为三态顺序（`INV-19`）；`require_approval` 是带条件的授予，无需在 `allow` 重复书写 | `SPEC-v0.2.md` §3.2 |
| `INV-02` | `tools/list` 自 `M09` 起返回判定为 `ALLOW` 与 `REQUIRE_APPROVAL` 的工具；放行条件扩展为 `ALLOW`，或 `REQUIRE_APPROVAL` 且审批单已在派发事务中 `CONSUMED` | `SPEC-v0.2.md` §3.4、§8 |
| `INV-03` | `.drongo.yaml` 的允许字段新增 `extra_require_approval`（`allow` 仍禁止）；$P_{\text{eff}}$ 由“二态交集”推广为“逐工具取更严格一侧，再应用 `extra_deny` 与 `extra_require_approval`” | `SPEC-v0.2.md` §3.3 |
| `INV-11` | 核心放行不变量的策略条件扩展为 `ALLOW`，或 `REQUIRE_APPROVAL` 且审批单已 `CONSUMED`；验证状态变化时 **MUST** 作废在途审批 | `SPEC-v0.2.md` §5.6、§8 |
| `INV-17` | 强制 `0600` 的状态文件集合新增 `state.db`、`state.db-wal`、`state.db-shm`；出口脱敏的审计记录只写密钥变量名 | `SPEC-v0.2.md` §4.1、§7 |
| `INV-18` | `StateStore` 域新增 `sqlite_state.py`，依赖检查器的分离规则收紧为同时覆盖它；持久化只用标准库 `sqlite3`，依赖零新增 | `SPEC-v0.2.md` §1.1、§1.2 |

### 3.3 `v0.2` Golden Tests 反向映射（`GT-31` ~ `GT-45`）

| 验收编号 | 验收名称 | 主不变量 | 关联威胁 | 里程碑 | 核心确定性断言 |
| --- | --- | --- | --- | --- | --- |
| **GT-31** | 三态优先级 | `INV-19` | `T-12` | `M07` | 同一 Profile 内 `deny`、`require_approval`、`allow` 重叠时按序判定；仅命中 `require_approval` 即得 `REQUIRE_APPROVAL` |
| **GT-32** | 工作区单调收紧 | `INV-19` | `T-12` | `M07` | 用户与工作区 9 种组合恒取更严一侧；`extra_require_approval` 只收紧 `ALLOW`；不含审批规则的配置与 `v0.1` 判定相同 |
| **GT-33** | `.drongo.yaml` 禁止借审批提权 | `INV-19`, `INV-03` | `T-03`, `T-12` | `M07` | 工作区叠加 `extra_require_approval: ["*"]` 与更宽 `profile` 后，`DENY` 仍 `DENY`、`REQUIRE_APPROVAL` 不被放宽；`allow` 与非法取值 Exit Code `3` |
| **GT-34** | 权限与并发锁 | `INV-23` | `T-15` | `M08` | 目录 `0700`、主库与 WAL/SHM `0600`；两进程并发决策同一审批恰一个生效 |
| **GT-35** | 真实 `SIGKILL` 后 `DISPATCHED` 转 `UNKNOWN` | `INV-21`, `INV-23` | `T-13` | `M08` | 代理被 `SIGKILL` 后滞留的 `DISPATCHED` 在清扫时转 `UNKNOWN`；PID 存活者不改写 |
| **GT-36** | Schema 损坏 Fail-Closed | `INV-23` | `T-15` | `M08` | 非数据库、缺迁移记录、版本超限、缺列四种情形均拒绝工作且原文件逐位不变 |
| **GT-37** | Watchdog 超时默认拒绝 | `INV-20` | `T-12` | `M09` | 到期返回 `-32006` 且 `data.reason = "APPROVAL_TIMEOUT"`，上游零收到；等待期间 `ping` 与 `tools/list` 正常 |
| **GT-38** | 人工批准与超时 CAS 竞态零双放行 | `INV-20` | `T-12` | `M09` | 任意竞态时序下同一审批单至多派发一次，或到期零派发 |
| **GT-39** | 等待审批期间 `list_changed` 作废审批单 | `INV-20`, `INV-11` | `T-06`, `T-12` | `M09` | 在途审批转 `CANCELLED`，客户端收 `-32007` 或 `-32002`，迟到的批准不生效 |
| **GT-40** | `args_jcs_sha256` 脱敏落库零明文 | `INV-20`, `INV-17` | `T-11` | `M09` | `state.db` 全文件不含密钥值，哈希等于参数 RFC 8785 摘要，预览脱敏且截断 |
| **GT-41** | `UNKNOWN` 阻断同参重试 | `INV-21` | `T-13` | `M10` | 未解决 `UNKNOWN` 存在时同参调用返回 `-32010`，不同参数不受影响 |
| **GT-42** | `state resolve` 后恢复放行 | `INV-21` | `T-13` | `M10` | 解决后同参调用恢复常规判定；重复解决返回 `1`，空 `--note` 返回 `3` |
| **GT-43** | 出口响应密钥脱敏 | `INV-22` | `T-14` | `M10` | 明文、标准与 URL-safe Base64、URL 编码形式全部被替换，相似文本不被误改 |
| **GT-44** | 全流程并发与无任务泄漏 | `INV-20`, `INV-21` | `T-06`, `T-13` | `M10` | 混合并发下每笔调用恰一个终态，会话结束后无残留任务与孤儿进程 |
| **GT-45** | `v0.1` 锁文件与配置无缝升级 | `INV-18`, `INV-04` | — | `M11` | 不含 `v0.2` 字段的配置与锁文件在 `v0.2` 下行为不变；策略不参与启动哈希 |

## 4. `v0.3` 增量不变量（`INV-24` ~ `INV-27`）

> 唯一事实来源：[`SPEC-v0.3.md`](SPEC-v0.3.md)（v0.3.0，`M12` 冻结）。威胁编号 `T-16` ~ `T-19` 见 [`THREAT_MODEL.md`](THREAT_MODEL.md) §6，验收项 `GT-46` ~ `GT-60` 见 [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md) §2.7。

### 4.1 增量不变量目录

| 编号 | 名称 | 规范性约束（Normative Invariant） | 实施模块 | 违约信号（错误码/退出码） | 缓解威胁 | 关联验收项 |
| --- | --- | --- | --- | --- | --- | --- |
| **INV-24** | 远程上游准入与 SSRF/TLS 防线 | 远程传输仅 `streamable_http` / `sse`；`url` 默认强制 `https://`，明文 `http://` 仅在 Server 级 `allow_insecure_http: true` 且主机环回（`127.0.0.1`/`localhost`/`::1`）时放行，非环回永不放行；URL 禁止 userinfo；HTTP 3xx 重定向 **MUST NOT** 跟随且无开关；远程 L1 **MUST** 覆盖 `transport`、规范化 `url`、静态 `headers`、排序后的 `secrets` 引用名、TLS 策略与协议版本白名单且零密钥明文；`stdio` 配置携带远程字段（或反之）**MUST** Exit Code `3`；远程鉴权密钥（header 注入）**MUST** 自动并入出口脱敏；远程断流 **MUST** 保守保持 `DISPATCHED` 转 `UNKNOWN` | `config`, `integrity`, `transport`, `runtime` | Exit Code `3`（配置拒绝）/ Exit `2` / `-32002`（TLS 失配与漂移）/ `-32010` | `T-16` | `GT-46`, `GT-48`, `GT-49`, `GT-50`, `GT-51`, `GT-52` |
| **INV-25** | `drongod` 守护进程边界 | UDS 固定 `${DRONGO_STATE_DIR}/drongod.sock`（`0600`，目录 `0700`），每连接 **MUST** 经 `SO_PEERCRED`/`getpeereid` 校验同 UID，异 UID 零字节读取即断；残留 socket **MUST** 拒启不接管；可选环回 HTTP 默认关闭，开启时绑定严格限定 `127.0.0.1`/`localhost`（`0.0.0.0` 及非环回在配置加载即拒绝），token 256 位随机、`drongod.token` `0600` 且每次 `start` 轮换，无/错 Bearer `401`，伪造 `Host` / 恶意 `Origin` `403`；`wrap --require-daemon` 在守护进程不可用时 **MUST** Fail-Closed，**MUST NOT** 静默落回 standalone | `cli`, `transport`, `runtime` | Exit Code `3` / HTTP `401`/`403` | `T-17` | `GT-46`, `GT-53`, `GT-54`, `GT-58` |
| **INV-26** | 实例池防串权与会话治理隔离 | 池键 **MUST** 由纯函数推导并强制包含 `(server_name, l1_launch_hash, secret_fingerprint_sha256, isolation, dimension)`；`secret_fingerprint_sha256` **MUST** 是解析后密钥值 `sha256` 的规范摘要（零明文），值一变即拆池；任一成分变化 **MUST** 产出不同池键（含 `isolation: shared`）；审批、`UNKNOWN` 台账与 FSM **MUST** 按会话归属，共享实例 **MUST NOT** 共享治理状态；池级漂移 **MUST** 扇出全部关联会话并作废在途审批；`idle_ttl_ms` **MUST** 只回收无绑定会话且无在途调用的实例 | `integrity`, `runtime`, `cli` | `ValueError`（编程误用）/ 池键断言 / 扇出审计 | `T-18` | `GT-47`, `GT-55`, `GT-56` |
| **INV-27** | 渐进式发现的完整性不降级 | `progressive` 模式下会话建立 **MUST** 仍全量抓取并完整 L3/L4 校验全部工具；`drongo_search_tools` / `drongo_describe_tool` **MUST** 只暴露经 $P_{\text{eff}}$ 判定非 `DENY` 的工具（`DENY` 不可搜索）、describe **MUST** 返回已验证定义原文（不改写，保持 L3 哈希一致）；代理工具挂在 `drongo` 虚拟命名空间并受三态策略过滤，未显式放行按内置默认 `DENY`；工作区 `.drongo.yaml` **MUST NOT** 能设置 `discovery_mode` | `runtime`, `policy`, `config` | `-32003` / `-32004` / Exit Code `3` | `T-19` | `GT-57` |

### 4.2 对既有不变量的修订

以下条文自 `v0.3` 起按 [`SPEC-v0.3.md`](SPEC-v0.3.md) 修订，其余条文原样继续适用：

| 不变量 | 修订内容 | 依据 |
| --- | --- | --- |
| `INV-05` | L1 增加远程分支：`transport` 为 `streamable_http` / `sse` 时，`l1_launch_hash` 覆盖 `transport`、规范化 `url`、静态 `headers`、排序后的 `secrets` 引用名、TLS 策略与协议版本白名单；`stdio` 分支原文不变；两条分支均零密钥明文 | `SPEC-v0.3.md` §2.3 |
| `INV-17` | 强制 `0600` 的状态文件集合新增 `drongod.sock`、`drongod.token`、`drongod.pid`；远程鉴权密钥经 header 注入并纳入出口脱敏后，审计仍只记变量名 | `SPEC-v0.3.md` §3、§2.2 |
| `INV-18` | 运行时依赖白名单修订为 `httpx` / `pyyaml` / `rfc8785` / `tomlkit`；`httpx` 仅授权 `transport` 模块的远程上游客户端（`M13` 起），`drongod` 下游零第三方依赖；其余边界只增不减 | `SPEC-v0.3.md` §1.1 |
| `INV-22` | 出口脱敏的扫描来源扩展：`v0.3` 起包含经 header 注入给远程上游的 `secrets` 值及其编码变体（`v0.2` 仅 stdio 环境变量注入） | `SPEC-v0.3.md` §2.2 |

### 4.3 `v0.3` Golden Tests 反向映射（`GT-46` ~ `GT-60`）

| 验收编号 | 验收名称 | 主不变量 | 关联威胁 | 里程碑 | 核心确定性断言 |
| --- | --- | --- | --- | --- | --- |
| **GT-46** | 配置 Fail-Closed 门禁 | `INV-24`, `INV-25`, `INV-04` | `T-16`, `T-17` | `M12` | 非环回监听与明文 http 远端默认拒绝（Exit `3`）；默认值回落正确 |
| **GT-47** | 池键防串权 | `INV-26` | `T-18` | `M12` | 四种隔离互异；`shared` 下 L1/密钥值/Server 名任一变化必拆池；零密钥明文 |
| **GT-48** | 远程 L1/L2 锁闭环 | `INV-24`, `INV-05` | `T-16` | `M12` | 乱序键序 L1 一致；引用/SPKI/bundle 变更报漂移；`stdio` 零回归 |
| **GT-49** | 远程传输与重定向禁令 | `INV-24` | `T-16` | `M13` | `streamable_http` / `sse` 全链路可用；3xx 不跟随、无开关 |
| **GT-50** | 远程 TLS 钉扎 | `INV-24` | `T-16` | `M13` | SPKI/CA 失配拒绝建立会话，先于任何协议字节 |
| **GT-51** | 远程断流转 `UNKNOWN` | `INV-21`, `INV-24` | `T-13` | `M13` | 断流保守 `DISPATCHED` → 清扫 `UNKNOWN` → `-32010` 阻断重试 |
| **GT-52** | 远程 secrets 出口脱敏 | `INV-22`, `INV-24` | `T-14` | `M13` | header 密钥及其变体全部 `[REDACTED:...]`；审计零明文 |
| **GT-53** | UDS 边界 | `INV-25` | `T-17` | `M14` | socket `0600`；跨 UID 即断；残留拒启；退出清理 |
| **GT-54** | 可选环回 HTTP 边界 | `INV-25` | `T-17` | `M14` | 默认关闭；token/Host/Origin 三道防线；`0.0.0.0` 配置即拒 |
| **GT-55** | 池隔离与治理隔离 | `INV-26` | `T-18` | `M14` | 按维度聚合实例；治理按会话；漂移扇出作废审批 |
| **GT-56** | `idle_ttl_ms` 回收 | `INV-26` | `T-18` | `M14` | 只回收空闲实例；TTL 内复用；在途不回收 |
| **GT-57** | 渐进式发现不降级 | `INV-27`, `INV-11` | `T-19` | `M15` | 全量校验前置；DENY 不可搜索；describe 原文一致 |
| **GT-58** | `wrap` 双形态 | `INV-25` | `T-17` | `M14`/`M15` | standalone 同 `v0.2`；require-daemon 失败即拒、永不落回 |
| **GT-59** | `sync` HTTP 端点模式 | `INV-14`, `INV-24` | `T-10` | `M15` | 条目指向 daemon 端点且零上游细节、零密钥 |
| **GT-60** | `v0.2` 全量升级兼容 | `INV-18`, `INV-04` | — | `M16` | 不含 `v0.3` 字段时行为与 `v0.2` 逐项一致 |


## v0.4 增量

参数规则只收紧；策略层保持零 I/O。租约不绕过 DENY、UNKNOWN、完整性、审计或脱敏。端点同步不写令牌。

契约见 [v0.4 增量规格](SPEC-v0.4.md)。

## v0.5 增量

| 不变量 | 约束 | 验收 |
| --- | --- | --- |
| INV-28 | 仅本地 stdio 可声明沙箱。全局强制须显式启用，规范化声明进 L1，旧配置保持同哈希。已启用时任何在线路径均须拒绝无沙箱启动。 | GT-76、GT-77、GT-78、GT-81 |
| INV-29 | OS 后端强制遮蔽受保护子树，优先于父目录授权。工作区绑定与池隔离范围一致，policy 保持词法判断及零 I/O。 | GT-76、GT-79、GT-82、GT-88、GT-89 |
| INV-30 | 网络权限、进程与临时策略生命周期由后端落实，密钥值仅延迟注入。沙箱内调用继续受原治理门禁约束。 | GT-80、GT-83–GT-86、GT-90 |

契约见 [v0.5 增量规格](SPEC-v0.5.md)。

## v0.6.0 增量

认证令牌仅在内存或受保护的认证密文存储中出现。SSE 恢复仅补发脱敏事件，继续校验流、会话及鉴权，且不得重新派发已送出的工具调用。

## v1.0.0

[v1.0.0 稳定契约 §3](SPEC-v1.0.0.md#3-安全传输与兼容边界) 汇总策略、账本、OAuth、TLS 和沙箱的现行约束。历史表格的二态、一次性审批和旧模块数量按各自版本解读。

## v1.1.0 紧急冻结与审计

通过同用户 UDS 控制全局冻结。冻结和吊销租约同时持久化。冻结期间拒绝新派发与租约签发。强制收回 daemon 管理的上游之前，将相关 DISPATCHED 执行标为 UNKNOWN。解冻保持 UNKNOWN 直至人工确认。新审计查询只输出投影后的事件字段，熔断审计只记录操作者是否提供原因。见 [v1.1.0 增量契约](SPEC-v1.1.0.md)。

## v1.2.0 资源与提示词

资源与提示词各自默认拒绝。工作区只能收紧，断言计算不访问文件或网络。账本和审计以带类型目标标识及参数哈希绑定派发。列表变更、漂移及紧急冻结吊销相关租约。中断后保留 UNKNOWN，人工核查并处置后才可同参重试。见 [v1.2.0 增量契约](SPEC-v1.2.0.md)。

## v1.3.0 资源限制与出口脱敏

Linux 限额必须在真实沙箱启动前施加，资源不足或宿主不支持时拒绝启动。工作区覆盖只收紧已锁定的配额。设置 `max_pids` 的实例使用专属受限 cgroup，回收后续任务不影响其他沙箱。在途副作用未确认时使用 `UNKNOWN` 闸门。自定义结构化与文本规则只追加必经内置遮罩，同一过滤策略适用于新增持久化事件及旧事件重放。见 [v1.3.0 增量契约](SPEC-v1.3.0.md)。

## v1.4.0 Seccomp、网络出口与离线策略

- 已声明的 Seccomp 必须加载到正确 Linux 原生 ABI。进程通过过滤后的就绪确认前，Drongo 不发送上游协议。已声明的网络名单必须控制实际拨号地址，Linux 沙箱的宿主网络连接只经受控 CONNECT 转发器建立。
- 工作区启动覆盖只收紧服务策略，服务级声明参与 L1，有效启动约束参与池隔离和漂移检测。省略新字段时保留原锁定材料。
- 出口拒绝审计省略目标和凭据。拒绝发生前可能派发的未完成调用保留 `UNKNOWN`，相同参数仍受 `-32010` 闸门保护。
- 离线策略仿真不启动上游、不联网、不打开账本。脱敏对照始终先执行内置凭据过滤。详见 [v1.4.0 增量契约](SPEC-v1.4.0.md)。
