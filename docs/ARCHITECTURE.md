# Drongo 架构设计说明（Architecture — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线）。本文档中的 **MUST**、**MUST NOT**、**SHOULD**、**MAY** 遵循 RFC 2119 语义。`v0.2` 与 `v0.3` 的增量分别以 [`SPEC-v0.2.md`](SPEC-v0.2.md) 与 [`SPEC-v0.3.md`](SPEC-v0.3.md) 为准，本文已就地标注。

## 1. 系统定位与逻辑分层

Drongo 是面向 AI Agent 的声明式 MCP（Model Context Protocol）控制面与运行时安全网关，核心理念为 **Unify**（统一配置与管理）、**Verify**（完整性与可复现性）与 **Protect**（运行时安全治理）。

`v0.1` 采用跨机器 Git 同步控制面 + 无常驻 `stdio` 数据面代理架构（`v0.3` 演进为 `drongod`），逻辑上严格解耦为三层：

1. **Control Plane（控制面）**：承载 `init`、`import`、`trust`、`plan`、`lock`、`sync`、`verify`、`tokens`，发布声明式配置、锁文件与客户端补丁。**运行时请求处理 MUST NOT 依赖控制面。**
2. **Data Plane（数据面）**：由 `drongo wrap` 承载，内部严格拆分为：
   - **Stateless Policy Engine（无状态策略引擎）**：纯函数权限判定，零磁盘、零网络、零可变状态依赖（`v0.2` 起为三态：`ALLOW` / `REQUIRE_APPROVAL` / `DENY`）。
   - **Stateful Runtime（有状态运行时）**：承载 `ServerRuntimeState` 有限状态机、全量双向 `RequestRegistry` 与会话级漂移锁。
   - **Storage Interface（存储抽象）**：`StateStore`（权威状态，`v0.1` 为内存实现，`v0.2` 起为 `state.db` 的 SQLite WAL 实现）与 `AuditSink`（只追加 `0600` JSONL 审计流）物理分离。
3. **Transport Layer（传输层）**：`v0.1` 仅实现 `stdio` JSON-RPC 2.0 全双工帧代理（单帧硬上限 16 MB）。

## 2. 安全边界与明确不保证项（Explicit Non-Guarantees）

| 维度 | `v0.1` 明确保证 | `v0.1` 明确**不保证**（严禁夸大宣传） |
| --- | --- | --- |
| **协议边界** | 通过 Method Policy Matrix 管控全部客户端与服务端 MCP 方法；强制工具双重过滤与默认拒绝 | 不使用 LLM 做语义安全裁判；已发往上游的 **in-flight 请求无法撤销** |
| **供应链边界** | 锁定 L1 跨平台配置与 L3/L4 能力快照；按四级保障度如实汇报 L2 状态 | 锁文件仅证明“已锁定对象未漂移”，不证明源码无恶意；**在线执行 `plan / lock / verify` 探测即执行上游代码**，需显式信任确认 |
| **进程与凭证边界** | `env_allowlist` 阻断父进程无关环境变量隐式继承；POSIX 进程组回收防孙进程残留 | **不提供 OS 级进程沙箱**（归属 `v0.5`）：上游 Server 仍以当前宿主机用户身份运行，**仍可读取宿主机用户文件**（如 `~/.ssh`、`~/.aws`、`~/.netrc`）及发起外网请求，且存在路径 TOCTOU 风险 |
| **多客户端同步边界** | 单文件 `os.replace()` 原子替换 + 补偿事务 Journal 崩溃恢复 | **不构成跨多文件的严格 ACID 事务**；无法阻止不遵守 `sync.lock` 的外部进程（如运行中的 Claude Code）在 CAS 检查与替换之间的极窄窗口内写入 |
| **审批与副作用边界**（`v0.2`） | `REQUIRE_APPROVAL` 的调用必须经一次性人工审批；非幂等调用发前落盘，崩溃后以 `UNKNOWN` 阻断同参重试；`tools/call` 响应出口对注入的 `secrets` 值脱敏 | 审批不做语义审查；**不保证恰好一次执行**，外部副作用无法撤销；出口脱敏是精确匹配；`state.db` 不做静态加密（详见 [`SPEC-v0.2.md`](SPEC-v0.2.md) §11） |

## 3. 十模块目录结构与职责

源码严格落在 `src/drongo/` 下的 10 个子包中，不预先编写 `v0.3` Hub 的冗余接口；`v0.2` 的审批流自 `M07` 起按 [`SPEC-v0.2.md`](SPEC-v0.2.md) 落地：

| 模块 | 职责边界 | 第三方依赖限制 |
| --- | --- | --- |
| `cli` | CLI 命令入口、退出码映射、`wrap` 与在线探测的模块编排；`v0.2` 起 `approve list / allow / deny / watch` 与 `state list / resolve`；`v0.3` 起 `daemon start/stop/status/reload` 编排、`wrap` 双形态与过渡期远程 Fail-Closed 守卫 | 仅标准库 |
| `config` | `drongo.yaml` / `.drongo.yaml` 严格解析、4 变量白名单展开、`trusted-workspaces.json` 绑定、$P_{\text{eff}}$ 交集与 `env:` 引用解析；`v0.3` 起 `daemon` 块、远程上游字段（`url`/`headers`/TLS）、`isolation` 四值与 `discovery_mode` 校验 | 仅 `pyyaml` |
| `integrity` | L1–L4 `drongo.lock` 计算与校验、RFC 8785 JCS 规范化、全分页工具聚合、L2 四级保障等级、探针信任门禁检查、启发式告警与 Token 估算；`v0.3` 起远程 L1 payload、远程 L2 信道证据与池键纯函数（`pool_key.py`） | 仅 `rfc8785` |
| `policy` | 纯函数 `PolicyEngine`（`v0.2` 起：显式 `deny` → 显式 `require_approval` → 显式 `allow` → 内置默认 `DENY`，跨用户与工作区取更严一侧）、非回溯安全 Glob（严禁任何磁盘/网络/系统 I/O） | 仅标准库 |
| `protocol` | JSON-RPC 2.0 帧/消息模型、`SUPPORTED_PROTOCOL_VERSIONS` 白名单、双向 Method Policy Matrix、标准化拦截错误码（`-32001`..`-32010`）；`v0.3` 起 Streamable HTTP 会话标识与 `drongo` 虚拟命名空间语义 | 仅标准库 |
| `runtime` | `ServerRuntimeState` 有限状态机、全量双向 `RequestRegistry`、`tools/list` 双重过滤、`list_changed` 并发串行重检（`reverify_dirty`）；`v0.2` 起接入审批挂起、派发台账与出口脱敏；`v0.3` 起实例池状态机（`pool.py`，由 `cli` 组合，不导入 `transport`/`process`） | 仅标准库 |
| `transport` | `stdio` 大帧（16 MB 上限，严禁默认 64 KB 缓冲区）全双工读写与 `stderr` 隔离（`stdout` 严禁输出非 JSON-RPC 字节）；`v0.3` 起远程上游客户端（`remote_http.py`）与 `drongod` 下游服务端（`downstream_http.py`） | `stdio`/下游仅标准库；`remote_http.py` 仅 `httpx`（`M13` 起） |
| `process` | `env_allowlist` 净化、`start_new_session=True` 独立进程组（严禁 `preexec_fn`）、两级 Watchdog（`SIGTERM` → 1s → `SIGKILL`） | 仅标准库 |
| `sync` | Codex / Claude Code / VS Code 适配器、10 场景完整所有权矩阵、CAS SHA-256 校验、补偿事务日志 `sync-journal.json` 与敏感值脱敏；`v0.3` 起 `--endpoint` HTTP 端点模式 | 仅 `tomlkit`、`rfc8785` |
| `storage` | 物理分离的 `StateStore`（权威状态：`state.py` 保留契约与内存实现，`sqlite_state.py` 为 `v0.2` 的 WAL 落盘实现）与 `AuditSink`（`0600` JSONL 只追加审计流） | 仅标准库（含 `sqlite3`） |

## 4. 严格单向依赖矩阵（DAG）

`scripts/check_dependencies.py` 静态校验以下直接与传递依赖关系：

| 源模块 | 允许导入的内部 `drongo.*` 模块 | 明确禁止到达的模块（含传递依赖） |
| --- | --- | --- |
| `protocol` | `∅` | 所有其他内部模块 |
| `storage` | `∅` | 所有其他内部模块（且内部 `audit` 与 `state` 禁止互导；`v0.2` 起 `sqlite_state.py` 归入 `state` 域） |
| `policy` | `∅` | `storage`、`runtime`、`transport`、`process`（及一切其他模块与 I/O 标准库） |
| `process` | `∅` | 所有其他内部模块 |
| `transport` | `protocol` | `runtime`、`integrity`、`sync`、`config`、`policy`、`process`、`storage`、`cli` |
| `config` | `policy`、`storage` | `runtime`、`transport`、`process`、`integrity`、`sync`、`cli` |
| `integrity` | `config`、`policy`、`protocol`、`storage` | `runtime`、`transport`、`process`、`sync`、`cli` |
| `sync` | `config`、`integrity`、`storage` | `runtime`、`transport`、`process`、`cli` |
| `runtime` | `config`、`integrity`、`policy`、`protocol`、`storage` | `transport`、`cli`、`sync`、`process` |
| `cli` | `config`、`integrity`、`policy`、`protocol`、`runtime`、`transport`、`process`、`sync`、`storage` | 无（最顶层编排入口） |

```text
          cli
   ┌───────┼────────┬────────┐
   ▼       ▼        ▼        ▼
runtime   sync   transport  process
   │  \    │        │
   │   ▼   ▼        │
   │  integrity     │
   │   /   │   \    │
   ▼  ▼    ▼    ▼   ▼
  config  policy protocol
     \     /
      ▼   ▼
     storage  (audit ⊥ state ⊇ sqlite_state)
```

> **设计说明**：`integrity` 不直接导入 `transport` 与 `process`；在线探测（`plan / lock / verify`）由 `cli` 组合 `process` + `transport` + `integrity` 注入帧传输能力执行，从而保证 `runtime` 与 `sync` 在传递依赖上也绝不耦合 `transport` 或 `process`。

## 5. 目录隔离与私有权限约束

| 目录/文件 | 环境变量与默认路径 | 权限要求 | 用途与同步属性 |
| --- | --- | --- | --- |
| 控制面目录 | `DRONGO_HOME`（默认 `${XDG_CONFIG_HOME}/drongo/`，回退 `${HOME}/.config/drongo/`） | 标准目录权限 | 存放 `drongo.yaml`、`drongo.lock`（确定性 JSON，支持 Git 跨机同步） |
| 本机状态目录 | `DRONGO_STATE_DIR`（默认 `${XDG_STATE_HOME}/drongo/`，回退 `${HOME}/.local/state/drongo/`） | **MUST** 为 `0700` | 存放本机独占状态与敏感备份，禁止跨机提交 |
| 备份目录 | `${DRONGO_STATE_DIR}/backups/` | **MUST** 为 `0700` | 存放同步前客户端原配置备份 |
| 状态与审计文件 | `sync-state.json`、`sync-journal.json`、`sync.lock`、`trusted-workspaces.json`、`trusted-servers.json`、`local-exec-pins.json`、`audit.jsonl`、`backups/*` | **MUST** 为 `0600` | 防止备份中的客户端明文凭证、互斥锁或本机信任表被同机其他账户读写 |
| 权威状态数据库（`v0.2`） | `${DRONGO_STATE_DIR}/state.db` 及其 `-wal` / `-shm` | **MUST** 为 `0600`（目录 `0700`，在 `umask 0077` 下创建） | 会话、审批队列与副作用执行台账的 SQLite WAL 权威状态；损坏或不支持的 Schema 一律拒绝工作，禁止跨机提交 |
| 守护进程状态文件（`v0.3`） | `${DRONGO_STATE_DIR}/drongod.sock`、`drongod.token`、`drongod.pid` | **MUST** 为 `0600`（目录 `0700`） | UDS 监听端点（`SO_PEERCRED` 同 UID 校验）、Bearer 鉴权 token（每次 `daemon start` 轮换）与 detach 模式的进程号；路径由 `${DRONGO_STATE_DIR}` 固定派生，不开放配置 |

## 6. CLI 契约与退出码汇总

| 命令 | 职责 | 退出码契约 |
| --- | --- | --- |
| `drongo init [--force]` | 初始化 `DRONGO_HOME` 与最小合法 `drongo.yaml` | `0` 成功，`3` 已存在且无 `--force` |
| `drongo import --client <name> [--write]` | 从现有客户端提取 Server 草案（默认输出 `stdout`，`--write` 合并入 `drongo.yaml`，明文转 `env:` 引用） | `0` 成功，`3` 源文件解析失败 |
| `drongo trust server <name>` | 授权首次在线探测指定 Server（按当前 `l1_launch_hash` 登记，并登记本机执行体指纹） | `0` 成功，`3` 配置不存在 |
| `drongo trust workspace <path> --max-profile <name>` | 建立可信工作区绑定（授予 $P_{\text{user}}$ 上限） | `0` 成功，`3` 路径或 Profile 无效 |
| `drongo plan [--json] [--verbose] [--trust-new]` | 在线探测（仅限已信任 Server）并展示 Lockfile 漂移与同步 Diff | `0` 无变更，`2` 有变更/漂移，`4` 探针超时，`5` 存在冲突，`6` 含未授权探针 |
| `drongo lock [--server <name>] [--trust-new]` | 执行探测并原子更新 `drongo.lock` | `0` 成功，`4` 探针失败，`6` 未授权探针；`2` 漂移与 `3` 配置错误见 `SPEC-v0.1.md` §4.4 |
| `drongo sync [--client <name> \| --all] [--dry-run] [--recover] [--rollback] [--tx <id>] [--create-missing] [--adopt] [--force] [--detach] [--abandon]` | 默认向全部启用客户端同步 `servers:`，也可恢复中断事务或按 Journal 回滚。显式 `--adopt` 纳管时清除旧启动环境和连接字段，提交后在 `stderr` 提示被移除的字段名 | `0` 成功，`3` 参数或配置校验失败，`5` 客户端预检、外部冲突、写入失败或待恢复事务阻断 |
| `drongo wrap <server> [--profile <name>]` | 启动 `stdio` 数据面拦截代理（未定义 Server 报 `3`；不在 $S_{\text{eff}}$ 进入零工具存根模式） | 随客户端关闭 `0` 退出；配置非法或未定义 `3`；`v0.2` 起 `state.db` 不可用、损坏或 Schema 不受支持时 `3` |
| `drongo verify [--offline] [--trust-local-exec]` | 校验 L1 离线一致性与 L2/L3/L4 在线完整性 | `0` 通过，`1` 缺失锁文件，`2` 存在漂移或无法校验的层，`4` 超时，`6` 未授权探针；次序见 `SPEC-v0.1.md` §4.4 |
| `drongo tokens [--profile <name>]` | 离线估算工具定义 Token 开销 | `0` 成功，`1` 缺失锁文件 |
| `drongo audit [--tail N] [--denied-only]` | 结构化查看 `audit.jsonl` | `0` 成功 |
| `drongo approve list \| allow APPROVAL_ID \| deny APPROVAL_ID [--reason TEXT] \| watch` | `v0.2`：列出、决策与实时监听一次性审批（`M09`） | `0` 成功或决策已记录；`1` 审批单不存在或已不在 `PENDING`；`3` 参数、配置或非交互终端；`5` `state.db` 不可用 |
| `drongo state list \| resolve EXEC_ID --note TEXT` | `v0.2`：清扫并列出 `UNKNOWN` 执行记录，人工核查后解除阻断（`M08`） | `0` 成功；`1` 记录不存在或不在 `UNKNOWN`；`3` 用法或配置错误；`5` `state.db` 不可用 |
| `drongo hub` | `v0.3` `drongod` 守护进程占位入口 | 返回未实现提示与规划说明 |
| `drongo daemon start [--detach] \| stop \| status \| reload` | `v0.3`：守护进程生命周期（UDS 权威通道 + 可选环回 HTTP；契约见 `SPEC-v0.3.md` §3.3，`M14` 实现） | `0` 成功/运行中；`1` 未运行（stop/status/reload）；`3` 配置非法或 socket/token/pid 状态异常；`5` `state.db` 不可用 |

## 7. 极简依赖策略

- **Python 版本**：`>=3.12`，使用 `uv` 管理。
- **运行时第三方依赖**（`v0.3` 起严格限定 4 项）：`pyyaml`、`rfc8785`、`tomlkit`、`httpx`——其中 `httpx` 仅授权 `transport/remote_http.py`（远程上游客户端，`M13` 起）；`drongod` 下游服务端（UDS 与可选环回 Streamable HTTP）零新增依赖，仅标准库 `asyncio`。
- **测试依赖**（严格限定 2 项）：`pytest`、`pytest-asyncio`。
- 禁止引入 CLI 框架（如 Click/Typer）、校验框架（如 Pydantic）、异步框架或任何未在 [`SPEC-v0.1.md`](SPEC-v0.1.md) / [`SPEC-v0.3.md`](SPEC-v0.3.md) 授权的依赖。


## v0.4 增量

配置负责规则解码，policy 负责纯函数收紧，runtime 串接既有治理，storage 管理租约事务，sync 适配已核实客户端结构。

契约见 [v0.4 增量规格](SPEC-v0.4.md)。

## v0.5 增量

M22 由 `config` 解码沙箱声明，`integrity` 将规范化声明纳入 L1。现有线上入口在沙箱启用而后端未交付时拒绝启动。后续由 `sandbox` 消费配置与标准库，`process` 消费沙箱后端。调度和隔离池仍由既有运行层与 CLI 负责。参数策略继续零 I/O，实际文件系统与进程边界归 OS 后端。

契约见 [v0.5 增量规格](SPEC-v0.5.md)。

## v0.6.0 增量

OAuth 网络调用由 `transport/` 执行，CLI 组装配置和存储回调。`storage/` 提供密文凭据接口与 SQLite 重放表，`runtime/` 保持既有治理，`policy/` 无 I/O。11 模块依赖 DAG 保持不变。

## v1.0.0

现行边界为 11 个模块。沙箱经 `process/` 接入，远程 MCP 和 OAuth 的 HTTP 客户端经 `transport/` 接入。下游守护进程使用标准库，状态由 `storage/` 持久化。稳定公开入口见 [v1.0.0 规格](SPEC-v1.0.0.md)。

## v1.1.0 审计查询与紧急冻结

CLI 读取 JSONL 审计流并将 UNKNOWN 数从 SQLite 单独读取。daemon 的本地 UDS 承载控制请求，SQLite 保存全局冻结状态。派发和租约签发检查冻结状态，进程回收沿用现有池与沙箱机制。见 [ADR-015](adr/ADR-015-audit-cli-and-emergency-freeze.md)。

## v1.2.0 资源与提示词

`policy/` 解析纯词法 URI 和提示词参数。运行时对两类请求复用审批、租约、执行账本和出口脱敏，以带类型目标身份隔离各请求种类。字段和状态语义见 [ADR-016](adr/ADR-016-resource-and-prompt-governance.md)。

## v1.3.0 资源限制与出口脱敏

`config` 解析服务级 `sandbox.resources` 和工作区收紧。`integrity` 将声明的配额纳入 L1，`runtime` 池键区分有效配额。`process` 维护 Linux 受委派 cgroup 与子进程 `rlimit`，`sandbox` 继续负责编译隔离挂载与命名空间。自定义出口规则在内置脱敏后应用。持久化的审计和 SSE 使用处理后的数据，保持 `storage` 的标准库边界。见 [v1.3.0 增量契约](SPEC-v1.3.0.md)。

## v1.4.0 增量边界

`cli` 读取离线策略测试所需的配置和信任上限，裁决仍由纯 `policy` 完成，样本过滤复用运行时脱敏。Pi 扩展配置复用 `sync` 的严格 JSON 编辑器与事务。Linux `sandbox` 编译 Seccomp BPF，`process` 保持对进程生命周期的所有权。远程 `transport` 和本地沙箱转发器在建立实际连接的边界执行出口策略。详见 [v1.4.0 增量契约](SPEC-v1.4.0.md) 与 [ADR-018](adr/ADR-018-seccomp-egress-allowlist-and-policy-test.md)。
