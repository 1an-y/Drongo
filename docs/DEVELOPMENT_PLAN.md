# Drongo 开发里程碑计划（Development Plan — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线 §8）。严格遵循 **Spec-Driven Development** 与 **单里程碑门禁工作流**：每次仅执行当前指定里程碑，严禁跨阶段提前实现代码或预埋 `v0.2`/`v0.3` 冗余接口。
>
> `v0.2` 的五阶段里程碑（`M07` ~ `M11`）见 §5，唯一事实来源为 [`SPEC-v0.2.md`](SPEC-v0.2.md) §9；§3 的门禁规则对它们同样适用。
>
> `v0.3` 的五阶段里程碑（`M12` ~ `M16`）见 §6，唯一事实来源为 [`SPEC-v0.3.md`](SPEC-v0.3.md) §9；§3 的门禁规则对它们同样适用。

## 1. 阶段顺序设计原则

1. **底座优先**：协议帧传输与进程生命周期管理（`M02`）严格先于完整性探针引擎（`M03`），确保探针运行在已验证的 16 MB 帧解析、ID 转译与 POSIX 进程组回收底座之上。
2. **先核后外**：纯函数 `policy` 与严格 `config`（`M01`）构成策略基础；有状态 `runtime` 与物理分离 `storage`（`M04`）在协议底座与完整性引擎均已就绪后组装。
3. **由简入繁**：客户端同步（`M05`）先落结构最清晰的 Codex TOML 适配器与完整所有权/Journal 恢复核心，再扩展 Claude Code JSON 与 VS Code JSONC。

## 2. 七阶段里程碑（`M00 → M06`）

| 里程碑 | 阶段名称 | 涉及模块 / 交付物 | 必须通过的验收门槛 |
| --- | --- | --- | --- |
| **`M00`** | **Specification Freeze** | 冻结文档体系（`ARCHITECTURE.md`、`THREAT_MODEL.md`、`SECURITY_INVARIANTS.md`、`PROTOCOL_COMPATIBILITY.md`、`DEVELOPMENT_PLAN.md`、`ACCEPTANCE_TESTS.md`、`docs/adr/ADR-001~005`）、`pyproject.toml`、10 模块空骨架、`AGENTS.md` / `CLAUDE.md`、`scripts/check_dependencies.py` | `scripts/check_dependencies.py` 退出码 `0`；`uv run pytest` 空测试收集无报错 |
| **`M01`** | **Configuration & Policy** | `config`、`policy`、`cli`（`init` / `trust server` / `trust workspace`） | 单元测试全绿 + Golden Tests：`GT-05`, `GT-16`, `GT-17` + 依赖边界校验 |
| **`M02`** | **MCP Protocol & Transport** | `protocol`、`transport`、`process`、`tests/mock_mcp.py` | 单元测试全绿 + Golden Tests：`GT-07`, `GT-08`, `GT-23`, `GT-25`, `GT-26`, `GT-30` + 依赖边界校验 |
| **`M03`** | **Integrity Engine** | `integrity`（L1–L4、`rfc8785` JCS、全分页探针、L2 四级标注、探针信任门禁、启发式扫描、Token 估算）、`cli`（`lock` / `verify` / `tokens`） | 单元测试全绿 + Golden Tests：`GT-01`, `GT-06`, `GT-18`, `GT-19`, `GT-24` + 探针信任门禁（Exit `6`）与 L2 四级专项验收 + 依赖边界校验 |
| **`M04`** | **Runtime Enforcement** | `runtime`（`ServerRuntimeState` FSM、双重过滤、`reverify_dirty` 串行重检）、`storage`（分离的 `StateStore` 与 `0600` JSONL `AuditSink`）、`cli`（`wrap` / `audit` / `hub` 占位） | 单元测试全绿 + Golden Tests：`GT-02`, `GT-03`, `GT-04`, `GT-20`, `GT-21`, `GT-22` + 依赖边界校验 |
| **`M05`** | **Client Synchronization** | `sync`（完整 10 场景所有权矩阵、CAS SHA-256、补偿事务 `sync-journal.json`、`0700`/`0600` 权限与全链路脱敏；**先完成 Codex**，再扩展 Claude Code 与 VS Code）、`cli`（`import` / `plan` / `sync`） | 单元测试全绿 + Golden Tests：`GT-09`, `GT-10`, `GT-11`, `GT-12`, `GT-13`, `GT-14`, `GT-15`, `GT-27`, `GT-28`, `GT-29` + 依赖边界校验 |
| **`M06`** | **Release Engineering** | macOS / Linux 双平台 CI 配置、打包构建校验（`mcp-drongo`）、PyPI/CLI 命名核查与文档收口 | 30 项 Golden Tests（`GT-01` ~ `GT-30`）双平台全绿 + 依赖边界校验 |

## 3. 里程碑门禁规则

1. 每个里程碑结束时 **MUST** 运行 `uv run python scripts/check_dependencies.py` 与 `uv run pytest` 并报告真实输出。
2. 在获得维护者对当前里程碑结果与未决边界事项的明确确认前，**MUST NOT** 开始编写下一里程碑的代码或测试。
3. 在每个里程碑内如发现 [`SPEC-v0.1.md`](SPEC-v0.1.md) 或 [`SPEC-v0.2.md`](SPEC-v0.2.md) 存在未定义行为，**MUST** 先停止汇报并更新冻结记录后再编码。

## 4. M06 发布验证

- [CI](../.github/workflows/ci.yml) 在 Linux 和 macOS 上分别用 Python 3.12、3.13 运行依赖边界检查、全量测试、构建与 wheel 隔离安装冒烟。
- [Release](../.github/workflows/release.yml) 复用四组 CI 门禁，发布其中已验证的 Linux / Python 3.12 构建产物。手动运行上传 TestPyPI。收到 `v*` Tag 的 push 事件时，只有 Tag、项目元数据和包版本一致才会进入 PyPI 发布流程。
- 在 TestPyPI 和 PyPI 分别为 `mcp-drongo` 配置 Trusted Publisher，仓库为 `1an-y/Drongo`、工作流为 `release.yml`，GitHub environment 分别为 `testpypi` 和 `pypi`。可在 GitHub environment 配置发布审批。上传使用 OIDC，无需保存 PyPI API Token。

## 5. `v0.2` 五阶段里程碑（`M07 → M11`）

`v0.2` 的主题是**有状态治理与副作用控制**。顺序遵循两条原则：

1. **先纯后杂**：三态策略是纯函数增量，先于任何落盘与运行时改动落地（`M07`）；规格在同一里程碑一次性冻结，后续里程碑只实现、不改契约。
2. **底座先于能力**：SQLite 状态底座（`M08`）先于依赖它的审批（`M09`）与台账（`M10`）；每个能力都建立在已通过门禁的底座之上。

| 里程碑 | 阶段名称 | 涉及模块 / 交付物 | 必须通过的验收门槛 |
| --- | --- | --- | --- |
| **`M07`** | **Specification Freeze & Tri-state Policy** | `SPEC-v0.2.md`、`ADR-006`、`ADR-007`；`config` 与纯函数 `policy` 支持 `require_approval` / `extra_require_approval` | 单元测试全绿 + Golden Tests：`GT-31`, `GT-32`, `GT-33` + `policy` 零 I/O 与依赖边界校验 |
| **`M08`** | **SQLite WAL State Store** | `storage/sqlite_state.py`（自动迁移、WAL、`0600` 权限、并发 CAS）；内存实现保留；`cli`（`state list` / `state resolve`） | 单元测试全绿 + Golden Tests：`GT-34`, `GT-35`, `GT-36` + `state.py` 与 `audit.py` 互不导入 + 依赖边界校验 |
| **`M09`** | **Approval Engine & Watchdog** | `runtime`（`REQUIRE_APPROVAL` 挂起、Watchdog 到期熔断、验证状态变化时作废审批）；`cli`（`approve list` / `allow` / `deny` / `watch`） | 单元测试全绿 + Golden Tests：`GT-37`, `GT-38`, `GT-39`, `GT-40` + 审批等待不阻塞 `ping` + 依赖边界校验 |
| **`M10`** | **Crash-safe Replay Block & Egress Redaction** | `runtime`（`DISPATCHED` 发前落盘、`-32010` 盲目重试拦截）；响应转发链的出口密钥值脱敏 | 单元测试全绿 + Golden Tests：`GT-41`, `GT-42`, `GT-43`, `GT-44` + 依赖边界校验 |
| **`M11`** | **Release Engineering** | Linux + macOS 双平台 CI 验证 SQLite WAL 与 `0600` 权限；`GT-45`；README / CHANGELOG；发布 `v0.2.0` | 全部 `GT-01` ~ `GT-45` 在双平台 Python 3.12 / 3.13 全绿；`uv build` 与隔离 wheel 冒烟通过 |

## 6. `v0.3` 五阶段里程碑（`M12 → M16`）

`v0.3` 的主题是**常驻守护与远程上游**。顺序遵循三条原则：

1. **准入先行，能力随后**：`httpx` 依赖准入与远程 L1/L2/池键等纯函数基础在 `M12` 一次性冻结并落地；`M13` 起的远程数据面只消费已冻结的模型，不改契约。
2. **先上游后守护**：远程客户端传输（`M13`）先于守护进程（`M14`）——池化复用的实例必须先能来自远程端点，池化才有意义；渐进式发现与下游端点（`M15`）消费守护进程底座。
3. **过渡期显式 Fail-Closed**：未接入的远程运行路径（`wrap`/`lock`/`plan`/在线 `verify`/`trust server`）与 `--require-daemon`、`--endpoint` 自 `M12` 起一律明确拒绝，不静默、不落回、不预埋空实现。

| 里程碑 | 阶段名称 | 涉及模块 / 交付物 | 必须通过的验收门槛 |
| --- | --- | --- | --- |
| **`M12`** | **Specification Freeze, Dependency Admission & Remote L1-L2 Foundation** | `SPEC-v0.3.md`、`ADR-008`、`ADR-009`；`httpx` 准入（`pyproject.toml` / `uv.lock` / `scripts/check_dependencies.py`）；`config`（`daemon` 块、远程 Server 字段、`isolation` 四值校验、`discovery_mode`）；`integrity`（远程 L1 payload、远程 L2 锁模型、池键纯函数 `integrity/pool_key.py`）；CLI 过渡期 Fail-Closed 守卫 | 单元测试全绿 + Golden Tests：`GT-46`, `GT-47`, `GT-48` + `policy` 零 I/O 与依赖边界校验 + `v0.2` 全部 777 项测试零回归 |
| **`M13`** | **Remote Upstream Data Plane** | `transport/remote_http.py`（`httpx`；`streamable_http` 首选 + `sse` 兼容；3xx 重定向禁令）；远程探针与 `wrap` 接入；TLS 钉扎在线校验；远程断流保守 `UNKNOWN`；远程 secrets 并入出口脱敏 | 单元测试全绿 + Golden Tests：`GT-49`, `GT-50`, `GT-51`, `GT-52` + `httpx` 仅 `transport` 可达 + 依赖边界校验 |
| **`M14`** | **drongod Daemon & Instance Pool** | `cli/daemon.py`（UDS `0600` + `SO_PEERCRED`；可选环回 HTTP + token 轮换 + Host/Origin 校验）；`runtime/pool.py`（四级池、池键消费、扇出作废、`idle_ttl_ms` 回收）；`wrap --standalone/--require-daemon` | 单元测试全绿 + Golden Tests：`GT-53`, `GT-54`, `GT-55`, `GT-56` + 下游服务端零第三方依赖 + 依赖边界校验 |
| **`M15`** | **Progressive Discovery & Downstream Streamable HTTP** | `drongod` 下游 Streamable HTTP（`MCP-Session-Id`）；渐进式发现（`drongo_search_tools` / `drongo_describe_tool`；完整 L3 校验不降级）；`drongo tokens` 双口径；`sync --endpoint` | 单元测试全绿 + Golden Tests：`GT-57`, `GT-58`, `GT-59` + 依赖边界校验 |
| **`M16`** | **Release Engineering** | 双平台 CI（含远程环回测试矩阵）；`GT-60`；README / CHANGELOG；版本号升 `0.3.0` 并发布 | 全部 `GT-01` ~ `GT-60` 在双平台 Python 3.12 / 3.13 全绿；`uv build` 与隔离 wheel 冒烟通过 |


## v0.4 增量

M17 冻结规格和配置，M18 接入参数策略，M19 实现审批租约，M20 适配五端并安全禁用 Pi，M21 完成本地发布准备。每阶段依目标约定执行依赖检查、全量测试和 Git 检查。M20 仅为已证实本机配置 schema 的客户端启用适配。

契约见 [v0.4 增量规格](SPEC-v0.4.md)。

## v0.5 增量

| 里程碑 | 边界 | 验收 |
| --- | --- | --- |
| M22 | 冻结规格与 ADR，配置及 L1 纳入沙箱，后端不可用时拒启 | GT-76–GT-78、依赖门禁、两轮全量测试 |
| M23 | Linux bubblewrap 编译与隔离 | GT-79–GT-81 |
| M24 | macOS Seatbelt 编译与临时策略生命周期 | GT-82–GT-83 |
| M25 | 实际启动、探针、池化及诊断 | GT-84–GT-86 |
| M26 | 双平台兼容与实机验收、版本和发布准备 | GT-87–GT-90、Ubuntu/macOS 全量、归档与 wheel 冒烟 |

每个里程碑独立验收。发布操作依维护者授权。详见 [v0.5 增量规格 §4](SPEC-v0.5.md#4-里程碑和验收)。

## v0.6.0 增量

M27 冻结规格、配置与存储，M28 实现 OAuth，M29 实现 SSE 恢复，M30 实施集成与发布候选验证。门禁见 [v0.6.0 增量规格 §5](SPEC-v0.6.0.md#5-里程碑与-golden-tests)。

## v1.0.0

M31 定版稳定契约并清理公开占位入口。M32 执行升级、契约回归、双解释器本地门禁和发布候选打包。[里程碑与验收](SPEC-v1.0.0.md#4-里程碑与验收)

## v1.1.0

| 里程碑 | 交付 |
| --- | --- |
| M33 | 冻结增量规格及 ADR-015，交付审计查询与统计，并通过 GT-101/102。 |
| M34 | 交付紧急冻结、终止与解冻，并通过 GT-103/104。 |
| M35 | 通过 GT-105/106、Python 3.12/3.13 回归和隔离安装冒烟，形成待审核的本地发布候选。 |

## v1.2.0

| 里程碑 | 交付 |
| --- | --- |
| M36 | 冻结增量契约及 ADR-016，增加目标规则、工作区覆盖和纯函数断言。 |
| M37 | 接入运行时审批、租约、脱敏、审计和未知结果保护。 |
| M38 | 验证原生沙箱及 v1.1.0 升级，形成待审核的本地发布候选。 |

## v1.3.0

| 里程碑 | 交付与本地门禁 |
| --- | --- |
| M39 | 冻结配置和 ADR，交付 Linux 配额及回收机制，通过 GT-113–GT-114。 |
| M40 | 交付追加字段和正则脱敏，覆盖审计及持久化回放，通过 GT-115–GT-116。 |
| M41 | Linux 联动与 v1.2.0 升级回归 GT-117–GT-118，Python 3.12/3.13 各两轮全量，构建检查和隔离 wheel 冒烟。 |

## v1.4.0

| 里程碑 | 交付与门禁 |
| --- | --- |
| M42 | 冻结增量规格及 ADR-018，交付离线仿真与可选 Pi 同步，验收 GT-119–GT-120。 |
| M43 | 独立交付 Linux Seccomp 与 fail-closed 启动检查，验收 GT-121。 |
| M44 | 独立交付远程及本地受控网络出口，验收 GT-122。 |
| M45 | 联动与 v1.3.0 升级验收 GT-123–GT-124，Python 3.12 和 3.13 各两次全量测试，构建清单与隔离 wheel 冒烟。本地候选提交等待审核。 |

## 内置服务安全画像

| 阶段 | 交付与门禁 |
| --- | --- |
| P1 | 冻结[画像增量契约](SPEC-PRESETS.md)，实现四项版本化画像、确定性展开、用户覆盖和工作区收紧验收。 |
| P2 | 提供只读展开预览与独立推荐值，验收 `policy test`、`doctor`、`verify`、信任门禁和运行时漂移。 |
| P3 | 完成使用文档，同时执行依赖检查、锁文件检查和两遍全量测试，提交本地供审核。 |
