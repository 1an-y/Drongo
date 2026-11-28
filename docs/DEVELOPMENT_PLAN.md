# Drongo 开发里程碑计划（Development Plan — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线 §8）。严格遵循 **Spec-Driven Development** 与 **单里程碑门禁工作流**：每次仅执行当前指定里程碑，严禁跨阶段提前实现代码或预埋 `v0.2`/`v0.3` 冗余接口。
>
> `v0.2` 的五阶段里程碑（`M07` ~ `M11`）见 §5，唯一事实来源为 [`SPEC-v0.2.md`](SPEC-v0.2.md) §9；§3 的门禁规则对它们同样适用。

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
