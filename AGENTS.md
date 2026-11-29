# Drongo 仓库开发与代理协同规范（AGENTS.md）

## 1. 唯一事实来源（Single Source of Truth）

所有设计、接口、错误码、退出码、安全不变量与验收标准均严格以冻结规格为准；未在规格中定义的功能、抽象或依赖，**严禁擅自添加**：

- 总规格书：[`docs/SPEC-v0.1.md`](docs/SPEC-v0.1.md)（v0.1.1 冻结基线）
- `v0.2` 增量规格书：[`docs/SPEC-v0.2.md`](docs/SPEC-v0.2.md)（v0.2.0 冻结基线，`M07` 起适用；它修订了哪些 `v0.1` 条文见 `SECURITY_INVARIANTS.md` §3.2）
- `v0.3` 增量规格书：[`docs/SPEC-v0.3.md`](docs/SPEC-v0.3.md)（v0.3.0 冻结基线，`M12` 起适用；它修订了哪些 `v0.1`/`v0.2` 条文见 `SECURITY_INVARIANTS.md` §4.2）
- 架构与模块边界：[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- 威胁模型：[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- 安全不变量：[`docs/SECURITY_INVARIANTS.md`](docs/SECURITY_INVARIANTS.md)
- 协议兼容性与 FSM：[`docs/PROTOCOL_COMPATIBILITY.md`](docs/PROTOCOL_COMPATIBILITY.md)
- 开发里程碑计划：[`docs/DEVELOPMENT_PLAN.md`](docs/DEVELOPMENT_PLAN.md)
- 确定性验收标准（GT-01 ~ GT-60）：[`docs/ACCEPTANCE_TESTS.md`](docs/ACCEPTANCE_TESTS.md)
- 核心架构决策记录：[`docs/adr/`](docs/adr/)（`ADR-001` ~ `ADR-009`）

## 2. 不可违背的工程红线

1. **极简依赖**：Python 3.12+ 与 `uv` 管理。运行时第三方依赖自 `v0.3`（`M12` 起）严格限定为 `httpx`、`pyyaml`、`rfc8785`、`tomlkit`，其中 `httpx` **仅授权用于远程上游客户端传输**（`transport/remote_http.py`）；下游 `drongod` 服务端零新增依赖（仅标准库 `asyncio`）。测试依赖严格限定为 `pytest`、`pytest-asyncio`。状态持久化只用标准库 `sqlite3`。严禁提前编写 `v0.4` 及以后版本的冗余抽象接口（`v0.3` 的能力按 `SPEC-v0.3.md` 的里程碑落地）。
2. **十模块边界与单向 DAG**：源码仅允许存在于 `src/drongo/` 下 `cli`、`config`、`integrity`、`policy`、`protocol`、`runtime`、`transport`、`process`、`sync`、`storage` 10 个子包中：
   - `policy` 必须是纯函数无状态引擎，严禁导入 `storage`、`runtime`、`transport`、`process` 或执行任何磁盘/网络/OS I/O。
   - `runtime` 严禁导入 `transport`、`cli`、`sync`（含传递依赖）。
   - `sync` 严禁导入 `runtime`、`transport`、`process`（含传递依赖）。
   - `protocol`、`storage` 仅允许依赖标准库。
   - `AuditSink`（`0600` JSONL）与 `StateStore`（权威状态，`v0.2` 起含 `storage/sqlite_state.py`）物理分离，互不导入。
3. **核心安全与协议不变量**：
   - 策略判定顺序固定为 `显式 deny → 显式 require_approval → 显式 allow → 引擎内置默认 DENY`；`default` Profile 的 `deny` 必须为 `[]`。
   - 有效权限按严格度 `DENY` ≻ `REQUIRE_APPROVAL` ≻ `ALLOW` 在 $P_{\text{user}}$ 与 $P_{\text{workspace}}$ 之间逐工具取更严一侧，再应用 `extra_deny` 与 `extra_require_approval`（后者只收紧 `ALLOW`）；不含审批规则时等价于 $P_{\text{eff}} = (P_{\text{user}} \cap P_{\text{workspace}}) \setminus D_{\text{extra}}$；`.drongo.yaml` 禁止包含 `allow` 与工作区级 `require_approval`；未绑定工作区上限锁定为 `defaults.profile`。
   - L1 哈希纳入 `env` 完整键值对、`secrets` 引用名与 `integrity` 配置（绝不含明文密钥值）；L2 如实汇报四级保障度；在线探测前强制执行信任门禁（Exit Code `6`）；L3 遍历全部分页 `nextCursor` 后对完整单工具对象做 RFC 8785 JCS 哈希。
   - 协议版本白名单锁定为 `["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]`；双向 Method Policy Matrix 默认拒绝；全量双向转译上游 Request ID；仅 `READY` 可放行 `tools/call`，`list_changed` 立即切入 `REVERIFYING` 并通过 `reverify_dirty` 串行收敛。
   - `stdio` 单帧硬上限 16 MB（严禁受限于 64 KB 默认缓冲）；`stdout` 严禁输出任何非 JSON-RPC 字节；子进程必须使用 `start_new_session=True` + 进程组两级回收（`SIGTERM` → 1s → `SIGKILL`），**严禁使用 `preexec_fn`**。
   - `DRONGO_STATE_DIR` 与 `backups/` 权限强制 `0700`，备份/状态/审计文件强制 `0600`；`sync` 严格实现完整所有权矩阵、CAS SHA-256、补偿 Journal（`sync-journal.json`）及全链路 `"[REDACTED]"` 密钥脱敏。
   - `v0.2`：审批必须一次性（`once`）并绑定会话、L3 工具哈希与参数哈希，看门狗到期默认拒绝，同一审批单至多派发一次；非幂等调用发前落盘，未解决的 `UNKNOWN` 以 `-32010` 阻断同参重试；`tools/call` 响应出口对注入的 `secrets` 值脱敏；`state.db` 及其 `-wal` / `-shm` 强制 `0600`，损坏或不支持的 Schema 一律拒绝工作（`INV-19` ~ `INV-23`）。

## 3. 严格里程碑门禁工作流

开发严格按 `M00 → M01 → M02 → M03 → M04 → M05 → M06 → M07 → M08 → M09 → M10 → M11 → M12 → M13 → M14 → M15 → M16` 单向推进（`M07` 起以 `docs/SPEC-v0.2.md` 为准，`M12` 起以 `docs/SPEC-v0.3.md` 为准）：
- 每次仅执行当前指定的一个里程碑；未获维护者明确确认，**严禁提前编写下一里程碑的代码或测试**。
- 每个里程碑收口前必须执行以下两条命令并验证全部通过：

```bash
uv run python scripts/check_dependencies.py
```

```bash
uv run pytest
```


## v0.4 增量

M17 起按 [v0.4 增量规格](docs/SPEC-v0.4.md) 与 GT-61–GT-75 工作。参数策略仅做词法判断，租约不绕过拒绝或 UNKNOWN。M17–M20 按里程碑通过两次全量测试后本地提交，本轮发布收口只做本地验证。

## v0.5 增量

M22 起按 [v0.5 增量规格](docs/SPEC-v0.5.md) 与 GT-76–GT-90 工作。每次仅交付维护者指定的里程碑。保持既有依赖白名单，`policy/` 零 I/O、工作区单调收紧。启用沙箱时，线上路径一律拒绝无沙箱启动。完成 M22 后通过依赖检查、两次全量测试与 Git 差异检查，停在本地等待维护者审核。

M23 将 `sandbox/` 纳入模块边界。它只直接依赖 `config` 和标准库，经 `process` 消费。Linux 后端的实机验收须明确区分 namespace 实际运行与缺少后端时的拒绝结果。

## v0.6.0 增量

M27–M30 按 [v0.6.0 增量规格](docs/SPEC-v0.6.0.md) 与 GT-91–GT-98 推进。OAuth、SSE 重放沿用依赖 DAG、无明文凭据和 `UNKNOWN` 闸门。

## v1.0.0

M31–M32 以 [v1.0.0 稳定契约](docs/SPEC-v1.0.0.md) 为准。明确以新规格覆盖旧版约束，保留 11 模块边界及旧配置、锁和账本兼容。GT-99–GT-100 验证升级及公开契约。

## v1.1.0

M33–M35 的审计查询、紧急冻结和升级验收按 [v1.1.0 增量契约](docs/SPEC-v1.1.0.md) 执行。每个里程碑通过门禁后单独本地提交。

## v1.2.0

M36–M38 的资源、提示词裁决与升级验收按 [v1.2.0 增量契约](docs/SPEC-v1.2.0.md) 执行。保持 `policy/` 零 I/O，逐里程碑运行门禁并单独提交。

## v1.3.0

M39–M41 按 [v1.3.0 增量契约](docs/SPEC-v1.3.0.md) 与 GT-113–GT-118 逐步交付和提交。资源配额由 Linux 子进程启动器施加。未配置配额的旧 L1 保持稳定。内置出口脱敏始终生效。

## v1.4.0

M42–M45 按 [v1.4.0 增量契约](docs/SPEC-v1.4.0.md) 与 GT-119–GT-124 逐项验收并本地提交。策略模拟只读，工作区启动覆盖只能收紧。Seccomp 与出口白名单须独立验收。
