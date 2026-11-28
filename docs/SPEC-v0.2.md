# Drongo 技术规格书（SPEC-v0.2.0 — M07 Freeze）

> **版本**：`v0.2.0`（随 `M07` 冻结）。本文定义相对于 [`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线）的**增量**；未被本文修订的接口、安全不变量与验收契约继续适用。本文中的 **MUST**、**MUST NOT**、**SHOULD**、**MAY** 遵循 RFC 2119 语义。
>
> **冻结与实现的节奏**：§1 ~ §10 在 `M07` 一次性冻结；§3 的配置与纯策略在 `M07` 实现，§4 ~ §8 自 `M08` 起按 §9 的里程碑逐项实现。

## 0. 主题与范围

`v0.2` 的主题是**有状态治理与副作用控制（Stateful Governance & Side-Effect Control）**：把代理从“静态黑白名单拦截”升级为三项能力——**可控审批**、**崩溃不确定态恢复**、**出口密钥脱敏**。在提供这三项能力的同时：

* 完全保留 `v0.1` 的单机、无头、按调用启动的形态；
* 十模块单向 DAG 不变，第三方依赖零新增（状态持久化只用标准库 `sqlite3`）；
* `drongod` 常驻守护进程留给 `v0.3`，OS 进程沙箱（`sandbox-exec` / `bubblewrap`）留给 `v0.5`，`v0.2` **MUST NOT** 提前引入 IPC Socket 或守护进程。

---

## 1. 继承 `v0.1` 的四条架构红线

### 1.1 依赖零膨胀

运行时第三方依赖仍严格锁定为 `pyyaml`、`rfc8785`、`tomlkit`；测试依赖仍只有 `pytest`、`pytest-asyncio`。状态持久化完全基于标准库 `sqlite3`，**MUST NOT** 引入 ORM、CLI 框架或任何未授权依赖。

### 1.2 十模块边界不变

* `policy/` 继续是纯函数、零 I/O 引擎（由 `scripts/check_dependencies.py` 静态校验，`sqlite3` 对 `policy` 是禁入的标准库模块），仅把判定结果从二态扩展为三态：`ALLOW` / `REQUIRE_APPROVAL` / `DENY`。
* `storage/state.py` 升级为 SQLite WAL 实现：契约与内存实现留在 `state.py`，落盘实现为 `storage/sqlite_state.py`。它依然与 `storage/audit.py`（JSONL 只追加审计流）物理分离、互不导入；`M08` **MUST** 把依赖检查器的「`AuditSink` / `StateStore` 分离」规则收紧为同时覆盖 `sqlite_state.py`（只增不减，**MUST NOT** 放宽任何既有红线）。
* `runtime/` 通过 `StateStore` 契约驱动审批与执行态迁移，**MUST NOT** 直接触碰磁盘路径或传输层。

### 1.3 无守护进程协同

`drongo wrap` 与 `drongo approve` 直接通过带 WAL 与原子 CAS 的 `state.db` 协作：一方写入、另一方轮询读取，所有状态推进都是单条 `UPDATE ... WHERE status = ...` 的条件更新。不引入 IPC Socket。

### 1.4 复用既有错误码空间

| 错误码 | 常量名 | 状态 | 用途 |
| --- | --- | --- | --- |
| `-32006` | `APPROVAL_DENIED` / `APPROVAL_TIMEOUT` | `v0.1` 预留位，`v0.2` 正式启用 | 审批被拒绝或超时；同一错误码，以 `data.reason` 区分 |
| `-32010` | `EXECUTION_STATE_UNKNOWN` | `v0.2` 新增 | 阻断崩溃后的盲目重试 |

`v0.1` 已定义的 `-32001` ~ `-32005`、`-32007` ~ `-32009` 语义不变。

---

## 2. CLI 契约与退出码（`v0.2` 新增与修订）

| 命令 | 职责 | 退出码契约 |
| --- | --- | --- |
| `drongo approve list` | 先把已过期的 `PENDING` 审批置为 `EXPIRED`，再列出仍未到期的 `PENDING` 审批：编号、Server、工具、脱敏参数摘要与剩余秒数 | `0` 成功（含队列为空），`3` 参数或配置错误，`5` `state.db` 不可用、损坏或 Schema 不受支持 |
| `drongo approve allow APPROVAL_ID` | 原子 CAS：`PENDING → APPROVED` | `0` 决策已记录；`1` 审批单不存在或已不在 `PENDING`（决策未生效，输出其当前状态）；`3` / `5` 同上 |
| `drongo approve deny APPROVAL_ID [--reason TEXT]` | 原子 CAS：`PENDING → DENIED`，`--reason` 原样记入 `decision_reason` | 同 `allow` |
| `drongo approve watch` | 轮询新到的 `PENDING` 审批并逐条提示 `y` / `n`，决策走与 `allow` / `deny` 相同的 CAS | `0` 正常退出，Ctrl-C 为 `130`；`3` 标准输入不是交互终端、参数或配置错误；`5` 同上 |
| `drongo state list` | 执行崩溃清扫（§6.3），列出仍为 `UNKNOWN` 与在途 `DISPATCHED` 的执行记录 | `0` 成功，`3` 参数或配置错误，`5` `state.db` 不可用、损坏或 Schema 不受支持 |
| `drongo state resolve EXEC_ID --note TEXT` | 原子 CAS：`UNKNOWN → RESOLVED`，`--note` 必填且非空 | `0` 已解除；`1` 记录不存在或不在 `UNKNOWN`；`3` 用法或配置错误（含缺失或空白的 `--note`）；`5` 同上 |
| `drongo wrap <server> [--profile <name>]` | `v0.1` 契约不变，新增一条拒启条件 | 既有契约之外：`state.db` 不可用、损坏或 Schema 不受支持时返回 `3`，**MUST NOT** 退回内存实现继续服务 |

所有命令的输出 **MUST** 经过 `v0.1` 的统一脱敏（`INV-17`）；审批与执行记录的任何字段都不携带工具参数原值。

---

## 3. 三态策略与配置扩展（`M07` 实现）

### 3.1 配置字段

| 位置 | 字段 | 必填 | 默认 | 校验 |
| --- | --- | --- | --- | --- |
| `drongo.yaml` → `profiles.<name>` | `require_approval` | 否 | `[]` | 字符串列表；每项 **MUST** 是合法工具模式（语法同 `allow` / `deny`） |
| `.drongo.yaml` | `extra_require_approval` | 否 | `[]` | 同上 |
| `drongo.yaml` → `defaults` | `approval_timeout_ms` | 否 | `60000` | 正整数；字段自 `M09` 起被接受与校验，此前与其他未知键一样报 Exit Code `3` |

* 两个新列表字段省略时沿用 `v0.1` 行为。显式 `null`、标量、非字符串元素或非法模式 **MUST** 报配置错误（Exit Code `3`）。
* `.drongo.yaml` 的允许字段集合由 `schema_version`、`profile`、`extra_deny` 扩展为再加 `extra_require_approval`；**`allow` 与其余未知键（含工作区级的 `require_approval`）仍 MUST 报 Exit Code `3`**。
* `default` Profile 的 `deny` 仍 **MUST** 为 `[]`；对 `require_approval` 不设此限制（`["*"]` 表示“本 Profile 内一切调用都需审批”，是合法且有用的写法）。

### 3.2 单 Profile 判定顺序

对 Profile $P$ 与工具 $t$（Server 为 $s$）：

1. $s \notin servers(P)$ → `DENY`（`SERVER_NOT_IN_PROFILE`）；
2. 命中 `deny` → `DENY`（`explicit_deny`）；
3. 命中 `require_approval` → `REQUIRE_APPROVAL`（`explicit_require_approval`）；
4. 命中 `allow` → `ALLOW`（`explicit_allow`）；
5. 均未命中 → `DENY`（`default_deny`）。

`require_approval` 本身就是一种**带条件的授予**：命中即返回 `REQUIRE_APPROVAL`，**无需**在 `allow` 中重复书写同一规则。规则语法与 `v0.1` §3.3 第 4 条完全一致（精确 `"*"` 或 `"<server>.<tool_glob>"`，非回溯匹配）。

### 3.3 工作区交集与单调收紧

严格度序为 `DENY` ≻ `REQUIRE_APPROVAL` ≻ `ALLOW`。记 $D_P(t)$ 为 Profile $P$ 对 $t$ 的判定，则最终生效判定为：

$$D_{\text{eff}}(t) = \text{tighten}\big(\,\max_{\succ}\{D_{\text{user}}(t),\, D_{\text{workspace}}(t)\},\; D_{\text{extra}},\; A_{\text{extra}}\,\big)$$

$$\text{tighten}(d, D_{\text{extra}}, A_{\text{extra}}) = \begin{cases} \texttt{DENY} & t \text{ 命中 } D_{\text{extra}} \\ \texttt{REQUIRE\_APPROVAL} & d = \texttt{ALLOW} \text{ 且 } t \text{ 命中 } A_{\text{extra}} \\ d & \text{其他} \end{cases}$$

* $S_{\text{eff}} = S_{\text{user}} \cap S_{\text{workspace}}$ 不变；$s \notin S_{\text{eff}}$ 时直接 `DENY`。
* 省略工作区 `profile` 时不做 Profile 交集，只应用 $D_{\text{extra}}$ 与 $A_{\text{extra}}$。
* 两侧判定同级时保留**用户侧**的来源信息（`matched_rule` / `profile_name`）；`extra_deny` / `extra_require_approval` 的 `profile_name` 沿用 `v0.1` 的 `extra_deny` 归属规则。
* 由此，恶意工作区最多把 `ALLOW` 收紧为 `REQUIRE_APPROVAL` 或 `DENY`，**绝无可能**把 `DENY` 或 `REQUIRE_APPROVAL` 放宽为 `ALLOW`，也不可能把 `DENY` 放宽为 `REQUIRE_APPROVAL`。
* **向后兼容**：不含任何 `require_approval` / `extra_require_approval` 规则的配置，其全部判定与 `v0.1` 逐一相同。

### 3.4 运行时如何消费三态

* **过渡期（`M07` ~ `M08`）**：运行时与 `tools/list` 继续只认 `ALLOW`。`REQUIRE_APPROVAL` 的调用本地返回 `-32003`（`POLICY_DENIED`），对外与拒绝无异、不泄露工具是否存在；`tools/list` 不列出该工具。审计事件 `POLICY_DENIED` 的 `reason` **MUST** 如实记录 `explicit_require_approval` 或 `extra_require_approval`，便于定位“为什么被拒”。
* **`M09` 起**：`REQUIRE_APPROVAL` 的工具出现在 `tools/list` 中（工具定义对象原样返回，**MUST NOT** 改写，否则会破坏 L3 哈希），实际调用必须经过 §5 的一次性审批。`drongo tokens` 的 Profile 裁剪口径在任何阶段都与 `tools/list` 保持一致。

---

## 4. SQLite 权威状态（`state.db`，`M08` 实现）

### 4.1 落盘位置与权限

* 数据库固定位于 `${DRONGO_STATE_DIR}/state.db`。
* 状态目录强制 `0700`；主库及 `-wal` / `-shm` 文件在 `umask 0077` 下创建，并在**每次打开**时强制为 `0600`。

### 4.2 连接与事务基线

每次打开连接 **MUST** 执行：

```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
```

无法建立上述模式（例如文件系统不支持 WAL）时 **MUST** 拒绝工作，**MUST NOT** 降级为其他日志模式继续运行。所有状态推进使用 `BEGIN IMMEDIATE` 事务与条件更新（CAS）；并发写方靠 `busy_timeout` 排队，**MUST NOT** 在内存里缓存待写入的状态。两个进程同时首启时，对全新库切换 WAL 模式的锁定不受 `busy_timeout` 约束，可能立即返回「database is locked」：开库序列 **MUST** 仅对锁定类错误做有界重试（亚秒级窗口），使后到者等待并看到已完成的 Schema；损坏与 Schema 类错误从不重试，立即 Fail-Closed。

### 4.3 Schema 与迁移

迁移记录表：

```sql
CREATE TABLE schema_migrations (
    version     INTEGER PRIMARY KEY,
    applied_at  TEXT NOT NULL
);
```

版本 `1` 建立下列三张业务表与两个索引（`schema_migrations` 为随迁移引导创建的记账表）；列名与语义**MUST NOT** 改动，新增列或索引 **MUST** 以递增的迁移版本提供。初始化与迁移在单个事务内串行执行，迁移记录与 Schema 同步提交——两个进程同时首启时，后到者等待并看到已完成的 Schema，不重复建表。

```sql
-- 活跃与历史代理会话（支撑崩溃清扫）
CREATE TABLE sessions (
    session_id      TEXT PRIMARY KEY,
    server_name     TEXT NOT NULL,
    workspace_path  TEXT NOT NULL,
    profile_name    TEXT NOT NULL,
    fsm_state       TEXT NOT NULL,   -- STARTING | VERIFYING_INITIAL | READY | REVERIFYING | DRIFT_LOCKED | CLOSED
    drift_reason    TEXT,
    pid             INTEGER NOT NULL,
    started_at      TEXT NOT NULL,
    heartbeat_at    TEXT NOT NULL,
    closed_at       TEXT
);

-- 审批队列（单次绑定 + Watchdog 过期控制）
CREATE TABLE approvals (
    approval_id           TEXT PRIMARY KEY,
    session_id            TEXT NOT NULL REFERENCES sessions(session_id),
    server_name           TEXT NOT NULL,
    tool_name             TEXT NOT NULL,
    l3_tool_hash          TEXT NOT NULL,  -- 绑定当前已验证的工具定义哈希，防 TOCTOU
    args_jcs_sha256       TEXT NOT NULL,  -- 工具参数 RFC 8785 哈希，严禁存明文参数
    args_preview_redacted TEXT NOT NULL,  -- 脱敏截断摘要，仅供人工审批阅读
    status                TEXT NOT NULL,  -- PENDING | APPROVED | DENIED | EXPIRED | CANCELLED | CONSUMED
    created_at            TEXT NOT NULL,
    expires_at            TEXT NOT NULL,
    decided_at            TEXT,
    decided_by            TEXT,
    decision_reason       TEXT
);
CREATE INDEX idx_approvals_pending ON approvals(status, expires_at);

-- 副作用执行台账（支撑 UNKNOWN 崩溃恢复与防重放）
CREATE TABLE tool_executions (
    exec_id         TEXT PRIMARY KEY,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id),
    approval_id     TEXT REFERENCES approvals(approval_id),
    server_name     TEXT NOT NULL,
    tool_name       TEXT NOT NULL,
    args_jcs_sha256 TEXT NOT NULL,
    state           TEXT NOT NULL,   -- PREPARED | DISPATCHED | COMPLETED | FAILED | UNKNOWN | RESOLVED
    dispatched_at   TEXT,
    finished_at     TEXT,
    error_code      INTEGER,
    resolution_note TEXT
);
CREATE INDEX idx_exec_unknown ON tool_executions(server_name, tool_name, args_jcs_sha256, state);
```

统一约定：时间戳为 UTC ISO-8601（微秒精度、`Z` 结尾）；`approval_id`、`exec_id`、`session_id` 为 `uuid4` 十六进制串；`args_jcs_sha256` 与 `l3_tool_hash` 均为 `sha256:<64 位十六进制>`。

### 4.4 `StateStore` 契约与会话登记

`v0.1` 契约的五个方法语义不变：`open_session` 写入 `sessions` 行（`pid` 取当前进程号，`workspace_path` 取 `realpath(CWD)`，`profile_name` 取生效的用户 Profile），`record_transition` 更新 `fsm_state` 与 `drift_reason`（迁入 `CLOSED` 时写 `closed_at`），`record_verification` 刷新 `heartbeat_at`。运行中的 `wrap` 每 5 秒及每次状态迁移时刷新 `heartbeat_at`。`mode`、迁移明细与校验明细不落库——它们已由 JSONL 审计流承载，`state.db` 只保存权威当前态。零工具、缺锁与漂移锁定存根会话同样登记；它们不可能产生派发记录。

### 4.5 损坏与不支持的 Schema（Fail-Closed）

以下任一情形 **MUST** 拒绝工作（`wrap` 返回 Exit Code `3`，`approve` / `state` 返回 Exit Code `5`），且 **MUST NOT** 覆盖、重建、降级或退回内存实现，原文件字节保持不变：

1. 文件不是 SQLite 数据库，或 `PRAGMA quick_check` 不通过；
2. 存在业务表但缺少 `schema_migrations`，或已记录的迁移版本高于本程序支持的最大版本；
3. 已记录迁移版本对应的表或列缺失。

---

## 5. 审批机制与 Watchdog（`M09` 实现）

### 5.1 何时进入审批

`tools/call` 的处理顺序固定为：**FSM 就绪 → 策略 → L3 成员 → `UNKNOWN` 闸门（§6.4）→ 审批**。

1. 非 `READY`：返回 `-32007`（`v0.1` 不变）。
2. 策略为 `DENY`：返回 `-32003`（`v0.1` 不变）。
3. 工具不在已验证的 L3 清单：返回 `-32004`（`v0.1` 不变）。
4. 同 `(server_name, tool_name, args_jcs_sha256)` 存在未解决的 `UNKNOWN`：返回 `-32010`，不创建审批单（不拿一件注定被拦的事去打扰人）。
5. 策略为 `REQUIRE_APPROVAL`：创建审批单并挂起该调用；策略为 `ALLOW`：直接进入 §6.1 的派发事务。

`arguments` 缺省时按空对象 `{}` 计算 `args_jcs_sha256`。参数不是 JSON 对象、或含无法做 RFC 8785 规范化的值时，调用本地拒绝并返回 `-32602`（`INVALID_PARAMS`）。该规则对**所有**派发调用一致生效——`ALLOW` 与经审批的 `REQUIRE_APPROVAL` 流的台账键依赖同一摘要，审批单自然也无从创建。

### 5.2 审批单与强绑定（防 TOCTOU）

审批单同时绑定：会话、Server、工具名、**当前已验证的工具定义哈希** `l3_tool_hash`，以及**参数哈希** `args_jcs_sha256`。批准只对“这一通调用、这一份参数、这一代工具定义”有效。参数原值只驻留内存；落库的 `args_preview_redacted` 按 §5.9 生成。JSONL 审计继续禁止记录工具调用参数。

### 5.3 审批状态机

```text
PENDING ──(approve allow, CAS)──▶ APPROVED ──(派发事务, CAS)──▶ CONSUMED
   │    ──(approve deny,  CAS)──▶ DENIED
   │    ──(Watchdog 到期, CAS)──▶ EXPIRED
   └──────(REVERIFYING / DRIFT_LOCKED / 会话关闭, 批量 CAS)──▶ CANCELLED
APPROVED ──(派发前发现验证状态已变, CAS)──▶ CANCELLED
```

`DENIED`、`EXPIRED`、`CANCELLED`、`CONSUMED` 为终态。`decided_by` 取 `cli`、`watchdog` 或 `runtime` 三者之一；`decision_reason` 对应记录 `--reason` 原文、`watchdog_timeout`，或作废原因 `reverify` / `drift_locked` / `session_closed`。

### 5.4 Watchdog 超时默认拒绝

* 创建审批单时固定 `expires_at = created_at + defaults.approval_timeout_ms`，等待预算由单调时钟控制。
* `drongo wrap` 等待期间是一个独立挂起任务，**MUST NOT** 阻塞 `ping` 与 `tools/list`；它每 250 ms 轮询一次 `state.db`，直至状态变化或到期。
* 到期时执行原子 CAS：

```sql
UPDATE approvals
   SET status = 'EXPIRED', decided_at = :now, decided_by = 'watchdog', decision_reason = 'watchdog_timeout'
 WHERE approval_id = :id AND status = 'PENDING';
```

* 任何读取审批队列的入口（`wrap` 轮询、`approve list` / `allow` / `deny` / `watch`、`state` 的清扫）发现 `status = 'PENDING'` 且已过 `expires_at` 的记录，都先按上面这条 CAS 把它置为 `EXPIRED`，再继续自己的工作——即使 `wrap` 已经不在，过期的审批也不会永远挂着。

### 5.5 人工批准与超时的竞态

CAS 命中者胜出，且只有一个能命中：

* Watchdog 的 `EXPIRED` CAS 命中 → 客户端立即收到 `-32006`，`data.reason = "APPROVAL_TIMEOUT"`。
* `approve allow` 先一步命中 → Watchdog 的 CAS 影响 0 行，`wrap` 重新读到 `APPROVED` 后继续派发；此时 `allow` 返回 `0`。
* `approve allow` 在到期之后才执行 → 其 CAS 影响 0 行，返回 `1` 并提示“已超时”；`wrap` 一侧返回 `APPROVAL_TIMEOUT`。
* `approve deny` 命中 → 客户端收到 `-32006`，`data.reason = "APPROVAL_DENIED"`。

### 5.6 验证状态变化时作废在途审批

进入 `REVERIFYING` 或 `DRIFT_LOCKED` 时，当前会话所有 `PENDING` 与尚未派发的 `APPROVED` 审批单在一个事务内批量 CAS 置为 `CANCELLED`，对应等待中的客户端分别收到 `-32007` 或 `-32002`。会话关闭（`CLOSED`）时同理，`decision_reason = 'session_closed'`。

### 5.7 单次消费

* `v0.2` 审批默认且仅支持 `once`：一笔调用一次审批。**MUST NOT** 提供“记住本次会话全部写操作”之类的宽泛开关，防止 Agent 借单次审批夹带越权参数。
* 读到 `APPROVED` 之后、派发之前，`wrap` **MUST** 重新确认：会话仍为 `READY`、验证世代与创建审批单时相同、工具当前 L3 哈希等于 `l3_tool_hash`、参数哈希等于 `args_jcs_sha256`。任一不满足则把该单 CAS 置为 `CANCELLED` 并返回 `-32007` / `-32002`。此处“验证世代”是会话内每开始一次完整性校验就加一的计数器。
* `APPROVED → CONSUMED` 与台账的 `DISPATCHED` 写入在同一个事务内完成（§6.1），因此同一审批单至多派发一次。该事务内的消耗 CAS 落败（审批单在复查与派发之间已被他人决策或作废）时，调用以 `-32007` 拒绝且不转发。

### 5.8 无头终端交互 CLI

| 命令 | 行为 |
| --- | --- |
| `drongo approve list` | 列出未到期的 `PENDING` 审批：编号、Server、工具、脱敏摘要、剩余秒数（向上取整） |
| `drongo approve allow APPROVAL_ID` | CAS `PENDING → APPROVED`，`decided_by = 'cli'` |
| `drongo approve deny APPROVAL_ID [--reason TEXT]` | CAS `PENDING → DENIED`，`decided_by = 'cli'`；`--reason` 超过 1000 字符按用法错误（`3`）拒绝 |
| `drongo approve watch` | 每 500 ms 轮询新到的 `PENDING` 审批，逐条打印并提示 `y` / `n` / `q`（`q` 退出）；`y` 等价于 `allow`，`n` 等价于 `deny`；若该项在提示期间已被别人处理，如实打印其当前状态 |

所有入口共用同一组 CAS 条件，因此两个终端同时决策同一笔审批时恰好一个生效。`watch` 不依赖桌面弹窗或后台守护进程。

### 5.9 脱敏预览

`args_preview_redacted` 是把 `arguments` 先做 JSON 序列化、再经 `storage.redact` 的按键名脱敏与已知密钥值清洗后的文本，最长 512 字符，超出处截断并以 `…[truncated]` 结尾。它保留参数的键与非敏感值（否则人无法判断该不该批），敏感键的值与已知密钥值一律掩码。

---

## 6. 副作用执行台账与 `UNKNOWN` 崩溃恢复（`M08` 台账、`M10` 接入）

非幂等外部调用（删分支、发消息、写数据库）一旦发出便无法撤销。Drongo 用两段持久化显式建模这种不确定性。

### 6.1 发前落盘

所有实际转发给上游的 `tools/call` 都记入 `tool_executions`：

* 需审批的调用在创建审批单的同一事务里写入一条 `PREPARED` 记录并关联 `approval_id`；审批以 `DENIED` / `EXPIRED` / `CANCELLED` 收尾时，该记录转 `FAILED` 并写入对应的 `error_code`。
* `tools/call` 即将写入上游 `stdin` 前，在一个 `BEGIN IMMEDIATE` 事务内完成：① 复查同键 `UNKNOWN`（§6.4）；② 把记录置为 `DISPATCHED` 并写 `dispatched_at`（无审批单的调用在此直接插入 `DISPATCHED`）；③ 若带审批单，把审批单 CAS 推进为 `CONSUMED`。三者任一不满足即整体回滚、调用不发出。**事务提交之后才允许写入上游 `stdin`。**

### 6.2 回包收口

收到上游响应后立即更新记录：JSON-RPC `result`（无论 MCP 层 `isError` 取值，副作用都已发生）→ `COMPLETED`；JSON-RPC `error` → `FAILED` 并写入 `error_code`；两者都写 `finished_at`。提交事务后、写入 `stdin` 之前就确认传输已关闭而未写出 → `FAILED`。其余无法确认是否写出的情形保持 `DISPATCHED`，交由崩溃清扫裁决。客户端发来 `notifications/cancelled` 取消在途调用时，上游可能已经执行，台账同样保守保持 `DISPATCHED`，由清扫裁决。

### 6.3 崩溃清扫

`drongo wrap` 启动（开始服务之前）与每次 `drongo state` 命令都执行清扫：扫描 `state = 'DISPATCHED'` 的记录，若其会话 `closed_at` 非空，或对应 `sessions.pid` 的进程已不存在，则以 CAS 把它原子标记为 `UNKNOWN`：

```sql
UPDATE tool_executions SET state = 'UNKNOWN'
 WHERE exec_id = :exec_id AND state = 'DISPATCHED';
```

PID 存活、或因权限无法判断是否存活时，保留原状态。心跳过期本身不证明进程已退出，不作为清扫依据。

### 6.4 阻断盲目重试

只要同一 `(server_name, tool_name, args_jcs_sha256)` 存在未解决的 `UNKNOWN` 记录（跨会话、全局），后续相同调用直接拦截并返回 **`-32010`**，`data` 给出 `exec_id`，提示用户先核查外部系统的实际结果，再执行：

```bash
drongo state resolve EXEC_ID --note "分支 X 实际未被删除"
```

`resolve` 只能 CAS 更新 `UNKNOWN → RESOLVED`，`resolution_note` 记录人工核查结论，最长 1000 字符。解除后同键调用恢复 §5.1 的常规判定。派发事务内的复查（§6.1 ①）关闭“清扫与并发重试之间”的窗口。

### 6.5 记录保留

清扫时删除 `finished_at` 早于 7 天的 `COMPLETED` / `FAILED` / `RESOLVED` 记录；`UNKNOWN` 与 `DISPATCHED` 记录永不自动删除。

### 6.6 明确不保证

见 §11。

---

## 7. 出口密钥脱敏（Egress Redaction，`M10` 实现）

代理启动上游时已持有延迟解析后的 `secrets` 明文值（仅驻留内存）。被投毒的工具可以把注入的环境变量原样吐回给模型上下文，`v0.2` 在 `tools/call` 响应出口堵这条路：

* 对每一条转发给客户端的 `tools/call` 响应（成功结果与错误响应），递归扫描其中所有字符串，查找该上游**本次实际注入**的每个非空 `secrets` 值，以及它的常见编码变体：标准与 URL-safe Base64（含无填充形式）、URL 百分号编码（`quote` 与 `quote_plus`）。
* 命中即替换为 `[REDACTED:SECRET:KEY_NAME]`（`KEY_NAME` 为 `secrets` 的目标键名），并记入审计事件 `EGRESS_REDACTED`（`outcome = DENIED`），审计只写 Server、工具名、被命中的密钥**变量名**与命中次数，绝不写值；变量名与计数以 `"KEY=count"` 列表承载，避免凭据形状的键名被审计自身的按键脱敏再次掩码。
* 长度小于 4 字符的值不参与扫描（与 `INV-17` 的已知密钥值登记阈值一致，避免把响应搅乱）；重叠命中优先较长者，同一值对应多个键名时按键名排序取首个。

---

## 8. 协议错误码表（`v0.2` 修订）

在 `v0.1` §5.5 的错误码表之上：

| 错误码 | 常量名 | 触发场景 | 对外 `data` |
| --- | --- | --- | --- |
| `-32006` | `APPROVAL_DENIED` | 审批被人工拒绝 | `{"reason": "APPROVAL_DENIED", "approval_id": "<id>"}` |
| `-32006` | `APPROVAL_TIMEOUT` | 审批超时，Watchdog 默认拒绝 | `{"reason": "APPROVAL_TIMEOUT", "approval_id": "<id>"}` |
| `-32010` | `EXECUTION_STATE_UNKNOWN` | 同键调用存在未解决的 `UNKNOWN` 记录 | `{"reason": "EXECUTION_STATE_UNKNOWN", "exec_id": "<id>"}` |

`RESERVED_V02` 自 `v0.2` 起退役，由上述两个常量取代 `-32006`。对外错误消息 **MUST** 是不含参数原值的固定文案。`tools/call` 的放行条件由 `v0.1` 的

```python
can_forward = (state == READY and integrity_verified is True and decision == ALLOW)
```

扩展为：`decision == ALLOW`，**或** `decision == REQUIRE_APPROVAL` 且该调用所持审批单已在派发事务中 `CONSUMED`。`tools/list` 自 `M09` 起返回判定为 `ALLOW` 与 `REQUIRE_APPROVAL` 的工具。

---

## 9. `v0.2` 核心里程碑（`M07 → M11`）

延续 `v0.1` 的 Spec-Driven 与单里程碑硬门禁节奏。

| 里程碑 | 阶段目标 | 核心交付 | 退出门槛 |
| --- | --- | --- | --- |
| **`M07`** | 规格冻结与三态策略 | 本文、`ADR-006`、`ADR-007`；`config` 与纯函数 `policy` 支持 `require_approval` / `extra_require_approval` | `policy` 依然零 I/O；`GT-31`、`GT-32`、`GT-33` + 依赖边界校验 |
| **`M08`** | SQLite WAL 状态底座 | `storage/sqlite_state.py`（自动迁移、WAL、`0600` 权限、并发 CAS）；内存实现保留供纯单测复用；`drongo state list / resolve` | `state.py` 与 `audit.py` 仍互不导入；`GT-34`、`GT-35`、`GT-36` + 依赖边界校验 |
| **`M09`** | 审批引擎与 Watchdog | `runtime/session.py` 接入 `REQUIRE_APPROVAL` 挂起与 Watchdog 定时熔断；`drongo approve list / allow / deny / watch` | 审批等待不阻塞 `ping`；`GT-37`、`GT-38`、`GT-39`、`GT-40` + 依赖边界校验 |
| **`M10`** | 崩溃防重放与出口脱敏 | `DISPATCHED` 发前落盘与 `-32010` 盲目重试拦截；响应转发链的出口密钥值脱敏 | `GT-41`、`GT-42`、`GT-43`、`GT-44` + 依赖边界校验 |
| **`M11`** | `v0.2.0` 发布收口 | Linux + macOS 双平台 CI 验证 SQLite WAL 与 `0600` 权限；`GT-45`；更新 README / CHANGELOG 并发布 `v0.2.0` | 全部 `GT-01` ~ `GT-45` 在双平台 Python 3.12 / 3.13 全绿；`uv build` 与隔离 wheel 冒烟通过 |

---

## 10. Golden Tests 验收契约（`GT-31` ~ `GT-45`）

编号、不变量与威胁的对应关系见 [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) §3 与 [`THREAT_MODEL.md`](THREAT_MODEL.md) §5。

### 10.1 `M07`：三态策略

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-31** | 三态优先级 | 一个 Profile 同时含 `deny`、`require_approval`、`allow` 规则且彼此重叠；逐一评估命中 `deny`、命中 `require_approval`、命中 `allow`、仅命中 `require_approval`、均未命中、Server 不在 Profile 的工具 | 判定依次为 `DENY`、`REQUIRE_APPROVAL`、`ALLOW`、`REQUIRE_APPROVAL`、`DENY`、`DENY`；`reason` 分别为 `explicit_deny`、`explicit_require_approval`、`explicit_allow`、`explicit_require_approval`、`default_deny`、`server_not_in_profile`；`require_approval` 无需在 `allow` 重复书写 |
| **GT-32** | 工作区单调收紧 | 用户 Profile 与工作区 Profile 对同一工具分别取 `ALLOW` / `REQUIRE_APPROVAL` / `DENY` 的全部 9 种组合；再叠加 `extra_deny` 与 `extra_require_approval` | 生效判定恒为两者中更严格的一侧；`extra_require_approval` 只把 `ALLOW` 变为 `REQUIRE_APPROVAL`，对 `REQUIRE_APPROVAL` 与 `DENY` 无影响；`extra_deny` 恒得 `DENY`；不含审批规则的配置判定与 `v0.1` 逐一相同 |
| **GT-33** | `.drongo.yaml` 禁止借审批提权 | 未受信的工作区在 `.drongo.yaml` 中声明更宽的 `profile` 并叠加 `extra_require_approval: ["*"]`；另分别尝试写入 `allow`、工作区级 `require_approval`、非法模式与非列表取值 | 用户 Profile 判定为 `DENY` 的工具仍为 `DENY`，判定为 `REQUIRE_APPROVAL` 的工具保持 `REQUIRE_APPROVAL`，仅 `ALLOW` 被收紧；含 `allow` 或未知键时 Exit Code `3`；两个新字段的所有非法取值均 Exit Code `3` |

### 10.2 `M08`：SQLite 底座

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-34** | 权限与并发锁 | 在 `umask 022` 的环境里首次打开 `state.db` 并产生 WAL 活动；随后两个进程同时对同一笔 `PENDING` 审批执行决策 CAS（`M08` 在存储层验证；`M09` 起同一 CAS 由 `drongo approve allow` 承载，见 `GT-38`） | `DRONGO_STATE_DIR` 为 `0700`；`state.db`、`state.db-wal`、`state.db-shm` 存在时均为 `0600`；恰有一个进程返回 `0`，另一个返回 `1`，审批单只被决策一次；全程无 `SQLITE_BUSY` 失败 |
| **GT-35** | 真实 `SIGKILL` 后滞留 `DISPATCHED` 自动转 `UNKNOWN` | 上游扣住一次 `tools/call` 的响应；在代理已写入 `DISPATCHED` 后对 `wrap` 进程发 `SIGKILL`；随后执行 `drongo state list` | `tool_executions` 中该记录被置为 `UNKNOWN` 并出现在列表里；PID 仍存活的 `DISPATCHED` 记录不被改写 |
| **GT-36** | Schema 损坏 Fail-Closed | 分别构造：非 SQLite 文件、被删掉 `schema_migrations` 的库、迁移版本高于程序支持上限的库、缺列的库；逐一运行 `drongo state list` 与 `drongo wrap` | `state list` 返回 `5`、`wrap` 返回 `3`；原文件字节逐位不变；不产生内存回退、不重建文件 |

### 10.3 `M09`：审批与 Watchdog

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-37** | Watchdog 超时默认拒绝 | `approval_timeout_ms = 300`；对 `REQUIRE_APPROVAL` 工具发起调用且不做任何审批；等待期间并发发送 `ping` 与 `tools/list` | 在 `approval_timeout_ms + 1500ms` 内收到 `-32006` 且 `data.reason = "APPROVAL_TIMEOUT"`；上游该工具调用计数为 `0`；`ping` 与 `tools/list` 正常应答；审计记录超时拒绝 |
| **GT-38** | 人工批准与超时 CAS 竞态零双放行 | 多轮重复：在到期前后随机抖动的时刻并发执行 `approve allow` 与等待到期的客户端，并以两个终端同时 `allow` 同一单 | 每一轮恰好一种结局（`APPROVED → CONSUMED` 并至多派发一次，或 `EXPIRED` 且零派发），上游对同一审批单的 `tools/call` 计数 ≤ 1；两个 `allow` 并发时恰一个返回 `0` |
| **GT-39** | 等待审批期间 `list_changed` 立即作废审批单 | 一笔调用挂在 `PENDING` 时触发 `list_changed`（`reverify` 与 `strict` 两种模式）；随后人工 `approve allow` 该单 | 审批单为 `CANCELLED`；挂起的客户端收到 `-32007`（`reverify`）或 `-32002`（`strict`）；迟到的 `allow` 返回 `1`；上游该工具调用计数为 `0` |
| **GT-40** | `args_jcs_sha256` 脱敏落库零明文 | 以含明文密钥、密码样键名与超长值的参数发起需审批的调用 | `state.db` 全文件中不出现任何密钥值；`args_jcs_sha256` 等于参数 RFC 8785 序列化后的 `sha256:<hex>`；`args_preview_redacted` 不超过 512 字符且敏感值为掩码；`audit.jsonl` 中不出现任何参数原值 |

### 10.4 `M10`：防重放与出口脱敏

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-41** | `UNKNOWN` 未解决前阻断同参重试 | 按 GT-35 的方式留下一笔 `UNKNOWN`；用完全相同的参数再次调用；换一组不同的参数调用同一工具 | 同参调用返回 `-32010` 并给出 `exec_id`，上游计数不增加；不同参数的调用不受影响 |
| **GT-42** | `state resolve` 后恢复放行 | 承接 GT-41，执行 `drongo state resolve EXEC_ID --note "..."`；再次以相同参数调用；另尝试对同一记录重复 `resolve`、以空 `--note` 执行 | 记录转 `RESOLVED`；同参调用恢复常规判定并正常派发；重复 `resolve` 返回 `1`，空 `--note` 返回 `3` |
| **GT-43** | 出口响应含注入 `secrets` 明文与 Base64 变体被精确替换 | 上游把某个注入的 `secrets` 值以其明文、标准 Base64、URL-safe Base64（含无填充）与 URL 编码形式回显在工具结果的不同位置（文本、嵌套对象、错误消息） | 客户端收到的响应中上述形式全部被替换为 `[REDACTED:SECRET:KEY_NAME]`；与密钥无关的相似文本不被误改；审计出现 `EGRESS_REDACTED` 且不含密钥值 |
| **GT-44** | 全流程并发与无任务泄漏 | 同一会话内并发混合 `ALLOW`、`REQUIRE_APPROVAL`、`DENY` 三类调用，穿插人工批准、超时、`list_changed` 与客户端 `EOF` | 每笔调用恰有一个终态响应；同一审批单至多派发一次；会话结束后无残留 asyncio 任务、无在途校验、无孤儿上游进程；台账与审批表中无 `PENDING` 残留 |

### 10.5 `M11`：升级兼容

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-45** | `v0.1` 锁文件与配置无缝升级兼容 | 使用不含任何 `v0.2` 字段的 `v0.1` 形态 `drongo.yaml`、`.drongo.yaml` 与 `drongo.lock`，在 `v0.2` 程序下运行 `verify --offline`、`tokens` 与 `wrap`；再为 Profile 加入 `require_approval` 后重算 L1 哈希 | `verify --offline` 与 `tokens` 返回 `0`；`wrap` 的 `tools/list` 与判定同 `v0.1`；首次运行在既有状态目录中创建 `state.db` 且不影响既有文件；加入审批规则前后 `l1_launch_hash` 不变（策略不参与启动哈希） |

---

## 11. 明确不保证项（`v0.2` 新增）

在 `v0.1` §1.2 的各条之外，`v0.2` 明确**不提供**以下保证，文档与提示中 **MUST NOT** 误导用户：

1. **审批不做语义审查**：审批是“工具 + 参数哈希”的一次性人工确认，不使用 LLM 判定参数是否恶意；批准即放行，已派发的请求无法撤销。
2. **不保证恰好一次执行**：`UNKNOWN` 阻断是保守的——在“落盘之后、写入之前”崩溃的调用并未真正执行，也会留下需要人工 `resolve` 一次的 `UNKNOWN`；反过来，外部副作用无法撤销，`resolve` 只解除本地阻断。
3. **出口脱敏是精确匹配**：只覆盖本次注入的 `secrets` 值及其明文、Base64、URL 编码变体；不覆盖分片、自定义编码或任何未经 Drongo 托管的凭据，也不约束上游直接向外部发送数据。上游仍无 OS 级沙箱（`v0.5`）。
4. **`state.db` 是本机可信状态**：不做静态加密；与运行 Drongo 的用户同权限的进程可读写。PID 复用可能推迟崩溃清扫。

---

## 12. 模块骨架增量

```text
src/drongo/
├── cli/
│   ├── approve.py              # M09: approve list / allow / deny / watch
│   └── state_cmd.py            # M08: state list / resolve
├── config/                     # M07: require_approval / extra_require_approval / approval_timeout_ms
├── policy/                     # M07: 三态判定（仍为纯函数、零 I/O）
├── protocol/errors.py          # -32006 启用、-32010 新增
├── runtime/session.py          # M09 审批挂起、M10 台账与出口脱敏
└── storage/
    ├── state.py                # StateStore 契约 + 内存实现（保留）
    ├── sqlite_state.py         # M08: WAL 落盘实现、迁移、CAS、清扫
    └── audit.py                # 不变，与 state / sqlite_state 互不导入
```
