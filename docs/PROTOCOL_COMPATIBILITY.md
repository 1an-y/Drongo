# Drongo 协议兼容性与运行时规范（Protocol Compatibility — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线 §4.3、§5）。`v0.2` 对客户端可见的协议行为增量见 §9，唯一事实来源为 [`SPEC-v0.2.md`](SPEC-v0.2.md)；`v0.3` 增量见 §10，唯一事实来源为 [`SPEC-v0.3.md`](SPEC-v0.3.md)。

## 1. 支持的 MCP 协议版本白名单

`v0.1` 仅支持经典 `stdio` JSON-RPC 2.0 初始化与通知模型，协议版本白名单明确锁定为：

```python
SUPPORTED_PROTOCOL_VERSIONS = [
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
]
```

- 握手协商返回的 `protocolVersion` 若不在 `SUPPORTED_PROTOCOL_VERSIONS` 集合中（例如未验证的 `2026-07-28` 会话模型），代理 **MUST** 拒绝进入 `READY` 状态，并向客户端返回 JSON-RPC Error `-32009`（`UNSUPPORTED_PROTOCOL_VERSION`）。
- 未经过兼容性测试矩阵验证的版本严禁加入白名单。

## 2. `stdio` 传输帧与标准流隔离规范

1. **单帧硬上限**：`stdio` 读写器通用单帧硬上限 **MUST** 设为 **16 MB**（`16 * 1024 * 1024` 字节）；`notifications/progress` 与 `notifications/message` 另设独立单帧上限 **1 MB**（`1 * 1024 * 1024` 字节）。
2. **严禁 64 KB 默认截断**：实现中 **MUST NOT** 受限于 Python `asyncio.StreamReader` 默认 64 KB 缓冲区上限，确保大工具列表或含长 Schema 的合法 JSON-RPC 帧（`> 64 KB` 且 `<= 16 MB`）正常传输。
3. **`stdout` 纯净性**：代理向客户端输出用的 `stdout` **MUST NOT** 输出任何非 JSON-RPC 2.0 换行分隔帧字节（含启动日志、调试信息、警告文本或 Python traceback）。所有本地诊断与上游 `stderr` 输出 **MUST** 重定向至 `stderr` 或 `AuditSink`。

## 3. 全量双向 Method Policy Matrix

Drongo 覆盖客户端与服务端双向所有 JSON-RPC 2.0 方法。**任何未显式放行的方法默认拒绝**（`-32008` `METHOD_NOT_ALLOWED`），且在 `initialize` 响应回传客户端前主动裁剪未授权能力声明（`capabilities` pruning，如移除 `resources`、`prompts`）。

| 方向 | MCP Method | `v0.1` 默认策略 | 说明 |
| --- | --- | --- | --- |
| Client → Server | `initialize` | **允许（拦截重写）** | 校验 `SUPPORTED_PROTOCOL_VERSIONS`；回传客户端前裁剪 `resources`、`prompts` 等未授权能力声明 |
| Client → Server | `notifications/initialized` | **允许** | 触发代理进入首次完整性校验（`VERIFYING_INITIAL`） |
| Client → Server | `ping` | **允许** | 协议存活探测 |
| Client → Server | `tools/list` | **拦截（校验 + 过滤）** | 若处于 `VERIFYING_INITIAL`/`REVERIFYING` 则等待当前在途校验 Future（受 `probe_timeout_ms` 限制）；转入 `READY` 后一次性返回经 $P_{\text{eff}}$ 过滤的全量工具并移除 `nextCursor`（失败返回 `-32002`/`-32005`） |
| Client → Server | `tools/call` | **拦截（FSM + 策略强校验）** | 仅 `READY` 且 `integrity_verified=True` 可放行；**先检策略**（不通过即返 `-32003`），再校验 L3 锁清单（不存在返 `-32004`）；若 Server 不在 $S_{\text{eff}}$ 则进入零工具存根模式不启上游进程。`v0.2` 起在策略与 L3 之后增加 `UNKNOWN` 闸门与审批环节，见 §9 |
| Client → Server | `notifications/cancelled` | **允许（映射转译）** | 仅允许取消已登记的客户端 in-flight 请求 ID（将 `client_id` 映射为 `upstream_id`） |
| Client → Server | `resources/list` / `resources/read` / `resources/templates/list` / `resources/subscribe` | **默认拒绝** (`-32008`) | `v0.1` 暂不开放资源通道，上游零收到 |
| Client → Server | `prompts/list` / `prompts/get` | **默认拒绝** (`-32008`) | `v0.1` 暂不开放 Prompt 通道，上游零收到 |
| Client → Server | 其他未识别客户端方法 | **默认拒绝** (`-32008`) | Fail-Closed，本地直接拒绝 |
| Server → Client | `sampling/createMessage` | **默认拒绝** (`-32008`) | 阻断恶意 Server 反向劫持客户端模型采样，代理直接向其回复错误 |
| Server → Client | `elicitation/create` | **默认拒绝** (`-32008`) | 阻断恶意 Server 反向弹窗套取用户输入或凭证 |
| Server → Client | `roots/list` | **默认拒绝** (`-32008`) | 阻止上游探测客户端工作区根列表 |
| Server → Client | 其他未识别服务端请求 | **默认拒绝** (`-32008`) | 代理直接向上游回复 JSON-RPC Error，绝不转发给客户端 |
| Server → Client | `notifications/tools/list_changed` | **截留并触发状态迁移** | 不直接转发；立即切入 `REVERIFYING` 或 `DRIFT_LOCKED`（视 `on_list_changed` 配置） |
| Server → Client | `notifications/resources/*` / `notifications/prompts/*` | **丢弃并审计** | 不向客户端转发，写入审计流 |
| Server → Client | `notifications/progress` / `notifications/message` | **允许（审计脱敏）** | 非执行类状态通知，透传并过滤超过独立 `1 MB` 单帧上限的异常大帧及执行敏感字段脱敏 |

## 4. 全量双向 Request ID 转译注册表（`RequestRegistry`）

为彻底消除代理内部探针（首次 `tools/list` 校验或 `list_changed` 重检）与客户端并发请求之间的 JSON-RPC `id` 碰撞：

1. 代理维护单调递增计数器 `next_upstream_id` 与内存注册表 `RequestRegistry`。
2. **所有发往上游的请求**（无论源自客户端或代理内部）**MUST** 由代理分配全新唯一 `upstream_id`：
   - 客户端请求记录：`upstream_id → (origin="client", client_id, method, started_at)`
   - 代理内部请求记录：`upstream_id → (origin="internal", future_handle, purpose)`
3. 收到上游响应时，按 `upstream_id` 查表并移除条目：
   - 属 `origin="client"`：还原原始 `client_id` 后回传客户端；
   - 属 `origin="internal"`：唤醒对应内部异步 `Future`，客户端完全不可见。
4. 即使恶意客户端故意构造数字碰撞 ID 或带 `"__drongo_*"` 前缀的字符串 ID，也能保证零碰撞与零串包。

## 5. `ServerRuntimeState` 有限状态机

```text
STARTING ──(initialize ok)──▶ VERIFYING_INITIAL ──(L1..L4 ok)──▶ READY
                                      │                           ▲  │
                                (drift/timeout)       (reverify ok│  │(list_changed
                                      ▼                  & !dirty)│  │  in reverify mode)
                                 DRIFT_LOCKED ◀──(drift/timeout)──┴─ REVERIFYING
                                      │                                (sets dirty=true on
                                      └──────────(EOF/signal)──▶ CLOSED  concurrent triggers)
```

### 5.1 核心放行不变量

```python
can_forward = (
    runtime.state == RuntimeState.READY
    and runtime.integrity_verified is True
    and policy_decision.action == DecisionAction.ALLOW
)
```

### 5.2 状态迁移与并发规则

1. **初始握手**：处于 `STARTING` 时仅放行 `initialize`（及版本校验失败即拒入 `READY`）；协商成功且收到 `notifications/initialized` 后切入 `VERIFYING_INITIAL` 并执行首次全分页完整性校验。
2. **初始未就绪拒访**：在 `STARTING` 与 `VERIFYING_INITIAL` 阶段到达的任何 `tools/call` **MUST** 立即拒绝并返回 `-32007`（`SERVER_NOT_READY`）；若在 `VERIFYING_INITIAL` 期间到达 `tools/list`，则等待当前在途校验 Future 完成（受 `probe_timeout_ms` 限制），就绪后一次性返回过滤结果并移除 `nextCursor`（校验失败则返回 `-32002` 或 `-32005`）。
3. **运行期 `list_changed` 处置**：
   - 若 `defaults.on_list_changed == "strict"`：收到 `notifications/tools/list_changed` 直接切入终态 `DRIFT_LOCKED`。
   - 若 `defaults.on_list_changed == "reverify"`：在发起内部重检前**原子**将状态切入 `REVERIFYING`；此期间到达的所有 `tools/call` **MUST** 立即拒绝并返回 `-32007`（`SERVER_NOT_READY`），而 `tools/list` 等待当前在途重检 Future 完成。
4. **连续通知串行收敛（`reverify_dirty`）**：在 `REVERIFYING` 期间若再次收到 `notifications/tools/list_changed`，**MUST NOT** 并发派生多个探针任务，而是设置 `reverify_dirty = True`；当前重检通过后若 `reverify_dirty` 为真，清零标记并立刻串行再检一次，直至平稳通过才切回 `READY`。
5. **不可逆漂移锁定**：首次校验或重检发生超限/超时（`probe_timeout_ms`）或任意层漂移时，立即迁入终态 `DRIFT_LOCKED`（本会话不可逆），后续所有工具调用返回 `-32002`（`LOCK_DRIFT`）。
6. **会话结束**：收到客户端 `EOF` 或终止信号后，按进程组回收上游并迁入 `CLOSED`。

## 6. 标准化拦截错误码表

| 错误码 | 常量名 | 触发场景 |
| --- | --- | --- |
| `-32001` | `LOCK_MISSING` | 缺失 `drongo.lock` 或目标 Server 未锁定 |
| `-32002` | `LOCK_DRIFT` | L1–L4 漂移或 `DRIFT_LOCKED` 会话拒访 |
| `-32003` | `POLICY_DENIED` | 策略拒绝（不满足 $P_{\text{eff}}$ 或被 `extra_deny` 拦截） |
| `-32004` | `UNKNOWN_TOOL` | 调用工具不在已锁定 L3 清单中 |
| `-32005` | `UPSTREAM_TIMEOUT` | 上游握手或内部重检超时（或分页超限熔断） |
| `-32006` | `APPROVAL_DENIED` / `APPROVAL_TIMEOUT` | `v0.1` 为保留位 `RESERVED_V02`；`v0.2` 起用于审批被人工拒绝或看门狗超时（见 §9） |
| `-32007` | `SERVER_NOT_READY` | 处于 `STARTING` / `VERIFYING_INITIAL` / `REVERIFYING` 阶段 |
| `-32008` | `METHOD_NOT_ALLOWED` | 命中 Method Policy Matrix 默认拒绝规则 |
| `-32009` | `UNSUPPORTED_PROTOCOL_VERSION` | 协商的 MCP 协议版本不在 `SUPPORTED_PROTOCOL_VERSIONS` 白名单中 |
| `-32010` | `EXECUTION_STATE_UNKNOWN` | `v0.2` 新增：同键调用存在未解决的 `UNKNOWN` 执行记录，阻断盲目重试（见 §9） |

## 7. 全分页抓取、L3 对象完整性与指标命名

1. **全分页遍历**：探测与运行时 `tools/list` 校验 **MUST** 循环跟随 `nextCursor` 直至返回空游标，汇总全部工具后按 `name` 字典序排列再计算 L3 与 L4 哈希。单次遍历页数硬上限为 `max_pages = 100`，超限按异常熔断。
2. **L3 全对象 RFC 8785 JCS 哈希**：直接对上游返回的**完整单工具 JSON 对象**执行 RFC 8785（JCS）规范化序列化后计算 `sha256:<hex>`，不做可能遗漏语义扩展键的字段裁剪。
3. **未知扩展键告警与启发式扫描**：对照 MCP 工具对象已知顶层键集（`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`）检查是否存在未知顶层扩展键，存在则写入 `static_warnings`；扫描不可见 Unicode 控制符（`U+200B`、`U+202E`、Tag 区段 `U+E0000`–`U+E007F`）及可疑跨工具指令词的结果 **MUST** 明确标注为 **Heuristic Warning（启发式告警，存在误报与漏报，不构成安全证明）**。
4. **Token 估算指标命名与公式**：指标统一命名为 **`Estimated Tool Definition Tokens`**（`estimated_tool_def_tokens`），离线估算公式固定为按工具计算 `math.ceil(len(jcs_bytes) / 4)` 并求和，并在 `drongo tokens` 底部明确标注“仅估算 `tools/list` Schema 自身字节开销，不含客户端系统提示词与协议包装开销”。

## 8. M04 定稿补充（对客户端可见的运行时行为）

完整裁决见 `SPEC-v0.1.md` §5.6。与协议行为直接相关的条款：

1. **`-32007` 的完整触发集合**：`STARTING`、`VERIFYING_INITIAL`、`REVERIFYING` 三个状态下到达的 `tools/call` 均立即返回 `-32007`，该判定先于策略判定。`STARTING` 状态下到达的 `tools/list` 同样返回 `-32007`；仅 `VERIFYING_INITIAL` 与 `REVERIFYING` 期间的 `tools/list` 等待在途校验。
2. **`-32005` 与进程回收的顺序**：校验超时后依次「锁定会话 → 回收上游进程组 → 应答等待中的 `tools/list`（`-32005`）」。此后 `tools/call` 与 `tools/list` 均返回 `-32002`，会话继续直至客户端关闭。
3. **首次校验期间的 `list_changed`**：`VERIFYING_INITIAL` 期间收到通知只置 `reverify_dirty`，本轮通过后迁入 `REVERIFYING` 串行补检；任何时刻至多一个探针。
4. **等待方不得挂起**：校验的失败处理代码自身异常时，等待中的 `tools/list` 仍得到 `-32002`。
5. **无上游的本地应答**：零工具存根、缺锁存根、漂移锁定存根均本地应答 `initialize` / `ping`（白名单内版本原样返回，否则返回最新受支持版本）；存根永不启动上游进程。

## 9. `v0.2` 增量：审批、执行态与出口脱敏

完整条款见 [`SPEC-v0.2.md`](SPEC-v0.2.md) §5 ~ §8。与协议行为直接相关的部分：

1. **`tools/call` 的处理顺序**：`FSM 就绪 → 策略 → L3 成员 → UNKNOWN 闸门 → 审批`。非 `READY` 返回 `-32007`、策略 `DENY` 返回 `-32003`、不在 L3 清单返回 `-32004`，均与 `v0.1` 相同；此后才轮到 `-32010` 与审批。
2. **`-32006`**：`data.reason` 为 `APPROVAL_DENIED`（人工拒绝）或 `APPROVAL_TIMEOUT`（看门狗超时），并附 `approval_id`。对外消息是固定文案，不含工具参数原值。
3. **`-32010`**：`data.reason = "EXECUTION_STATE_UNKNOWN"`，并附待核查的 `exec_id`。
4. **等待审批不阻塞会话**：等待是一个独立的挂起任务，`ping` 与 `tools/list` 照常应答。`tools/list` 自 `M09` 起返回判定为 `ALLOW` 与 `REQUIRE_APPROVAL` 的工具，工具定义对象不改写。
5. **审批被作废时的应答**：进入 `REVERIFYING` 时在途审批转 `CANCELLED`，等待中的调用返回 `-32007`；进入 `DRIFT_LOCKED` 时返回 `-32002`；会话关闭时调用随连接结束。
6. **放行条件**：§5.1 的 `can_forward` 扩展为

   ```python
   can_forward = (
       runtime.state == RuntimeState.READY
       and runtime.integrity_verified is True
       and (
           policy_decision.action == DecisionAction.ALLOW
           or (policy_decision.action == DecisionAction.REQUIRE_APPROVAL and approval_consumed)
       )
   )
   ```

7. **出口脱敏对响应的影响**：转发给客户端的 `tools/call` 响应中，命中密钥值的字符串被替换为 `[REDACTED:SECRET:KEY_NAME]`；响应仍是合法 JSON-RPC 2.0，`id` 类型保真不变，其余字段不受影响。脱敏只作用于 `tools/call` 响应，`tools/list`、`ping` 与通知不经过它。
8. **过渡期（`M07` ~ `M08`）**：`REQUIRE_APPROVAL` 按 `POLICY_DENIED`（`-32003`）处理，`tools/list` 不列出该工具。

## 10. `v0.3` 增量：远程上游、drongod 端点与渐进式发现

完整条款见 [`SPEC-v0.3.md`](SPEC-v0.3.md) §2 ~ §6。与协议行为直接相关的部分：

1. **远程上游传输**（`M13`）：`streamable_http`（首选）与 `sse`（兼容）仅改变客户端↔上游的承载，不改变 JSON-RPC 2.0 消息模型、Method Policy Matrix、Request ID 转译与 FSM。HTTP 层约束：3xx 重定向不跟随（视为上游失约）、URL 默认强制 `https`、可选 TLS 钉扎失配拒绝建立会话；断流与超时按 §9 第 1 条同构地保守转 `UNKNOWN`（`-32010`）。协议版本白名单不变；远程 L1 记录协商白名单（§2.3）。
2. **`drongod` 下游端点**（`M14`/`M15`）：UDS 通道承载与 stdio 相同的 JSON-RPC 2.0 帧（同一线路语义、同一 Method Policy Matrix）；可选环回 Streamable HTTP 端点遵循 MCP Streamable HTTP 规范的 `MCP-Session-Id` 会话语义（服务端分配、客户端回传、未知会话 `404`），鉴权失败 `401`、`Host`/`Origin` 校验失败 `403` 先于协议层。会话级治理（FSM、审批、台账、出口脱敏）对两种下游承载完全一致。
3. **渐进式发现的方法语义**（`M15`）：`progressive` 模式下 `tools/list` 只返回 `drongo` 虚拟命名空间的两个代理工具定义（受三态策略过滤）；`drongo_search_tools` / `drongo_describe_tool` 经 `tools/call` 调用，走与真实工具完全相同的 `FSM 就绪 → 策略 → L3 → UNKNOWN 闸门 → 审批` 管线；describe 返回已验证定义原文（不改写），未放行工具返回 `-32004`，代理工具本身未放行返回 `-32003`。`eager` 模式行为与 `v0.2` 逐字节一致。
4. **错误码表**：无新增错误码；`-32010` 语义扩展到远程断流场景，`-32002` 扩展到远程 TLS 钉扎失配（离线为 Exit `2` 漂移）。白名单外协议版本仍返回 `-32009`。
5. **过渡期（`M12`）**：远程运行路径（`wrap` / 在线探测 / `trust server`）与 `--require-daemon`、`sync --endpoint` 一律 Exit Code `3` 明确拒绝（`SPEC-v0.3.md` §2.6、§6），不发起网络连接、不落回 `stdio`。


## v0.4 增量

参数拒绝仍使用 `-32003`。租约不会改变初始化、工具发现、审计事件传输或 `-32010` 语义。

契约见 [v0.4 增量规格](SPEC-v0.4.md)。
