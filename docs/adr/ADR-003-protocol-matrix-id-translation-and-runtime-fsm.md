# ADR-003: 全量协议策略矩阵、双向 ID 转译与串行重检状态机

- **状态**：Accepted（M00 Freeze）
- **来源规范**：[`SPEC-v0.1.md`](../SPEC-v0.1.md) §5
- **关联不变量**：`INV-08`, `INV-09`, `INV-10`, `INV-11`
- **关联验收项**：`GT-03`, `GT-20`, `GT-21`, `GT-22`, `GT-23`, `GT-25`, `GT-26`, `GT-30`

## 背景与问题

1. MCP 除 `tools/*` 外还包含 `resources/*`、`prompts/*` 及服务端向客户端发起的 `sampling/createMessage`、`elicitation/create`、`roots/list` 等反向通道，且协议版本演进迅速，未白名单校验版本易带来未知语义风险（P0-06）。
2. 代理自身发起内部 `tools/list` 探针时，若仅用简单前缀改写 JSON-RPC `id`，恶意客户端可直接发送同前缀 ID（如 `"__drongo_1"`）制造碰撞与响应串包（P1-02）。
3. 收到 `notifications/tools/list_changed` 后若仍允许并发 `tools/call` 放行，或同时派生多个重检任务，将留下投毒工具被调用的 TOCTOU 窗口（P0-05）。

## 决策

1. **严格版本白名单**：锁定 `SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]`，握手协商失败返回 `-32009` 拒绝进入 `READY`。
2. **全量双向 Method Policy Matrix**：未显式放行的客户端与服务端方法一律默认拒绝（`-32008`）；服务端反向请求由代理直接拒回上游而不转发给客户端；`initialize` 响应回传前裁剪 `resources`、`prompts` 等未授权能力声明。
3. **全量双向 `RequestRegistry`**：所有发往上游的请求（无论来自客户端还是内部探针）均由代理重编号为单调递增的 `upstream_id` 并在内存注册表中物理区分 `origin="client"` 与 `origin="internal"`；`notifications/cancelled` 仅允许转译取消已登记的客户端 in-flight 请求。
4. **`ServerRuntimeState` FSM 与 `reverify_dirty`**：
   - 仅 `READY` 且 `integrity_verified is True` 且策略放行时允许转发 `tools/call`；`READY` 后先检策略（`-32003`）再校验 L3 清单（`-32004`），不在 $S_{\text{eff}}$ 的已定义 Server 走零工具存根模式。
   - `STARTING` / `VERIFYING_INITIAL` / `REVERIFYING` 期间所有新 `tools/call` 立即返回 `-32007`；`tools/list` 等待在途校验 Future 完成并在就绪后返回单页过滤结果（无 `nextCursor`）。
   - 收到 `list_changed` 先原子切至 `REVERIFYING`（`strict` 模式直接进入 `DRIFT_LOCKED`）；重检中再收通知不并发启动新探针，仅置 `reverify_dirty = True` 并在当前重检完成后串行复检直至平稳。
   - 任一漂移或超时均不可逆转入 `DRIFT_LOCKED`（`-32002`）。（注：`notifications/progress` / `notifications/message` 另设 `1 MB` 独立单帧上限，错误码 `-32006` 留给 `v0.2`。）

## 后果

- 彻底消除请求 ID 碰撞与重检竞态窗口；双向未开放协议能力实现默认关闭。
- `protocol`（纯常量/规则）与 `runtime`（有状态 FSM/Registry）清晰分离，满足无状态策略与单向依赖边界。
