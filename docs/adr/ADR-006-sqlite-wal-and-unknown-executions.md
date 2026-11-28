# ADR-006: SQLite WAL 权威状态与 UNKNOWN 执行态

- **状态**：Accepted（M07 Freeze，`v0.2`）
- **来源规范**：[`SPEC-v0.2.md`](../SPEC-v0.2.md) §4、§6
- **关联不变量**：`INV-21`、`INV-23`（并延续 `INV-17`、`INV-18`）
- **关联验收项**：`GT-34`、`GT-35`、`GT-36`、`GT-41`、`GT-42`

## 背景与问题

1. **状态只活在进程里**：`v0.1` 的 `StateStore` 是内存实现，`drongo wrap` 一退出，会话状态随之消失。而审批需要另一个人在另一个终端做出决定，`wrap` 与 `drongo approve` 之间必须有一份双方都能读、都能原子写的共享状态。
2. **崩溃后的不确定性**：非幂等的 `tools/call`（删分支、发消息、写数据库）一旦发出就无法撤销。如果代理在发出之后、收到响应之前崩溃，接手的一方无法从本地判断上游究竟执行了没有；盲目重试可能把副作用重复执行一次。
3. **状态本身是敏感且不可静默重建的**：执行台账与审批摘要含参数哈希和脱敏预览，权限过宽会被同机其他账户读取；而损坏时若静默重建或退回内存，丢掉的正是阻止重复副作用的 `UNKNOWN` 记录。

## 决策

1. **以标准库 `sqlite3` + WAL 作为权威状态**：
   - 数据库固定在 `${DRONGO_STATE_DIR}/state.db`；每次连接强制 `journal_mode = WAL`、`synchronous = FULL`、`foreign_keys = ON`、`busy_timeout = 5000`，无法建立时拒绝工作，不降级。
   - 主库与 `-wal` / `-shm` 在 `umask 0077` 下创建，每次打开强制 `0600`，目录强制 `0700`。
   - 迁移记录与 Schema 在同一事务内提交；所有状态推进都是单条条件更新（CAS），并发写方靠 `busy_timeout` 排队。
2. **与 `AuditSink` 保持物理分离**：JSONL 审计流只追加，永远不是状态的来源，也不被状态实现导入。`sqlite_state.py` 归属 state 域，依赖检查器的分离规则收紧为同时覆盖它。
3. **两段持久化显式建模不确定性**：`tools/call` 写入上游之前先在一个事务内提交 `DISPATCHED`（并消费审批单），提交之后才允许写出；收到响应后立即收口为 `COMPLETED` 或 `FAILED`。
4. **崩溃清扫与 `UNKNOWN` 阻断**：启动或 `drongo state` 时，把会话已关闭或 PID 已不存在的 `DISPATCHED` 记录 CAS 为 `UNKNOWN`；同键 `(server, tool, args_jcs_sha256)` 调用在 `UNKNOWN` 解决之前一律返回 `-32010`，直到人工核查后 `drongo state resolve EXEC_ID --note "..."`。
5. **Fail-Closed**：文件不是数据库、`quick_check` 不通过、迁移记录缺失或版本高于支持上限时，`wrap` 以 Exit Code `3` 拒启、`approve` / `state` 返回 `5`，不覆盖、不重建、不退回内存。

## 后果

- **得到了什么**：`wrap` 与 `approve` 无需守护进程即可协作；一次可能已发生的副作用至多被盲目重试零次——在人工核查之前，同参调用一定被拦下。
- **付出的代价**：每条转发的 `tools/call` 多一次同步提交的延迟；台账持续增长，因此终态记录保留 7 天，`UNKNOWN` 与 `DISPATCHED` 永不自动删除。
- **诚实的局限**：阻断是保守的——在“落盘之后、写出之前”崩溃的调用其实没有执行，也会留下一条需要人工解决的 `UNKNOWN`；外部副作用无法撤销，`resolve` 只解除本地阻断；PID 复用可能推迟清扫；数据库不做静态加密。
