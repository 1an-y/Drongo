# Drongo v1.1.0 增量契约

沿用 [v1.0.0 稳定契约](SPEC-v1.0.0.md)。配置和 L1/L2/L3 哈希兼容。账本保留 Schema v3 的表及既有记录。首次打开旧账本时事务性补建单行 `emergency_control` 表。补建后旧程序的严格表校验会拒绝直接读取该账本。运行时依赖与模块边界沿用基线。

## 审计

- `audit [--tail N] [--denied-only]` 保留既有文本接口。
- `audit tail [--n 20] [--server NAME] [--tool NAME] [--decision ALLOW|DENY|REQUIRE_APPROVAL|UNKNOWN] [--code INT] [--json]` 在应用全部过滤条件后保留最后 N 条，按文件顺序输出。`--json` 返回 `{"records":[...]}`。事件仅投影标识符、时间、判定、状态、错误码和耗时。畸形行跳过并向 stderr 报告条数。
- `audit stats [--window 1h|24h|7d|all] [--by server|tool] [--json]` 默认使用最近 24 小时并按服务分组。报告 `window`、`by`、`groups`、`unknown_unresolved` 和 `emergency_events`。各分组报告请求总数、各类初始判定、未知结果阻断次数、拦截率、审批超时数及审批和沙箱耗时。拦截率为直接拒绝与初始 UNKNOWN 阻断占请求总数的比例。审批请求的后续派发回执不重复计数。耗时以毫秒为单位，p95 使用最近秩，无样本时均值和 p95 为 null。历史日志可能缺少新增的耗时和关联字段。
- 缺失日志视为空，退出码 0。非法正整数限制或配置失败使用 3，账本不可读使用 5。统计只读账本中的当前 UNKNOWN 数，不执行崩溃扫描。

## 紧急冻结

- `freeze [--reason TEXT] [--terminate-inflight] [--json]` 持久化全局冻结、吊销活跃租约并拒绝新调用。`panic [--reason TEXT] [--json]` 等同于带终止选项的冻结。
- `unfreeze --reason TEXT [--json]` 解冻但保留已吊销的租约和 UNKNOWN 闸门。经人工核查并执行 `state resolve` 才能解除 `-32010`。
- 控制请求只经本机权限 0600 的 daemon UDS。成功 JSON 报告 `frozen`、`revoked_leases`、`unknown_executions`；审计只记录是否提供操作者原因。成功使用退出码 0，配置或原因非法使用 3，控制面或账本不可用使用 5。冻结期间新调用沿用 `-32003`，已挂起审批取消沿用 `-32007`，未决同参执行沿用 `-32010`。
- 强制停止前将已派发又未完成的相关执行标为 UNKNOWN。终止范围为 daemon 管理的上游和连接。独立运行的在途调用及远端服务内部操作可能继续。继续遵守 v1.0.0 的平台进程回收边界。控制面审计写入或回收出错时返回 5，已提交的账本状态仍生效。

## 验收

M33 覆盖 GT-101/102 的审计投影及统计。M34 覆盖 GT-103/104 的冻结、重启与 UNKNOWN 恢复。M35 覆盖 GT-105/106 的原生沙箱联动及 v1.0.0 数据兼容。
