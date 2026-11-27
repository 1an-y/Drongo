# ADR-005: 多客户端格式保真同步、完整所有权矩阵与补偿事务 Journal

- **状态**：Accepted（M00 Freeze）
- **来源规范**：[`SPEC-v0.1.md`](../SPEC-v0.1.md) §1.2, §3.1, §6
- **关联不变量**：`INV-14`, `INV-15`, `INV-16`, `INV-17`
- **关联验收项**：`GT-09`, `GT-10`, `GT-11`, `GT-12`, `GT-13`, `GT-14`, `GT-15`, `GT-27`, `GT-28`, `GT-29`

## 背景与问题

1. AI 客户端配置格式各异且夹带大量非 MCP 用户数据与注释（Codex TOML、Claude Code JSON、VS Code JSONC）；粗暴重序列化会破坏用户配置或暴露未托管条目里的明文密钥。
2. 若仅考虑简单增删而不覆盖 `InConfig × InState × Actual` 的全部组合，用户手改条目、状态清空或外部删除托管项时容易发生误覆盖或误删孤儿条目（P1-06）。
3. `drongo sync --all` 横跨多个独立客户端配置文件，单靠单文件 `os.replace()` 无法在跨端半途失败或 `SIGKILL` 崩溃后自动保证一致性，而盲目覆盖崩溃后用户再编辑过的文件同样危险（P1-05, P1-07, P1-08）。

## 决策

1. **三端格式保真与最小代理注入**：
   - 客户端文件中仅写入 `drongo wrap <server>`，严禁写入上游真实启动参数与明文密钥；`sync` 默认同步全部 `drongo.yaml` `servers:` 并通过 `${DRONGO_STATE_DIR}/sync.lock`（`0600`、`fcntl.flock`）互斥。
   - 按复杂度分阶段落地：先 Codex（`tomlkit` CST 原地修补 + `env_vars` 收集），再 Claude Code（保序修改顶层 `"mcpServers"`、默认不新建、SHA-256 CAS）与 VS Code（JSONC 偏移补丁、保留 `//`/`/* */`/尾随逗号/`"inputs"`、支持 `root_key`）。
2. **完整 10 场景所有权判定矩阵**：覆盖 `ADD`、`SKIP_UNMANAGED`、`ADOPT_UPDATE`、`RECREATE_ADD`、`NOOP/UPDATE`、`CONFLICT_DRIFT`（托管改写）、`PRUNE_STATE`、`REMOVE`、`CONFLICT_DRIFT`（孤儿改写）与非托管忽略，并强制 CAS SHA-256 检查。
3. **可恢复补偿事务 Journal（`sync-journal.json`）**：
   - 状态流转：`PREPARING` → `APPLYING` → `COMMITTED` / `ROLLING_BACK` → `ROLLED_BACK` / `RECOVERY_REQUIRED`。
   - 存在未决状态（`APPLYING`、`ROLLING_BACK`、`RECOVERY_REQUIRED`）时拒绝发起新 `sync`（Exit Code `5`）。
   - `--recover` 专责恢复中断事务，核对每端 `before_sha256` 与 `after_sha256`：命中 `after_sha256` 则用“临时文件 + `fsync` + `os.replace`”还原 `0600` 备份；若均不匹配则迁入 `RECOVERY_REQUIRED` 由用户显式 `--force` 或 `--abandon`。`--rollback [--tx <id>]` 专责回滚最近或指定 `COMMITTED` 事务。
4. **私有权限与全链路脱敏**：`DRONGO_STATE_DIR` 与 `backups/` 强制 `0700`，备份/状态/审计文件强制 `0600`；`plan`、`audit.jsonl` 与未捕获异常堆栈对非白名单密钥统一脱敏为 `"[REDACTED]"`。

## 后果

- `sync` 在保持非 ACID 跨端前提诚实披露的同时，为现实中的并发改写、部分失败与进程崩溃提供确定、可审计且可恢复的安全保护。
