# ADR-004: `stdio` 16 MB 大帧读写、`stdout` 纯净性与进程组两级回收

- **状态**：Accepted（M00 Freeze）
- **来源规范**：[`SPEC-v0.1.md`](../SPEC-v0.1.md) §1.2, §7, §9
- **关联不变量**：`INV-12`, `INV-13`
- **关联验收项**：`GT-07`, `GT-08`, `GT-23`

## 背景与问题

1. Python `asyncio.StreamReader` 默认 64 KB 行缓冲上限会在工具列表或 JSON Schema 稍大时抛出 `LimitOverrunError` 并中断正常 MCP 会话；同时无上限读取会导致恶意上游发起内存耗尽攻击。
2. `stdio` 模式下客户端直接从代理的 `stdout` 解析换行分隔 JSON-RPC 2.0 帧，任何非协议字节都会破坏整个连接。
3. 上游 CLI（如 `uvx`、`npx`）常派生子进程并可能忽略 `SIGTERM`；使用 `preexec_fn` 在多线程/异步进程中存在 POSIX fork-safety 死锁风险。

## 决策

1. **16 MB 单帧硬上限**：`transport` 显式配置读取上限为 16 MB（`16 * 1024 * 1024` 字节），绝不依赖默认 64 KB 缓冲区；超过 16 MB 的帧明确拒收并隔离。
2. **`stdout` 严格纯净**：仅写入合法 JSON-RPC 2.0 帧；上游 `stderr` 与 Drongo 自身诊断文本一律走 `stderr` 或 `AuditSink`（`0600` JSONL）。
3. **环境变量净化与独立进程组**：
   - `process` 启动子进程前按 `env_allowlist` 构造干净环境（叠加显式配置的 `env` 与运行时解析后的 `secrets`），阻断父进程无关变量隐式泄漏。
   - 统一传入 `start_new_session=True`（**严禁使用 `preexec_fn`**）创建独立进程组。
   - 超时或关闭触发两级 Watchdog 回收：向进程组发送 `SIGTERM` → 等待最多 `1s` → 若未退出则发送 `SIGKILL`，彻底回收孙进程并避免孤儿进程残留。
4. **边界诚实声明**：同时在规格与文档中明确说明 `v0.1` 不提供 OS 级沙箱（归属 `v0.5`）。

## 后果

- 大型工具集在 `stdio` 通道下稳定传输且免受无界内存分配风险。
- 超时卡死并忽略 `SIGTERM` 的探针可在 `probe_timeout_ms + 1500ms` 窗口内被彻底清理。
