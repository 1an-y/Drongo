# ADR-002: 四层完整性模型、全对象 JCS 哈希与探针信任门禁

- **状态**：Accepted（M00 Freeze）
- **来源规范**：[`SPEC-v0.1.md`](../SPEC-v0.1.md) §4
- **关联不变量**：`INV-05`, `INV-06`, `INV-07`
- **关联验收项**：`GT-01`, `GT-02`, `GT-06`, `GT-18`, `GT-19`, `GT-24`

## 背景与问题

1. 若 `l1_launch_hash` 仅纳入 `command` 与 `args`，攻击者或上游篡改 `env`（如将 `MCP_FS_READONLY` 从 `"true"` 改为 `"false"`）或替换 `secrets` 引用名将逃逸检测；而直接哈希宿主机展开路径或真实密钥值又会破坏跨机 Git 同步与秘密安全（P0-03）。
2. 将包版本锁定（如 `uvx pkg==1.2.0`）混同为二进制哈希校验会误导用户；同时 `plan / lock / verify` 的在线探测实际会执行上游 Server 命令，不能对未受信任的新配置静默执行（P0-04）。
3. 仅对工具字段做白名单裁剪后哈希容易漏掉协议扩展键走私（P1-04）；单页拉取 `tools/list` 会漏检第 2+ 页篡改（P1-03）。

## 决策

1. **L1 跨平台配置哈希与本机执行体解耦**：
   - `l1_launch_hash` 纳入 `transport`、`command`（逻辑标识）、原始未展开 `args`、排序后的 `env_allowlist`、按键排序的完整 `env` 键值对、`secrets` 目标键与引用名、以及 `integrity` 配置（`guarantee` + `package_manager` + 可选 `oci_digest`/`binary_digests`），绝不写入明文密钥值。
   - 宿主机 `realpath(command)` 与二进制 SHA-256 单独存放在本机 `${DRONGO_STATE_DIR}/local-exec-pins.json` 防同机 `PATH` 劫持；新机器空记录不做静默 TOFU，须显式 `trust server` 或 `verify --trust-local-exec`。
2. **L2 四级诚实保障与探针信任门禁**：
   - `drongo.lock`（确定性格式化 JSON：`indent=2, sort_keys=True`）与 CLI 如实标明 `dev_unpinned`、`version_pinned`、`artifact_pinned`、`environment_pinned`；缺失锁文件时 `verify` 与 `tokens` 均返回 Exit Code `1`。
   - 在线探测前若当前 `l1_launch_hash` 既不在 `drongo.lock` 也不在 `trusted-servers.json`，**MUST** 中止探测（Exit Code `6`），要求先执行 `drongo trust server <name>` 或 `--trust-new`。
3. **全分页遍历与 L3 全对象 RFC 8785 JCS**：
   - 探测与运行时 `tools/list` 必须循环跟随 `nextCursor` 直至空游标（`max_pages = 100` 防 DoS），按 `name` 字典序排序。
   - L3 直接对上游返回的**完整单工具 JSON 对象**做 RFC 8785 JCS 规范化后取 `sha256:<hex>`；在核心 6 键（`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`）之外发现未知顶层扩展键时记录 `static_warnings`。
4. **诚实标注限制与 Token 公式**：投毒扫描器结果必须标记为 **Heuristic Warning（启发式告警，非安全证明）**；Token 估算统一命名为 `Estimated Tool Definition Tokens`（`estimated_tool_def_tokens`），固定按 `math.ceil(len(jcs_bytes) / 4)` 计算并声明不含系统提示词开销。

## 后果

- 锁文件跨 macOS / Linux Git 同步无路径噪音，同时彻底封堵 `env`、引用名、分页尾部工具与扩展字段走私漏洞。
- 探针执行前始终由显式信任门槛保护，避免“仅为规划 Diff 而误跑恶意命令”。
