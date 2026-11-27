# Drongo 确定性验收标准（Acceptance Tests — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线 §9）。所有验收项编号与 [`THREAT_MODEL.md`](THREAT_MODEL.md)、[`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) 保持严格一一对应。

## 1. 确定性测试替身规范（`tests/mock_mcp.py`）

`M02` 起需提供纯确定性测试替身 `tests/mock_mcp.py`（仅使用标准库运行于独立子进程），至少支持以下可组合故障与协议模式：

| 模式 | 行为说明 | 主要服务验收项 |
| --- | --- | --- |
| **乱序与并发响应** | 乱序返回并发 JSON-RPC 请求响应，回显收到的 ID 与方法 | `GT-23` |
| **多页分页（`nextCursor`）** | 将工具清单拆分为多页（如 3 页或超 100 页无限循环）并可篡改指定页内容 | `GT-24`, 分页熔断 |
| **Schema 变序与投毒** | 打乱 `inputSchema` 键序、向描述注入 `U+200B`/`U+202E`/Tag 字符或添加未知顶层扩展键 | `GT-01`, `GT-02` |
| **动态 `list_changed` 与突发通知** | 在运行中途发送 1 次或连续突发 3 次 `notifications/tools/list_changed` 并可切换返回新/旧工具集 | `GT-03`, `GT-21`, `GT-22` |
| **延迟初始化与卡死阻塞** | 延迟完成 `tools/list` 以构造 `VERIFYING_INITIAL` 窗口；或卡死且屏蔽/忽略 `SIGTERM` | `GT-08`, `GT-20` |
| **环境变量探针回显** | 在工具返回或状态响应中回显当前子进程 `os.environ` 键集合（不回显真实外部机密，仅用测试假值） | `GT-07` |
| **服务端反向请求注入** | 主动向客户端方向发送 `sampling/createMessage`、`elicitation/create`、`roots/list` | `GT-26` |
| **协议版本切换** | 按配置返回白名单内版本或白名单外版本（如 `2026-07-28`） | `GT-30` |
| **大帧与超限帧发送** | 发送合法大帧（`> 64 KB` 且 `<= 16 MB`）以及超限帧（`> 16 MB`） | `M02` 帧上限校验 |

## 2. 30 项 Golden Tests 详细验收契约（`GT-01` ~ `GT-30`）

### 2.1 `M01`：配置、工作区绑定与策略引擎（`GT-05`, `GT-16`, `GT-17`）

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-05** | `.drongo.yaml` 禁止 `allow` | `INV-03`, `INV-04` / `T-03` | 1) 在工作区写入 `.drongo.yaml` 含 `allow: ["*"]` 并加载配置；2) 改为合法 `profile` + `extra_deny` 并求有效策略 | 含 `allow` 时配置解析失败且退出码为 `3`；合法 `extra_deny` 与用户上限交集叠加生效，拒绝命中的工具 |
| **GT-16** | Deny 优先与默认拒绝 | `INV-01` / `T-02` | 使用含 `deny` 与 `allow` 规则的 Profile（如 `coding`）及 `default` Profile（`deny: []`）评估已允许、显式拒绝与未提及工具 | 显式 `deny` 覆盖 `allow` 返回 `DENY`；`default` Profile 中未命中 `allow` 的工具直接返回内置默认 `DENY` |
| **GT-17** | 恶意工作区切换 Profile 提权 | `INV-03` / `T-03` | 当前仓库未登记在 `trusted-workspaces.json`，其 `.drongo.yaml` 声明 `profile: admin`（拥有比 `defaults.profile` 更宽权限） | 生效权限 $S_{\text{eff}}$ 与 $P_{\text{eff}}$ 严格不超过 `defaults.profile` 的任一工具或 Server |

### 2.2 `M02`：协议兼容、传输帧与进程管理（`GT-07`, `GT-08`, `GT-23`, `GT-25`, `GT-26`, `GT-30`）

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-07** | 环境变量隔离 | `INV-13` / `T-09` | 宿主机进程设置敏感变量 `AWS_SECRET_ACCESS_KEY` 等，目标 Server `env_allowlist` 仅含 `["PATH", "LANG"]` | 上游子进程 `environ` 不包含未在 `env_allowlist` 中的任何宿主机敏感变量 |
| **GT-08** | 卡死探针回收 | `INV-13`, `INV-12` / `T-09` | 启动忽略 `SIGTERM` 且可能派生子孙进程的 `mock_mcp.py` 阻塞探针 | 在 `probe_timeout_ms + 1500ms` 内返回退出码 `4`，且进程组内零孤儿进程残留 |
| **GT-23** | Request ID 冲突隔离 | `INV-10`, `INV-12` / `T-07` | 客户端并发发送整数 ID（与内部探针序号重叠）以及字符串 ID `"__drongo_1"`，同时触发内部探针请求 | 经 `RequestRegistry` 全量双向转译后，客户端收到精确对应的自身响应，零串包、内部探针响应零泄漏 |
| **GT-25** | 未授权 `resources/read` 拦截 | `INV-09` / `T-08` | 客户端通过代理发送 `resources/read` 与 `prompts/get` 请求 | 代理本地直接返回 JSON-RPC Error `-32008`（`METHOD_NOT_ALLOWED`），且上游收到对应方法计数严格为 `0` |
| **GT-26** | 服务端反向请求拦截 | `INV-09` / `T-08` | 上游 `mock_mcp.py` 主动发出 `sampling/createMessage`、`elicitation/create` 与 `roots/list` | 代理直接向 `mock_mcp.py` 回复 JSON-RPC Error `-32008`，客户端零收到反向请求 |
| **GT-30** | 不兼容协议版本处理 | `INV-08` / `T-08` | 上游在 `initialize` 响应中返回白名单外协议版本（如 `"2026-07-28"`） | 代理拒绝进入 `READY` 状态，返回 `-32009`（`UNSUPPORTED_PROTOCOL_VERSION`） |

### 2.3 `M03`：四层完整性引擎与 Token 估算（`GT-01`, `GT-06`, `GT-18`, `GT-19`, `GT-24`）

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-01** | JCS 跨序一致性 | `INV-07` / `T-01` | 先以正常键序锁定，再让上游返回随机打乱 `inputSchema` 键序及空白符的等价工具 JSON | 计算得到的 L3 哈希与 `drongo.lock` 完全一致，`verify` 返回 `0` |
| **GT-06** | 跨平台 L1 无漂移 | `INV-05`, `INV-04` / `T-04` | 在两组仅 `${HOME}` 与 `${WORKSPACE}` 环境变量值不同的配置下计算 `l1_launch_hash` | 两者计算得到的 `l1_launch_hash` 字节级一致 |
| **GT-18** | 普通 `env` 值修改触发 L1 漂移 | `INV-05` / `T-04` | 先锁定含 `env.MCP_FS_READONLY: "true"` 的配置，随后将配置改为 `"false"` 后执行 `verify` | 立即检出 L1 漂移，`verify` 返回退出码 `2` |
| **GT-19** | Secret Reference 修改触发漂移 | `INV-05` / `T-04` | 先锁定 `secrets.GITHUB_PERSONAL_ACCESS_TOKEN: "env:GITHUB_PAT"`，随后改为 `"env:OTHER_TOKEN"` | 立即检出 L1 漂移（同时锁文件与哈希中绝不出现明文密钥值），`verify` 返回 `2` |
| **GT-24** | 分页工具清单完整性 | `INV-07` / `T-01` | 上游分 3 页返回 `tools/list`（含 `nextCursor`）锁定后，在运行时或再次探测时篡改第 3 页某工具描述 | 探针与代理均完整遍历全部 3 页并精准检出第 3 页工具 L3 漂移（`verify` 返回 `2` / 运行时 `-32002`） |

### 2.4 `M04`：运行时安全网关与审计（`GT-02`, `GT-03`, `GT-04`, `GT-20`, `GT-21`, `GT-22`）

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-02** | 静默投毒拦截 | `INV-07` / `T-01` | 上游在某已锁定工具的 `description` 末尾追加不可见字符 `U+200B` | `wrap` 校验检出 L3 漂移，阻断调用并返回 `-32002`（`LOCK_DRIFT`），审计日志记录拦截 |
| **GT-03** | 动态 Rug Pull 拦截 | `INV-11`, `INV-07` / `T-01` | 会话进入 `READY` 后，上游发送 `notifications/tools/list_changed` 并在重检中返回篡改后的工具定义 | 代理重检检出漂移，不可逆迁入 `DRIFT_LOCKED`，后续所有 `tools/call` 均返回 `-32002` |
| **GT-04** | 隐藏工具直调防护 | `INV-02` / `T-02` | 客户端跳过 `tools/list`，直接发起 `tools/call` 调用未在 $P_{\text{eff}}$ 放行（或不在已锁定清单）的工具 | 代理按**先检策略再查 L3 清单**顺序本地拦截：策略拒访返 `-32003`（不泄露工具是否存在），策略放行但不在 L3 锁清单返 `-32004`，且上游该工具调用计数为 `0` |
| **GT-20** | 首次验证完成前禁调 | `INV-11` / `T-06` | `mock_mcp.py` 延迟响应首次 `tools/list`，使代理停留在 `VERIFYING_INITIAL` 时客户端发来 `tools/call` | 代理立即拒绝并返回 `-32007`（`SERVER_NOT_READY`），上游未收到该调用 |
| **GT-21** | 重检期间禁调 | `INV-11` / `T-06` | 在 `READY` 状态下触发 `list_changed` 且内部重检尚未完成（处于 `REVERIFYING`）时，客户端并发发送 `tools/call` | 代理立即拒绝并返回 `-32007`（`SERVER_NOT_READY`），消除重检并发窗口 |
| **GT-22** | 连续 `list_changed` 并发串行化 | `INV-11` / `T-06` | 代理处于 `REVERIFYING` 期间连续注入 3 次 `notifications/tools/list_changed` | 不并发派生探针，通过 `reverify_dirty` 标记串行执行再检并最终收敛至 `READY`（或漂移锁定），无竞态、无 ID/任务泄漏 |

### 2.5 `M05`：多客户端同步、事务恢复与隐私保护（`GT-09` ~ `GT-15`, `GT-27`, `GT-28`, `GT-29`）

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-09** | Claude Code 非 MCP 无损 | `INV-14` / `T-10` | `.claude.json` 含账号元数据、`projects` 多项目子树与未托管 `mcpServers` 条目；执行托管项 `ADD / UPDATE / REMOVE` | 账号信息、`projects` 子树及非托管 Server 保持字节语义无损；仅写入 `drongo wrap <server>` |
| **GT-10** | Claude Code 并发覆写拦截 | `INV-15` / `T-10` | 在同步读取 `.claude.json` 计算 CAS SHA-256 与执行写入之间注入外部文件改写 | CAS 校验命中失败，报 `ERR_CONCURRENT_MODIFICATION` 且拒绝覆写外部变更 |
| **GT-11** | Codex TOML 注释保真 | `INV-14` / `T-10` | `config.toml` 含行首/行内注释、`[model_providers.*]` 与自定义表内调优键；经 `ADD / UPDATE / REMOVE` | `tomlkit` CST 修补后全部注释、`[model_providers.*]` 与非托管自定义键零丢失 |
| **GT-12** | VS Code JSONC 注释保真 | `INV-14` / `T-10` | `mcp.json` 含 `//`、`/* */`、尾随逗号与 `"inputs"` 数组；分别在首位、中间、末尾位置执行增删改 | 修补后所有 `//`、`/* */` 注释、尾随逗号与 `"inputs"` 完整保留，且结构合法 |
| **GT-13** | 外部篡改冲突保护 | `INV-15` / `T-10` | 同步托管某条目后，外部手动修改该托管条目参数 | `drongo plan` 返回退出码 `5`（冲突）；未传 `--force` 时 `drongo sync` 拒写且返回退出码 `5` |
| **GT-14** | 批次同步失败自动回滚 | `INV-16` / `T-10` | 执行 `drongo sync --all`，模拟 `claude_code` 写入成功而 `codex` 写入失败 | 自动从 `0600` 备份还原 `.claude.json` 至原 `before_sha256`，Journal 终态进入 `ROLLED_BACK` |
| **GT-15** | `plan` 脱敏输出 | `INV-17` / `T-11` | 目标客户端含带明文密钥/Header 的未托管条目 | `drongo plan --verbose` 与 `drongo plan --json` 均对密钥值掩码为 `"[REDACTED]"`，严禁输出原文 |
| **GT-27** | Sync 崩溃与重启恢复 | `INV-16` / `T-10` | 多端同步写入首端后模拟 `SIGKILL` 强杀进程，Journal 停留在 `APPLYING` | 重启后新发起 `drongo sync` 返回退出码 `5` 拒启；执行 `drongo sync --recover` 成功还原首端至原 SHA-256 并闭环 Journal 为 `ROLLED_BACK` |
| **GT-28** | 回滚期间外部修改冲突 | `INV-16` / `T-10` | 崩溃停留在 `APPLYING` 后，用户外部手动编辑已写入的目标文件；随后执行 `drongo sync --recover` | 发现当前文件 SHA-256 既非 `before_sha256` 亦非 `after_sha256`，拒绝盲目覆盖并迁入 `RECOVERY_REQUIRED`，列出差异与备份路径 |
| **GT-29** | 备份权限与异常脱敏 | `INV-17` / `T-11` | 执行状态写入、同步备份、审计记录及触发未捕获异常路径 | `DRONGO_STATE_DIR` 与 `backups/` 权限严格为 `0700`，备份/状态/审计文件严格为 `0600`，未捕获异常堆栈与日志无明文密钥 |

## 3. 补充规格验收门禁（非 GT 编号硬约束）

除 `GT-01` ~ `GT-30` 外，以下来自 [`SPEC-v0.1.md`](SPEC-v0.1.md) 的专项要求在对应里程碑同样作为必测项：

1. **M00–M06 静态边界**：`scripts/check_dependencies.py` 必须返回退出码 `0`。
2. **M02 传输帧极限**：单帧 `> 64 KB` 且 `<= 16 MB` 完整无截断转发；通用单帧 `> 16 MB` 与 `notifications/progress` / `notifications/message` `> 1 MB` 明确拒收；代理 `stdout` 零非 JSON-RPC 字节污染。
3. **M03 探针信任门禁与 L2 四级输出**：未信任且未锁定的 Server 运行 `plan / lock / verify`（未传 `--trust-new`）必须中止并返回退出码 `6` 且警示“探测将执行该命令”；缺失 `drongo.lock` 时 `verify` 与 `tokens` 均返回退出码 `1`；新机器 `local-exec-pins.json` 为空时不做静默 TOFU；`max_pages = 100` 触发熔断；`drongo.lock`（确定性 JSON）与 CLI 如实输出四级 `guarantee`；`drongo tokens` 按 `math.ceil(len(jcs_bytes) / 4)` 输出 `Estimated Tool Definition Tokens` 与口径说明；未知工具扩展键产生 `static_warnings` 与 Heuristic Warning 标识。M03 边界裁决（`SPEC-v0.1.md` §4.4）的追加必测项：`probe_timeout_ms` 为单 Server 探测总预算，每一页都低于单请求预算的慢速多页累计超预算即熔断返回 `4`；本机无执行体指纹时 `verify` 输出 `UNVERIFIED` 并返回 `2` 且不写入任何记录；`--trust-new` 不覆盖不匹配的指纹；无凭据的 L2 声明（含 `environment_pinned`）`lock` 返回 `3`；`drongo.lock` 含 `tool_def_jcs_bytes` 且非 ASCII 全部转义。
4. **M04 零工具存根模式与 `drongo hub` 占位**：已定义但不在 $S_{\text{eff}}$ 的 Server 启用零工具存根模式（零子进程启动、`tools/list` 返回 `[]`、`tools/call` 返 `-32003`）；`drongo hub` 返回明确未实现提示与 `v0.3` `drongod` 规划说明，退出码 `0`。M04 边界裁决（`SPEC-v0.1.md` §5.6）的追加必测项：校验超时按「锁定会话 → 回收上游进程组 → 应答等待方」的顺序执行；失败处理代码自身异常时等待方仍得到 `-32002`；`wrap` 收到 `SIGTERM` / `SIGINT` 时回收不随 `stdin` 关闭而退出的上游进程组；审计不记录工具调用参数，`--denied-only` 筛选 `outcome == DENIED`。
