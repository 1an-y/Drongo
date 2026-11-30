# Drongo 确定性验收标准（Acceptance Tests — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线 §9）。所有验收项编号与 [`THREAT_MODEL.md`](THREAT_MODEL.md)、[`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) 保持严格一一对应。
>
> `v0.2` 新增 15 项 Golden Tests（`GT-31` ~ `GT-45`，见 §2.6），唯一事实来源为 [`SPEC-v0.2.md`](SPEC-v0.2.md) §10。
>
> `v0.3` 新增 15 项 Golden Tests（`GT-46` ~ `GT-60`，见 §2.7），唯一事实来源为 [`SPEC-v0.3.md`](SPEC-v0.3.md) §10。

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
| **密钥与参数回显**（`v0.2`，`M09` 起） | 在 `tools/call` 结果的文本、嵌套对象与错误消息中，按指定形式（明文、标准与 URL-safe Base64、URL 编码）回显上游收到的环境变量与 `secrets` 值 | `GT-40`, `GT-43` |
| **扣住 `tools/call` 响应**（`v0.2`，`M08` 起） | 挂起指定的 `tools/call` 不应答，直到控制目录出现 `release-call-<n>`；请求本身已记入 `--record-file` | `GT-35`, `GT-37`, `GT-38`, `GT-39`, `GT-44` |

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

### 2.6 `v0.2`：有状态治理与副作用控制（`GT-31` ~ `GT-45`）

完整的前置条件、步骤与断言见 [`SPEC-v0.2.md`](SPEC-v0.2.md) §10；下表给出逐项对应关系与核心断言。

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-31** | 三态优先级 | `INV-19` / `T-12` | 同一 Profile 含彼此重叠的 `deny`、`require_approval`、`allow`，评估各类工具 | 按 `deny` → `require_approval` → `allow` → 默认 `DENY` 判定；`reason` 如实对应 |
| **GT-32** | 工作区单调收紧 | `INV-19` / `T-12` | 用户与工作区 Profile 的 9 种三态组合，叠加 `extra_deny` 与 `extra_require_approval` | 恒取更严一侧；`extra_require_approval` 只收紧 `ALLOW`；不含审批规则时与 `v0.1` 判定相同 |
| **GT-33** | `.drongo.yaml` 禁止借审批提权 | `INV-19`, `INV-03` / `T-03`, `T-12` | 未受信工作区声明更宽的 `profile` 与 `extra_require_approval: ["*"]`，并尝试 `allow`、工作区级 `require_approval` 与非法取值 | `DENY` 不被放宽、仅 `ALLOW` 被收紧；非法写法 Exit Code `3` |
| **GT-34** | 权限与并发锁 | `INV-23` / `T-15` | 在 `umask 022` 下首开 `state.db` 并产生 WAL 活动；两进程并发 `approve allow` 同一单 | 目录 `0700`，主库与 `-wal` / `-shm` 均 `0600`；恰一个进程返回 `0` |
| **GT-35** | 真实 `SIGKILL` 后滞留 `DISPATCHED` 自动转 `UNKNOWN` | `INV-21`, `INV-23` / `T-13` | 上游扣住 `tools/call` 响应，对已落盘 `DISPATCHED` 的 `wrap` 进程发 `SIGKILL`，再执行 `drongo state list` | 该记录转 `UNKNOWN` 并出现在列表；PID 存活的记录不被改写 |
| **GT-36** | Schema 损坏 Fail-Closed | `INV-23` / `T-15` | 非数据库文件、缺 `schema_migrations`、迁移版本超限、缺列四种损坏库 | `state list` 返回 `5`、`wrap` 返回 `3`；原文件逐位不变，不回退内存 |
| **GT-37** | Watchdog 超时默认拒绝 | `INV-20` / `T-12` | `approval_timeout_ms = 300`，对需审批工具发起调用且不审批，等待期间并发 `ping` 与 `tools/list` | `approval_timeout_ms + 1500ms` 内收到 `-32006`（`APPROVAL_TIMEOUT`）；上游零收到；`ping` 与 `tools/list` 正常 |
| **GT-38** | 人工批准与超时 CAS 竞态零双放行 | `INV-20` / `T-12` | 在到期前后的随机时刻并发执行 `approve allow` 与到期的客户端；另以两终端同时 `allow` | 每轮恰一种结局：至多派发一次，或到期零派发；并发 `allow` 恰一个返回 `0` |
| **GT-39** | 等待审批期间 `list_changed` 立即作废审批单 | `INV-20`, `INV-11` / `T-06`, `T-12` | 调用挂在 `PENDING` 时触发 `list_changed`（`reverify` 与 `strict`），随后人工 `allow` | 审批单 `CANCELLED`；客户端收 `-32007` 或 `-32002`；迟到的 `allow` 返回 `1`；上游零收到 |
| **GT-40** | `args_jcs_sha256` 脱敏落库零明文 | `INV-20`, `INV-17` / `T-11` | 以含明文密钥、密码样键名与超长值的参数发起需审批调用 | `state.db` 全文件不含密钥值；哈希等于参数 RFC 8785 摘要；预览脱敏且不超过 512 字符；审计不含参数原值 |
| **GT-41** | `UNKNOWN` 未解决前阻断同参重试 | `INV-21` / `T-13` | 留下一笔 `UNKNOWN` 后，以相同参数与不同参数各调用一次 | 同参返回 `-32010` 并给出 `exec_id`，上游计数不增；不同参数不受影响 |
| **GT-42** | `state resolve` 后恢复放行 | `INV-21` / `T-13` | 承接 `GT-41`：`state resolve` 后再以相同参数调用；另试重复 `resolve` 与空 `--note` | 记录转 `RESOLVED`，同参调用恢复常规判定；重复 `resolve` 返回 `1`，空 `--note` 返回 `3` |
| **GT-43** | 出口响应含注入 `secrets` 明文与 Base64 变体被精确替换 | `INV-22` / `T-14` | 上游把注入的 `secrets` 值以明文、标准与 URL-safe Base64、URL 编码回显在结果与错误消息的不同位置 | 全部替换为 `[REDACTED:SECRET:KEY_NAME]`；相似文本不被误改；审计含 `EGRESS_REDACTED` 且无密钥值 |
| **GT-44** | 全流程并发与无任务泄漏 | `INV-20`, `INV-21` / `T-06`, `T-13` | 同一会话并发混合三类调用，穿插人工批准、超时、`list_changed` 与 `EOF` | 每笔调用恰一个终态；同一审批单至多派发一次；无残留任务、在途校验与孤儿进程 |
| **GT-45** | `v0.1` 锁文件与配置无缝升级兼容 | `INV-18`, `INV-04` | 用不含 `v0.2` 字段的 `drongo.yaml`、`.drongo.yaml` 与 `drongo.lock` 运行 `verify --offline`、`tokens` 与 `wrap`；再加入 `require_approval` 重算 L1 | 均返回 `0` 且行为同 `v0.1`；既有状态目录中新建 `state.db` 不影响其他文件；`l1_launch_hash` 不变 |

### 2.7 `v0.3`：常驻守护与远程上游（`GT-46` ~ `GT-60`）

完整的前置条件、步骤与断言见 [`SPEC-v0.3.md`](SPEC-v0.3.md) §10；下表给出逐项对应关系与核心断言。

| 编号 | 验收项 | 关联不变量 / 威胁 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- | --- |
| **GT-46** | 配置 Fail-Closed 门禁 | `INV-24`, `INV-25`, `INV-04` / `T-16`, `T-17` | 非环回 `bind_host`、非法 `bind_port` / `idle_ttl_ms`、明文 `http://` 远端（含豁免组合）、含 userinfo URL、非法 `isolation` / `discovery_mode`、`stdio` 携带远程字段、远程携带 `command` | 全部 Exit Code `3`；合法环回 https 与豁免环回 http 加载成功；省略字段得到 `per-session` / `eager` 默认值 |
| **GT-47** | 池键防串权 | `INV-26` / `T-18` | 四种 `isolation` 推导池键；`shared` 下变更 L1、密钥值（引用不变）、Server 名；维度值缺失 | 各隔离稳定且互异；三处任一变化必拆池；缺失维度 `ValueError`；池键不含密钥明文 |
| **GT-48** | 远程配置与锁文件 L1/L2 闭环 | `INV-24`, `INV-05` / `T-16` | 锁定远程 Server 后以乱序键序重算 L1；变更 secrets 引用 / `tls_spki_sha256` / `ca_bundle` 内容后 `verify --offline`；`v0.2` 既有配置与锁文件全量回归 | 乱序键序 L1 一致；三处变更分别报 L1/L2 漂移（Exit `2`）；`stdio` 条目与流程逐字节零回归；锁解析校验远程 `l2` 字段格式 |
| **GT-49** | 远程传输与重定向禁令 | `INV-24` / `T-16` | 环回端点分别以 `streamable_http` / `sse` 全链路探测锁定与会话；3xx 重定向到另一端口 | 两传输全链路可用；3xx 导致失败且不发生第二次连接；无重定向开关 |
| **GT-50** | 远程 TLS 钉扎 | `INV-24` / `T-16` | 自签证书端点：正确/错误 SPKI 钉扎、正确/无关 CA bundle | 正确钉扎与 CA 全链路通过；失配拒绝建立会话且先于任何协议字节 |
| **GT-51** | 远程断流保守转 `UNKNOWN` | `INV-21`, `INV-24` / `T-13` | 环回端点接受 POST 后不响应 / 中途断流；清扫后同参重试 | 台账 `DISPATCHED` → 清扫转 `UNKNOWN`；同参 `-32010`；`resolve` 后恢复 |
| **GT-52** | 远程 secrets 出口脱敏 | `INV-22`, `INV-24` / `T-14` | 远程上游回显收到的鉴权头值（明文、Base64、URL 编码） | 全部替换为 `[REDACTED:SECRET:KEY_NAME]`；审计只含变量名；锁与审计零明文 |
| **GT-53** | UDS 边界 | `INV-25` / `T-17` | `daemon start` 后检查 socket 权限；跨 UID 连接；残留 socket 再启动 | socket `0600`；跨 UID 零字节读取即断；残留 socket 拒启不接管；退出删除 socket |
| **GT-54** | 可选环回 HTTP 边界 | `INV-25` / `T-17` | 默认关闭验证；开启后正确/缺失/错误 token、伪造 `Host`、恶意 `Origin`；配置 `0.0.0.0` | 默认无监听；无/错 token `401`，伪造 Host/Origin `403`；token `0600` 且每次 start 轮换；`0.0.0.0` Exit `3` |
| **GT-55** | 池隔离与会话治理隔离 | `INV-26` / `T-18` | 三种非 shared 隔离各两会话；`shared` 池注入 `list_changed` 漂移 | 按维度聚合实例数；审批与台账按会话隔离；漂移扇出全部关联会话并作废在途审批 |
| **GT-56** | `idle_ttl_ms` 回收 | `INV-26` / `T-18` | TTL=1500ms 下空闲超时、TTL 内重接入、在途调用保活 | 空闲实例回收；TTL 内复用；绑定会话或在途调用的实例不回收 |
| **GT-57** | 渐进式发现不降级 | `INV-27`, `INV-11` / `T-19` | `progressive` + 放行 `drongo.*`：搜索 DENY 与已放行工具、describe 已验证定义、期间触发 `list_changed` | 建会话仍全量 L3/L4 校验；DENY 不可搜索；describe 返回定义原文且哈希一致；漂移同步进入漂移态；未放行 `drongo.*` 时代理工具不可用 |
| **GT-58** | `wrap` 双形态 | `INV-25` / `T-17` | 默认 / `--standalone` / `--require-daemon`（运行中 / 未运行） | 未运行时默认与 standalone 同 `v0.2`；运行时默认附着，require-daemon 经池供给且治理不变；未运行 Exit `3` 永不落回 |
| **GT-59** | `sync` HTTP 端点模式 | `INV-14`, `INV-24` / `T-10` | `sync --endpoint` 后检查客户端配置；`plan --endpoint` 预览 | 条目指向 daemon 端点且不含上游 URL / headers / 密钥；所有权矩阵 / CAS / Journal 不变 |
| **GT-60** | `v0.2` 全量升级兼容 | `INV-18`, `INV-04` | 不含 `v0.3` 字段的配置/锁/`state.db` 在 `v0.3` 全命令面运行（daemon 未启动） | 行为与 `v0.2` 逐项一致；`l1_launch_hash` 不变；`state.db` 零迁移冲突；无新监听 |

## 3. 补充规格验收门禁（非 GT 编号硬约束）

除 `GT-01` ~ `GT-30` 外，以下来自 [`SPEC-v0.1.md`](SPEC-v0.1.md) 的专项要求在对应里程碑同样作为必测项：

1. **M00–M06 静态边界**：`scripts/check_dependencies.py` 必须返回退出码 `0`。
2. **M02 传输帧极限**：单帧 `> 64 KB` 且 `<= 16 MB` 完整无截断转发；通用单帧 `> 16 MB` 与 `notifications/progress` / `notifications/message` `> 1 MB` 明确拒收；代理 `stdout` 零非 JSON-RPC 字节污染。
3. **M03 探针信任门禁与 L2 四级输出**：未信任且未锁定的 Server 运行 `plan / lock / verify`（未传 `--trust-new`）必须中止并返回退出码 `6` 且警示“探测将执行该命令”；缺失 `drongo.lock` 时 `verify` 与 `tokens` 均返回退出码 `1`；新机器 `local-exec-pins.json` 为空时不做静默 TOFU；`max_pages = 100` 触发熔断；`drongo.lock`（确定性 JSON）与 CLI 如实输出四级 `guarantee`；`drongo tokens` 按 `math.ceil(len(jcs_bytes) / 4)` 输出 `Estimated Tool Definition Tokens` 与口径说明；未知工具扩展键产生 `static_warnings` 与 Heuristic Warning 标识。M03 边界裁决（`SPEC-v0.1.md` §4.4）的追加必测项：`probe_timeout_ms` 为单 Server 探测总预算，每一页都低于单请求预算的慢速多页累计超预算即熔断返回 `4`；本机无执行体指纹时 `verify` 输出 `UNVERIFIED` 并返回 `2` 且不写入任何记录；`--trust-new` 不覆盖不匹配的指纹；无凭据的 L2 声明（含 `environment_pinned`）`lock` 返回 `3`；`drongo.lock` 含 `tool_def_jcs_bytes` 且非 ASCII 全部转义。
4. **M04 零工具存根模式与 `drongo hub` 占位**：已定义但不在 $S_{\text{eff}}$ 的 Server 启用零工具存根模式（零子进程启动、`tools/list` 返回 `[]`、`tools/call` 返 `-32003`）；`drongo hub` 返回明确未实现提示与 `v0.3` `drongod` 规划说明，退出码 `0`。M04 边界裁决（`SPEC-v0.1.md` §5.6）的追加必测项：校验超时按「锁定会话 → 回收上游进程组 → 应答等待方」的顺序执行；失败处理代码自身异常时等待方仍得到 `-32002`；`wrap` 收到 `SIGTERM` / `SIGINT` 时回收不随 `stdin` 关闭而退出的上游进程组；审计不记录工具调用参数，`--denied-only` 筛选 `outcome == DENIED`。

以下来自 [`SPEC-v0.2.md`](SPEC-v0.2.md)：

5. **M07 过渡期运行时行为**（§3.4）：运行时与 `tools/list` 只认 `ALLOW`；对 `REQUIRE_APPROVAL` 工具的调用返回 `-32003` 且上游零收到，`tools/list` 不列出该工具，审计 `POLICY_DENIED` 的 `reason` 如实为 `explicit_require_approval` 或 `extra_require_approval`。
6. **M07–M11 静态边界**（§1）：`scripts/check_dependencies.py` 必须返回退出码 `0`；自 `M08` 起「`AuditSink` / `StateStore` 分离」检查同时覆盖 `sqlite_state.py`，且红线只增不减。
7. **M11 发布门禁**（§9）：全部 `GT-01` ~ `GT-45` 在 Linux 与 macOS 的 Python 3.12 / 3.13 上全绿；`uv build` 与隔离 wheel 冒烟通过。

以下来自 [`SPEC-v0.3.md`](SPEC-v0.3.md)：

8. **M12 过渡期远程 Fail-Closed 兜底**（§2.6）：`wrap` / `lock` / `plan` 在线探测 / 在线 `verify` / `trust server` 遇 `transport != "stdio"` 的 Server 必须给出明确错误并拒绝（`wrap` 与 `trust server` 返回 `3`；`lock` / `verify` 将该 Server 记为失败返回 `3`），不静默、不落回 `stdio`、不发起任何网络连接；`verify --offline` / `tokens` / `sync` 对远程 Server 正常工作。`--require-daemon`（M14 前传入）与 `sync --endpoint`（M15 前传入）同样返回 `3`。
9. **M12–M16 静态边界**（§1）：`scripts/check_dependencies.py` 必须返回退出码 `0`，运行时白名单为 `httpx` / `pyyaml` / `rfc8785` / `tomlkit` 四项；`M13` 起 `httpx` 仅 `transport` 模块可达，`drongod` 下游服务端零第三方依赖；其余红线只增不减。
10. **M12 测试替身增量**：`M13` 起 `tests/` 需提供纯标准库的环回远程上游测试服务器（Streamable HTTP / SSE / TLS 自签端点、可配置 3xx 重定向、断流与扣住响应），仅绑定 `127.0.0.1`，服务 `GT-49` ~ `GT-52`。
11. **M16 发布门禁**（§9）：全部 `GT-01` ~ `GT-60` 在 Linux 与 macOS 的 Python 3.12 / 3.13 上全绿；`uv build` 与隔离 wheel 冒烟通过。


## v0.4 增量

| 编号 | 通过条件 |
|---|---|
| GT-61 | 非法参数规则、未知操作符和非法租约 TTL 加载失败，合法配置通过 |
| GT-62 | 工作区只能增添约束，拒绝提权字段或动作 |
| GT-63 | v0.3 配置零迁移，既有 982 项测试全绿，六端适配器名可配置 |
| GT-64 | 路径断言识别穿越、非法字符及前缀混淆，按配置降级或拒绝 |
| GT-65 | 主机断言匹配和否定正确，缺失参数与类型错位拒绝 |
| GT-66 | 用户与工作区约束叠加取严，参数明文不落盘 |
| GT-67 | 会话及限时租约有效命中，超时失效 |
| GT-68 | 列表变更及漂移撤销该服务活跃租约 |
| GT-69 | 撤销即时生效，租约不绕过 UNKNOWN |
| GT-70 | 五端无损修改并保护并发修改，Pi 禁用时跳过、启用时拒绝 |
| GT-71 | 五端切换环回 HTTP，配置中无令牌，Pi 文件保持原样 |
| GT-72 | 批量写失败回滚前序客户端 |
| GT-73 | 五端导入删除明文凭据，生成环境变量引用，Pi 导入拒绝 |
| GT-74 | v0.3 配置、锁和 SQLite v1 迁移可重复执行且保留数据 |
| GT-75 | 参数策略、租约、池化、脱敏并发路径保留全部治理门禁 |

契约见 [v0.4 增量规格](SPEC-v0.4.md)。

## v0.5 增量

| Golden Tests | 里程碑 | 验收范围 |
| --- | --- | --- |
| GT-76 | M22 | 配置类型、默认值、合法启用、远程互斥、全局强制、池绑定 |
| GT-77 | M22 | L1 规范化、漂移、可信重锁、已启用但无后端时拒绝在线运行 |
| GT-78 | M22 | v0.4.0 历史配置和锁原样读取与运行，1047 项既有测试全部通过 |
| GT-79–GT-81 | M23 | Linux 真实路径隔离、网络隔离、后端缺失或受限拒启 |
| GT-82–GT-83 | M24 | macOS 真实文件与网络隔离、临时策略权限和清理 |
| GT-84–GT-86 | M25 | daemon、租约、UNKNOWN 和脱敏联动，回收与诊断 |
| GT-87–GT-90 | M26 | 原地升级、并发工作区隔离、词法与实际路径对照、异常退出恢复 |

逐项可观察结果与实机门禁见 [v0.5 增量规格 §4](SPEC-v0.5.md#4-里程碑和验收)。

## v0.6.0 增量

GT-91–GT-98 的输入、行为及里程碑归属见 [v0.6.0 增量规格 §5](SPEC-v0.6.0.md#5-里程碑与-golden-tests)。

## v1.0.0

[v1.0.0 规格 §4](SPEC-v1.0.0.md#4-里程碑与验收) 定义 GT-99（升级与状态保留）及 GT-100（公开契约矩阵）。M04 的 hub 占位断言由 v1.0.0 的兼容迁移断言接替。

## v1.1.0 验收

| 测试 | 通过条件 |
| --- | --- |
| GT-101 | 审计尾部按服务、工具、判定和错误码筛选。JSON 省略凭据与路径。 |
| GT-102 | 在有限时间窗口内正确汇总审批、超时、阻断及沙箱耗时。跳过损坏记录。 |
| GT-103 | 冻结吊销租约并阻断新调用，重启保持冻结。提供原因后恢复常规派发。 |
| GT-104 | 两个强制终止入口均回收池实例并持久化 UNKNOWN。同参调用须人工处置。 |
| GT-105 | 真实沙箱中的有租约在途调用被 panic 终止。确认进程树退出、审计统计、租约吊销和人工恢复。 |
| GT-106 | v1.0.0 样本通过离线校验，锁文件、历史行和有效 SSE 游标保留。验证新增审计与紧急控制。 |

## v1.2.0 验收

| 测试 | 通过条件 |
| --- | --- |
| GT-107 | 资源三态裁决、URI 断言及工作区单调收紧。 |
| GT-108 | 提示词三态裁决、参数类型和缺失值拒绝，旧配置默认拒绝。 |
| GT-109 | 独立租约、列表变更与冻结吊销、响应凭据和敏感路径脱敏。 |
| GT-110 | 崩溃或 panic 写入 UNKNOWN，审计可见，人工处置后恢复。 |
| GT-111 | 原生沙箱中三类请求使用独立策略，验证冻结、panic 与进程回收。 |
| GT-112 | v1.1.0 账本和有效 SSE 游标保留，新规则启用后沿用原锁。 |

## v1.3.0 验收

| ID | 验收条件 |
| --- | --- |
| GT-113 | 配额类型严格校验，服务声明进入 L1，工作区只收紧，超过宿主硬上限时 `doctor` 退出 `3`。 |
| GT-114 | 委派 cgroup 和真实 bubblewrap 拒绝超出任务上限的有限测试子进程，退出后清理整个组。内核文件限额导致调用中断时，同参调用返回 `-32010`。 |
| GT-115 | 工具、资源和提示词响应保留强制凭据遮罩，追加案例验证结构化字段和正则。 |
| GT-116 | 危险或无效正则使离线校验退出 `3`，新审计和 SSE 内容只写入遮罩后值，旧游标重放应用当前规则。 |
| GT-117 | 原生配额、输出遮罩、冻结、panic 和人工恢复联动，隔离进程与 cgroup 完整清理。 |
| GT-118 | v1.2.0 配置、锁和 SQLite v3 数据无重锁升级，历史执行、租约、应急状态和有效回放游标保留。 |

## v1.4.0 验收

| 编号 | 验收标准 |
| --- | --- |
| GT-119 | 离线模拟工具、资源、提示词的裁决与断言，验证内置及追加脱敏，禁止网络、上游启动和账本访问。 |
| GT-120 | Pi 默认禁用，显式启用后参与计划、干跑、采纳、CAS、批量事务及备份回滚。 |
| GT-121 | 独立验收 Linux Seccomp 配置、L1、工作区收紧和 `doctor`。真实过滤器阻断受限 syscall，正常 MCP 调用通过，加载失败拒绝启动。 |
| GT-122 | 独立验收域名和 CIDR。覆盖无效规则、工作区收紧、DNS 答案约束、远程 TLS/SPKI 与重定向，以及真实网络命名空间的 CONNECT 转发和脱敏拒绝审计。 |
| GT-123 | 真实 Linux `bwrap` 中共同验证 cgroup、rlimit、Seccomp、出口名单、追加脱敏和离线仿真。 |
| GT-124 | v1.3.0 原始锁离线通过，SQLite v3 的审批、租约、完成及 UNKNOWN 调用和 SSE 回放游标保留。 |

## 内置服务安全画像验收

- `test_policy_presets.py` 验证四项画像的确定性、覆盖顺序、隔离作用域和非法版本拒绝。
- `test_presets.py` 验证默认路径断言、工作区单调收紧、L1 稳定与漂移、展开后非法配置退出 `3`。
- `test_preset_cli.py` 验证 YAML 预览只读与脱敏、审阅建议不生效、离线裁决和现有 `doctor`、`verify`、信任及运行时漂移门禁。
