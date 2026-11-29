# Drongo v1.0.0 稳定契约

本规格冻结 1.x 对外契约，基线为 v0.6.0（`046fd6d74e7785dc4470ff00fc55c53c9b475c12`）。遇到旧版条款与本规格冲突，以本规格为准。同一接口的其余既有行为按最新有定义的增量规格继续生效。

## 1. 契约冻结范围（Contract Freeze Scope）

### 1.1 配置文件与默认语义

`drongo.yaml` 与 `.drongo.yaml` 使用字符串 `schema_version: "0.1"`。严格拒绝重复键、未知键和未知占位符。以下区分解析器默认值与 `drongo init` 写出的模板值。目录解析及环境变量优先级一并纳入契约。见 [配置加载器](../src/drongo/config/loader.py)与[路径解析](../src/drongo/config/paths.py)。

| 区域 | 接受字段、默认值与限制 |
| --- | --- |
| `drongo.yaml` 根 | `schema_version`、`defaults`、`servers`、`profiles` 必填。`clients` 缺省为空映射，`daemon` 缺省使用默认设置。必须声明 `default` Profile |
| `defaults` | `profile`、`on_unknown_tool`、`on_drift`、`on_list_changed`、`probe_timeout_ms`、`audit_log` 必填。`on_unknown_tool` 固定 `deny`，`on_drift` 固定 `block`，`on_list_changed` 为 `strict` 或 `reverify`。`approval_timeout_ms=60000`、`max_lease_ttl_ms=3600000`、`require_sandbox=false`。毫秒值为正整数，租约上限不得超过 `2147483647`。初始化模板使用 `default`、`reverify`、`8000` 和 `${DRONGO_STATE_DIR}/audit.jsonl` |
| `daemon` | `idle_ttl_ms=300000`。`http.enabled=false`、`http.bind_host=127.0.0.1`、`http.bind_port` 缺省为空，开启 HTTP 必填且为 `1–65535`。绑定地址只接受 `127.0.0.1`、`localhost` |
| `servers.<name>` 通用 | `transport=stdio`，可选 `streamable_http` 或 `sse`。`isolation=per-session`，另支持 `per-workspace`、`per-profile`、`shared`。`secrets={}`，值只接受 `env:VAR_NAME`。`integrity` 必填，其中 `guarantee` 为 `dev_unpinned`、`version_pinned`、`artifact_pinned` 或 `environment_pinned`。按级别校验 `package_manager`、`oci_digest`、`binary_digests` 等证据，缺省无相应证据 |
| `stdio` 专用 | `command` 必填。`args=[]`、`env_allowlist=[]`、`env={}`。可选 `sandbox`，其中 `enabled=false`、`network=none`，或配置 `outbound`。`ro_paths`、`rw_paths`、`deny_paths`、`env_passthrough` 缺省均为空列表。`require_sandbox=true` 要求每个本地上游显式启用。`${WORKSPACE}` 沙箱路径仅适用于 `per-session` / `per-workspace` |
| 远程专用 | `url` 必填，默认 HTTPS。`headers={}`、`allow_insecure_http=false`、`tls_spki_sha256` 与 `ca_bundle` 缺省均无。明文仅允许显式豁免的环回非 OAuth 上游。`secrets` 键为 HTTP header。远程声明 `sandbox` 或 stdio 声明远程字段均拒绝 |
| `servers.<name>.oauth` | 仅远程。块内 `issuer`（HTTPS）和 `client_id`（`env:` 引用）必填，`client_secret` 可选且只接受 `env:` 引用。`enabled=false`、`scopes=[]`（去重排序）、`token_store=default`、`refresh_margin_sec=60`。启用后拒绝静态 `Authorization` 和明文 HTTP 豁免 |
| `profiles.<name>` | `servers`、`allow`、`deny` 必填。`description=""`、`require_approval=[]`、`discovery_mode=eager`、`param_rules=[]`。规则字段固定为 `name`、`tool`、`argument`、`operator`、`value`、`on_failure`。`on_failure` 只接受 `deny` / `require_approval`。运算符与操作数约束见 [v0.4 规格](SPEC-v0.4.md)。`default.deny` 接受具体拒绝模式，拒绝裸 `*` |
| `clients.<name>` | `enabled`、`adapter`、`config_path` 必填。平台路径以 `darwin` / `linux` 为键。仅 `vscode-mcp-json` 接受可选 `root_key`，候选为 `servers` / `mcpServers`。客户端名称可自定义。支持的适配器见 §1.5 |
| 工作区 `.drongo.yaml` | `schema_version` 必填，`profile` 可选。三类额外限制只允许 `extra_deny`、`extra_require_approval`、`extra_param_rules`，缺省均为空列表。工作区 Profile 与用户上限逐工具取更严结果。额外规则只收紧，工作区 `allow`、工作区级 `require_approval` 和其他未知键一律拒绝 |

配置占位符限 `${HOME}`、`${WORKSPACE}`、`${XDG_CONFIG_HOME}`、`${DRONGO_STATE_DIR}`。用户 Profile 上限按显式 `--profile`、`DRONGO_PROFILE`、最长可信工作区目录前缀、`defaults.profile` 的顺序解析。在此上限内应用工作区配置。沙箱路径声明与 `path_under` 参数校验的词法性质沿用现有规格。

### 1.2 锁文件、哈希与状态账本

| 层 | 冻结的输入、规范化与边界 |
| --- | --- |
| `drongo.lock` | `schema_version` 为字符串 `"0.1"`。序列化为稳定排序 JSON，哈希输入按 RFC 8785 JCS 规范化后取 `sha256:<64hex>`。锁文件由 `drongo lock` 生成。v1.0.0 保持对 v0.5.0 与 v0.6.0 锁及配置的向后兼容读取，以及不含新声明时的原有哈希 |
| L1 启动 | stdio 绑定 `transport`、逻辑 `command`、原始 `args`、`env_allowlist`、完整 `env` 键值、`secrets` 引用和 `integrity`。配置存在 `sandbox` 时加入补齐默认值且列表已排序去重的声明。远程绑定规范化的 `url`、静态 `headers`、`secrets` 引用、TLS 策略和协议版本白名单，配置存在 `oauth` 时加入规范化声明。缺省整块时保持原哈希。跳过密钥解析，不把实际令牌、秘密值或宿主机解析出的可执行路径放入 L1 |
| L2 来源与信道 | 如实标注四级保障度。本机执行体指纹单独落盘。远程记录端点、传输及可用证据，包括配置的 TLS SPKI 指纹和 CA 文件内容摘要。离线比较配置及锁中证据。在线连接核验信道，错误映射和独立 SPKI 预检边界见 §3 |
| L3 工具与 L4 能力 | 循环所有 `tools/list` 分页直到无 `nextCursor`，最多 100 页。L3 对完整单工具对象取 JCS 哈希，包含 `inputSchema`、描述和扩展字段。渐进式发现沿用完整验证。L4 锁定协商协议、能力及工具清单摘要 |
| `state.db` | SQLite Schema v3，WAL、事务 CAS，包含会话、挂起审批、执行账本、租约及 `sse_replay`。v1/v2 逐版本事务迁移，保留历史及 `UNKNOWN`。使用 `schema_migrations` 验证版本；损坏、未知结构或未来版本拒绝打开，禁止重置账本。状态目录 `0700`，主库和 WAL/SHM `0600`。`state` / `approve` 按 Exit `5` 报告状态错误，`wrap` 保留 Exit `3`，daemon 的账本故障路径使用 Exit `5` |
| SSE 重放 | 状态表保存会话、流、单调事件 ID、类型、脱敏负载及时间戳。TTL 300 秒，最多 1024 条、单条 256 KiB、总负载 16 MiB。游标失效返回 HTTP `410`。重启后用当前 Bearer 认证补发同一会话与流的历史，新调用需重新初始化。执行账本及 `UNKNOWN` 期限独立于 SSE 窗口 |

依据：[L1 构造](../src/drongo/integrity/l1.py)、[锁文件读写](../src/drongo/integrity/lockfile.py)、[SQLite 迁移与保留规则](../src/drongo/storage/sqlite_state.py)、[v0.5 规格](SPEC-v0.5.md)、[v0.6.0 规格 §6](SPEC-v0.6.0.md#6-存储与协议细则)。

### 1.3 CLI、退出码与机器 JSON

冻结稳定命令、子命令、参数名、默认行为及结构化输出。`--help` 和人类可读的诊断文案可整理，脚本应以退出状态和机器字段为准。现有参数与结构由回归门禁验证。`hub` 由 §3 的兼容入口条款规范。见 [CLI 解析器与错误分派](../src/drongo/cli/main.py)。

| 命令组 | 冻结入口与参数 |
| --- | --- |
| 全局、配置与探测 | `--version`、`init [--force]`、`import --client NAME [--write]`、`plan [--endpoint URL] [--json] [--verbose] [--trust-new]`、`trust workspace PATH --max-profile NAME`、`trust server NAME`、`lock [--server NAME] [--trust-new]`、`doctor`、`verify [--offline] [--trust-local-exec]`、`tokens [--profile NAME]` |
| 代理与守护进程 | `wrap SERVER [--profile NAME] [--standalone \| --require-daemon]`、`daemon start [--detach]`、`daemon stop`、`daemon status`、`daemon reload`、`audit [--tail N] [--denied-only]` |
| 授权、审批与账本 | `auth login SERVER [--manual]`、`auth status`、`auth logout SERVER`、`approve list [--json]`、`approve allow ID [--reason TEXT] [--lease SESSION_OR_DURATION] [--lease-scope tool\|path_prefix]`、`approve deny ID [--reason TEXT]`、`approve watch`、`approve leases [--json]`、`approve revoke ID\|--all`、`state list [--unknown-only] [--json]`、`state resolve ID --note TEXT` |
| 同步 | `sync` 默认作用于启用的客户端，保留 `--client`、`--all`、`--endpoint`、`--dry-run`、`--create-missing`、`--adopt`、`--force`、`--detach`、`--recover`、`--abandon`、`--rollback`、`--tx` 及现有组合约束 |

| 退出码 | 当前公开含义 |
| --- | --- |
| `0` | 成功执行、验证通过或计划无差异，具体成功条件按命令判定 |
| `1` | 必需锁文件缺失，或指定审批、租约、执行记录不存在或不可进行目标状态转换 |
| `2` | 漂移、尚无完整验证证据，或 `plan` 有待应用的变更。`argparse` 用法错误也使用此数值，脚本必须区分命令和输出 |
| `3` | 配置、参数组合、沙箱、进程或守护进程边界失败。`wrap` 无法打开账本亦返回 `3` |
| `4` | 在线探测超时或失败，包括重定向、对端 TLS 钉扎失败等探测层错误 |
| `5` | 归属、CAS、同步事务冲突，或状态相关命令无法使用账本 |
| `6` | 已公开的未授权探针退出码，须与 `0–5` 一起纳入兼容清单 |

保留 `70`（意外内部错误）和 `130`（Ctrl-C）作为现有进程级出口。两者在实现中独立于逐命令业务契约。见 [配置错误码](../src/drongo/config/errors.py)及 [CLI 入口](../src/drongo/cli/main.py#L56)。

| JSON 输出 | v0.6.0 基线结构 |
| --- | --- |
| `plan --json` | 对象 `{lockfile, sync, exit_code}`。`lockfile` 含 `lock_present`、`servers`、`changes`、`unverified`、`untrusted`、`probe_failures`。`sync` 含 `journal_error`、`clients`、`clients_to_change`、`conflicts`。行级成功、探测失败和冲突字段按现有分支保留。见 [序列化](../src/drongo/cli/plan.py#L409) |
| `approve list --json` | 数组，单条为已脱敏的未过期 `PENDING` 审批记录，加 `remaining_seconds`。无记录返回 `[]`。见 [序列化](../src/drongo/cli/approve_cmd.py#L58) |
| `approve leases --json` | 数组，单条为活动租约记录，含 `lease_id`、绑定范围、工具与 L3 哈希、期限或会话信息。见 [序列化](../src/drongo/cli/approve_cmd.py#L157) |
| `state list --json` | 对象 `{sessions, executions}`，两者为数组。`--unknown-only` 只筛选 `executions`。清扫通知走 stderr。见 [序列化](../src/drongo/cli/state_cmd.py#L84) |

### 1.4 JSON-RPC 错误码与元工具

下列数字和稳定 `data.reason` 的拼写、类型及条件必须有测试覆盖。`-32001` 已用于缺锁，同样纳入兼容清单。见 [JSON-RPC 错误定义](../src/drongo/protocol/errors.py#L18)。

| 错误码 | 冻结语义 |
| --- | --- |
| `-32002` | `LOCK_DRIFT`，会话处于 `DRIFT_LOCKED` 时阻断调用 |
| `-32003` | `POLICY_DENIED`，策略拒绝，包括默认拒绝与参数限制 |
| `-32004` | `UNKNOWN_TOOL`，在策略允许探查的前提下，目标工具不在已验证集合中 |
| `-32005` | `UPSTREAM_TIMEOUT`，在协议路径报告上游超时 |
| `-32006` | 审批拒绝或看门狗超时，`data.reason` 分别为 `APPROVAL_DENIED` / `APPROVAL_TIMEOUT`，附 `approval_id` |
| `-32007` | `SERVER_NOT_READY`，涵盖初验、重验和挂起审批作废等状态，严格漂移锁定分支可返回 `-32002` |
| `-32008` | `METHOD_NOT_ALLOWED`，双向协议方法不在允许范围 |
| `-32009` | `UNSUPPORTED_PROTOCOL_VERSION`，协商版本不在白名单 |
| `-32010` | `EXECUTION_STATE_UNKNOWN`，`data` 含 `exec_id`。先核实外部结果并人工处置，再允许同参调用重新进入常规策略 |

`drongo_search_tools` 接受必填 `query` 与可选 `limit`（默认 10，范围 1–100），`drongo_describe_tool` 接受必填非空 `name`。冻结现有 `inputSchema`、搜索结果字段和已验证工具定义的 `structuredContent` 输出。只展示当前策略可见条目，元工具也按 `drongo.*` 或精确匹配接受策略与审批治理。上游同名工具拒绝通过验证。普通 `tools/call` 继续执行原有检查。见 [元工具定义](../src/drongo/policy/discovery.py)及 [渐进式发现规格](SPEC-v0.3.md#L176)。

### 1.5 客户端同步适配器

| 客户端 | 受支持的适配器标识 |
| --- | --- |
| Codex、Claude Code、VS Code | `codex-toml`、`claude-code`、`vscode-mcp-json` |
| OpenCode、Antigravity、ZCode、Qoder、Hermes | `opencode`、`antigravity`、`zcode`、`qoder`、`hermes` |
| Pi | `pi` 可声明为 `enabled: false` 并由批量同步跳过。明确选择、启用并参与同步或导入时拒绝，直到取得确切扩展 schema |

承诺保留非托管内容和对应格式的受支持语法。写入前校验所有权与 SHA-256 CAS，单文件原子替换，多文件由事务日志执行补偿回滚、恢复，并在外部后改写时保留冲突。端点模式只写环回 URL 与传输类型，Bearer Token 由客户端独立供给。导入凭据转换为 `env:` 引用。确切客户端布局及拒绝格式以 [v0.4 规格 §3](SPEC-v0.4.md#3-客户端)和[适配器实现](../src/drongo/sync/adapters/base.py#L165)为准。

## 2. 向后兼容性与依赖承诺（Compatibility & Zero-Bloat Policy）

- `1.x` 遵循 SemVer。Patch 修复遵守冻结契约，Minor 可向后兼容地新增字段或能力。冻结配置键、CLI 参数、错误码和机器 JSON 字段在 `1.x` 不做破坏性删除、重命名或类型变更。任何公开废弃先至少经历一个 Minor 版本的警告窗口。规范、发行说明与 stderr 给出迁移入口，stdout 的结构化格式保持可解析。移除冻结接口留给后续 Major。
- 支持从 v0.5.0 与 v0.6.0 读取配置、锁和账本。迁移验证须涵盖记录完整性、`UNKNOWN` 与租约绑定、权限及 L1/L3 证据。配置与锁无需为升级重写。迁移操作在隔离副本验证，旧二进制回退使用升级前备份。
- Python 基线为 `>=3.12`。正式 CI 档为 Linux 与 macOS 各配 Python 3.12 / 3.13。Linux 原生沙箱使用具备所需命名空间和挂载选项的 `bubblewrap`。macOS 使用 `/usr/bin/sandbox-exec` 和相应系统支持。两端用 `doctor` 和实际 sandbox Golden Tests 判断后端可用性。OAuth 密文存储需宿主 OpenSSL 能力及外部注入的主密钥。
- Python 运行时第三方依赖锁定 `['httpx', 'pyyaml', 'rfc8785', 'tomlkit']`。`httpx` 仅在 `transport/` 域，涵盖远程 MCP 与 OAuth HTTPS 客户端，CLI 通过既有接口调用。11 模块单向 DAG、`policy/` 零 I/O 和审计与账本分离继续由 [依赖检查脚本](../scripts/check_dependencies.py)强制。

## 3. 安全、传输与兼容边界

### 3.1 策略、审批与执行

按显式拒绝、显式审批、显式允许、内置默认拒绝的顺序判定。工作区只收紧权限。先校验允许的方法、会话已就绪与工具定义，再依适用的参数策略和审批门禁决定派发。三态、参数规则、租约作用域及回收规则分别沿用 v0.2 与 v0.4。L3 漂移、工具列表变化和工作区沙箱绑定漂移使受影响审批或租约失效。已派发调用在发送前持久化，未决 `UNKNOWN` 依旧阻断同参调用，直到人工处置。租约、刷新与 SSE 重放均服从此门禁。[v0.2](SPEC-v0.2.md) · [v0.4](SPEC-v0.4.md) · [v0.5](SPEC-v0.5.md)

### 3.2 OAuth 与 SSE

OAuth 仅适用于远程上游，经 HTTPS 获取匹配的 RFC 8414 issuer 元数据，授权和令牌端点需同 issuer 源。显式登录使用 PKCE `S256`，支持临时 `127.0.0.1` 回调及手动模式。完整回调 URL 匹配 redirect URI 和 state。机密客户端优先使用 `client_secret_basic`，也支持服务端声明的 `client_secret_post`。按服务与授权范围协调单飞刷新，失效后阻断并要求显式重新授权。安全读取可在 401 后刷新并重试一次。登出清理本地凭据。

令牌存储使用状态目录下的 `oauth/`（0700）和 0600 认证密文，使用 `DRONGO_OAUTH_STORE_KEY` 注入的 32 字节十六进制密钥。文件替换保持原子性。配置、锁、诊断、审计、沙箱策略与 SSE 归档禁止写入明文凭据。完整密文格式、刷新、重连预算和下游鉴权规则沿用 v0.6.0。重连在原会话与流补发事件，并保留原有工具派发语义。[v0.6.0 §6](SPEC-v0.6.0.md#6-存储与协议细则)

### 3.3 TLS、守护进程与 OS 沙箱

HTTPS 使用 CA 校验，配置 SPKI 时先独立握手验证叶证书指纹。HTTP 3xx 拒绝跟随。明确的离线锁证据差异是 Exit 2，在线探测中的 CA 或 SPKI 失败是 Exit 4。会话已进入漂移锁定时使用 `-32002`。环回 HTTP 可选，默认关闭，启用时以 Bearer、Host/Origin 及会话隔离保护。UDS 权限 0600，状态目录 0700，并校验同 UID。沙箱仅用于 stdio。Linux 以 bubblewrap、macOS 以 Seatbelt 实施策略，后端缺失或启动不满足策略时拒启。保护状态、配置及用户敏感路径，按现有隔离级别绑定工作区和回收进程树。[v0.3](SPEC-v0.3.md) · [v0.5](SPEC-v0.5.md)

### 3.4 Non-Guarantees

- SPKI 证据来自独立预检握手，HTTP 数据连接另行建立并执行 CA 校验。远端代码变化若保持证书和工具定义一致，完整性验证只反映现有可观测证据。
- `path_under` 只进行词法判断。符号链接、硬链接、挂载及已经获准访问的数据副本按 OS 沙箱和宿主权限处理。
- macOS 进程组清理范围受主动改组或 `setsid` 限制。极端 `SIGKILL` 窗口可遗留只含规则的 0600 SBPL 文件。
- 版本钉扎只覆盖声明的版本。在线探测会执行受信上游。审批绑定工具、定义与参数，实际行为仍由上游决定。
- 崩溃后以 `UNKNOWN` 保守治理。SSE 受窗口和游标约束，恢复历史事件不产生新的工具执行。密钥脱敏覆盖已知值及实现支持的编码，拆分或自定义编码超出保证。
- 客户端同步对单文件原子替换，对批量写入使用补偿日志。外部进程仍可独立编辑文件，冲突通过 CAS 拦截。

### 3.5 旧入口

`drongo hub` 保留原调用成功退出码，并打印迁移说明。自 1.0 起从公开帮助移除，守护进程管理使用 `drongo daemon`。兼容入口适用 §2 的废弃窗口。

## 4. 里程碑与验收

M31 完成兼容清理与契约定版。M32 验证下列 Golden Tests 及既有回归，并构建本地发布候选。

| 验收 | 门禁 |
| --- | --- |
| GT-99 | 来自 v0.6.0 的沙箱、OAuth、SSE 与参数策略配置、锁、密文及 Schema v3 无需重锁。离线校验成功，保留历史执行状态与活动租约，并能用有效游标补发历史 |
| GT-100 | CLI 稳定命令树、Exit 0–5、关键 JSON-RPC 错误、机器 JSON 结构与工作区单调收紧按冻结契约回归。Exit 6 信任门禁继续生效 |
