# Drongo v1.0.0 就绪审查与发布门禁

M31 已按 [v1.0.0 稳定契约](SPEC-v1.0.0.md) 定版。§4 记录现行门禁与 v0.6.0 扫描时的发现。

审查基线为已发布的 `v0.6.0`，提交 `046fd6d74e7785dc4470ff00fc55c53c9b475c12`。Drongo 面向单用户主机上的多个 MCP 客户端，通过独立代理或池化守护进程验证上游并治理工具调用。本报告记录静态证据、建议冻结的外部行为与发布前待验收项。历史规格保留各版本的交付语境，§4 保留原始证据，处理结果见 §4.1。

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
| `profiles.<name>` | `servers`、`allow`、`deny` 必填。`description=""`、`require_approval=[]`、`discovery_mode=eager`、`param_rules=[]`。规则字段固定为 `name`、`tool`、`argument`、`operator`、`value`、`on_failure`。`on_failure` 只接受 `deny` / `require_approval`。运算符与操作数约束见 [v0.4 规格](SPEC-v0.4.md)。`default.deny` 的规格与实现差异见 §4 |
| `clients.<name>` | `enabled`、`adapter`、`config_path` 必填。平台路径以 `darwin` / `linux` 为键。仅 `vscode-mcp-json` 接受可选 `root_key`，候选为 `servers` / `mcpServers`。客户端名称可自定义。支持的适配器见 §1.5 |
| 工作区 `.drongo.yaml` | `schema_version` 必填，`profile` 可选。三类额外限制只允许 `extra_deny`、`extra_require_approval`、`extra_param_rules`，缺省均为空列表。工作区 Profile 与用户上限逐工具取更严结果。额外规则只收紧，工作区 `allow`、工作区级 `require_approval` 和其他未知键一律拒绝 |

配置占位符限 `${HOME}`、`${WORKSPACE}`、`${XDG_CONFIG_HOME}`、`${DRONGO_STATE_DIR}`。用户 Profile 上限按显式 `--profile`、`DRONGO_PROFILE`、最长可信工作区目录前缀、`defaults.profile` 的顺序解析。在此上限内应用工作区配置。沙箱路径声明与 `path_under` 参数校验的词法性质沿用现有规格。

### 1.2 锁文件、哈希与状态账本

| 层 | 冻结的输入、规范化与边界 |
| --- | --- |
| `drongo.lock` | `schema_version` 为字符串 `"0.1"`。序列化为稳定排序 JSON，哈希输入按 RFC 8785 JCS 规范化后取 `sha256:<64hex>`。锁文件由 `drongo lock` 生成。v1.0.0 保持对 v0.5.0 与 v0.6.0 锁及配置的向后兼容读取，以及不含新声明时的原有哈希 |
| L1 启动 | stdio 绑定 `transport`、逻辑 `command`、原始 `args`、`env_allowlist`、完整 `env` 键值、`secrets` 引用和 `integrity`。配置存在 `sandbox` 时加入补齐默认值且列表已排序去重的声明。远程绑定规范化的 `url`、静态 `headers`、`secrets` 引用、TLS 策略和协议版本白名单，配置存在 `oauth` 时加入规范化声明。缺省整块时保持原哈希。跳过密钥解析，不把实际令牌、秘密值或宿主机解析出的可执行路径放入 L1 |
| L2 来源与信道 | 如实标注四级保障度。本机执行体指纹单独落盘。远程记录端点、传输及可用证据，包括配置的 TLS SPKI 指纹和 CA 文件内容摘要。离线比较配置及锁中证据。在线连接核验信道，错误映射和独立 SPKI 预检边界见 §3–§4 |
| L3 工具与 L4 能力 | 循环所有 `tools/list` 分页直到无 `nextCursor`，最多 100 页。L3 对完整单工具对象取 JCS 哈希，包含 `inputSchema`、描述和扩展字段。渐进式发现沿用完整验证。L4 锁定协商协议、能力及工具清单摘要 |
| `state.db` | SQLite Schema v3，WAL、事务 CAS，包含会话、挂起审批、执行账本、租约及 `sse_replay`。v1/v2 逐版本事务迁移，保留历史及 `UNKNOWN`。使用 `schema_migrations` 验证版本；损坏、未知结构或未来版本拒绝打开，禁止重置账本。状态目录 `0700`，主库和 WAL/SHM `0600`。`state` / `approve` 按 Exit `5` 报告状态错误，`wrap` 保留 Exit `3`，daemon 的账本故障路径使用 Exit `5` |
| SSE 重放 | 状态表保存会话、流、单调事件 ID、类型、脱敏负载及时间戳。TTL 300 秒，最多 1024 条、单条 256 KiB、总负载 16 MiB。游标失效返回 HTTP `410`。重启后用当前 Bearer 认证补发同一会话与流的历史，新调用需重新初始化。执行账本及 `UNKNOWN` 期限独立于 SSE 窗口 |

依据：[L1 构造](../src/drongo/integrity/l1.py)、[锁文件读写](../src/drongo/integrity/lockfile.py)、[SQLite 迁移与保留规则](../src/drongo/storage/sqlite_state.py)、[v0.5 规格](SPEC-v0.5.md)、[v0.6.0 规格 §6](SPEC-v0.6.0.md#6-存储与协议细则)。

### 1.3 CLI、退出码与机器 JSON

冻结稳定命令、子命令、参数名、默认行为及结构化输出。`--help` 和人类可读的诊断文案可整理，脚本应以退出状态和机器字段为准。签收前用解析器和实际输出生成契约快照，覆盖省略值、互斥项、错误路径与字段类型。`hub` 单独裁决，暂不纳入稳定命令表。见 [CLI 解析器与错误分派](../src/drongo/cli/main.py)。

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

## 3. 核心安全不变量审查清单（10-Point Security Invariants Audit）

以下为候选版实机验收项，勾选需要对应测试证据。

1. [ ] **默认拒绝**。验证 `DENY > REQUIRE_APPROVAL > ALLOW`、未匹配内置 `DENY`、双向方法白名单与工具清单强成员校验。阻断的请求上游收到数为零。
2. [ ] **工作区单调收紧**。测试 Profile 交集、三类额外规则和未知配置拒绝。`policy/` 与 `path_under` 零磁盘或网络 I/O。词法路径保证与宿主符号链接、硬链接及挂载边界分别验收。
3. [ ] **崩溃闸门**。`tools/call` 发前提交 `DISPATCHED`。异常后 `UNKNOWN` 以 `-32010` 阻断同参，换会话、租约、刷新和重放均不能绕过。仅人工核查并 `state resolve` 后解除。
4. [ ] **漂移与租约吊销**。验证 `list_changed` 和 L1/L2/L3 漂移切换门禁、在途审批作废、受影响的租约立即吊销。覆盖池内传播和已绑定工作区原地替换的检测与隔离。
5. [ ] **沙箱 Fail-Closed**。缺少后端、非法策略或隔离建立失败时拒绝，不裸跑。覆盖 Linux `bwrap` 和 macOS Seatbelt 的 `network: none` 与文件视图。
6. [ ] **控制面目录保护**。状态、配置以及 `.ssh`、`.gnupg`、`.aws` 等敏感目录默认隔离。覆盖获准父路径、别名和适用的符号链接挡板，记录预先存在的副本或硬链接边界。
7. [ ] **凭据与 OAuth 保护**。检查配置、锁、策略文件、审计、输出和重放载荷无明文凭据。令牌密文文件 `0600`，主密钥独立注入。验证单飞刷新、撤销拒绝、日志和重放脱敏，区分显式授权链接与敏感值。
8. [ ] **`drongod` 最小接入权限**。目录 `0700`、UDS `0600`，Linux `SO_PEERCRED` / macOS `getpeereid` 同 UID 校验。环回 HTTP 默认关闭，开启时验证 Bearer、Host、Origin 与会话隔离。
9. [ ] **远程 HTTPS 与 SPKI**。默认 HTTPS、拒绝所有 3xx，已配置 CA/SPKI 时错误证书失败。OAuth 无明文豁免。分别验收当前独立 TLS 预检和实际发送请求所经连接的身份绑定，按 §4 裁决最终承诺。
10. [ ] **进程树回收**。验证超时、取消、`SIGTERM`、`SIGKILL` 与 daemon 退出的回收范围和受监督后代零残留。macOS 主动调用 `setsid` 或改组的后代可超出进程组回收范围。极端 `SIGKILL` 窗口可能遗留只含规则的 `0600` `.sb` 文件。公开保留这些 Non-Guarantees。

## 4. 发布前扫描摘要与最终门禁（Release Gate Checklist）

### 4.1 M31 裁决与原始扫描发现

M31 冻结分命令退出码、完整 `SERVER_NOT_READY` 语义和既有 Exit 6。TLS 的在线探测失败与离线漂移分别冻为 4 和 2，当前独立预检边界进入 Non-Guarantees。`default.deny` 保留具体规则及裸通配拒绝。`hub` 转为保留退出码的隐藏兼容入口。现行契约由 v1.0.0 规格统一索引。以下为扫描基线的原始发现。

1. **阻断冻结：退出码与错误码需按触发条件写明。** `INV-23` 和实现区分账本命令 Exit `5` 与 `wrap` Exit `3`。`-32007` 是 `SERVER_NOT_READY`，挂起审批作废只是适用场景之一。`0–5` 表还漏掉现有信任门禁 Exit `6`。把这些分支写进同一索引，并对每个命令保存实测快照。否则自动化会把暂未就绪、错误配置和损坏账本混为一谈。见 [安全不变量](SECURITY_INVARIANTS.md#L83)、[退出码定义](../src/drongo/config/errors.py#L5)、[协议错误定义](../src/drongo/protocol/errors.py#L18)。
2. **阻断冻结：区分离线 L2 漂移与在线 TLS 探测失败。** v0.3 GT-50 汇总行把 TLS 失配列为 Exit `2` / `-32002`，实际 Golden Test 对错误 SPKI 的在线 `lock` 断言 Exit `4`，对 HTTP 3xx 的在线 `verify` 同样断言 Exit `4`。`verify` 的代码也将没有先触发离线漂移门禁的 TLS 探测异常归入在线探测失败。离线配置或锁证据比对漂移仍为 `2`。当前 SPKI 验证走单独的预检握手，HTTP 客户端另建连接。发布前须决定是否要求实际请求连接也绑定 SPKI，并使规范、错误映射与 CI 验证一致。见 [GT-50 规格](SPEC-v0.3.md#L294)、[GT-50 测试](../tests/golden/test_gt50_tls_redirect_and_redaction.py#L31)、[`verify` 返回逻辑](../src/drongo/cli/verify.py#L248)、[SPKI 预检](../src/drongo/transport/remote_http.py#L157)。
3. **阻断冻结：`default.deny` 的规范约束与运行时可接受输入不同。** v0.2 和 INV-01 要求 `[]`，加载器只拒绝默认 Profile 的通配 `*`，因此诸如 `deny: ["server.write"]` 的既有更严规则可用。建议先确定是否保留兼容接受行为，避免升级拒绝现有配置，并补齐定向测试。见 [v0.2 规格](SPEC-v0.2.md#L72)、[INV-01](SECURITY_INVARIANTS.md#L13)、[配置解析](../src/drongo/config/loader.py#L852)。
4. **待清理：`drongo hub` 仍公开显示并用 Exit `0` 打印过时规划。** 真实守护进程入口为 `drongo daemon`。建议为 `hub` 提供明确的迁移指引与废弃口径，签收前决定保留兼容入口的期限，并同步调整 wheel 冒烟与历史测试引用。否则脚本可把占位退出误当作守护进程可用。全部引用见附录 A。
5. **待整理：历史规格叠加缺少一张现行契约索引。** v0.1 的二态策略、v0.2 的仅一次性审批、v0.4 的 SQLite v2 和 v0.3 的无历史 SSE 重放均是对应版本的描述。v0.6.0 已引入三态下的租约、SQLite v3 与有限重放，`CHANGELOG.md` 与实现一致。架构正文仍写十模块，安全不变量的旧表也写十模块，现行检查器为十一模块。保留原史料，在 v1.0.0 统一索引标注适用版本、替代条款和 `httpx` 的实际域边界。见 [架构](ARCHITECTURE.md#L30)、[历史 SQLite v2](SPEC-v0.4.md#L33)、[现行 SQLite v3](SPEC-v0.6.0.md#L74)、[发布记录](../CHANGELOG.md#L3)和[威胁模型增量](THREAT_MODEL.md#L177)。

### 4.2 v1.0.0 发布门禁

- [x] M31 按 §4.1 固化兼容裁决与 `hub` 迁移策略。
- [x] M32 的 GT-99 / GT-100 验证 CLI、机器 JSON、错误码和旧版配置兼容。GT-98 继续覆盖 v0.5.0 锁与 SQLite v2 迁移。
- [ ] 在真实 Linux `bwrap` 与 macOS Seatbelt 上分别持续浸泡。覆盖高并发租约、刷新轮换、断线重放、进程退出与重启、队列和 TTL 清理、文件权限、防护策略及资源回收。记录操作系统、后端版本、时长、请求量和失败数。
- [ ] 在隔离副本完成 `v0.5.0 → v1.0.0` 与 `v0.6.0 → v1.0.0` 升级矩阵。核验配置、工作区规则、锁哈希、审批、租约、执行账本、`UNKNOWN`、有效重放游标与权限。验证损坏、未来 Schema 和迁移中断均拒绝破坏性恢复。
- [x] Fedora 45 / bubblewrap 0.13.1 上，Python 3.12.14 与 3.13.15 各连续两遍全量通过。每遍 1174 通过，3 项原生 Seatbelt 用例跳过。
- [ ] 候选 SHA 的 Ubuntu 3.12 / 3.13、macOS 3.12 / 3.13 四组正式 CI 全绿。检查日志确认真实 `bwrap` 和 Seatbelt 用例执行与通过，完整回归 GT-01–GT-100。
- [x] 本地依赖检查通过，运行时四项依赖、`httpx` 域、十一模块 DAG、策略零 I/O 均保持约束。静态核对工作流 Action 固定 SHA、矩阵与发布权限。
- [ ] 版本元数据、版本输出、锁同步与发布说明一致。构建 wheel / sdist，检查包清单包含预期入口且无 `.db`、`.sock`、`.token`、`.sb`、密钥、缓存和临时文件。用隔离环境安装 wheel 并对稳定命令冒烟。
- [ ] 维护者批准且同一候选 SHA 的四组 CI 通过后创建 Tag。核对本地 `dist/`、Actions 下载归档与正式 PyPI 元数据的完整 64 位 SHA-256，wheel 和 sdist 分别三方一致。发行后以官方索引安装并验版本和核心入口。

## 附录 A：占位入口与关键字扫描

使用 `rg` 在 `src/drongo/cli/` 与 `docs/` 搜索 `hub`、`NotImplementedError`、`experimental`、`stub`、`placeholder`、`not implemented` 及中文同义词，并在 `src/`、`scripts/`、`tests/`、`docs/` 交叉查询引用。行号对应 v0.6.0 基线。

| 文件与行号 | 命中与判定 |
| --- | --- |
| [`src/drongo/cli/main.py:2`](../src/drongo/cli/main.py#L2)、[`:62`](../src/drongo/cli/main.py#L62)、[`:407`](../src/drongo/cli/main.py#L407)、[`:629`](../src/drongo/cli/main.py#L629) | `hub` 的模块简介、占位提示、子命令帮助和实际分派。分派只打印提示，返回 `0` |
| [`scripts/smoke_wheel.sh:39`](../scripts/smoke_wheel.sh#L39)、[`:41`](../scripts/smoke_wheel.sh#L41) | 安装冒烟主动调用 `hub` 并断言 `not implemented`，退役时需更新 |
| [`tests/golden/test_m04_wrap_session_and_cli.py:1`](../tests/golden/test_m04_wrap_session_and_cli.py#L1)、[`:5`](../tests/golden/test_m04_wrap_session_and_cli.py#L5)、[`:288`](../tests/golden/test_m04_wrap_session_and_cli.py#L288)、[`:369`](../tests/golden/test_m04_wrap_session_and_cli.py#L369) | 历史验收测试的说明、分组和实际调用，保护原占位行为 |
| [`docs/SPEC-v0.1.md:68`](SPEC-v0.1.md#L68)、[`:110`](SPEC-v0.1.md#L110)、[`:364`](SPEC-v0.1.md#L364)、[`:430`](SPEC-v0.1.md#L430) | 历史子命令、隔离规划、占位验收和早期模块范围 |
| [`docs/ARCHITECTURE.md:30`](ARCHITECTURE.md#L30)、[`:108`](ARCHITECTURE.md#L108)、[`docs/DEVELOPMENT_PLAN.md:23`](DEVELOPMENT_PLAN.md#L23)、[`docs/ACCEPTANCE_TESTS.md:135`](ACCEPTANCE_TESTS.md#L135) | 项目架构、M04 里程碑和验收仍引用占位行为 |
| [`docs/SPEC-v0.3.md:37`](SPEC-v0.3.md#L37)、[`ADR-011:7`](adr/ADR-011-scoped-lease-approvals-and-multi-client-adapters.md#L7) | M12 的 daemon 过渡期说明与 M17 的客户端注册说明，均为历史阶段 |
| [`tests/mock_mcp.py:335`](../tests/mock_mcp.py#L335)、[`tests/unit/test_integrity_tools.py:185`](../tests/unit/test_integrity_tools.py#L185)、[`:190`](../tests/unit/test_integrity_tools.py#L190)、[`tests/unit/test_protocol.py:92`](../tests/unit/test_protocol.py#L92)、[`tests/golden/test_gt25_unauthorized_client_methods.py:51`](../tests/golden/test_gt25_unauthorized_client_methods.py#L51) | `experimental` 为协议能力字段测试，未发现对外实验性命令 |
| [`src/drongo/runtime/stub.py:47`](../src/drongo/runtime/stub.py#L47)、[`docs/SPEC-v0.1.md:359`](SPEC-v0.1.md#L359) | 零工具、缺锁和漂移存根是既有 Fail-Closed 行为，不能作为未完成代码删除 |
| [`src/drongo/cli/probe.py:245`](../src/drongo/cli/probe.py#L245)、[`src/drongo/cli/servers.py:88`](../src/drongo/cli/servers.py#L88) | `placeholder` 指配置变量解析。文档中的路径、摘要占位符同类，不构成未完成入口 |
| [`src/drongo/sync/adapters/base.py:175`](../src/drongo/sync/adapters/base.py#L175)、[`docs/SPEC-v0.4.md:45`](SPEC-v0.4.md#L45) | `pi` 有显式拒绝保护。缺少已核实扩展 schema 属于已记录的支持边界 |

`tests/unit/test_sync_cli.py:135,143,151,159` 的 `tool hub` / `tool-hub` 是导入时的名称规范化夹具。扫描范围未发现 `NotImplementedError`。

## 附录 B：TODO / FIXME / XXX 逐项记录

执行 `rg -ni --hidden '\b(TODO|FIXME|XXX)\b' src scripts tests docs`，退出码 `1`、输出为空，**无待记录的独立待办标记**。补充子串扫描只命中 [`scripts/smoke_wheel.sh:10`](../scripts/smoke_wheel.sh#L10) 的 `mktemp` 模板 `XXXXXX`，为目录随机后缀。中文 `待办`、`待清理` 搜索也无命中。§4.1 的实际清理项由契约交叉核对得出。

**扫描基线说明**：附录保留 v0.6.0 静态审查证据，M31 裁决与候选门禁以 §4 为准。
