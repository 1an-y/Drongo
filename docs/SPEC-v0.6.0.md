# Drongo v0.6.0 增量规格

## 1. 背景与目标

v0.6.0 继承已发布的 v0.5.0 基线 `a1abf48093d35c5d388b6a2a758601aa2a7306bd`。继续遵守供应链锁定与完整性校验、审批租约、`-32010`（`EXECUTION_STATE_UNKNOWN`）崩溃闸门、参数级策略和本地 stdio 上游的 OS 进程沙箱契约。基线详见 [v0.5 规格](SPEC-v0.5.md)和[安全不变量](SECURITY_INVARIANTS.md)。

本版本补齐远程 MCP 的 OAuth 2.1 认证与 Streamable HTTP SSE 断线恢复，为 v1.0.0 契约冻结做准备。已经确认两个交付边界：OAuth 登录同时支持环回回调和手动输入，下游 SSE 重放窗口持久化到 `state.db`，有效窗口跨 `drongod` 重启保留。

本规格冻结 v0.6.0 增量契约。未修订的条文继续适用。

## 2. 全局红线与架构不变量

- **依赖与模块边界**：运行时依赖固定为 `httpx`、`pyyaml`、`rfc8785`、`tomlkit`。`httpx` 直接导入收口在 `transport/`，受控 CLI 认证辅助模块通过传输接口发起请求。`scripts/check_dependencies.py` 继续强制校验 11 模块依赖 DAG。
- **策略纯函数**：`policy/` 与 `path_under` 保持零磁盘、网络 I/O，路径判断继续采用词法语义。OAuth 令牌状态与单飞刷新锁归入传输和认证运行路径，SSE 接续由 `transport/` 和 `runtime/` 协作，重放表由既有 `storage/` 管理。本文的状态层指 `storage/` 与 `state.db`，沿用现有模块划分。
- **凭据保护**：`client_secret`、`access_token`、`refresh_token` 及登录阶段的授权码和 PKCE verifier 禁止出现在 `drongo.yaml`、`drongo.lock`、`.sb`、`audit.jsonl`、重放载荷、CLI 输出与诊断日志。配置只保存引用和非敏感参数。凭据严禁以明文落盘，文件型凭据存储权限必须为 `0600`。M27 冻结凭据存储接口、可用后端与密钥来源。
- **传输与认证 Fail-Closed**：远程 MCP 与 OAuth 端点强制 HTTPS，保留已有的 HTTP 3xx 禁止跟随规则和已配置的 TLS SPKI 钉扎。浏览器交互的本地授权码回调限定在 `127.0.0.1`。未授权、令牌过期且刷新失败、或服务端返回撤销信号 `invalid_grant` 时阻断；重新登录由操作者显式发起。禁止静默弹窗或降级为无认证请求。
- **执行语义**：授权、刷新与重放均继续受完整性校验、参数策略、租约和 `UNKNOWN` 闸门约束。保留远程与本地进程边界，沙箱仍只适用于本地 stdio。已发送且结果未知的工具调用继续由账本和人工处置流程管理。

## 3. 远程 MCP OAuth 2.1 授权与刷新

### 3.1 配置模型

远程 `streamable_http` / `sse` 服务通过 `servers.<name>.oauth` 配置 OAuth。本地 stdio 服务声明该块时配置期拒绝。

| 字段 | 契约 |
| --- | --- |
| `enabled` | 启用该服务的 OAuth 认证。旧配置缺省时保留原有认证行为 |
| `issuer` | HTTPS 授权服务器标识，用于绑定登录及刷新所使用的授权服务器 |
| `client_id` | OAuth 客户端标识，使用 `env:VAR_NAME` 引用 |
| `client_secret` | 可选，使用 `env:VAR_NAME` 引用。使用 PKCE `S256` 的公开客户端可以省略 |
| `scopes` | 请求的 OAuth scope 集合。以规范化的集合计算刷新锁所需的 `scope_hash` |
| `token_store` | 凭据存储引用。文件型存储必须为 `0600` 且零明文凭据落盘 |
| `refresh_margin_sec` | 到期前触发刷新的提前量，单位为秒 |

### 3.2 显式双模式登录

`drongo auth login` 优先启动绑定 `127.0.0.1` 的临时回调监听器接收授权码。无图形界面、SSH 会话或回调超时时，可手动粘贴授权码或完整回调 URL，使用同一次登录对应的客户端、redirect URI 与 PKCE `S256` 参数完成授权码交换。回调和手动输入携带的 `state` 必须绑定当前登录尝试并校验。M27 冻结裸授权码模式的输入与关联规则、回调超时和安全错误输出。

`drongo auth status` 报告可用、过期或需要重新登录等状态，输出仅包含非敏感元数据。`drongo auth logout` 清除本地凭据与有效认证状态，具体远端撤销行为由 M27 冻结。

### 3.3 单飞刷新

按 `(server_name, scope_hash)` 使用异步互斥锁协调同一运行实例中的并发刷新。等待方在取锁后重查令牌状态和版本。多个会话同时命中过期、刷新提前量或同一令牌版本下的 `401` 时，共用一次 `refresh_token` 请求的结果。刷新成功后发布新令牌状态，等待方使用新状态继续。`invalid_grant` 立即标记失效，等候者收到一致的认证失败，后续调用直接阻断，直至操作者重新登录。刷新请求的协调与原工具调用的派发分别处理，仍遵守 `-32010`。

## 4. Streamable HTTP SSE 断线接续与有界重放

### 4.1 上游接续

`transport/` 按远程 MCP 会话和流记录最近已接收的 SSE `id`。断线后通过对应流的恢复请求发送 `Last-Event-ID`，沿用原有的会话路由、认证和 TLS 校验。服务端不支持重放、响应 `410 Gone`、重置流或无法恢复窗口时，向会话报告显式错误。已派发请求若无法确认执行结果，继续记录 `UNKNOWN`。恢复事件流只补接事件，不重新发送原始 `tools/call`。

### 4.2 下游 SQLite 持久化与重启恢复

在既有 `state.db` 中建立独立的 SSE 重放表。每条事件至少记录 `stream_id`、`session_id`、流内单调递增的 `event_id`、事件类型、脱敏载荷和时间戳。可重放事件须先完成脱敏并持久化，再向客户端发布。重启后，`drongod` 重新校验下游鉴权与会话、流的归属，从合法的 `Last-Event-ID` 之后按序补发有效窗口内的事件。会话和流之间的事件不可相互读取，恢复仅覆盖已确认的历史事件，执行中的请求继续由既有账本管理。

### 4.3 窗口限制与错误返回

按最大保留条数与 TTL 约束重放窗口，清理策略同时覆盖数据库和 WAL 增长。重放前检查保留范围与游标归属。游标被淘汰、已过期、不存在或属于其他会话或流时，返回明确的重放失效错误，同时避免披露其他会话的存在。M27 冻结 Schema、索引、保留上限、迁移和错误契约，M29 验证实际清理与超窗行为。

## 5. 里程碑与 Golden Tests

按 M27 → M28 → M29 → M30 顺序执行。每个里程碑以对应 Golden Tests、依赖检查及既有回归通过为门禁。

| 里程碑 | 交付物 | Golden Tests |
| --- | --- | --- |
| **M27** | 冻结 `docs/SPEC-v0.6.0.md` 与 `ADR-014`。扩展 `oauth` 配置模型、`0600` 凭据存储接口与 `state.db` 有界 SSE 重放表 Schema | **GT-91** 验证 OAuth 配置、远程传输约束、凭据引用及存储安全。**GT-92** 验证重放表 Schema、升级迁移及旧数据保留 |
| **M28** | 实现 OAuth 2.1 PKCE `S256` 双模式登录、`drongo auth login/status/logout`、并发单飞刷新及 `invalid_grant` 阻断 | **GT-93** 验证高并发只刷新一次。**GT-94** 验证失败或撤销后阻断、重新授权恢复及凭据无泄露。双模式、状态查询和登出另有专项测试 |
| **M29** | 实现上游 `Last-Event-ID` 断线接续、下游 SQLite 持久化重放及 TTL 和条数清理 | **GT-95** 验证上游恢复请求头、按序接续及下游跨重启重放。**GT-96** 验证超窗、脱敏、会话隔离与有界清理 |
| **M30** | 集成 OAuth、SSE 重放与 `param_rules`、租约、`-32010` 和 OS 沙箱，完成 v0.5.0 升级兼容回归。Ubuntu 和 macOS 各跑 Python 3.12、3.13 全量 CI，四组全绿后完成文档、`0.6.0` 版本收口与发布验证 | **GT-97** 验证认证与接续下的参数策略、租约、崩溃闸门、脱敏和沙箱协同。**GT-98** 验证 v0.5.0 配置、锁文件和持久化状态的升级兼容 |

## 6. 存储与协议细则

- `oauth.enabled` 默认 `false`。声明 OAuth 时要求 `issuer` 和 `client_id`，`scopes` 默认空集，`token_store` 默认 `default`，`refresh_margin_sec` 默认 60。`token_store` 是存储标签，取 1–64 个 ASCII 字母、数字、下划线或连字符。OAuth 启用时拒绝配置静态 `Authorization`。L1 绑定规范化的 OAuth 声明与凭据引用，旧配置的 L1 不变。
- 凭据文件位于状态目录的 `oauth/`（`0700`），从 `DRONGO_OAUTH_STORE_KEY` 接收 32 字节随机值的十六进制表示。使用主机 OpenSSL 的 AES-256-CTR 与 PBKDF2、独立 HMAC-SHA-256 密钥及服务绑定，解密前验证完整性。缺少密钥、主机工具不可用或权限/密文不符时拒绝。凭据文件原子替换，权限 `0600`。密钥应由外部凭据管理器注入。
- SQLite Schema v3 事务性迁移 v1/v2，保留历史。全库保留最新 1024 条事件，TTL 300 秒，单条脱敏载荷上限 256 KiB。记录 ID 递增且不复用。读写时清理过期与超量记录，daemon 运行期间周期清理。保留窗口不改变 `UNKNOWN` 的持久化期限。
- 登录交换仅接受绑定当前尝试的授权码。完整回调 URL 必须匹配环回 redirect URI 与 `state`。裸授权码通过同一事务的 verifier 绑定，直接从用户终端无回显读取。登出清除本地认证状态。
- 下游重放游标失效返回 HTTP `410`，事件仅在原会话和流内可见。进程重启后恢复的是历史 SSE 事件，尚未完成的 JSON-RPC 派发仍适用原账本的恢复语义。
- `drongo auth login SERVER_NAME --manual` 直接使用手动输入。预配置 issuer 的 RFC 8414 元数据必须精确匹配 issuer 且声明 `S256`，交互及换币端点须同 issuer 源。机密客户端使用元数据中声明的 `client_secret_post`。后台刷新失败保留失效标记。HTTP 401 触发刷新，安全读取可重试一次，已发送的 `tools/call` 不重发。
