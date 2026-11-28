# Drongo 技术规格书（SPEC-v0.3.0 — M12 Freeze）

> **版本**：`v0.3.0`（随 `M12` 冻结）。本文定义相对于 [`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线）与 [`SPEC-v0.2.md`](SPEC-v0.2.md)（v0.2.0 冻结基线）的**增量**；未被本文修订的接口、安全不变量与验收契约继续适用。本文中的 **MUST**、**MUST NOT**、**SHOULD**、**MAY** 遵循 RFC 2119 语义。
>
> **冻结与实现的节奏**：§1 ~ §11 在 `M12` 一次性冻结；§7 的配置与纯校验、§2.6 的远程 L1/L2 与池键计算在 `M12` 实现，§2.1 ~ §2.5、§3 ~ §6 自 `M13` 起按 §9 的里程碑逐项实现。

## 0. 主题与范围

`v0.3` 的主题是**常驻守护与远程上游（Persistent Daemon & Remote Upstreams）**：把代理从“单机 stdio、按调用启动”扩展为三块能力——**远程 HTTP/SSE 上游传输**、**`drongod` 本地守护进程与四级实例池**、**渐进式工具发现**。在提供这三块能力的同时：

* 完全保留 `v0.1` / `v0.2` 的单机、无头形态与全部安全治理（三态策略、审批、台账、出口脱敏）；
* 第三方依赖唯一放宽一项：`httpx`，且**仅授权用于远程上游客户端传输**；下游 `drongod` 服务端零新增依赖；
* OS 进程沙箱（`sandbox-exec` / `bubblewrap`）继续留给 `v0.5`。

---

## 1. 继承与四条架构红线

### 1.1 依赖准入的唯一放宽：`httpx` 仅用于远程上游

* 运行时第三方依赖白名单自 `M12` 起更新为 **`['httpx', 'pyyaml', 'rfc8785', 'tomlkit']`**（`pyproject.toml`、`uv.lock` 与 `scripts/check_dependencies.py` 三处一致），测试依赖仍只有 `pytest`、`pytest-asyncio`。
* `httpx` **MUST** 仅被 `transport/` 模块（远程上游客户端 `transport/remote_http.py`，`M13` 起落地）导入；`drongod` 的下游服务端（UDS 监听与可选环回 Streamable HTTP）**MUST** 仅用标准库 `asyncio` 及配套标准库（`socket`、`hashlib`、`secrets` 等）实现，**零新增依赖**。
* `scripts/check_dependencies.py` 的其余检查**只增不减**：十模块 DAG、`policy` 纯函数零 I/O、`preexec_fn` 禁令、`AuditSink`/`StateStore` 分离全部原样。`M13` **MUST** 在落地 `remote_http.py` 的同一里程碑把 `httpx` 加入 `transport` 模块的第三方白名单；`M12` 阶段无任何模块导入 `httpx`，全局白名单先行准入。

### 1.2 十模块边界与物理分离不变

十模块单向 DAG、`policy/` 纯函数零 I/O、`storage/audit.py` 与 `storage/state` 域（含 `sqlite_state.py`）物理分离、`start_new_session=True` + 进程组两级回收、**严禁 `preexec_fn`**，全部原样继续适用。`v0.3` 不新增子包；新增文件落在既有模块内（§12）。

### 1.3 `drongo wrap` 双形态兼容

`drongo wrap` **MUST** 同时兼容两种数据面形态，由互斥标志选择，省略标志时自动探测：

* 默认：尝试附着 `${DRONGO_STATE_DIR}/drongod.sock`。仅当 socket 不存在或连接被拒绝时回退为独立直连。对端身份校验失败、连接超时或守护进程拒绝附着时返回 Exit Code `3`。
* `--standalone`：与 `v0.1` / `v0.2` 完全一致——wrap 进程直接启动并独占上游，进程退出即回收；
* `--require-daemon`：wrap 作为瘦代理，上游实例由 `drongod` 按 §4 的池化策略供给；守护进程不存在、不可达或对端身份校验失败时 **MUST** Fail-Closed 拒启（Exit Code `3`），**MUST NOT** 静默落回 `--standalone`。

`M12` 阶段 `drongod` 尚未实现：传入 `--require-daemon` **MUST** 得到明确的 Fail-Closed 错误（Exit Code `3`），与 §2.6 的远程过渡期兜底同一原则。

### 1.4 完整性模型对远程上游不降级

远程上游与 `stdio` 上游适用同一 L1–L4 完整性模型、同一 `ServerRuntimeState` FSM、同一三态策略/审批/台账/出口脱敏管线。**MUST NOT** 为远程上游提供任何“跳过校验”的捷径；`M12` 起尚未接入的远程运行路径一律显式 Fail-Closed（§2.6）。

---

## 2. 远程上游传输与完整性模型（`M13` 实现；L1/L2 与配置自 `M12`）

### 2.1 传输与 URL 规则

| 字段 | 约束 |
| --- | --- |
| `transport` | `stdio`（默认）\| `streamable_http`（首选）\| `sse`（兼容）。字段可省略，省略即 `stdio` |
| `url` | 仅远程传输必填；`stdio` 配置中出现 **MUST** 报 Exit Code `3` |
| 默认强制 `https://` | `http://` 明文远端 **MUST** 立即 Fail-Closed（Exit Code `3`）；仅在 Server 级 `allow_insecure_http: true` 显式豁免且 URL 主机为环回地址（`127.0.0.1` / `localhost` / `::1`）时放行；非环回 `http://` 永不放行 |
| URL 规范化 | L1 哈希与运行时连接统一使用规范化 URL：scheme 与 host 小写；省略默认端口（`https` 443 / `http` 80）；丢弃 fragment；空 path 补 `/`；query 与百分号编码字节原样保留 |
| userinfo 禁止 | URL **MUST NOT** 含 `user:password@` 形式的 userinfo；凭据一律走 `secrets` |
| 重定向禁止 | 远程客户端 **MUST NOT** 跟随 HTTP 3xx 重定向（防 SSRF 与钉扎绕过）：收到 3xx 视为上游失约，按探针失败 / 会话漂移处理。**不提供**任何允许重定向的配置开关 |

### 2.2 远程鉴权与静态 headers

* `headers`：静态请求头映射（键为 RFC 7230 token 字符集，值非空字符串）。**MUST NOT** 用静态 headers 承载凭据——凭据一律走 `secrets`。
* 远程 `secrets`：沿用 `env:<VAR>` 引用语法，但**目标键名是 HTTP header 名**（如 `Authorization`）。运行时把解析出的值注入对应请求头，值仅驻留内存。`secrets` 与 `headers` 键名冲突 **MUST** Exit Code `3`。
* **远程鉴权密钥自动并入出口脱敏**：与 `v0.2` §7 一致，注入给远程上游的每个 `secrets` 值及其 Base64 / URL 编码变体，在 `tools/call` 响应出口被替换为 `[REDACTED:SECRET:KEY_NAME]`；审计只记变量名与命中次数。
* 静态 `headers` 值在 CLI 输出与审计中沿用 `INV-17` 的掩码规则。

### 2.3 远程 L1 规范哈希（`M12` 实现）

远程上游的 `l1_launch_hash` **MUST** 对以下 payload 做 RFC 8785 JCS 规范化后取 `sha256:<hex>`，且 **MUST NOT** 包含任何密钥明文或主机展开后的绝对路径：

```json
{
  "transport": "streamable_http",
  "url": "<规范化后的原始未展开 URL 字符串>",
  "headers": {"<按字典序排序的静态 header 名>": "<原始未展开值>"},
  "secrets": {"<按字典序排序的 header 名>": "env:<引用名>"},
  "tls": {"ca_bundle": "<原始未展开路径>", "tls_spki_sha256": "sha256:<64hex>"},
  "protocol_versions": ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]
}
```

`tls` 子对象仅在对应字段配置时出现；`stdio` 上游的 L1 payload 保持 `SPEC-v0.1.md` §4.1 定义不变（不含以上新增字段），两条路径共用同一 `jcs_sha256` 规范化函数。

### 2.4 TLS 策略与远程 L2（`M12` 落模型，`M13` 在线校验）

* 默认信任系统 CA 与现代 TLS 栈；**可选** `tls_spki_sha256`（对叶子证书 DER 形式 SubjectPublicKeyInfo 的 `sha256:<64hex>` 钉扎）与 `ca_bundle`（自定义 CA 包路径，允许 §3.1 占位符白名单展开）钉扎。
* 锁文件在 `l2` 载荷内记录远程信道证据（§8）：`tls_spki_sha256`、`ca_bundle_sha256`（bundle 文件内容的 `sha256:<64hex>`）与 `server_info`（锁定时上游 `initialize` 返回的 `serverInfo` 名称为键的字符串映射，如 `{"name": "...", "version": "..."}`）。
* `stdio` 上游 **MUST NOT** 配置 `tls_spki_sha256` / `ca_bundle`（Exit Code `3`）；远程上游配置了钉扎时，在线会话（`M13`）**MUST** 校验叶子证书 SPKI / CA 链，失配即拒绝建立会话；离线（`M12` 起）失配表现为 L2 漂移（Exit Code `2`）。
* 诚实标注：四级 `guarantee` 描述的是**代码供应链**；远程 TLS 钉扎是**信道完整性**证据，记录在 L2 载荷但**不改变** `guarantee` 等级。远程上游在 `M12`/`M13` 仅 `dev_unpinned` 可被实际支撑（无本地包解析语义），`version_pinned` / `artifact_pinned` 声明按既有 `ensure_lockable` 规则判为无证据并拒绝锁定。

### 2.5 远程断流与 `UNKNOWN` 的一致语义

远程上游的非幂等调用与 `stdio` 完全同构：`DISPATCHED` 发前落盘 → 响应回包收口。**POST 已发出后**的网络超时、连接断开、SSE 流中断，**MUST** 保守保持 `DISPATCHED`，由崩溃清扫转 `UNKNOWN` 并以 `-32010` 阻断同参重试；**MUST NOT** 将“请求可能已到达远端”的不确定性降级为自动重试。

### 2.6 过渡期 Fail-Closed 兜底（`M12` 实现，`M13` 起退役）

> **状态**：本节约束自 `M13` 起退役——远程数据面（`transport/remote_http.py`）已落地，
> `wrap` / `lock` / `plan` / 在线 `verify` / `trust server` 对远程上游执行真实的在线探测与会话代理。
> 保留本节条文作为 `M12` 过渡期行为的历史记录；其中「`--require-daemon` / `sync --endpoint` 传入即
> Exit `3`」两条继续有效（`M14`/`M15` 落地）。

在远程数据面（`M13`）落地前，以下运行路径遇到 `transport != "stdio"` 的 Server **MUST** 给出明确错误并拒绝执行，**MUST NOT** 静默忽略或落回 `stdio`：

| 路径 | `M12` 行为（已退役） | `M13` 起实际行为 |
| --- | --- | --- |
| `drongo wrap <server>` | Exit Code `3`，错误信息指明远程传输类型与“M13 落地” | 端到端代理远程 MCP（FSM/策略/审批/台账/出口脱敏全管线） |
| `drongo lock` / `drongo plan` 在线探测 / `drongo verify`（在线段） | 记失败不联网（`lock` 返回 `3`；`plan` 按探针失败契约返回 `4`；`verify` 返回 `3`） | 经 `remote_http` 完成握手、`server_info` 采集与全分页 `tools/list` L3 校验 |
| `drongo trust server <name>` | Exit Code `3` | 授权远程探针；不登记本机执行体钉扎（无本地可执行体） |
| `drongo verify --offline` / `drongo tokens` / `drongo sync` | 正常工作（§8） | 不变 |

---

## 3. `drongod` 本地守护进程安全边界（`M14` 实现；契约自 `M12` 冻结）

### 3.1 UDS 权威通道

* 监听 `${DRONGO_STATE_DIR}/drongod.sock`，socket 文件强制 `0600`（目录 `0700`）。
* 每个连接 **MUST** 经 `SO_PEERCRED`（Linux）/ `getpeereid`（macOS）校验对端 UID；对端 UID 不等于守护进程 UID **MUST** 立即关闭连接，不读取任何字节。
* 启动时若同名 socket 文件已存在 **MUST** 拒绝启动并提示手工清理陈旧文件（防静默接管他人 socket）；正常退出 **MUST** 删除 socket 文件。
* 运行身份与 `drongo` CLI 相同（宿主机当前用户）；**不提供**跨用户共享。

### 3.2 可选环回 Streamable HTTP（默认关闭）

* 由 `daemon.http.enabled` 控制，默认 `false`；开启时绑定地址严格限定 `127.0.0.1` / `localhost`（配置 `0.0.0.0` 或任何非环回地址 **MUST** 立即 Exit Code `3`，无论 `enabled` 真伪——§7.1），绑定端口必填（1 ~ 65535）。
* 启动时生成 256 位随机 token，写入 `${DRONGO_STATE_DIR}/drongod.token`（`0600`，`umask 0077`）；每次 `daemon start` **MUST** 重新生成（旧 token 失效）。除 UDS 之外的每个 HTTP 请求 **MUST** 携带 `Authorization: Bearer <token>`，缺失或不匹配一律 `401`，不进入协议层。
* **防 DNS Rebinding**：`Host` 请求头 **MUST** 为 `127.0.0.1[:port]` 或 `localhost[:port]`，其余一律 `403`；`Origin` 请求头存在时 **MUST** 为 `null` 或同源环回值，其余 `403`。
* 会话标识沿用 MCP Streamable HTTP 的 `MCP-Session-Id` 请求头语义（服务端分配、客户端回传、未知会话 `404`）。
* 每个 daemon 最多保留 128 个 HTTP 会话，每会话最多 32 个待响应请求，且同一时间只允许一个 GET SSE 流。没有待响应请求或活动 GET 流的会话按 `idle_ttl_ms` 回收。SSE 重连建立新流，当前版本不重放历史事件。
* HTTP 明文仅允许环回，**MUST NOT** 提供 TLS 监听选项（需要加密隧道的用户经 SSH 隧道/本地转发）。

### 3.3 CLI 契约与生命周期

| 命令 | 职责 | 退出码契约 |
| --- | --- | --- |
| `drongo daemon start` | 校验配置 → 创建 UDS（及可选环回 HTTP）→ 前台服务直到 `SIGTERM`/`SIGINT`（`--detach` 写 pid 文件 `${DRONGO_STATE_DIR}/drongod.pid`（`0600`）并脱离终端） | `0` 成功，`3` 配置非法或 socket/token/pid 状态异常，`5` `state.db` 不可用 |
| `drongo daemon stop` | 经 UDS 请求优雅停机：停止接收新会话 → 扇出关闭池实例 → 删除 socket/token/pid | `0` 成功，`1` 未运行，`3` / `5` 同上 |
| `drongo daemon status` | 报告运行状态、监听端点、池内实例与各实例绑定会话数 | `0` 运行中，`1` 未运行，`3` / `5` 同上 |
| `drongo daemon reload` | 重读 `drongo.yaml`：新增 Server 池延迟创建；被移除/漂移 Server 的池按 §4.4 回收；已连接会话不断开 | `0` 成功，`1` 未运行，`3` / `5` 同上 |

所有守护进程输出走 stderr 与 `audit.jsonl`；token、密钥值与工具参数永不落日志（`INV-17`）。

---

## 4. 四级 `isolation` 实例池（`M12` 落池键，`M14`/`M15` 落运行时）

### 4.1 隔离级别

Server 级字段 `isolation`（`M12` 起强制校验，见 §7.2）：

| 值 | 池维度 | 语义 |
| --- | --- | --- |
| `per-session`（默认） | `session_id` | 每个客户端会话独占一个上游实例；会话结束回收 |
| `per-workspace` | `workspace_path`（`realpath(CWD)`） | 同一工作区的会话共享实例 |
| `per-profile` | `profile_name` | 同一用户 Profile 的会话共享实例 |
| `shared` | （全局） | 该 Server 在守护进程内单实例，跨会话/工作区/Profile 复用 |

### 4.2 池键防串权不变量（`M12` 实现纯函数）

实例池键 **MUST** 由纯函数推导，输入强制包含四元组 $(n, h_{L1}, f_{sec}, m)$ 与隔离维度值 $d$：

$$\text{pool\_key} = \text{JCS\_sha256}\{\, \text{server\_name}: n,\; \text{l1\_launch\_hash}: h_{L1},\; \text{secret\_fingerprint\_sha256}: f_{sec},\; \text{isolation}: m,\; \text{dimension}: d \,\}$$

* $f_{sec}$：对**解析后**的密钥值计算 `sha256`，即 $f_{sec} = \text{sha256}(\text{JCS}(\text{排序后 } [[key, \text{sha256}(value_{utf8})] \text{ 列表}))$——密钥明文值不进入池键或任何落盘结构，但**值一变指纹即变**。
* 派生规则：`per-session` → $d = \{\text{session\_id}\}$；`per-workspace` → $d = \{\text{workspace\_path}\}$；`per-profile` → $d = \{\text{profile\_name}\}$；`shared` → $d = \{\}$。缺失对应维度值 **MUST** 报 `ValueError`（编程错误，非配置错误）。
* **防串权断言**：即使 `isolation: shared`，$h_{L1}$、$f_{sec}$ 或 $n$ 任一变化都**MUST** 产出不同池键——L1 漂移的 Server 永不与旧实例共池；换过密钥的 Server 永不与旧凭据实例共池。

### 4.3 会话级治理隔离

审批单、`UNKNOWN` 台账、FSM 与漂移锁仍按**会话**归属（`v0.2` 语义不变）：共享实例 ≠ 共享治理状态。一个会话的 `tools/call` 永远以自己的会话身份走策略 → L3 → `UNKNOWN` 闸门 → 审批 → 台账管线，与实例来自哪个池无关。

### 4.4 池级完整性扇出与回收

* 池实例的完整性状态是**池级权威**：任一关联会话在共享实例上检出 L3/L4 漂移（或触发 `list_changed` 重检失败），**MUST** 扇出到该池全部关联会话——各自迁入 `REVERIFYING`/`DRIFT_LOCKED`（按各自 `on_drift`/`on_list_changed` 配置），并在途 `PENDING`/未派发 `APPROVED` 审批按 `v0.2` §5.6 批量作废。
* 回收：`idle_ttl_ms`（§7.1）内无任何绑定会话的实例 **MUST** 回收；有绑定会话或在途调用的实例**永不**回收。`per-session` 实例随会话关闭回收，不受 TTL 影响。

---

## 5. 渐进式工具发现（`M15` 实现；契约自 `M12` 冻结）

### 5.1 配置与语义

Profile 级字段 `discovery_mode`（§7.3）：`eager`（默认）\| `progressive`。工作区 `.drongo.yaml` **MUST NOT** 能设置该字段（不在允许键集合，未知键 Exit Code `3`）。

* `eager`：与 `v0.1`/`v0.2` 完全一致，`tools/list` 一次性返回经 $P_{\text{eff}}$ 过滤的全量工具。
* `progressive`：代理仍在会话建立时**全量抓取并完整 L3/L4 校验**全部工具（校验路径与 eager 零差异，**MUST NOT** 降级），但对客户端只暴露两个代理工具：
  * `drongo_search_tools`：参数为查询串与可选 limit；结果 **MUST** 只包含当前会话 $P_{\text{eff}}$ 判定非 `DENY` 的工具（`DENY` 不可搜索即不可见），命中信息来自已验证的 L3 定义；
  * `drongo_describe_tool`：参数为工具名；**MUST** 在 `structuredContent` 返回该工具**已验证**的原始定义对象，出口按既有规则脱敏。未命中脱敏时，定义保持与锁文件 L3 哈希一致，工具不在 $P_{\text{eff}}$ 非deny 集合时返回 `-32004`。
* `progressive` 模式下 `tools/list` **MUST** 只返回两个代理工具定义本身（受三态策略过滤）；真实工具对 `tools/call` 的可达性与 eager 完全一致（先策略后 L3）。
* 代理工具挂在虚拟命名空间 `drongo` 下：策略规则以 `drongo.drongo_search_tools` / `drongo.drongo_describe_tool` / `drongo.*` 书写；未命中 `allow` 时按内置默认 `DENY`——`progressive` 模式的用户 Profile 与所选工作区 Profile 均须用明确的 `drongo.*` 或对应工具规则显式放行。三态判定仍可将调用收紧为需要审批或拒绝。

### 5.2 `drongo tokens` 对比口径

`drongo tokens` **MUST** 同时输出两种口径并明确标注：`eager` 口径（既有定义：放行工具定义 JCS 字节估算）与 `progressive` 口径（两个代理工具定义的字节估算），说明 progressive 的节流来自“客户端上下文只见代理工具定义”，而**上游校验成本不变**。

---

## 6. CLI 契约与退出码增量汇总

在 `v0.1` §6 / `v0.2` §2 的表之上新增（`M12` 冻结契约，`M14`/`M15` 实现）：

| 命令 | 职责 | 退出码契约 | 实现里程碑 |
| --- | --- | --- | --- |
| `drongo daemon start [--detach]` / `stop` / `status` / `reload` | 见 §3.3 | 见 §3.3 | `M14` |
| `drongo wrap <server> [--profile <name>] [--standalone] [--require-daemon]` | 双形态数据面（§1.3）；两标志互斥 | 既有契约；`--require-daemon` 且守护进程不可用 → `3`（永不静默落回） | `M14`/`M15` |
| `drongo sync [--endpoint http://127.0.0.1:<port>]` | 把客户端条目指向 `drongod` 下游端点而非 `drongo wrap` 子进程；写入的条目 **MUST** 不含上游真实 URL 与任何明文密钥 | 沿用 `sync` 既有退出码 | `M15` |

`sync --endpoint` 与 `plan --endpoint` 接收带显式端口的环回 HTTP origin。生成的托管 URL 为 `<origin>/mcp/<server>`，Server 名称作为单个 URI 路径段编码。Bearer 凭据通过客户端另行配置。

`M12` 过渡期：`--require-daemon` 传入即 Exit Code `3`（明确“M14 落地”），`--endpoint` 传入即 Exit Code `3`（明确“M15 落地”）。

---

## 7. 配置模型增量（`M12` 实现）

### 7.1 `drongo.yaml` → `daemon` 块（可选；整块缺省 = 全部默认）

| 字段 | 必填 | 默认 | 校验 |
| --- | --- | --- | --- |
| `daemon.http.enabled` | 否 | `false` | 布尔 |
| `daemon.http.bind_host` | 否 | `"127.0.0.1"` | **MUST** 属于 `{"127.0.0.1", "localhost"}`；配置 `0.0.0.0` 或任何其他值 **MUST** 立即 Exit Code `3`（无论 `enabled` 真伪） |
| `daemon.http.bind_port` | `enabled: true` 时必填 | 无 | 1 ~ 65535 正整数 |
| `daemon.idle_ttl_ms` | 否 | `300000` | 严格正整数 |

未知键一律 Exit Code `3`；`drongod.sock` / `drongod.token` / `drongod.pid` 的路径由 `${DRONGO_STATE_DIR}` 固定派生，**不开放**配置。

### 7.2 Server 字段增量

| 字段 | 适用 | 默认 | 校验 |
| --- | --- | --- | --- |
| `transport` | 全部 | `"stdio"` | `stdio` \| `streamable_http` \| `sse` |
| `url` | 仅远程 | — | §2.1 规则；`stdio` 配置中出现即 Exit Code `3` |
| `headers` | 仅远程 | `{}` | 键为 RFC 7230 token；值非空字符串；支持占位符展开 |
| `secrets` | 全部 | `{}` | 语法不变（`env:<VAR>`）；远程语义下目标键名为 header 名（同一 token 校验）；与 `headers` 键名冲突 Exit Code `3` |
| `tls_spki_sha256` | 仅远程 | 无 | `sha256:<64hex>`；`stdio` 出现即 Exit Code `3` |
| `ca_bundle` | 仅远程 | 无 | 路径字符串，支持占位符；`stdio` 出现即 Exit Code `3` |
| `allow_insecure_http` | 仅远程 | `false` | 布尔；`stdio` 出现即 Exit Code `3` |
| `isolation` | 全部 | `"per-session"` | **MUST** 属于 `per-session` / `per-workspace` / `per-profile` / `shared`；`v0.2` 接受任意非空字符串的行为自 `M12` 收紧为四值枚举 |

远程配置中 `command` / `args` / `env` / `env_allowlist` **MUST NOT** 出现（Exit Code `3`）；`stdio` 配置中 `url` / `headers` / TLS 字段 / `allow_insecure_http` **MUST NOT** 出现（Exit Code `3`）。

### 7.3 Profile 字段增量

| 字段 | 默认 | 校验 |
| --- | --- | --- |
| `discovery_mode` | `"eager"` | `eager` \| `progressive` |

### 7.4 兼容性

* 所有新增字段可省略；省略时行为与 `v0.2` 完全一致（含 `isolation` 省略 = `per-session`、`discovery_mode` 省略 = `eager`、`daemon` 整块缺省 = HTTP 关闭）。
* 旧版程序读取含 `daemon` 等新键的配置会按未知键 Exit Code `3` 拒绝——不静默放宽，符合 `v0.1` §3 的既有约定。
* 配置 `schema_version` 保持 `"0.1"`：新增字段全部为可选增量，无破坏性 Schema 变更。

---

## 8. `drongo.lock` 模型增量（`M12` 实现）

* **`LOCK_SCHEMA_VERSION` 保持 `"0.1"`**。锁条目结构不变；远程增量全部落在各 Server 的 `l2` 映射内：
  * `l2.tls_spki_sha256`（可选，`sha256:<64hex>`）、`l2.ca_bundle_sha256`（可选，`sha256:<64hex>`）、`l2.server_info`（可选，字符串键值映射）。
  * 既有 `stdio` 锁条目（不含以上键）**MUST** 100% 兼容：解析、`diff_launch`、`diff_capabilities` 与 `verify` 行为逐字节不变；`tokens` 保留 eager 估算公式，并按 §5.2 输出 progressive 估算。
* 离线校验闭环（`verify --offline`）：L1 按远程 payload 重算比对；L2 比对含 TLS 证据——`tls_spki_sha256` 配置值与锁值失配、`ca_bundle` 内容哈希与锁值失配，均为 L2 漂移（Exit Code `2`）。
* `server_info` 由 `M13` 在线锁定时写入，是**上游自报证据、不可由配置推导**：离线 diff **MUST** 在两侧同时忽略该键（`stdio` 条目无此键，行为不变）；`M12` 的锁文件解析必须接受并校验该字段（字符串映射）。

---

## 9. `v0.3` 核心里程碑（`M12 → M16`）

延续 Spec-Driven 与单里程碑硬门禁节奏。

| 里程碑 | 阶段目标 | 核心交付 | 退出门槛 |
| --- | --- | --- | --- |
| **`M12`** | 规格冻结、依赖准入与配置/远程 L1-L2 基础 | 本文、`ADR-008`、`ADR-009`；`httpx` 准入（pyproject/uv.lock/check_dependencies）；`config` 增量（daemon/isolation/discovery_mode/远程字段）；`integrity` 增量（远程 L1、远程 L2 锁模型、池键纯函数）；过渡期 Fail-Closed 兜底 | `policy` 仍零 I/O；`GT-46`、`GT-47`、`GT-48` + 依赖边界校验；`v0.2` 全部 777 项测试零回归 |
| **`M13`** | 远程上游数据面 | `transport/remote_http.py`（httpx；streamable_http 首选 + sse 兼容；重定向禁令）；远程探针与 `wrap` 接入；TLS 钉扎在线校验；远程断流 `UNKNOWN` 语义；远程 secrets 出口脱敏 | `GT-49`、`GT-50`、`GT-51`、`GT-52` + 依赖边界校验 |
| **`M14`** | `drongod` 守护进程与实例池 | `cli/daemon.py`（UDS `0600` + `SO_PEERCRED`；可选环回 HTTP + token + Host/Origin 校验）；`runtime/pool.py`（四级池、池键消费、扇出作废、`idle_ttl_ms` 回收）；`wrap --standalone/--require-daemon` | `GT-53`、`GT-54`、`GT-55`、`GT-56` + 依赖边界校验 |
| **`M15`** | 渐进式发现与下游 Streamable HTTP | `drongod` 下游服务端（标准库；`MCP-Session-Id`）；渐进式发现（`drongo_search_tools` / `drongo_describe_tool`；完整 L3 校验不降级）；`drongo tokens` 双口径；`sync --endpoint` | `GT-57`、`GT-58`、`GT-59` + 依赖边界校验 |
| **`M16`** | `v0.3.0` 发布收口 | 双平台 CI（含远程环回测试矩阵）；`GT-60`；README / CHANGELOG；版本号升 `0.3.0` 并发布 | 全部 `GT-01` ~ `GT-60` 在双平台 Python 3.12 / 3.13 全绿；`uv build` 与隔离 wheel 冒烟通过 |

---

## 10. Golden Tests 验收契约（`GT-46` ~ `GT-60`）

编号、不变量与威胁的对应关系见 [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md) §4 与 [`THREAT_MODEL.md`](THREAT_MODEL.md) §6。

### 10.1 `M12`：配置门禁、池键与远程 L1/L2 闭环

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-46** | 配置 Fail-Closed 门禁 | 分别构造：`daemon.http.bind_host` 为 `0.0.0.0`、`192.168.1.10`、空串；`bind_port` 为 0 / 70000 / 非整数；`idle_ttl_ms` 为 0 / 负数 / 小数；远程 Server `url` 为明文 `http://` 非环回、明文 `http://` 环回但未开豁免、豁免开启但主机非环回、含 userinfo、未知 scheme；`isolation` / `discovery_mode` 非法取值；`stdio` Server 携带 `url` / TLS 字段 / `allow_insecure_http`；远程 Server 携带 `command` | 以上全部配置加载失败并返回 Exit Code `3`；合法环回 `https` 与带豁免的环回 `http` 加载成功；`isolation` / `discovery_mode` 省略时得到 `per-session` / `eager` 默认值 |
| **GT-47** | 池键防串权 | 对同一 Server 配置分别推导：四种 `isolation` 的池键；`shared` 下变更 `l1_launch_hash`、变更任一密钥值（引用不变）、变更 Server 名后的池键；`per-session` 缺 `session_id`、`per-workspace` 缺 `workspace_path`、`per-profile` 缺 `profile_name` | 四种隔离各产出稳定且互不相同的池键；`shared` 下三处任一变化都产出不同池键（密钥值变化即使引用名与 L1 完全不变也拆池）；缺失维度值抛 `ValueError`；池键为 `sha256:<64hex>` 且不含密钥明文 |
| **GT-48** | 远程配置与 `drongo.lock` L1/L2 校验闭环 | 锁定一个 `streamable_http` Server（含静态 headers、`secrets` 引用、`tls_spki_sha256` 与 `ca_bundle`）；以键序打乱的等价配置重算 L1；依次变更 `secrets` 引用名、`tls_spki_sha256`、`ca_bundle` 文件内容后执行 `verify --offline`；对 `v0.2` 既有 `stdio` 配置与锁文件跑全量 `verify --offline` / `tokens` / `wrap` | 打乱键序后 L1 哈希字节级一致（JCS）；三处变更分别触发 L1 或 L2 漂移（`verify --offline` 返回 `2`），错误信息指明漂移层；`stdio` 既有流程零回归（`v0.1`/`v0.2` 语义不变）；锁文件解析接受并校验 `l2` 内远程字段，格式非法即 `LockFileError` |

### 10.2 `M13`：远程上游数据面

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-49** | 远程传输与重定向禁令 | 环回测试服务器分别以 `streamable_http` 与 `sse` 提供协议端点；配置 3xx 重定向到另一环回端口 | 两种传输的探针、锁定与 `wrap` 会话全链路可用；3xx 响应导致探针失败 / 会话拒绝，**不发生**第二次连接，且无任何“允许重定向”开关 |
| **GT-50** | 远程 TLS 钉扎 | 以自签证书启动环回 TLS 端点：分别配置 `tls_spki_sha256` 正确值、错误值、`ca_bundle` 指向测试 CA 与无关 CA | 正确钉扎与正确 CA 通过全链路；SPKI 失配与错误 CA 拒绝建立会话（Exit `2` / `-32002`），失败先于任何协议字节发出 |
| **GT-51** | 远程断流保守转 `UNKNOWN` | 上游接受 POST 后不响应（或中途断开 SSE 流）；对非幂等工具发起调用后等待清扫 | 台账记录保持 `DISPATCHED` → 清扫转 `UNKNOWN`；同参重试返回 `-32010`；`state resolve` 后恢复常规判定 |
| **GT-52** | 远程 secrets 出口脱敏 | 远程上游在工具结果与错误消息中回显收到的 `Authorization` 头值（明文、Base64、URL 编码变体） | 全部被替换为 `[REDACTED:SECRET:KEY_NAME]`；审计 `EGRESS_REDACTED` 只含 header 变量名；`drongo.lock` 与审计中无密钥明文 |

### 10.3 `M14`：守护进程与实例池

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-53** | UDS 边界 | `daemon start` 后检查 socket 权限；以另一 UID 的进程连接 UDS；再次 `start` 于残留 socket 存在时执行 | `drongod.sock` 为 `0600`；跨 UID 连接被立即关闭且零字节读取；残留 socket 时拒绝启动（Exit `3`）不静默接管；正常退出删除 socket 文件 |
| **GT-54** | 可选环回 HTTP 边界 | 默认配置启动（HTTP 关闭）；开启后分别以正确 token、缺失 token、错误 token、伪造 `Host`、恶意 `Origin` 访问 | 默认关闭时无 HTTP 监听；开启后仅 `127.0.0.1`/`localhost` 可达；无 token / 错 token `401`，伪造 `Host` / 恶意 `Origin` `403`；`drongod.token` 权限 `0600` 且每次 `start` 轮换；配置 `0.0.0.0` 直接 Exit `3` |
| **GT-55** | 池隔离与会话治理隔离 | 以 `per-session` / `per-workspace` / `per-profile` 三种配置各起两个会话调用同一工具；对 `shared` 池的一个会话注入 `list_changed` 漂移 | 前三种按维度聚合实例数（`per-session` 两实例、另两种各一实例）；每个会话的审批与台账独立，互不串扰；`shared` 池漂移扇出到全部关联会话：各自进入漂移态、在途审批批量 `CANCELLED` |
| **GT-56** | `idle_ttl_ms` 回收 | `idle_ttl_ms = 1500`；会话 A 使用后关闭，等待 3 秒观察实例回收；会话 B 在 TTL 内新接入；另对在途调用保持的实例等待超 TTL | 空闲超时实例被回收；TTL 内重接入复用同一实例；绑定会话或在途调用的实例不被回收 |

### 10.4 `M15`：渐进式发现与下游端点

| 编号 | 验收项 | 前置条件与步骤 | 核心断言 |
| --- | --- | --- | --- |
| **GT-57** | 渐进式发现不降级 | `discovery_mode: progressive` 且策略放行 `drongo.*`；对 `drongo_search_tools` 搜索已放行与被 `DENY` 的工具；`drongo_describe_tool` 取已验证定义；会话期间触发 `list_changed` | 建立会话时仍全量 L3/L4 校验（审计含 `VERIFY_OK`）；`DENY` 工具不可搜索；describe 返回定义原文且哈希与锁一致；漂移时搜索与 describe 同步进入漂移态；未放行 `drongo.*` 时代理工具本身不可用 |
| **GT-58** | `wrap` 双形态 | 同一 Server 分别以默认、`--standalone`、`--require-daemon`（守护进程运行中 / 未运行）启动 | 未运行时默认与 `--standalone` 行为与 `v0.2` 逐字节一致；运行时默认附着；`--require-daemon` 运行中经池供给上游且会话治理不变；未运行时 Exit `3` 拒启，**永不**落回 standalone |
| **GT-59** | `sync` HTTP 端点模式 | `drongo sync --client claude_code --endpoint http://127.0.0.1:<port>` 后检查客户端配置文件；`drongo plan --endpoint` 预览 | 托管条目指向 daemon 端点（无 `drongo wrap` 子进程命令），**不含**上游 URL、headers 或任何密钥；既有所有权矩阵 / CAS / Journal 行为不变 |
| **GT-60** | `v0.2` 全量升级兼容 | 使用不含任何 `v0.3` 字段的 `drongo.yaml`、`.drongo.yaml`、`drongo.lock` 与既有 `state.db`，在 `v0.3` 程序下运行全命令面（未启动 daemon） | 行为与 `v0.2` 逐项一致（含审批、台账、出口脱敏）；`l1_launch_hash` 不变；`state.db` 零迁移冲突；daemon 缺省关闭时无任何新监听 |

---

## 11. 明确不保证项（`v0.3` 新增）

在 `v0.1` §1.2 与 `v0.2` §11 之外，`v0.3` 明确**不提供**以下保证：

1. **TLS 钉扎只覆盖被钉扎的连接**：`tls_spki_sha256` / `ca_bundle` 只约束 Drongo 自身发起的连接；不约束上游服务端证书轮换的可用性（钉扎失配即拒绝服务，是特性不是故障），也不约束上游向第三方发起的任何外联。
2. **`drongod` 是本机信任，不是加密边界**：UDS 与环回 HTTP 防的是同机其他账户与 DNS Rebinding；环回 HTTP 明文传输不提供机密性（本机 root 可见），需要加密的用户自行隧道。守护进程与 CLI 同 UID 运行，不做跨用户多租户。
3. **池共享不隔离上游进程内存**：`shared` / `per-profile` / `per-workspace` 实例是多会话共享的同一进程——上游若维护跨调用状态，会话之间在该进程内不可分；Drongo 治理状态（审批/台账/FSM）严格按会话隔离，但对上游进程内部状态不做任何承诺。
4. **渐进式发现是本地确定性检索**：`drongo_search_tools` 的匹配是代理本地对已验证定义的确定性检索（子串/字段匹配），不使用 LLM，不提供语义相关性排序承诺。
5. **远程上游的供应链诚实度更低**：远程上游没有本地执行体指纹（L1 之外的 local-exec pin 不适用），代码供应链证据完全依赖远端声明；`guarantee` 标注如实反映这一点（M12/M13 仅 `dev_unpinned` 可支撑）。

---

## 12. 模块骨架增量

```text
src/drongo/
├── cli/
│   ├── daemon.py               # M14: daemon start/stop/status/reload 编排（下游端点组合在此）
│   └── servers.py / wrap.py    # M12: 过渡期远程 Fail-Closed 守卫；M14/M15: wrap 双形态
├── config/                     # M12: daemon 块、远程 Server 字段、isolation/discovery_mode 校验
├── integrity/
│   ├── l1.py                   # M12: 远程 L1 payload（URL 规范化、headers、TLS 策略、协议版本）
│   ├── l2.py / lockfile.py     # M12: 远程 L2 证据字段（tls_spki_sha256 / ca_bundle_sha256 / server_info）
│   └── pool_key.py             # M12: fingerprint_secrets + derive_pool_key 纯函数
├── protocol/                   # M15: Streamable HTTP 会话标识与下游方法矩阵映射
├── runtime/
│   └── pool.py                 # M14: 四级实例池状态机（不导入 transport/process，由 cli 组合）
├── transport/
│   ├── remote_http.py          # M13: httpx 远程上游客户端（streamable_http / sse；重定向禁令）
│   └── downstream_http.py      # M14/M15: 标准库 asyncio 下游服务端（UDS + 可选环回 HTTP）
└── storage/                    # 不变（audit ⊥ state ⊇ sqlite_state）
```
