# Drongo 威胁模型（Threat Model — M00 Freeze）

> 唯一事实来源：[`SPEC-v0.1.md`](SPEC-v0.1.md)（v0.1.1 冻结基线）。所有不变量编号引用 [`SECURITY_INVARIANTS.md`](SECURITY_INVARIANTS.md)，验收项编号引用 [`ACCEPTANCE_TESTS.md`](ACCEPTANCE_TESTS.md)。
>
> `v0.2` 新增的资产、信任边界与威胁（`T-12` ~ `T-15`）见 §5，唯一事实来源为 [`SPEC-v0.2.md`](SPEC-v0.2.md)。
>
> `v0.3` 新增的资产、信任边界与威胁（`T-16` ~ `T-19`）见 §6，唯一事实来源为 [`SPEC-v0.3.md`](SPEC-v0.3.md)。

## 1. 系统资产与信任边界

### 1.1 核心保护资产
1. **工具调用边界与 Profile 最小权限**：确保 AI 客户端仅能调用用户显式授权且经过锁定验证的工具。
2. **宿主机凭证与本机文件秘密**：宿主机环境变量、`secrets` 引用源、客户端配置内现存明文凭证与备份文件。
3. **跨机同步与本地客户端配置完整性**：`drongo.yaml`、`drongo.lock` 以及 Codex（`config.toml`）、Claude Code（`.claude.json`）、VS Code（`mcp.json`）中的用户数据与托管条目。
4. **运行时状态机与协议通道真实性**：客户端与上游 MCP Server 之间的初始化版本、请求 ID 归属、工具列表完整性与反向请求边界。
5. **审批与副作用的权威记录**（`v0.2`）：`state.db` 中的在途审批、脱敏参数摘要、执行台账与 `UNKNOWN` 阻断记录，以及注入给上游的 `secrets` 值不回流到模型上下文。

### 1.2 信任边界模型

```text
[AI Client (Codex / Claude Code / VS Code)]
       │  (stdio JSON-RPC 2.0, unverified client input)
       ▼
═════════════════ TRUST BOUNDARY A: Data Plane Gateway ═════════════════
  drongo wrap (protocol + transport + runtime FSM + stateless policy)
       │  ▲  - Reads DRONGO_HOME (trusted control plane)
       │  │  - Reads DRONGO_STATE_DIR (0700/0600 local trust & lock state)
       │  │  - Intersects Untrusted Repo .drongo.yaml (no allow, <= P_user)
       ▼  │  (scrubbed env_allowlist, new POSIX session, 16MB frame cap)
═════════════════ TRUST BOUNDARY B: Untrusted Upstream ═════════════════
[Upstream MCP Server Subprocess]
  - Unsandboxed host user privileges in v0.1 (Explicit Non-Guarantee)
  - May poison tool schemas, send list_changed bursts, reverse-call, or hang
```

## 2. 明确不保证项（Explicit Non-Guarantees）

`v0.1` 在架构边界上明确**不提供**以下保证，文档与提示中 **MUST NOT** 误导用户：

1. **无语义裁判与不可撤回**：不使用 LLM 判定参数语义恶意性；已放行并发往上游的 **in-flight 请求无法撤销**。
2. **锁文件与在线探针边界**：`drongo.lock` 仅证明“已锁定对象未漂移”，不证明上游源码无恶意；在线执行 `plan / lock / verify` 探测即实际执行上游命令，因此必须经过显式信任确认。
3. **无 OS 级进程沙箱（归属 `v0.5`）**：上游 Server 仍以宿主机当前用户身份运行，仍可读取用户目录敏感文件（如 `~/.ssh`、`~/.aws`、`~/.netrc`）及发起外网请求，且本地路径参数存在 TOCTOU 风险。
4. **跨客户端非严格 ACID**：`drongo sync --all` 是“单文件 `os.replace()` 原子替换 + 补偿事务 Journal 崩溃恢复”，不构成跨多文件的严格 ACID 事务，无法阻止不遵守 `sync.lock` 的外部进程在 CAS 检查与替换极窄窗口内写入。

## 3. 威胁目录（Threat Catalog：`T-01` ~ `T-11`）

| 威胁 ID | 威胁类别与攻击面 | 攻击手法描述 | 缓解不变量 | 验收用例 |
| --- | --- | --- | --- | --- |
| **T-01** | 工具投毒、Schema 走私与 Rug Pull | 上游篡改工具描述（如末尾追加 `U+200B`）、打乱 `inputSchema` 键序、隐藏变更在第 3 页分页结果、在扩展字段夹带指令，或会话中途发 `list_changed` 动态更换工具定义 | `INV-07`, `INV-11` | `GT-01`, `GT-02`, `GT-03`, `GT-24` |
| **T-02** | 策略绕过与隐藏工具直调 | 客户端跳过 `tools/list` 直接对未放行/未锁定工具发起 `tools/call`，或利用 `default` Profile 中的通配拒绝写法导致隐式规则失效 | `INV-01`, `INV-02` | `GT-04`, `GT-16` |
| **T-03** | 恶意工作区 `.drongo.yaml` 提权 | 克隆不可信外部仓库后，仓库内 `.drongo.yaml` 声明 `profile: admin` 或非法嵌入 `allow: ["*"]` 企图扩大权限 | `INV-03`, `INV-04` | `GT-05`, `GT-17` |
| **T-04** | 启动配置、环境变量与命令劫持 | 静默改写 `env`（如 `MCP_FS_READONLY: true → false`）、篡改 `secrets` 引用名、注入非法占位符或同机 `PATH` 劫持替换可执行文件 | `INV-04`, `INV-05` | `GT-06`, `GT-18`, `GT-19` |
| **T-05** | 未授权探针执行与虚假 L2 保障 | 在未知或被篡改的 `l1_launch_hash` 上直接运行 `plan / lock / verify` 导致误执行恶意命令，或把包版本固定伪装成不可变制品哈希 | `INV-06` | M03 Trust-Gate / L2 专项检查 |
| **T-06** | 运行时 FSM 竞态与通知风暴 | 在 `VERIFYING_INITIAL` 或 `REVERIFYING` 窗口抢先发送 `tools/call`，或连续注入多个 `notifications/tools/list_changed` 制造并发探针竞态 | `INV-11` | `GT-20`, `GT-21`, `GT-22` |
| **T-07** | JSON-RPC ID 碰撞与串包攻击 | 恶意客户端构造与内部探针相同的数字 ID 或 `__drongo_*` 前缀 ID，诱使网关将内部探测响应或跨请求响应错配回客户端 | `INV-10`, `INV-12` | `GT-23` |
| **T-08** | 未覆盖协议通道与服务端反向劫持 | 客户端调用未开放方法（如 `resources/read`、`prompts/get`）、恶意上游发起 `sampling/createMessage` / `elicitation/create` / `roots/list` 反向劫持，或协商白名单外协议版本 | `INV-08`, `INV-09` | `GT-25`, `GT-26`, `GT-30` |
| **T-09** | 宿主机环境变量泄漏与僵尸进程/帧 DoS | 上游继承宿主机无关敏感环境变量；探针卡死并忽略 `SIGTERM` 留下孤儿孙进程；超大帧触发 64 KB 截断或无上限内存 DoS | `INV-12`, `INV-13` | `GT-07`, `GT-08` |
| **T-10** | 多客户端配置破坏、CAS 竞态与崩溃不一致 | 同步破坏非托管配置/注释（Codex TOML / Claude JSON / VS Code JSONC）、覆盖外部篡改条目、多客户端半途失败或 `SIGKILL` 崩溃、恢复时盲目覆盖崩溃后人工编辑 | `INV-14`, `INV-15`, `INV-16` | `GT-09`, `GT-10`, `GT-11`, `GT-12`, `GT-13`, `GT-14`, `GT-27`, `GT-28` |
| **T-11** | 秘密与凭据外泄（文件权限 / 输出 / 异常） | 本机备份文件权限过宽被同机其他账户读取，或 `plan --verbose` / `--json` / `audit.jsonl` / 异常堆栈泄露未托管条目的明文密钥 | `INV-17` | `GT-15`, `GT-29` |

## 4. 全量映射矩阵（Threat ↔ Invariant ↔ Golden Test）

下表将全部 30 项 Golden Tests（`GT-01` ~ `GT-30`）反向锚定到威胁目录与安全不变量，确保无任何孤立威胁或未映射测试：

| 威胁 ID | 关联不变量 | 覆盖的 Golden Tests | 里程碑门禁 |
| --- | --- | --- | --- |
| `T-01` | `INV-07`, `INV-11` | `GT-01`, `GT-02`, `GT-03`, `GT-24` | `M03`, `M04` |
| `T-02` | `INV-01`, `INV-02` | `GT-04`, `GT-16` | `M01`, `M04` |
| `T-03` | `INV-03`, `INV-04` | `GT-05`, `GT-17` | `M01` |
| `T-04` | `INV-04`, `INV-05` | `GT-06`, `GT-18`, `GT-19` | `M03` |
| `T-05` | `INV-06` | M03 Trust-Gate（Exit `6`）与 4 级 L2 输出验收 | `M03` |
| `T-06` | `INV-11` | `GT-20`, `GT-21`, `GT-22` | `M04` |
| `T-07` | `INV-10`, `INV-12` | `GT-23` | `M02` |
| `T-08` | `INV-08`, `INV-09` | `GT-25`, `GT-26`, `GT-30` | `M02` |
| `T-09` | `INV-12`, `INV-13` | `GT-07`, `GT-08` | `M02` |
| `T-10` | `INV-14`, `INV-15`, `INV-16` | `GT-09`, `GT-10`, `GT-11`, `GT-12`, `GT-13`, `GT-14`, `GT-27`, `GT-28` | `M05` |
| `T-11` | `INV-17` | `GT-15`, `GT-29` | `M05` |
| 架构与模块边界 | `INV-18` | `scripts/check_dependencies.py`（全里程碑 CI 静态门禁） | `M00` ~ `M06` |

## 5. `v0.2` 增量：有状态治理与副作用控制

> 唯一事实来源：[`SPEC-v0.2.md`](SPEC-v0.2.md)。`v0.2` 明确不保证的事项见其 §11。

### 5.1 新增信任边界

```text
[AI Client] ── tools/call ──▶ ┌──────────────────────────────────────────────┐
                             │  drongo wrap                                  │
[drongo approve (另一个终端)] │  策略 → L3 → UNKNOWN 闸门 → 审批 → 台账 → 出口脱敏 │
        │                    └───────────────┬──────────────────────────────┘
        │ CAS: PENDING → APPROVED / DENIED   │ 轮询 / BEGIN IMMEDIATE 事务
        ▼                                    ▼
════════════ TRUST BOUNDARY C: 本机权威状态 state.db ═══════════
  ${DRONGO_STATE_DIR} (0700) 下的 state.db / -wal / -shm (0600, WAL)
  — 只接受条件更新（CAS）；损坏或不支持的 Schema 一律拒绝工作
```

`wrap` 与 `approve` 之间没有进程内调用，只有对这份状态的读写；因此任何一方的崩溃都不会留下“半条”状态推进。

### 5.2 威胁目录增量（`T-12` ~ `T-15`）

| 威胁 ID | 威胁类别与攻击面 | 攻击手法描述 | 缓解不变量 | 验收用例 |
| --- | --- | --- | --- | --- |
| **T-12** | 未审批的高副作用调用与审批夹带 | Agent 对“删分支、发消息、写数据库”类工具的调用未经用户确认即执行；借一次批准夹带另一份参数，或在上游 `list_changed` 之后复用旧工具定义下的批准（TOCTOU）；利用人工批准与超时同时发生制造双放行；恶意工作区借 `extra_require_approval` 或更宽的 `profile` 把 `DENY` 洗成可调用 | `INV-19`, `INV-20` | `GT-31`, `GT-32`, `GT-33`, `GT-37`, `GT-38`, `GT-39`, `GT-40` |
| **T-13** | 崩溃后的盲目重试与重复副作用 | 代理在非幂等 `tools/call` 发出之后、收到响应之前被 `SIGKILL`；重启后调用方原样重试，使同一副作用在外部系统执行两次 | `INV-21` | `GT-35`, `GT-41`, `GT-42`, `GT-44` |
| **T-14** | 密钥经工具响应外泄 | 被投毒或恶意的上游把 Drongo 注入的 `secrets` 值（或其 Base64、URL 编码变体）放进 `tools/call` 结果或错误消息，回流进模型上下文 | `INV-22` | `GT-43` |
| **T-15** | 权威状态被窃取或静默重建 | `state.db` 或其 WAL 权限过宽，被同机其他账户读走在途审批摘要与执行记录；或 Schema 损坏后被静默覆盖、降级、退回内存，使 `UNKNOWN` 阻断凭空消失 | `INV-23` | `GT-34`, `GT-36` |

### 5.3 增量映射矩阵

| 威胁 ID | 关联不变量 | 覆盖的 Golden Tests | 里程碑门禁 |
| --- | --- | --- | --- |
| `T-12` | `INV-19`, `INV-20` | `GT-31`, `GT-32`, `GT-33`, `GT-37`, `GT-38`, `GT-39`, `GT-40` | `M07`, `M09` |
| `T-13` | `INV-21` | `GT-35`, `GT-41`, `GT-42`, `GT-44` | `M08`, `M10` |
| `T-14` | `INV-22` | `GT-43` | `M10` |
| `T-15` | `INV-23` | `GT-34`, `GT-36` | `M08` |
| 架构与模块边界 | `INV-18` | `scripts/check_dependencies.py`；`GT-45`（升级兼容） | `M07` ~ `M11` |

## 6. `v0.3` 增量：常驻守护与远程上游

> 唯一事实来源：[`SPEC-v0.3.md`](SPEC-v0.3.md)。`v0.3` 明确不保证的事项见其 §11。

### 6.1 新增信任边界

```text
[AI Client] ── stdio ──▶ ┌────────────────────────────────────────────┐
                         │  drongo wrap (--standalone / --require-daemon) │
[drongod (本机守护)]      │  策略 → L3 → UNKNOWN 闸门 → 审批 → 台账 → 出口脱敏 │
        │  UDS 0600      └──────────────┬─────────────────┬───────────┘
        │  SO_PEERCRED 同 UID            │ stdio           │ httpx (仅上游方向)
        ▼                               ▼                 ▼
═════════ TRUST BOUNDARY D: drongod 实例池 ═════════    ═══ TRUST BOUNDARY B': 远程上游 ═══
  四级 isolation 池；池键绑定 (server_name,               streamable_http / sse
  l1_launch_hash, secret_fingerprint_sha256)；            默认 https、禁重定向、
  治理状态按会话隔离，池级漂移扇出                          可选 SPKI/CA 钉扎
  （可选环回 HTTP：token Bearer + Host/Origin 校验，默认关闭）
```

与 `v0.2` 的差异：上游实例的生命周期从“随 wrap 会话生灭”变为“由 drongod 按池策略持有”；远程上游把信任边界 B 从“本机子进程”扩展到“网络端点”，完整性模型（L1–L4）与治理管线不变。

### 6.2 威胁目录增量（`T-16` ~ `T-19`）

| 威胁 ID | 威胁类别与攻击面 | 攻击手法描述 | 缓解不变量 | 验收用例 |
| --- | --- | --- | --- | --- |
| **T-16** | 远程上游 SSRF、TLS 降级与凭据泄漏 | 恶意配置或被篡改的端点把代理引向内网地址（明文 http、3xx 重定向跳内网）、URL 内嵌 userinfo 凭据、无钉扎信道遭中间人或证书替换、远程鉴权头值经工具响应回流模型上下文 | `INV-24`, `INV-22`, `INV-05` | `GT-46`, `GT-48`, `GT-49`, `GT-50`, `GT-52` |
| **T-17** | 守护进程本地提权与劫持 | 同机其他账户连 UDS 注入请求；浏览器经 DNS Rebinding 命中环回 HTTP；脚本扫描无鉴权端点；残留 socket 被静默接管；`--require-daemon` 落回 standalone 绕过池化治理 | `INV-25` | `GT-53`, `GT-54`, `GT-58` |
| **T-18** | 实例池串权 | 密钥轮换后复用旧凭据实例；L1 漂移后复用旧实例绕过完整性闸门；共享实例上以别的会话身份调用（审批/台账串扰）；TTL 回收杀掉在途调用 | `INV-26` | `GT-47`, `GT-55`, `GT-56` |
| **T-19** | 渐进式发现降级绕过 | 未验证的定义经搜索/描述接口进入模型上下文（先展示后校验）；`DENY` 工具借搜索接口变得可达；工作区借 `discovery_mode` 或代理工具命名空间提权 | `INV-27`, `INV-11` | `GT-57` |

### 6.3 增量映射矩阵

| 威胁 ID | 关联不变量 | 覆盖的 Golden Tests | 里程碑门禁 |
| --- | --- | --- | --- |
| `T-16` | `INV-24`, `INV-22`, `INV-05` | `GT-46`, `GT-48`, `GT-49`, `GT-50`, `GT-52` | `M12`, `M13` |
| `T-17` | `INV-25` | `GT-53`, `GT-54`, `GT-58` | `M12`, `M14`, `M15` |
| `T-18` | `INV-26` | `GT-47`, `GT-55`, `GT-56` | `M12`, `M14` |
| `T-19` | `INV-27`, `INV-11` | `GT-57` | `M15` |
| 架构与模块边界 | `INV-18` | `scripts/check_dependencies.py`；`GT-60`（升级兼容） | `M12` ~ `M16` |


## v0.4 增量

参数策略覆盖词法越界和非法输入；符号链接及远端实际解析留给系统权限边界。租约使用身份、工具哈希及范围绑定，并在漂移时撤销。

契约见 [v0.4 增量规格](SPEC-v0.4.md)。

## v0.5 增量

| 威胁 | 约束 | 验收 |
| --- | --- | --- |
| T-20 | 锁定后更改沙箱声明，或利用宿主缺少后端触发静默降级。由 L1、信任门禁与无后端拒启阻断。 | GT-76、GT-77、GT-81 |
| T-21 | 上游直接访问宿主凭据、Drongo 状态或另一工作区。由 OS 路径遮蔽、工作区绑定和池分界约束。 | GT-79、GT-82、GT-88、GT-89 |
| T-22 | 上游擅自外联、残留子进程、泄露策略临时文件或在异常退出后诱发重复派发。由网络权限、生命周期及既有 UNKNOWN 门禁约束。 | GT-80、GT-83–GT-85、GT-90 |

内核失陷、获准资源内的副作用及启用出站后上游自行发送的网络数据超出本地沙箱保证范围。M22 的上线门禁只允许未启用沙箱的服务按既有规则启动。见 [v0.5 增量规格](SPEC-v0.5.md)。

## v0.6.0 增量

认证元数据、回调、失效令牌、重放游标及持久化事件均跨信任边界。拒绝不受信的回调、停止失效令牌刷新、限制流及会话归属，入库前脱敏并限制大小和保留时间。

## v1.0.0

[v1.0.0 Non-Guarantees](SPEC-v1.0.0.md#34-non-guarantees) 冻结信道证据、词法路径、进程回收、重放及脱敏的可观测边界。
