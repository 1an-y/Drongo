# Drongo 技术规格书（SPEC-v0.1.1 — M00 Freeze）

> **Drongo is an open-source, declarative MCP control plane and runtime security gateway for AI agents.**
> **One config. Every MCP.**

| 元数据 | 说明 |
| --- | --- |
| **文档版本** | `0.1.1`（完成 6 项 P0 与 12 项 P1 评审修复，冻结基线版） |
| **核心理念** | **Unify**（统一配置与管理）· **Verify**（完整性与可复现性）· **Protect**（运行时安全治理） |
| **目标平台** | macOS（arm64 / x86_64）、Linux（Fedora / Ubuntu 等主流发行版） |
| **运行形态** | 跨机器 Git 同步控制面 + 无常驻 `stdio` 数据面代理（`v0.3` 演进为 `drongod`） |
| **规范用语** | 本文中的 **MUST**、**MUST NOT**、**SHOULD**、**MAY** 遵循 RFC 2119 语义 |

---

## 0. 品牌与命名规范

| 项目 | 建议命名 | 备注 |
| --- | --- | --- |
| **品牌名称** | Drongo | 极简黑白配色，分叉尾羽黑色卷尾鸟剪影标识 |
| **GitHub 仓库 / PyPI 包名** | `drongo` / `mcp-drongo` | 正式发版前 **MUST** 完成命名冲突核查 |
| **CLI 命令 / Python Module** | `drongo` / `drongo` | `src/drongo/` 命名空间 |
| **主配置 / 工作区配置 / 锁文件** | `drongo.yaml` / `.drongo.yaml` / `drongo.lock` | `drongo.yaml` 与 `drongo.lock` 支持 Git 跨机同步 |
| **守护进程 / 环境变量前缀** | `drongod`（`v0.3`） / `DRONGO_*` | `DRONGO_HOME`、`DRONGO_PROFILE`、`DRONGO_STATE_DIR` |

---

## 1. 系统分层、安全边界与明确非目标

### 1.1 逻辑分层（Control / Data / Transport 解耦）

* **Control Plane（控制面）**：承载 `init / import / trust / plan / lock / sync / verify / tokens`，发布声明式配置、锁文件与客户端补丁。**运行时请求处理 MUST NOT 依赖控制面。**
* **Data Plane（数据面）**：由 `drongo wrap` 承载，内部严格拆分为：
* **Stateless Policy Engine（无状态策略引擎）**：纯函数权限判定，零磁盘/网络/可变状态依赖。
* **Stateful Runtime（有状态运行时）**：承载 `ServerRuntimeState` 有限状态机、Request ID 注册表与会话级漂移锁。
* **Storage Interface（存储抽象）**：`StateStore`（权威状态）与 `AuditSink`（只追加审计流）物理分离。


* **Transport Layer（传输层）**：`v0.1` 仅实现 `stdio` JSON-RPC 2.0 全双工帧代理。

### 1.2 安全边界与明确不保证项（Explicit Non-Guarantees）

| 维度 | `v0.1` 明确保证 | `v0.1` 明确**不保证**（严禁夸大宣传） |
| --- | --- | --- |
| **协议边界** | 通过 Method Policy Matrix 管控全部客户端与服务端 MCP 方法；强制工具双重过滤与默认拒绝 | 不使用 LLM 做语义安全裁判；已发往上游的 **in-flight 请求无法撤销** |
| **供应链边界** | 锁定 L1 跨平台配置与 L3/L4 能力快照；按四级保障度如实汇报 L2 状态 | 锁文件仅证明“已锁定对象未漂移”，不证明源码无恶意；**在线执行 `plan / lock / verify` 探测即执行上游代码**，需显式信任确认 |
| **进程与凭证边界** | `env_allowlist` 阻断父进程无关环境变量隐式继承；POSIX 进程组回收防孙进程残留 | **不提供 OS 级进程沙箱**（归属 `v0.5`）：上游 Server 仍以当前宿主机用户身份运行，**仍可读取宿主机用户文件**（如 `~/.ssh`、`~/.aws`、`~/.netrc`）及发起外网请求，且存在路径 TOCTOU 风险 |
| **多客户端同步边界** | 单文件 `os.replace()` 原子替换 + 补偿事务 Journal 崩溃恢复 | **不构成跨多文件的严格 ACID 事务**；无法阻止不遵守 `sync.lock` 的外部进程（如运行中的 Claude Code）在 CAS 检查与替换之间的极窄窗口内写入 |

---

## 2. CLI 契约与退出码规范

| 命令 | 职责 | 退出码契约 |
| --- | --- | --- |
| `drongo --version` | 输出 `drongo` 与当前包版本 | `0` 成功 |
| `drongo init [--force]` | 初始化 `DRONGO_HOME` 与最小合法 `drongo.yaml`（含 `schema_version`、6 个 `defaults` 字段、空 `servers`/`clients` 与 `profiles.default`） | `0` 成功，`3` 已存在且无 `--force` |
| `drongo import --client <name> [--write]` | 从现有客户端提取 Server 草案（默认输出至 `stdout`；`--write` 原子合并入 `drongo.yaml`；明文环境变量/密钥强制替换为 `env:<SERVER_UPPER>_<KEY_UPPER>` 并在 `stderr` 提示导出） | `0` 成功，`3` 源文件解析失败 |
| `drongo trust server <name>` | 授权首次在线探测指定 Server（按当前 `l1_launch_hash` 登记，并同时登记本机 `local-exec-pins.json`） | `0` 成功，`3` 配置不存在或本机执行体无法解析（两份记录均不写入） |
| `drongo trust workspace <path> --max-profile <name>` | 建立可信工作区绑定（授予该目录最大权限上限 $P_{\text{user}}$） | `0` 成功，`3` 路径或 Profile 无效 |
| `drongo plan [--json] [--verbose] [--trust-new]` | 在线探测（仅限已信任 Server）并展示 Lockfile 漂移 + 客户端同步 Diff | `0` 无变更，`2` 有变更/漂移，`4` 探针失败或超时，`5` 存在冲突或未决 Journal，`6` 含未授权探针 |
| `drongo lock [--server <name>] [--trust-new]` | 执行探测并原子更新 `drongo.lock` | `0` 成功，`4` 探针失败，`6` 未授权探针；另见 §4.4（`2` 本机执行体或制品摘要漂移，`3` 配置错误） |
| `drongo sync [--client <name> \| --all] [--dry-run] [--recover] [--rollback] [--tx <id>] [--create-missing] [--adopt] [--force] [--detach] [--abandon]` | 默认同步全部启用的客户端，也可恢复崩溃事务或按 Journal 回滚 | `0` 成功，`3` 参数或配置校验失败，`5` 客户端预检失败、外部冲突、写入失败或待恢复事务阻断 |
| `drongo wrap <server> [--profile <name>]` | 启动 `stdio` 数据面拦截代理（`<server>` 未在 `drongo.yaml` 定义报 `3`；已定义但不在 $S_{\text{eff}}$ 则进入零工具存根模式） | 随客户端关闭 `0` 退出；配置非法或未定义 Server 返回 `3` |
| `drongo verify [--offline] [--trust-local-exec]` | 校验 L1 离线一致性与 L2/L3/L4 在线完整性 | `0` 通过，`1` 缺失锁文件，`2` 存在漂移或存在无法校验的层，`4` 超时，`6` 未授权探针；次序见 §4.4 |
| `drongo tokens [--profile <name>]` | 离线估算工具定义 Token 开销 | `0` 成功，`1` 缺失锁文件 |
| `drongo audit [--tail N] [--denied-only]` | 结构化查看 `audit.jsonl` | `0` 成功 |
| `drongo hub` | `v0.3` `drongod` 守护进程占位入口 | 返回未实现提示与规划说明 |

---

## 3. 声明式配置与可信工作区绑定

### 3.1 目录隔离与私有权限硬约束（修复 P1-01, P1-08）

* **控制面目录**（`DRONGO_HOME`，默认 `${XDG_CONFIG_HOME}/drongo/`，未设置 `XDG_CONFIG_HOME` 时回退 `${HOME}/.config/drongo/`）：存放 `drongo.yaml`、`drongo.lock`（可纳入 Git）。
* **本机状态目录**（`DRONGO_STATE_DIR`，默认 `${XDG_STATE_HOME}/drongo/`，未设置 `XDG_STATE_HOME` 时回退 `${HOME}/.local/state/drongo/`）：存放 `sync-state.json`、`sync-journal.json`、`sync.lock`、`trusted-workspaces.json`、`trusted-servers.json`、`local-exec-pins.json`、`audit.jsonl` 与 `backups/`。
* **强制目录与文件权限（P1-08）**：创建或访问 `DRONGO_STATE_DIR` 及其 `backups/` 子目录时 **MUST** 强制设为 `0700`；所有备份文件、状态文件、`sync.lock` 与 `audit.jsonl` **MUST** 强制设为 `0600`（防止备份中包含的客户端原明文凭证被同机其他账户读取）。
* **占位符白名单与解析时机（P1-01）**：配置字符串中仅允许展开 `${HOME}`、`${WORKSPACE}`（固定取 `realpath(CWD)`）、`${XDG_CONFIG_HOME}`（回退 `${HOME}/.config`）、`${DRONGO_STATE_DIR}`（回退 `${XDG_STATE_HOME}/drongo` 再回退 `${HOME}/.local/state/drongo`）四个变量。未识别占位符或未知 YAML 键 **MUST** 在严格解码阶段报错退出（Exit Code `3`）。`secrets`（如 `env:GITHUB_PAT`）采用按目标 Server 延迟解析，仅在准备拉起该 Server 进程前校验，缺失则 Fail-Closed 报 Exit Code `3`（不阻塞 `tokens` 等离线命令或其他 Server）。

### 3.2 `drongo.yaml` 修正版 Schema（修复 P0-01, P1-09）

```yaml
schema_version: "0.1"

defaults:
  profile: "default"
  on_unknown_tool: "deny"             # 固定仅允许 deny（Fail-Closed）
  on_drift: "block"                   # v0.1 仅支持 block，禁止 warn 绕过漂移阻断（P1-09）
  on_list_changed: "reverify"         # strict | reverify
  probe_timeout_ms: 8000
  audit_log: "${DRONGO_STATE_DIR}/audit.jsonl"

servers:
  filesystem:
    transport: "stdio"
    command: "uvx"
    args:
      - "mcp-server-filesystem==1.2.0"
      - "${WORKSPACE}"
    env_allowlist: ["PATH", "LANG"]
    env:
      MCP_FS_READONLY: "true"         # 普通 env 键值均纳入 L1 哈希（P0-03）
    integrity:
      guarantee: "version_pinned"     # dev_unpinned | version_pinned | artifact_pinned | environment_pinned
      package_manager: "uvx"
      # oci_digest: "sha256:..."      # artifact_pinned + oci 时可选
      # binary_digests:               # artifact_pinned + binary 时可选（os/arch -> sha256:...）
      #   "linux/amd64": "sha256:..."
    isolation: "per_workspace"        # v0.1 仅校验留档，v0.3 Hub 消费

  github:
    transport: "stdio"
    command: "npx"
    args:
      - "-y"
      - "@modelcontextprotocol/server-github@0.6.2"
    env_allowlist: ["PATH", "HOME"]
    secrets:
      GITHUB_PERSONAL_ACCESS_TOKEN: "env:GITHUB_PAT"  # 引用名纳入 L1，值绝不落盘
    integrity:
      guarantee: "version_pinned"
      package_manager: "npx"
    isolation: "per_identity"

profiles:
  default:
    description: "最小权限只读基线"
    servers: ["filesystem"]
    allow:
      - "filesystem.read_*"
      - "filesystem.list_*"
    deny: []                          # 修复 P0-01：由引擎内置默认拒绝，严禁写 deny: ["*"]

  coding:
    description: "代码阅读与仓库检索"
    servers: ["filesystem", "github"]
    allow:
      - "filesystem.read_*"
      - "filesystem.list_*"
      - "filesystem.search_*"
      - "github.get_*"
      - "github.list_*"
      - "github.search_*"
    deny:
      - "filesystem.delete_*"
      - "github.delete_*"
      - "github.merge_*"

clients:
  codex:
    enabled: true
    adapter: "codex-toml"
    config_path:
      darwin: "${HOME}/.codex/config.toml"
      linux: "${HOME}/.codex/config.toml"
  claude_code:
    enabled: true
    adapter: "claude-code"
    config_path:
      darwin: "${HOME}/.claude.json"
      linux: "${HOME}/.claude.json"
  vscode:
    enabled: true
    adapter: "vscode-mcp-json"
    root_key: "servers"
    config_path:
      darwin: "${HOME}/Library/Application Support/Code/User/mcp.json"
      linux: "${HOME}/.config/Code/User/mcp.json"

```

### 3.3 可信工作区绑定与权限单调性（修复 P0-02）

为彻底消除“恶意外部仓库通过 `.drongo.yaml` 声明 `profile: admin` 提权”的漏洞，系统将**用户授权上限**与**工作区权限请求**彻底分离：

1. **用户授权上限 $P_{\text{user}}$（仅来自用户可信源）**：
* 优先级严格为：CLI `--profile` > 环境变量 `DRONGO_PROFILE` > `trusted-workspaces.json` > `defaults.profile`。
* 若通过 `--profile` 或 `DRONGO_PROFILE` 显式传入名称，先校验其必须存在于 `drongo.yaml` 的 `profiles` 中（不存在则 Fail-Closed 报 Exit Code `3`），再以该 Profile 作为 $P_{\text{user}}$；
* 否则，对当前工作区执行 `realpath` 展开，查询本机 `${DRONGO_STATE_DIR}/trusted-workspaces.json`（由 `drongo trust workspace <path> --max-profile <name>` 写入，采用基于 `realpath` 与 `Path.is_relative_to()` 的**最长目录组件前缀匹配**，杜绝 `/repo` 误匹配 `/repo-evil`）；命中则取其绑定的 `max_profile` 作为 $P_{\text{user}}$（同样须存在于 `drongo.yaml` 中，否则 Exit Code `3`）；
* 若当前目录**未登记为可信工作区**，则 $P_{\text{user}}$ 强制锁定为 `drongo.yaml` 中的 `defaults.profile`。


2. **工作区请求 $P_{\text{workspace}}$ 与附加拒绝 $D_{\text{extra}}$（来自 `.drongo.yaml`）**：
* 从 `CWD` 向上查找 `.drongo.yaml`（遇 `.git` 根或 `${HOME}` 终止，不得越过 `${HOME}`）。
* `.drongo.yaml` 仅允许 `schema_version`、`profile`、`extra_deny` 三个字段，**MUST NOT** 包含 `allow`（否则直接报 Exit Code `3` 拒启）。
* 若不存在 `.drongo.yaml` 或其省略了 `profile` 字段，则不额外收窄权限（$S_{\text{eff}} = S_{\text{user}}$、$P_{\text{eff}} = P_{\text{user}} \setminus D_{\text{extra}}$）；若 `.drongo.yaml` 显式指定了 `drongo.yaml` 中不存在的 `profile` 名称，**MUST** Fail-Closed 报 Exit Code `3`。
* 若 `drongo wrap <server>` 指向的 `<server>` 未在 `drongo.yaml` 定义，立即报 Exit Code `3`；若已定义但不在有效集合 $S_{\text{eff}}$ 中，**MUST NOT** Exit `3` 崩溃，而须进入**零工具存根模式**：绝不启动上游子进程，仅本地响应 `initialize` / `ping`，对 `tools/list` 返回 `{"tools": []}`，对所有 `tools/call` 返回 `-32003` 并记录 `POLICY_DENIED` 审计事件。


3. **最终生效权限交集计算**：

$$S_{\text{eff}} = S_{\text{user}} \cap S_{\text{workspace}}$$


$$P_{\text{eff}} = (P_{\text{user}} \cap P_{\text{workspace}}) \setminus D_{\text{extra}}$$



对任意一次工具调用 $t$，判定函数等价于：**$t$ 必须同时通过 $P_{\text{user}}$ 的规则判定与 $P_{\text{workspace}}$ 的规则判定，且不命中 $D_{\text{extra}}$**。由此保证：未授权仓库即便声明 `profile: "admin"`，最终生效权限也不会超出 `defaults.profile` 的任意一个工具。
4. **单 Profile 判定顺序与 Glob 语法**：显式 `deny` → 显式 `allow` → 内置默认 `DENY`。`allow`、`deny`、`extra_deny` 统一采用精确 `"*"` 或 `"<server>.<tool_glob>"`（按首个 `.` 切分；`<server>` 为精确 Server 名或 `*`；`<tool_glob>` 中 `*` 与 `?` 均为非回溯匹配且均不跨越 `.`，若工具名自身含 `.` 如 `repo.get_file`，规则须显式写出对应点段如 `github.repo.*`）。

---

## 4. 四层锁文件（`drongo.lock`）与完整性保障等级

* **`drongo.lock` 序列化格式与 Schema**：`drongo.lock` 固定采用确定性格式化 JSON（`indent=2, sort_keys=True`，UTF-8 编码末尾换行），顶层包含 `schema_version`（`"0.1"`）与 `servers` 映射；每个 Server 条目包含 `l1_launch_hash`、`l2`（含 `guarantee`、`package_manager` 及锁定摘要/版本号）、`l3_tools`（按工具名排序的完整工具对象 SHA-256 映射）、`l4_capabilities`（`protocolVersion`、`capabilities` 与工具清单摘要）、`static_warnings`、`tool_def_jcs_bytes`（工具名 → 完整工具对象 JCS 字节数，供离线 Profile 裁剪估算）与 `estimated_tool_def_tokens`。序列化采用 `ensure_ascii=True`，非 ASCII 与不可见字符一律转义（详见 §4.4）。

### 4.1 L1 重定义：跨平台配置锁定 vs. 本机执行体锁定（修复 P0-03）

| 字段 | 纳入跨平台 `l1_launch_hash` | 单独本机校验（`local-exec-pins.json`） | 说明 |
| --- | --- | --- | --- |
| `transport` | 是 | 否 | 协议传输方式 |
| `command`（逻辑标识） | 是 | 否 | 如 `uvx`、`npx`、`python3` |
| `args`（原始未展开模板） | 是 | 否 | 含 `${WORKSPACE}` 等占位符原文 |
| `env_allowlist`（排序） | 是 | 否 | 允许继承的宿主机变量名集合 |
| `env`（**完整键值对**，按键排序） | **是** | 否 | 修复 P0-03：拦截 `MCP_FS_READONLY: true → false` 静默改写 |
| `secrets`（**目标键 + 引用名**，如 `env:GITHUB_PAT`） | **是** | 否 | 修复 P0-03：拦截引用源篡改 |
| `secrets` 解析后的真实密钥值 | **否** | **否** | 严禁落盘、严禁入哈希 |
| `integrity` 配置（`guarantee` + `package_manager` + 可选 `oci_digest`/`binary_digests`） | **是** | 否 | 防止静默降级至 `dev_unpinned` 或替换锁定制品摘要 |
| 宿主机解析后的 `realpath(command)` 与二进制 SHA-256 | 否 | **是** | 记录于本机 `DRONGO_STATE_DIR`，防止同机 `PATH` 劫持替换同名命令；新机器通过 Git 获取 `drongo.lock` 但 `local-exec-pins.json` 为空时**不做静默 TOFU**，须显式运行 `drongo trust server <name>` 或 `drongo verify --trust-local-exec` 落盘 |

### 4.2 L2 四级保障模型与探针信任门禁（修复 P0-04）

严禁将“版本锁定”伪装为“完整制品哈希验证”。`drongo.lock` 与 CLI 输出 **MUST** 按以下四级如实标明实际保障等级：

| 保障等级枚举 | 锁定对象 | `v0.1` 支持场景 | 完整性强度说明 |
| --- | --- | --- | --- |
| `dev_unpinned` | 无 L2 锁定（仅校验 L1/L3/L4） | 本地开发脚本 | 最低，审计日志持续打标 |
| `version_pinned` | 解析后的包名 + 确切版本号 | `uvx` / `npx` | 较弱：无法防范传递依赖或远端未冻结解析环境变化 |
| `artifact_pinned` | 不可变制品摘要（`sha256:...`） | `oci` 镜像 Digest / 本地 `binary` 按 `os/arch` 映射表 | 较强：检测二进制或镜像内容替换 |
| `environment_pinned` | 制品 + 完整依赖锁树摘要 | `v0.1` 预留枚举（未来支持） | 最完整 |

* **探针执行信任门禁（P0-04）**：在线执行 `plan / lock / verify` 需要实际启动上游 Server 进程。若目标 Server 当前的 `l1_launch_hash` 既不在 `drongo.lock` 中，也不在 `${DRONGO_STATE_DIR}/trusted-servers.json` 中，Drongo **MUST** 中止探测（Exit Code `6`）并明确警示“探测将执行该命令”，要求用户先运行 `drongo trust server <name>` 或显式传入 `--trust-new`。

### 4.3 L3 / L4 完整快照、分页遍历与启发式告警（修复 P1-03, P1-04, P1-11, P1-12）

1. **完整分页遍历（P1-03）**：探测与运行时 `tools/list` 校验 **MUST** 循环跟随 `nextCursor` 直至返回空游标，汇总全量工具列表后按 `name` 字典序排列，再统一计算 L3 与 L4 哈希。设置单次遍历硬上限（默认 `max_pages = 100`），超限视为异常熔断，防无限分页 DoS。
2. **L3 全对象 JCS 哈希与未知字段告警（P1-04）**：不对工具对象做可能遗漏语义扩展键的字段裁剪——直接对上游返回的**完整单工具 JSON 对象**执行 RFC 8785 (JCS) 序列化并计算 `sha256:<hex>`。同时对照协议已知字段集（`name`, `title`, `description`, `inputSchema`, `outputSchema`, `annotations`）检查是否存在未知顶层扩展键，存在则写入 `static_warnings` 告警。
3. **L4 能力快照**：锁定协商后的 `protocolVersion`、`capabilities` 完整规范化对象，以及按名称排序的全部已枚举工具名与其 L3 哈希映射。
4. **启发式投毒扫描定位（P1-12）**：扫描器检测不可见 Unicode 控制符（`U+200B`、`U+202E`、Tag 区段 `U+E0000`–`U+E007F`）及可疑跨工具指令词。文档与 CLI 输出 **MUST** 将其明确标识为 **Heuristic Warning（启发式告警，存在误报与漏报，不构成安全证明）**。
5. **Token 估算命名与计算规范（P1-11）**：指标统一命名为 **`Estimated Tool Definition Tokens`**（`estimated_tool_def_tokens`），离线估算公式固定为按工具计算 `math.ceil(len(jcs_bytes) / 4)` 并求和，并在 `drongo tokens` 底部明确标注“仅估算 `tools/list` Schema 自身字节开销，不含客户端系统提示词与协议包装开销”。

### 4.4 M03 边界裁决（定稿，随 M03 验收冻结）

以下细节在 M03 实现中确定并经维护者裁决冻结，与本文其余条款具有同等效力；一律采用 Fail-Closed 语义：

1. **L1 规范化算法**：`l1_launch_hash` 的 payload 经 RFC 8785 (JCS) 序列化后取 `sha256:<hex>`，与 L3/L4 共用同一规范化实现。payload 键结构固定为 `transport`、`command`、`args`、`env_allowlist`（排序）、`env`（按键排序）、`secrets`（目标键 → 引用名）与 `integrity`（`guarantee`、`package_manager`，及可选的 `oci_digest` / `binary_digests`）；`isolation` 不参与。
2. **锁文件字段与序列化**：`tool_def_jcs_bytes` 为每个工具完整对象的 JCS 字节数，`estimated_tool_def_tokens` **MUST** 等于其逐工具 `math.ceil(len(jcs_bytes) / 4)` 之和。序列化 **MUST** 采用 `ensure_ascii=True`，使双向控制符与零宽字符无法以原样进入 Git 差异。
3. **L2 无凭据声明 Fail-Closed**：`lock` **MUST** 拒绝（Exit Code `3`）无法证实的声明——`version_pinned` 解析不出精确 `package==version`、`artifact_pinned` 既无 `oci_digest` 也无 `binary_digests`、以及 `environment_pinned`（v0.1 预留，不可锁定）。`artifact_pinned` + `binary_digests` 时 **MUST** 将本机 `os/arch` 对应摘要与 `realpath(command)` 的 SHA-256 比对：不一致返回 Exit Code `2` 且不启动上游；本机平台无对应映射返回 Exit Code `3`。
4. **本机执行体指纹（`local-exec-pins.json`）**：
   - `trust server` 同时写入 `trusted-servers.json` 与 `local-exec-pins.json`（均 `0600`）；命令在本机无法解析时返回 Exit Code `3`，两份记录均不写入。
   - 已登记指纹与当前 `realpath` 或 SHA-256 不一致即漂移：`lock` / `verify` 返回 Exit Code `2`，且 **MUST NOT** 启动上游。
   - `--trust-new` 仅为本机尚无指纹的 Server 补登记，**MUST NOT** 覆盖不匹配的指纹；重新钉扎只能通过 `drongo trust server <name>`。
   - 本机无指纹时 `verify` **MUST NOT** 通过：输出 `UNVERIFIED`（区别于漂移）并返回 Exit Code `2`。仅 `drongo verify --trust-local-exec` 可在整体验证通过后写入指纹，验证失败时不写入任何记录。
5. **锁覆盖完整性**：配置中存在未锁定的 Server，或锁中存在配置已删除的 Server，`verify` 按漂移处理（Exit Code `2`）。
6. **`verify` 退出码次序**：缺失锁文件 `1` → 未授权探针 `6` → 漂移或无法校验 `2` → 探针失败/超时 `4` → 配置错误 `3`。L1 漂移在离线阶段即返回 `2`（不发起探针），因此 `6` 仅在锁条目与当前配置一致、但该 `l1_launch_hash` 既不在 `drongo.lock` 也不在 `trusted-servers.json` 的情形下可达。
7. **探针总超时预算**：`probe_timeout_ms` 是单次 Server 探测的**总预算（Total Deadline）**，而非单请求超时。进入探针时固定 `deadline`，`initialize` 与全部 `tools/list` 分页共享剩余预算；预算耗尽 **MUST** 立即回收上游进程组并返回 Exit Code `4`。每一页都低于单请求预算的慢速多页（慢速滴漏）同样被熔断，不得退化为 `max_pages × probe_timeout_ms`。
8. **逐 Server 独立与门禁前置**：`lock` 在启动任何上游进程前 **MUST** 对全部目标完成 L1 信任门禁（任一未信任即 Exit Code `6`，上游进程启动数为 `0`）。门禁通过后各 Server 相互独立：某 Server 探针失败或密钥缺失（Exit Code `3`）不阻塞其他 Server，失败 Server 的旧锁条目保持不变。

---

## 5. MCP 协议兼容矩阵、ID 映射与运行时状态机

### 5.1 支持协议版本契约（修复 P0-06）

`v0.1` 仅支持经典 `stdio` JSON-RPC 2.0 初始化与通知模型，明确锁定支持清单为 `SUPPORTED_PROTOCOL_VERSIONS = ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]`（`drongo.lock` 示例同步对齐此区间，不再混用未验证的 `2026-07-28` 会话模型）。握手协商结果若落在该集合之外，代理 **MUST** 拒绝进入 `READY` 状态并返回 `-32009`（`UNSUPPORTED_PROTOCOL_VERSION`），待后续兼容性测试通过后再扩充版本白名单。

### 5.2 全量 MCP Method Policy Matrix（修复 P0-06）

Drongo 覆盖双向所有 JSON-RPC 方法；**任何未显式放行的方法默认拒绝**，并在 `initialize` 响应回传客户端前主动裁剪被禁用能力的声明（`capabilities` pruning）：

| 方向 | MCP Method | `v0.1` 默认策略 | 说明 |
| --- | --- | --- | --- |
| Client → Server | `initialize` | **允许（拦截重写）** | 校验协议版本白名单；向客户端返回响应前裁剪 `resources`、`prompts` 等未授权能力声明 |
| Client → Server | `notifications/initialized` | **允许** | 触发代理进入首次完整性校验 |
| Client → Server | `ping` | **允许** | 协议存活探测 |
| Client → Server | `tools/list` | **拦截（校验 + 过滤）** | 若处于 `VERIFYING_INITIAL`/`REVERIFYING` 则等待当前在途校验 Future（受 `probe_timeout_ms` 限制）；转入 `READY` 后一次性返回经 $P_{\text{eff}}$ 过滤的全量工具并移除 `nextCursor`（失败返回 `-32002`/`-32005`） |
| Client → Server | `tools/call` | **拦截（FSM + 策略强校验）** | 仅 `READY` 状态可放行；**先检策略**（不通过即返 `-32003`，不泄露隐藏工具是否存在），策略通过后再校验已锁定 L3 清单（不在清单返 `-32004`） |
| Client → Server | `notifications/cancelled` | **允许（映射转译）** | 仅允许取消已登记的客户端 in-flight 请求 ID |
| Client → Server | `resources/list` / `resources/read` / `resources/templates/list` / `resources/subscribe` | **默认拒绝** (`-32008`) | `v0.1` 暂不开放资源通道 |
| Client → Server | `prompts/list` / `prompts/get` | **默认拒绝** (`-32008`) | `v0.1` 暂不开放 Prompt 通道 |
| Client → Server | 其他未识别客户端方法 | **默认拒绝** (`-32008`) | Fail-Closed |
| Server → Client | `sampling/createMessage` | **默认拒绝** (`-32008`) | 阻断恶意 Server 反向劫持客户端模型采样 |
| Server → Client | `elicitation/create` | **默认拒绝** (`-32008`) | 阻断恶意 Server 反向弹窗套取用户输入或凭证 |
| Server → Client | `roots/list` | **默认拒绝** (`-32008`) | 阻止上游探测客户端工作区根列表 |
| Server → Client | 其他未识别服务端请求 | **默认拒绝** (`-32008`) | 代理直接向上游回复 JSON-RPC Error，绝不转发给客户端 |
| Server → Client | `notifications/tools/list_changed` | **截留并触发状态迁移** | 立即切入 `REVERIFYING` 或 `DRIFT_LOCKED`（视 `on_list_changed` 配置） |
| Server → Client | `notifications/resources/*` / `notifications/prompts/*` | **丢弃并审计** | 不向客户端转发 |
| Server → Client | `notifications/progress` / `notifications/message` | **允许（审计脱敏）** | 非执行类状态通知，透传并过滤超过独立 `1 MB` 单帧上限的异常大帧（通用帧上限保持 `16 MB`） |

### 5.3 全量双向 Request ID 转译注册表（修复 P1-02）

为彻底消除内部探针（`tools/list` 首次校验或 `list_changed` 重检）与客户端并发请求之间的 JSON-RPC `id` 碰撞：

* 代理维护单调递增计数器 `next_upstream_id` 与内存映射表 `RequestRegistry`；
* **所有发往上游的请求**（无论来自客户端还是代理内部）均由代理分配全新唯一 `upstream_id`：
* 客户端请求记录 `upstream_id → (origin="client", client_id, method, started_at)`；
* 代理内部请求记录 `upstream_id → (origin="internal", future_handle, purpose)`；


* 收到上游响应时，按 `upstream_id` 查表并移除条目：属 `client` 则还原原始 `client_id` 回传客户端；属 `internal` 则唤醒内部异步 Future，客户端完全不可见。

### 5.4 `ServerRuntimeState` 有限状态机（修复 P0-05）

```text
STARTING ──(initialize ok)──▶ VERIFYING_INITIAL ──(L1..L4 ok)──▶ READY
                                      │                           ▲  │
                                (drift/timeout)       (reverify ok│  │(list_changed
                                      ▼                  & !dirty)│  │  in reverify mode)
                                 DRIFT_LOCKED ◀──(drift/timeout)──┴─ REVERIFYING
                                      │                                (sets dirty=true on
                                      └──────────(EOF/signal)──▶ CLOSED  concurrent triggers)

```

* **核心放行不变量**：
```python
can_forward = (
    runtime.state == RuntimeState.READY
    and runtime.integrity_verified is True
    and policy_decision.action == DecisionAction.ALLOW
)

```


* **并发与竞态处置规则**：
1. 在 `STARTING` 与 `VERIFYING_INITIAL` 阶段，任何提前到达的 `tools/call` **MUST** 立即拒绝并返回 `-32007`（`SERVER_NOT_READY`），满足 `GT-20`。
2. 收到 `notifications/tools/list_changed` 时，**在发起内部重检前**原子将状态切换为 `REVERIFYING`（若配置 `strict` 则直接切入 `DRIFT_LOCKED`）；`REVERIFYING` 期间所有新到达的 `tools/call` **MUST** 立即拒绝并返回 `-32007`（`SERVER_REVERIFYING`），彻底消除重检并发窗口（`GT-21`）。
3. 若在 `REVERIFYING` 期间连续收到多个 `notifications/tools/list_changed`（`GT-22`），代理不并发派生多个探针，而是将 `reverify_dirty = True`；当前重检通过后若发现 `reverify_dirty` 为真，清零标记并立刻串行再检一次，直至平稳通过才切回 `READY`。
4. 重检期间若发生超时或任意层哈希漂移，立即迁入终态 `DRIFT_LOCKED`（本会话不可逆），后续所有调用返回 `-32002`。



### 5.5 标准化拦截错误码表

| 错误码 | 常量名 | 触发场景 |
| --- | --- | --- |
| `-32001` | `LOCK_MISSING` | 缺失 `drongo.lock` 或目标 Server 未锁定 |
| `-32002` | `LOCK_DRIFT` | L1–L4 漂移或 `DRIFT_LOCKED` 会话拒访 |
| `-32003` | `POLICY_DENIED` | 策略拒绝（不满足 $P_{\text{eff}}$ 或被 `extra_deny` 拦截） |
| `-32004` | `UNKNOWN_TOOL` | 调用工具不在已锁定 L3 清单中 |
| `-32005` | `UPSTREAM_TIMEOUT` | 上游握手或内部重检超时 |
| `-32006` | `RESERVED_V02` | `v0.2` 保留错误码位（`v0.1` 不使用） |
| `-32007` | `SERVER_NOT_READY` | 处于 `STARTING` / `VERIFYING_INITIAL` / `REVERIFYING` 阶段 |
| `-32008` | `METHOD_NOT_ALLOWED` | 命中 Method Policy Matrix 默认拒绝规则 |
| `-32009` | `UNSUPPORTED_PROTOCOL_VERSION` | 协商的 MCP 协议版本不在 `v0.1` 白名单中 |

### 5.6 M04 边界裁决（定稿，随 M04 验收冻结）

以下细节在 M04 实现中确定并经维护者裁决冻结，与本文其余条款具有同等效力；一律采用 Fail-Closed 语义：

1. **FSM 补充边**：§5.4 状态图未画出的三条合法迁移为 `STARTING → CLOSED`、`VERIFYING_INITIAL → REVERIFYING`（首次校验期间收到 `list_changed`）与 `READY → DRIFT_LOCKED`（`strict` 模式直接锁定）。除此之外的任何迁移均为非法，代码 **MUST** 拒绝执行。`DRIFT_LOCKED` 仅可迁入 `CLOSED`。
2. **校验超时的确定顺序**：**MUST** 依次执行「锁定会话（`DRIFT_LOCKED`）→ 回收上游进程组 → 唤醒等待中的 `tools/list`（`-32005`）」。客户端得知超时时上游已被回收；回收使上游流结束，桥接层此时询问是否继续服务，而只有已锁定的会话才回答继续。之后会话继续本地应答 `-32002` 直至客户端关闭，退出码 `0`。
3. **失败处理安全网**：若校验的失败处理代码自身异常，等待方仍 **MUST** 被唤醒并得到 `-32002`，会话锁定，并写入 `LOCK_DRIFT` 审计（`reason` 为 `verification did not settle cleanly`，`details.handler_error` 记录处理函数的异常）。任何情况下等待方不得永久挂起。
4. **握手完成前的 `tools/list`**：处于 `STARTING` 时到达返回 `-32007`。若 `notifications/initialized` 先于握手信息到达，校验在总预算内等待握手信息，超时按超时锁定。
5. **首次校验期间收到 `list_changed`**：处于 `VERIFYING_INITIAL` 时仅置 `reverify_dirty = True`，不并发派生探针；本轮通过后迁入 `REVERIFYING` 并串行补检一趟。
6. **存根模式的本地应答**：三种存根模式（零工具存根、缺锁存根、漂移锁定存根）均本地应答 `initialize` 与 `ping`。请求的 `protocolVersion` 在白名单内则原样返回，否则返回白名单最新版本；`capabilities` 为 `{}`，`serverInfo.name` 为 `drongo-stub`。零工具存根的 `tools/call` **MUST** 无条件返回 `-32003`（`server_not_in_effective_set`），不依赖调用方传入的策略对象。
7. **`drongo wrap` 的退出码**：客户端关闭 `stdin` → `0`；客户端在写入途中断开（管道破裂）→ `0`；收到 `SIGTERM` / `SIGINT` → 有序关闭（回收上游进程组后）退出 `0`；配置非法、Server 未定义、Profile 未知、以及 live 模式下拉起上游失败（密钥缺失、命令无法执行）→ `3`。`SIGKILL` 无法捕获。
8. **审计记录结构**：每条记录含 `ts`、`event`、`outcome`（`ALLOWED` / `DENIED` / `INFO`）以及 `server`、`session`、`state` 与事件自身字段；附加明细统一放在 `details` 映射下。`--denied-only` 即筛选 `outcome == DENIED`。方法矩阵的拒绝与丢弃记为 `METHOD_BLOCKED`。M04 事件集：`SESSION_START`、`VERIFY_OK`、`TOOL_CALL_ALLOWED`、`POLICY_DENIED`、`UNKNOWN_TOOL`、`SERVER_NOT_READY`、`LOCK_MISSING`、`LOCK_DRIFT`、`UPSTREAM_TIMEOUT`、`LIST_CHANGED`、`REVERIFY_DIRTY`、`METHOD_BLOCKED`、`PROTOCOL_REJECTED`、`UPSTREAM_CLOSED`、`UPSTREAM_RECLAIM_FAILED`、`SESSION_CLOSED`。
9. **工具调用参数永不写入审计**：仅记录工具名、决定与原因。敏感键脱敏在写入与展示时各执行一次。
10. **先迁移状态再写审计**：漂移与超时事件的审计记录在状态迁移之后写入，`state` 字段为迁移后的状态。该路径上的审计写入为尽力而为：审计写入失败 **MUST NOT** 使会话处于未锁定状态。
11. **`drongo hub` 占位**：打印未实现说明与 `v0.3` `drongod` 规划，退出码 `0`。
12. **上游意外退出**（既非超时回收、也非漂移锁定）：会话随之关闭。仅当会话处于 `DRIFT_LOCKED` 时上游消失，才继续本地应答。
13. **组合方式**：`transport` 的 `StdioProtocolBridge` 提供同步的 interceptor 注入点，由 `runtime` 实现而互不导入，`cli` 负责组合。未注入 interceptor 时桥的行为与 M02 完全一致。

---

## 6. 多客户端 `sync` 适配器、完整所有权矩阵与补偿事务恢复

### 6.1 三端适配器关键约束

客户端文件中仅写入 `drongo wrap <server>`，严禁写入上游真实启动参数与明文密钥；`drongo sync` 默认同步 `drongo.yaml` 中定义的全部 `servers:`（配合未授权 Server 的零工具存根模式实现跨目录无感切换 Profile），并发写互斥锁位于 `${DRONGO_STATE_DIR}/sync.lock`（权限 `0600`，`fcntl.flock`）。三端解析与修补策略保持不变：

* **OpenAI Codex**（`~/.codex/config.toml`，`M05` 首发）：`tomlkit` CST 原地修补，保留注释、`[model_providers.*]` 与表内用户调优键，自动收集必需宿主机变量名写入 `env_vars`（仅变量名）。
* **Claude Code**（`~/.claude.json`）：保序修补顶层 `"mcpServers"`，绝不触碰 `"projects"` 等其他键；文件不存在时默认不新建（除非 `--create-missing`）；强校验 CAS SHA-256。
* **VS Code**（`User/mcp.json`）：JSONC 字节偏移外科手术式补丁，保留 `//`、`/* */`、尾随逗号与 `"inputs"` 数组，支持 `root_key: "servers" | "mcpServers"`。

未传 `--client` 或 `--all` 时，`drongo sync` 与 `drongo sync --all` 等价，作用于 `drongo.yaml` 中全部启用的客户端。纳管已有入口时，移除该条目的旧启动环境和连接字段，保留无关调优项。显式传入 `--adopt` 且这些字段确实被移除时，事务提交后在 `stderr` 提示客户端、Server 和移除的字段名，禁止输出字段值。导入支持的 stdio 条目时，环境变量及 Header 的值以 `env:<SERVER_UPPER>_<KEY_UPPER>` 引用表示，由命令提示需导出的变量名。

### 6.2 完整所有权判定矩阵（修复 P1-06）

针对客户端文件中的任意条目 `S`，结合配置目标（`InConfig`）、本机清单（`InState`）与文件当前实态（`Actual`）及文件存在性，覆盖全部边界场景：

| `InConfig` | `InState` | 文件当前 `Actual` 状态 | 判定动作 | 说明 |
| --- | --- | --- | --- | --- |
| 是 | 否 | 目标文件缺失 / 条目不存在 | **`ADD`** | 按适配器缺省策略建项并登记状态 |
| 是 | 否 | 存在，且 `command != "drongo"` | **`SKIP_UNMANAGED`** | 保护用户手动条目（Exit Code `5` 冲突提示，需 `import` 或 `--adopt`） |
| 是 | 否 | 存在，`command == "drongo"` 且 `args[0] == "wrap"` | **`ADOPT_UPDATE`** | 视作状态目录清空后的安全自愈纳管 |
| 是 | 是 | 目标文件或条目被外部删除 | **`RECREATE_ADD`** | 提示“托管项被外部移除”，按声明重建并刷新哈希 |
| 是 | 是 | 存在，且 `JCS(Actual) == state.hash` | **`NOOP` / `UPDATE**` | 无外部改动，按需静默跳过或更新 |
| 是 | 是 | 存在，且 `JCS(Actual) != state.hash` | **`CONFLICT_DRIFT`** | 托管项遭外部篡改，阻断写入（Exit Code `5`），需 `--force` |
| 否 | 是 | 条目已被外部删除 | **`PRUNE_STATE`** | 仅清理 `sync-state.json` 残余记录，零文件写入 |
| 否 | 是 | 存在，且 `JCS(Actual) == state.hash` | **`REMOVE`** | 安全移除孤儿托管项并清理状态 |
| 否 | 是 | 存在，且 `JCS(Actual) != state.hash`（含改为不同 `drongo` 参数或非 `drongo` 命令） | **`CONFLICT_DRIFT`** | 孤儿项已遭外部改写，拒绝误删，需 `--force` 或 `--detach` 解绑 |
| 否 | 否 | 存在 | **完全忽略** | 非托管项零改动、零噪音 |

### 6.3 补偿事务日志（Journal）与崩溃恢复状态机（修复 P1-05, P1-07, P1-08）

多客户端 `drongo sync --all` 明确定义为**可恢复补偿事务（Recoverable Compensating Transaction）**，状态机持久化于 `${DRONGO_STATE_DIR}/sync-journal.json`（权限 `0600`）：

```text
PREPARING ──(all prechecks & patches valid)──▶ APPLYING ──(all targets & state committed)──▶ COMMITTED
                                                  │
                                      (error or crash recovery)
                                                  ▼
                                            ROLLING_BACK ──(all restored)──▶ ROLLED_BACK
                                                  │
                                      (external hash mismatch during restore)
                                                  ▼
                                           RECOVERY_REQUIRED (manual --force / --abandon)

```

1. **写前阻塞检查与 `--recover` / `--rollback` 分工**：任何 `drongo sync`（非 `--recover`）启动时先检查 `sync-journal.json`；若存在未决状态（`APPLYING`、`ROLLING_BACK`、`RECOVERY_REQUIRED`），**MUST** 拒绝发起新同步（Exit Code `5`），提示先运行 `drongo sync --recover`（仅处理中断/待恢复事务）。`drongo sync --rollback [--tx <id>]` 专用于回滚最近一次或指定 `tx` 的已提交（`COMMITTED`）事务。
   批次在首次写入前完成全部客户端预检，取得写锁后重核所有权状态和目标文件摘要。每个客户端保留最近十份备份，目标备份已轮转时拒绝回滚。
2. **进程崩溃恢复（`GT-27`）**：若上次同步写入第 1 个客户端后进程被 `SIGKILL` 强杀导致 Journal 停留在 `APPLYING`，重启后执行 `drongo sync --recover` 时，系统逐一核对 Journal 中每个客户端当前文件 SHA-256：
* 仍等于 `before_sha256`：无需动作；
* 等于 `after_sha256`：从 `0600` 权限备份文件以“临时文件 + `fsync` + `os.replace`”还原；
* **既不等于 `before_sha256` 也不等于 `after_sha256`**（说明崩溃后用户又手动修改过该文件，`GT-28`）：拒绝盲目覆盖，迁入 `RECOVERY_REQUIRED` 并列出差异与备份路径，由用户显式选择 `--force` 覆写或 `--abandon` 放弃回滚。回滚已提交事务时，当前文件摘要与 `after_sha256` 不符同样进入 `RECOVERY_REQUIRED`，由 `--recover --force` 执行回滚或 `--recover --abandon` 放弃。


3. **脱敏不变量（`GT-29`）**：`plan`（含 `--json`）、`audit.jsonl` 与未捕获异常堆栈 **MUST** 对 `secrets`、`env` 及 `headers` 中非白名单值执行统一掩码（`"[REDACTED]"`）。

---

## 7. 收敛后的核心契约与 10 模块目录骨架

遵循最小化设计原则，`v0.1` 仅保留当前必需的抽象契约，**不提前实现 `v0.2` 审批流或 `v0.3` Hub 的冗余接口方法**（仅确保 `PolicyEngine` 无状态、`StateStore` 与 `AuditSink` 分离）：

```text
drongo/
├── pyproject.toml              # name = "mcp-drongo", 依赖仅 pyyaml / rfc8785 / tomlkit
├── docs/
│   ├── SPEC-v0.1.md            # 本规格书（v0.1.1 冻结基线）
│   ├── ARCHITECTURE.md
│   ├── THREAT_MODEL.md
│   ├── SECURITY_INVARIANTS.md
│   ├── PROTOCOL_COMPATIBILITY.md
│   ├── DEVELOPMENT_PLAN.md
│   ├── ACCEPTANCE_TESTS.md
│   └── adr/                    # ADR-001 ~ ADR-005
├── src/drongo/
│   ├── cli/                    # 命令入口、退出码映射与编排
│   ├── config/                 # 严格配置解析、可信工作区绑定、Profile 交集与 env: 引用
│   ├── integrity/              # L1–L4 Lockfile、RFC 8785 JCS、启发式扫描与 Token 估算
│   ├── policy/                 # 纯函数 PolicyEngine 与非回溯安全 Glob（严禁 I/O）
│   ├── protocol/               # JSON-RPC 2.0、支持版本白名单、Method Policy Matrix 与错误码
│   ├── runtime/                # ServerRuntimeState FSM、全量双向 RequestRegistry 与重检编排
│   ├── transport/              # stdio 大帧（16MB 上限）全双工转发与 stderr 隔离
│   ├── process/                # env_allowlist 净化、独立进程组与两级 Watchdog（SIGTERM → 1s → SIGKILL）
│   ├── sync/                   # Codex / Claude Code / VS Code 适配器、完整所有权矩阵与补偿 Journal
│   └── storage/                # StateStore（v0.1 内存实现）与 AuditSink（0600 JSONL）
└── tests/
    ├── mock_mcp.py             # 确定性测试替身（乱序/分页/投毒/list_changed/反向请求/卡死/版本不兼容）
    └── golden/                 # GT-01 ~ GT-30 端到端验收套件

```

---

## 8. `v0.1` 七阶段开发里程碑（`M00 → M06`）

调整了模块先后顺序：**协议传输与进程生命周期（`M02`）严格先于完整性引擎（`M03`）**，确保探针建立在可靠的通信与回收底座之上；客户端同步（`M05`）按复杂度由低到高先落 Codex，再扩 Claude Code 与 VS Code。

| 里程碑 | 阶段目标 | 核心交付与退出门槛 |
| --- | --- | --- |
| **`M00`** | **Specification Freeze** | 冻结 `SPEC-v0.1.1`、`THREAT_MODEL.md`、`SECURITY_INVARIANTS.md`、`PROTOCOL_COMPATIBILITY.md` 与 `ADR-001~005` |
| **`M01`** | **Configuration & Policy** | 严格配置解析、`drongo trust` 绑定、$P_{\text{eff}}$ 交集引擎、安全 Glob 与单元测试（通过 `GT-05, GT-16, GT-17`） |
| **`M02`** | **MCP Protocol & Transport** | 协议版本校验、Method Policy Matrix、全量 `RequestRegistry`、`stdio` 大帧代理、进程组回收与 `mock_mcp.py`（通过 `GT-07, GT-08, GT-23, GT-25, GT-26, GT-30`） |
| **`M03`** | **Integrity Engine** | RFC 8785 JCS、全分页抓取、L1–L4 Lockfile、四级保障等级输出、探针信任门禁与 `tokens`（通过 `GT-01, GT-06, GT-18, GT-19, GT-24`） |
| **`M04`** | **Runtime Enforcement** | `ServerRuntimeState` 有限状态机、双重工具过滤、`list_changed` 并发串行重检、JSONL 审计（通过 `GT-02, GT-03, GT-04, GT-20, GT-21, GT-22`） |
| **`M05`** | **Client Synchronization** | 完整所有权矩阵 + 补偿 Journal + 权限锁；**先实现 Codex**，再扩展 Claude Code 与 VS Code（通过 `GT-09 ~ GT-15, GT-27, GT-28, GT-29`） |
| **`M06`** | **Release Engineering** | macOS / Linux 双平台 CI、30 项 Golden Tests 全绿、命名冲突核查、文档与 `mcp-drongo` 发版 |

---

## 9. 完整确定性验收标准（30 项 Golden Tests）

| 编号 | 验收项 | 核心断言 |
| --- | --- | --- |
| **GT-01** | JCS 跨序一致性 | 随机打乱 `inputSchema` 键序与空白符，L3 哈希与 `drongo.lock` 一致 |
| **GT-02** | 静默投毒拦截 | 工具描述末尾追加 `U+200B`，检出 L3 漂移并返回 `-32002` |
| **GT-03** | 动态 Rug Pull 拦截 | 运行中途收到 `list_changed` 且重检漂移，进入 `DRIFT_LOCKED` 拒访 |
| **GT-04** | 隐藏工具直调防护 | 跳过 `tools/list` 直调未放行工具，返回 `-32003` 且上游调用计数为 `0` |
| **GT-05** | `.drongo.yaml` 禁止 `allow` | 工作区写入 `allow: ["*"]` 报 Exit Code `3`；合法 `extra_deny` 叠加生效 |
| **GT-06** | 跨平台 L1 无漂移 | macOS / Linux 仅 `${HOME}` 与 `${WORKSPACE}` 不同时 `l1_launch_hash` 一致 |
| **GT-07** | 环境变量隔离 | 未在 `env_allowlist` 中的宿主机敏感变量对上游子进程不可见 |
| **GT-08** | 卡死探针回收 | 上游阻塞且忽略 `SIGTERM`，`probe_timeout_ms + 1500ms` 内返回 `4` 且零孤儿进程 |
| **GT-09** | Claude Code 非 MCP 无损 | 增删托管项后账号信息、`projects` 子树与未托管 Server 字节语义不变 |
| **GT-10** | Claude Code 并发覆写拦截 | 读取与写入间外部改写文件，命中 CAS 失败报 `ERR_CONCURRENT_MODIFICATION` |
| **GT-11** | Codex TOML 注释保真 | 经 `ADD / UPDATE / REMOVE` 后全部注释、`[model_providers.*]` 与自定义键零丢失 |
| **GT-12** | VS Code JSONC 注释保真 | 含 `//`、`/* */`、尾随逗号与 `inputs` 经首/中/末位增删改后合法且注释完整 |
| **GT-13** | 外部篡改冲突保护 | 手动修改托管条目后 `plan` 报 Exit Code `5`，无 `--force` 时 `sync` 拒写 |
| **GT-14** | 批次同步失败自动回滚 | 模拟 `claude_code` 成功、`codex` 失败，自动还原 `.claude.json` 至原 SHA-256 |
| **GT-15** | `plan` 脱敏输出 | 未托管条目含明文密钥时，`plan --verbose` 与 `--json` 严禁泄露原文 |
| **GT-16** | Deny 优先与默认拒绝 | 显式 `deny` 覆盖 `allow`；均未命中时内置默认 `DENY`（`default` Profile 生效） |
| **GT-17** | 恶意工作区切换 Profile 提权 | 未信任仓库 `.drongo.yaml` 声明 `profile: admin`，生效权限仍不超 `defaults.profile` |
| **GT-18** | 普通 `env` 值修改触发 L1 漂移 | `MCP_FS_READONLY` 由 `true` 改为 `false` 立即检出 L1 漂移 |
| **GT-19** | Secret Reference 修改触发漂移 | `env:GITHUB_PAT` 改为 `env:OTHER_TOKEN` 立即检出 L1 漂移 |
| **GT-20** | 首次验证完成前禁调 | `VERIFYING_INITIAL` 阶段到达的 `tools/call` 返回 `-32007` |
| **GT-21** | 重检期间禁调 | `REVERIFYING` 阶段并发到达的新 `tools/call` 立即返回 `-32007` |
| **GT-22** | 连续 `list_changed` 并发串行化 | 重检中连续收到 3 次 `list_changed`，经 `reverify_dirty` 串行收敛，无竞态与泄漏 |
| **GT-23** | Request ID 冲突隔离 | 客户端故意发送与内部序号相同或带 `__drongo` 前缀的 ID，全量转译零串包 |
| **GT-24** | 分页工具清单完整性 | 上游分 3 页返回工具并篡改第 3 页描述，探针与代理均完整遍历并精准报漂移 |
| **GT-25** | 未授权 `resources/read` 拦截 | 客户端发起 `resources/read` 或 `prompts/get`，返回 `-32008` 且上游零收到 |
| **GT-26** | 服务端反向请求拦截 | 恶意上游发出 `sampling/createMessage` 或 `elicitation/create`，代理直接拒回上游 |
| **GT-27** | Sync 崩溃与重启恢复 | 写入首端后模拟 `SIGKILL`，重启拒开新同步，`--recover` 成功还原并闭环 Journal |
| **GT-28** | 回滚期间外部修改冲突 | 崩溃后外部手动编辑目标文件，`--recover` 拒覆盖并迁入 `RECOVERY_REQUIRED` |
| **GT-29** | 备份权限与异常脱敏 | `DRONGO_STATE_DIR` 权限 `0700`、备份与审计 `0600`，异常堆栈与日志无明文密钥 |
| **GT-30** | 不兼容协议版本处理 | 上游协商返回白名单外版本（如 `2026-07-28`），代理拒入 `READY` 并返回 `-32009` |
