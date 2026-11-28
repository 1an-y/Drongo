# Drongo v0.4 增量规格

基线为 [v0.3](SPEC-v0.3.md) 的 `2950ccb`。未在本文修订的行为沿用既有冻结规格。Runtime 仍只有四项第三方依赖，`httpx` 限于远程上游 transport。配置与锁文件的 `schema_version` 保持 `"0.1"`。SQLite 状态迁移独立于这两个格式。

## 1. 参数级策略

`profiles.<profile>.param_rules` 和工作区 `extra_param_rules` 默认是空列表。每项包含以下六个必填字段。未知字段、重复规则名、未知操作符、非法操作数均返回 Exit 3。工作区仍禁止 `allow`、`require_approval` 和 `param_rules`。

| 字段 | 契约 |
|---|---|
| `name` | 列表内唯一的 1–64 字符标识符，只允许 ASCII 字母、数字、下划线、连字符 |
| `tool` | 已有的工具选择模式 |
| `argument` | 点分 JSON 对象键路径。每段为非空 ASCII 字母、数字、下划线、连字符 |
| `operator` | 下表列出的操作符 |
| `value` | 类型随操作符确定 |
| `on_failure` | `deny` 或 `require_approval` |

| 操作符 | 操作数与判定 |
|---|---|
| `path_under` | 绝对 POSIX 路径或以 `${WORKSPACE}` 为首段的路径。请求相对路径以当前工作区为基准。去除空段和 `.`，按路径段比较，包含基准路径本身。含 `..`、反斜杠、NUL 的路径非法 |
| `host_in` / `host_not_in` | 非空主机名或 IP 列表。请求值为裸主机或 HTTP(S) URL，取主机并以大小写无关的 DNS 名或规范 IP 比较。拒绝 userinfo 与无效地址。纯词法求值 |
| `equals` | 单个 JSON 标量 |
| `in` / `not_in` | 非空 JSON 标量列表 |
| `glob` | 非空、无 NUL 的区分大小写字符串模式 |
| `max_length` | 非负整数，限制字符串的 Unicode 码点数或 JSON 数组的元素数 |

参数缺失、解析无效或类型不匹配一律作 `DENY`。布尔值与数值分开，整数与浮点数同属 JSON 数字。普通断言失败应用 `on_failure`，通过时保留先前决策。用户 Profile、工作区上限 Profile 和工作区附加规则逐项取最严格结果。参数策略只在运行时实参可用时评估。工具列表和发现仍依照无参数时的策略。审计只追加命中的规则名，启用参数规则的调用只持久化绑定所需的哈希与脱敏占位符。未配置参数规则的旧式审批保留 v0.3 的脱敏预览。

## 2. 审批租约

`defaults.max_lease_ttl_ms` 接受 `1–2147483647` 毫秒，默认 `3600000`，仅限制限时租约。原有 `approve allow ID` 仍执行一次性审批。显式 `--lease session` 绑定当前会话，`--lease DURATION` 绑定工作区。限时租约使用正整数加 `ms`、`s`、`m` 或 `h`，拒绝超过配置上限的值。两种租约都绑定服务名、工具名和 L3 工具哈希。一次性审批与租约创建在同一 CAS 事务提交，防止并发或超时后重复批准。

`--lease-scope tool` 为默认范围。`path_prefix` 要求审批调用顶层 `path` 为不超过 4096 字符的可规范化路径，覆盖其路径段前缀。持久化时只保存规范路径的摘要，以候选路径各父段摘要匹配。未通过当前工具或参数策略、处于漂移状态或有未解决的 `UNKNOWN` 时继续拒绝。命中租约的调用仍执行完整的台账、审计与出口脱敏，并在台账和审计中记租约 ID。工具列表变化和漂移按服务原子撤销租约。关闭会话时会话租约失效。渐进式发现的内置元工具使用一次性审批。SQLite Schema v2 保留原有记录，迁移可重入。使用 `drongo approve leases [--json]` 查看，使用 `drongo approve revoke ID` 或 `--all` 撤销。

## 3. 客户端

配置接受 `opencode`、`antigravity`、`zcode`、`qoder`、`pi`、`hermes` 作为适配器标识，保留原有三种适配器和自定义客户端名。平台路径仍必须显式提供。M17 仅校验配置。M20 基于本机已证实的用户配置 schema 实现。以下五端启用实现。Pi 按下述规则关闭。插件清单和企业托管配置不能用来推断普通用户配置的写入契约。

| 客户端 | 本机路径与格式 | MCP 容器 / 已核实证据 |
|---|---|---|
| OpenCode | `~/.config/opencode/opencode.json`，JSON | `mcp`，本地 `type: local`、`command` 数组和 `environment`，远程 `type: remote`、`url` 和 `headers` |
| Antigravity | `~/.gemini/antigravity/mcp_config.json`，JSON | `mcpServers`，内置文档确认 stdio `command/args/env`、Streamable HTTP `url`（兼容 `serverUrl`） |
| ZCode | `~/.zcode/cli/config.json`，JSON | `mcp.servers`，本机实现确认 `type: stdio` + `command/args/env` 及 `type: http` + `url/headers`，导入也接受 `sse` |
| Qoder | `~/.qoder-cn/settings.json`，JSON | `mcpServers`，本机用户配置解析器确认 `type: stdio` + `command/args/env` 及 `type: http` + `url/headers`。导入支持其 HTTP 别名 |
| Pi | `~/.pi/agent/mcp-adapter.json`，JSON | 只确认空的 `mcpServers`。Pi 0.87.1 无已安装 MCP 扩展或该文件的读取契约 |
| Hermes | `~/.hermes/config.yaml`，YAML | `mcp_servers`，本机 CLI 帮助确认 stdio `command/args/env`、HTTP/SSE `url` |

Pi 可在配置中声明并保持 `enabled: false`，批量同步跳过禁用客户端。显式选择 Pi、启用 Pi 参与批量同步或导入 Pi 时拒绝操作，保留原文件。M20 不提供字段猜测或强制开启选项。

M20 复用无损编辑、所有权、SHA-256 CAS 与事务补偿。批量写失败时回滚已写客户端。端点模式只写传输与环回地址。import 将环境变量和头部的凭据换成 `env:` 引用。新适配器拒绝内嵌认证、查询或片段的 URL 以及无法映射的 OAuth 配置。Hermes 仅替换 MCP 范围，含 YAML 锚点或别名的文件拒绝编辑。任何不兼容输入按失败退出，避免破坏客户文件。

## 4. 里程碑与局限

M17 冻结规格与配置（GT-61–63），M18 接入纯函数参数策略（GT-64–66），M19 租约审批（GT-67–69），M20 五端适配与 Pi 安全禁用（GT-70–73），M21 兼容与并发验收（GT-74–75）及本地构建。

词法路径策略无法检查符号链接、挂载、硬链接或上游的实际解析目标。OS 沙箱归入 v0.5。主机断言不解析 DNS，不证明最终连接地址，也不能限制上游工具内部发出的请求。租约只在本地治理层生效。
