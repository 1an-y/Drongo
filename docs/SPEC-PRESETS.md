# MCP 服务安全画像增量契约

在 v1.4.0 基线上增加可选的 `servers.<name>.preset`。画像按 `<service>@v1` 固定版本选择，未知名称或版本返回退出码 `3`。画像实例名限 1–40 位 ASCII 字母、数字、下划线或连字符。现有未声明画像的配置按原契约加载。

加载时先展开画像，再按现有配置规则验证用户声明，最后应用既有工作区单调收紧流程。画像只贡献到明确列出该服务的 Profile。用户显式工具列表和资源/提示词规则列表覆盖画像默认值。显式参数规则和服务脱敏规则按名称覆盖同名默认值并保留其他默认值；显式空列表清除该字段的默认规则。无有效规则时保持原引擎的默认拒绝。四项画像没有已核实的资源 URI 或提示词名称，因此保持其原有配置裁决。

本地服务默认启用沙箱并切断外网；用户显式沙箱字段覆盖对应默认字段。远程连接保留自身的传输约束。画像不会生成命令、地址、凭据、路径授权或真实出口地址。资源配额、Seccomp 与域名/CIDR 示例作为单独的审阅建议提供。新启动约束经既有 L1/L2/L3 和信任流程处理。展开本身不写盘，也不进入工作区配置语法。

## 首批画像

| 画像 | 默认允许的工具 | 默认审批及约束 | 适用传输 |
| --- | --- | --- | --- |
| `context7@v1` | `query-docs`、`resolve-library-id` | 无 | stdio、Streamable HTTP、SSE |
| `deepwiki@v1` | `ask_wiki_question`、`read_wiki_contents`、`read_wiki_structure` | 无 | stdio、Streamable HTTP、SSE |
| `huggingface@v1` | `hf_whoami`、`hub_repo_details`、`hub_repo_search` | `hf_fs` | stdio、Streamable HTTP、SSE |
| `zai-mcp-server@v1` | `analyze_data_visualization`、`analyze_image`、`analyze_video`、`diagnose_error_screenshot`、`extract_text_from_screenshot`、`ui_diff_check`、`understand_technical_diagram` | `ui_to_artifact`，要求 `image_source` 是工作区内的绝对路径 | stdio |

所有画像默认追加 `preset-private-ref`，把 `private_ref` 字段遮罩为 `[REDACTED:REFERENCE]`。内置凭据脱敏仍优先执行。Z.ai 的工作区断言从字符串判断路径，实际打开文件时继续受上游实现和 OS 沙箱约束。共享或跨 Profile 池仍禁止挂载 `${WORKSPACE}`。

Profile 保留显式 `servers` 和 `deny`。有画像服务时可省略 `allow` 以采用画像精确工具清单。`allow` 与 `require_approval` 分别合并，显式 `allow: []` 仍可与默认审批列表共存。要关闭两种画像授权，显式将两项都设为空列表。多画像 Profile 按 `servers` 的声明顺序生成默认规则。使用别名时按实际服务名生成规则，工具名称保持原样。

## 预览和接入

把 `preset` 加到现有服务，保留已审阅的启动字段与策略，再预览。`config expand` 与 `config expand --dry-run` 等效，输出经真实配置校验的用户级 YAML 预览。命令、参数、凭据和连接值经过遮罩。请将选择的字段合并到原 YAML。工作区覆盖在运行期生效。`--recommendations` 单独显示审阅示例，包含保留用途的域名及 CIDR。四个画像的 stdio 示例建议从 `max_open_files: 256` 开始评估，Z.ai 示例使用 `strict`，其余使用 `default`。远程示例只包含出口名单。

```sh
drongo config expand --dry-run
```

```sh
drongo config expand --recommendations
```

```sh
drongo policy test --server context7 --method tools/call --target query-docs --args-json '{}' --json
```

```sh
drongo doctor
```

```sh
drongo verify --offline
```

首次接入时保留当前 `sandbox.enabled`、`sandbox.network` 与其他启动字段。已有 Profile 显式 `allow` 时继续沿用其清单。先按锁中的工具名试算，确认策略后再选择采用画像的默认工具和审批表。新增或变更资源配额、Seccomp、出口名单及其他启动约束会改变 L1。审核差异后按 `drongo trust server` 和 `drongo lock --server` 的流程重新授权和锁定。L2 由现有证据流程检查，L3 仍需通过受信在线验证核对实际工具目录。仅改变裁决或追加脱敏可保留锁，配置预览不会重锁或写入账本。

上线前按服务核对工具名与参数、宿主配额、允许域名及其所有解析地址、实际 TCP CONNECT 支持和 TLS/SPKI。Linux Seccomp 实机覆盖 x86-64，AArch64 待单独核验。本地网关拒绝仍按 v1.4.0 契约处理在途 `UNKNOWN`。Pi 默认保留禁用，须完成扩展及进程内连接验证后再显式启用。
