# Drongo v1.2.0 增量契约

继承 1.x 契约。新增两项代理请求 `resources/read` 和 `prompts/get`。未匹配授权规则时返回 `-32003`。配置、L1/L2/L3 哈希和 SQLite v3 保持前向兼容。

## 配置与裁决

`resource_rules` 和 `prompt_rules` 是可选列表，可放在 `drongo.yaml` 根级或 Profile 内。规则含 `name`、`server`、`target`、`decision`，以及可选 `assertions`。`server` 为服务器名或 `*`。`target` 是大小写敏感的 glob，匹配规范化 URI 或提示词名称。`decision` 为 `ALLOW`、`REQUIRE_APPROVAL` 或 `DENY`。断言含 `argument`、`operator`、`value`。

```yaml
resource_rules:
  - name: project-docs
    server: docs
    target: 'file:///project/*'
    decision: REQUIRE_APPROVAL
    assertions:
      - argument: path
        operator: path_under
        value: '${WORKSPACE}'
prompt_rules:
  - name: bounded-summary
    server: docs
    target: summarize
    decision: ALLOW
    assertions:
      - argument: arguments.topic
        operator: max_length
        value: 120
```

根级规则和已配置相应规则的 Profile 均作为权限上限。有根级规则时，空 Profile 继承该上限。无根级规则时，每个有效 Profile 都须明确匹配。工作区 `extra_resource_rules` 和 `extra_prompt_rules` 只追加 `DENY` 或 `REQUIRE_APPROVAL`。按 `DENY > REQUIRE_APPROVAL > ALLOW` 取最严格结果。命中规则的断言都必须通过。参数缺失、类型不符或语法无效均拒绝。

资源断言访问 `uri`、`scheme`、`host`、`path` 和 `server`。URI 必须为绝对 ASCII URI，方案和主机规范化为小写或规范 IP。拒绝用户信息、百分号编码、反斜杠、空白、非法主机/端口和 `..` 路径段。`file:` 限无查询或片段的本地绝对路径，合并冗余斜杠和 `.` 路径段。HTTP(S) 默认端口归一。提示词断言访问 `name`、`server` 和 `arguments.<key>`，参数值遵循 MCP 字符串映射。沿用 `path_under`、`host_in`、`host_not_in`、`equals`、`in`、`not_in`、`glob` 和 `max_length`。路径检查是词法约束，实际文件访问边界由执行上游和 OS 沙箱决定。

## 审批与中断

租约复用同一账本，绑定会话或工作区、服务器、请求种类、目标与匹配规则哈希。列表变更取消对应待审批请求并吊销租约。漂移、工作区替换和全局冻结沿用既有吊销边界。审计与账本只存目标的带类型不透明标识，请求参数以 JCS 哈希绑定。结果按既有出口脱敏规则处理，包括已知凭据、常见编码以及已配置的本机敏感目录。包含这些值的请求拒绝派发。租约使用 `tool` 作用域承载精确目标，可绑定当前会话或工作区时限。`resource:` 或 `prompt:` 后接 64 位小写十六进制的账本标识为保留格式。已派发但结果未知的请求以 `-32010` 阻断同目标同参重试。解冻保留该闸门直至人工处置。

GT-107/108 验证纯裁决与配置。GT-109/110 验证运行时。GT-111/112 验证全链路和升级。
