# ADR-001: 默认拒绝纯函数策略引擎与可信工作区权限单调绑定

- **状态**：Accepted（M00 Freeze）
- **来源规范**：[`SPEC-v0.1.md`](../SPEC-v0.1.md) §1.1, §3.2, §3.3
- **关联不变量**：`INV-01`, `INV-02`, `INV-03`, `INV-04`
- **关联验收项**：`GT-04`, `GT-05`, `GT-16`, `GT-17`

## 背景与问题

1. 早先设想在 `default` Profile 中使用 `deny: ["*"]`，配合 `显式 deny → 显式 allow → 默认拒绝` 的判定顺序，会造成“通配 deny 先于显式 allow 命中”，吞掉 `default` Profile 自身的 `allow` 规则（P0-01）。
2. 若允许工作区仓库内的 `.drongo.yaml` 自由指定全局 `profile` 或 `allow` 字段，恶意仓库可借由 `profile: admin` 或 `allow: ["*"]` 欺骗开发者获得越权执行能力（P0-02）。
3. 策略判定若与磁盘、网络或运行时可变状态耦合，将破坏可测试性与确定性安全边界。

## 决策

1. **纯函数无状态 `policy` 模块**：`src/drongo/policy/` 严格禁止导入 `storage`、`runtime`、`transport`、`process` 及一切 I/O 标准库或内置 `open()`/`eval()`/`exec()`/`__import__()`。
2. **默认拒绝与空 `default.deny`**：判定顺序固定为 `显式 deny → 显式 allow → 引擎内置默认 DENY`；`default` Profile 中 `deny` **MUST** 为 `[]`。规则统一为精确 `"*"` 或 `"<server>.<tool_glob>"`（按首个 `.` 切分，`<tool_glob>` 中非回溯 `*` 与 `?` 均不跨 `.`）。
3. **用户上限与工作区请求分离**：
   - 用户授权上限 $P_{\text{user}}$ 优先级严格为 `--profile` > `DRONGO_PROFILE` > 本机 `${DRONGO_STATE_DIR}/trusted-workspaces.json`（基于 `realpath` 与 `Path.is_relative_to()` 最长目录组件前缀匹配）> `defaults.profile`；任意显式指定不存在的 Profile 名均 Fail-Closed 报 Exit Code `3`。
   - 从 `CWD` 向上检索 `.drongo.yaml` 至 `.git` 根或 `${HOME}` 停止（不得越过 `${HOME}`）；`.drongo.yaml` 仅允许 `schema_version`、`profile`、`extra_deny`，出现 `allow` 直接退出码 `3` 拒启；无 `.drongo.yaml` 或省略 `profile` 时不额外收窄权限。
   - 有效集合严格取交集与差集：
     $$S_{\text{eff}} = S_{\text{user}} \cap S_{\text{workspace}}, \qquad P_{\text{eff}} = (P_{\text{user}} \cap P_{\text{workspace}}) \setminus D_{\text{extra}}$$
4. **严格配置解码**：占位符白名单严格限定为 `${HOME}`、`${WORKSPACE}`（`realpath(CWD)`）、`${XDG_CONFIG_HOME}`（回退 `${HOME}/.config`）、`${DRONGO_STATE_DIR}`（回退 `${XDG_STATE_HOME}/drongo` 再回退 `${HOME}/.local/state/drongo`）；未知键、未知占位符、`on_unknown_tool != "deny"` 或 `on_drift != "block"` 均报 Exit Code `3`；`secrets` 按目标 Server 延迟解析并在缺失时 Exit Code `3`。

## 后果

- 任何未显式信任的外部仓库即使伪造 `.drongo.yaml` 也无法突破 `defaults.profile` 权限边界。
- 运行时 `tools/list` 过滤与 `tools/call` 拦截共用同一纯函数 $P_{\text{eff}}$ 判定结果，策略行为完全可离线单元测试。
