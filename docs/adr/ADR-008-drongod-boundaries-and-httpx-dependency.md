# ADR-008: drongod 守护进程边界与 httpx 依赖准入

- **状态**：Accepted（M12 Freeze，`v0.3`）
- **来源规范**：[`SPEC-v0.3.md`](../SPEC-v0.3.md) §1、§3、§6
- **关联不变量**：`INV-24`、`INV-25`（并修订 `INV-17`、`INV-18`）
- **关联验收项**：`GT-46`、`GT-53`、`GT-54`、`GT-58`、`GT-60`

## 背景与问题

1. **轮询形态到顶了**：`v0.2` 的 `wrap` 与 `approve` 靠 `state.db` 协作，是无守护进程的正确选择；但上游实例随会话生灭——同一 Server 在十个会话里就要启动十个进程，冷启动与重复校验的成本线性重复，跨会话复用无从谈起。
2. **常驻进程打开新的本地攻击面**：守护进程监听端点是同机其他账户与浏览器（DNS Rebinding）的可达目标；socket 权限、对端身份、监听范围与鉴权令牌任何一个处理不当，MCP 工具就成了本机横向移动的跳板。
3. **远程上游需要真正的 HTTP 客户端**：Streamable HTTP / SSE 的事件流、分块、TLS 校验语义用 `urllib` 手写既不可靠也不可审计；但下游服务端（daemon 自己当服务器的部分）若也引依赖，就把第三方代码放进了最持久的进程里。

## 决策

1. **httpx 单点准入，只给上游**：运行时白名单放宽为 `['httpx', 'pyyaml', 'rfc8785', 'tomlkit']`，但 `httpx` 仅授权给 `transport/remote_http.py`（远程上游客户端，`M13`）；`drongod` 下游（UDS + 可选环回 HTTP）只用标准库 `asyncio`/`socket` 实现。信任不对称是原则：上游方向连接的是不可信远端，值得用成熟客户端；下游方向连接的是本机自己，必须最小化第三方代码。
2. **UDS 是权威通道，权限即身份**：socket 固定在 `${DRONGO_STATE_DIR}/drongod.sock`（`0600`，目录 `0700`），每个连接经 `SO_PEERCRED`/`getpeereid` 校验同 UID，异 UID 零字节读取即断；残留 socket 拒绝启动而非静默接管。
3. **环回 HTTP 默认关闭且层层设防**：`daemon.http.enabled` 默认 `false`；开启时绑定严格限定 `127.0.0.1`/`localhost`（`0.0.0.0` 与一切非环回在**配置加载时**即拒绝，不等到启动），每次 `start` 轮换 256 位 token（`drongod.token`，`0600`），请求必须带 Bearer、`Host` 必须是环回、`Origin` 存在必须同源——三道独立防线分别挡脚本扫描、DNS Rebinding 与浏览器跨源。
4. **`wrap` 双形态**：默认自动探测 `drongod.sock`，仅在 socket 缺失或连接被拒绝时回退独立直连。对端身份校验失败、连接超时或 daemon 拒绝附着时返回 Exit `3`。`--standalone` 强制直连。`--require-daemon` 在守护进程不可用时返回 Exit `3`。
5. **过渡期显式 Fail-Closed**：`M12` 阶段远程运行路径（`wrap`/`lock`/`plan`/在线 `verify`/`trust server`）与 `--require-daemon` 一律给出明确错误，不静默、不落回、不预埋空实现。

## 后果

- **得到了什么**：跨会话实例复用有了安全的本地底座；远程上游有了可审计的 TLS 客户端；`v0.1`/`v0.2` 的无守护进程形态在守护进程未运行时作为默认路径（`GT-60` 全量兼容）。
- **付出的代价**：多一套生命周期状态（socket/token/pid）与 `daemon start/stop/status/reload` 契约；`httpx` 进入闭包供应链（锁文件可见，`M13` 起仅在 `transport` 模块内可达）。
- **诚实的局限**：UDS 与环回 HTTP 是本机信任边界，不提供加密与跨用户多租户；`shared` 池共享上游进程内存，治理状态按会话隔离但上游内部状态不可分；token 轮换意味着多终端持有旧 token 在 daemon 重启后失效。
