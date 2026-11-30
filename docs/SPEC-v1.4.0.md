# Drongo v1.4.0 增量契约

继承 v1.0.0 稳定契约与 v1.1.0–v1.3.0 增量契约。保留十一模块 DAG、四项运行时依赖、CLI 退出码、JSON-RPC 错误码与 SQLite Schema v3。省略本版启动选项时，历史 L1、L2、L3 与锁文件保持有效。

## M42 · 离线策略测试与 Pi

`drongo policy test` 要求 `--server`、`--method` 和 `--target`。方法为 `tools/call`、`resources/read`、`prompts/get`，目标分别为工具名、资源 URI 和提示词名。`--workspace` 指定现有目录，默认使用当前目录。配置与工作区信任上限以只读方式加载。`--args-json` 接收一个 JSON 对象，默认 `{}`，资源读取仅接受空对象。

工具与目标分别走运行时使用的纯策略裁决函数。输出含裁决、理由、匹配规则和失败断言名。资源和提示词断言失败时裁决为 `DENY`。有效请求的三种裁决均返回 `0`，配置或输入错误返回 `3`。`--json` 输出一个对象。模拟涵盖配置策略层，实际派发另受锁、会话、上游能力、应急状态及账本约束。命令不启动上游，不打开账本，也不联网。

`--response-json` 提供模拟结果值。对照先应用内置凭据、常见编码及敏感路径过滤，再应用根级和服务级追加规则。两个预览都经过内置脱敏，输出标明是否发生遮罩。请使用合成样本，命令行参数和仅匹配追加规则的对照值可见。只有提供结果样本时才解析该服务的环境密钥引用。

`clients.<name>.adapter: pi` 对应 `pi-mcp-adapter` 扩展读取的 `${HOME}/.pi/agent/mcp-adapter.json`。若使用 `PI_CODING_AGENT_DIR`，在 `config_path` 指定实际路径。文件为严格 JSON，条目位于 `mcpServers`。stdio 条目使用 `command` 和 `args`，HTTP 条目使用 `url`。与其他客户端共享计划、批量同步、采纳、CAS、备份、恢复与回滚。显式配置 `enabled: true` 后才参与同步，`drongo init` 不启用 Pi。Pi 0.87.1 需要安装该扩展。v0.4 对 Pi 的禁用分支由本节替代。

## M43 · Linux Seccomp

`sandbox.seccomp` 可选，包含 `profile: default|strict` 及可选 `deny_syscalls`。仅支持已启用的 Linux bubblewrap 沙箱。系统调用名称按支持的原生 ABI 检查，使用经典 BPF 与 `bwrap --seccomp FD` 加载。未知名称、未知 ABI 或加载失败返回 `3`。工作区 `extra_sandbox_seccomp.<server>` 只能提高档位并追加拒绝，配置仅允许用于工作区绑定服务。有效策略参与池键，服务配置参与 L1。`doctor` 实际探测配置后的 filter 能否加载。

支持 64 位小端 x86-64 与 AArch64。`default` 拒绝进程跟踪、跨进程内存访问、命名空间切换、BPF、userfaultfd、性能监控、kexec、内核模块及按文件句柄打开；`strict` 再拒绝挂载、跨进程文件描述符复制及内核密钥环相关调用。扩展只接受 `policy/seccomp.py` 中该架构列出的名称。命中返回 `EPERM`。现有基础 socket 过滤始终启用，新档位是追加的拒绝规则。工作区已声明的附加拒绝与服务取并集。上游启动前要求沙箱内受过滤的引导程序确认就绪。

## M44 · 网络出口白名单

本地 Linux 沙箱使用 `sandbox.egress_allowlist`，远程服务使用 `servers.<name>.egress_allowlist`。规则为精确 ASCII 域名、`*.example.com` 形式的子域或 IPv4/IPv6 CIDR。工作区 `extra_egress_allowlist.<server>` 以交集收紧。配置无效返回 `3`。服务配置参与 L1，有效策略参与池键。

域名仅接受 ASCII，匹配忽略大小写与末尾的点。`*.example.com` 匹配子域，域名本身需单独列出。IPv4/IPv6 字面地址须使用 CIDR 授权。配置同时含域名和 CIDR 时，域名和全部解析地址须分别命中；仅配置域名时信任该域名的 DNS 解析结果；仅配置 CIDR 时按全部解析地址判断。`[]` 拒绝全部。工作区可用受覆盖的子域或子网缩小已配置的规则种类，须保留服务配置的每种约束，或用 `[]` 拒绝全部。

远程 HTTP、SSE 和 OAuth 服务端请求在建连前检查主机与全部解析地址，连接使用已检查的数值地址。启用规则时关闭环境代理，并保留原始 Host、TLS SNI、CA 与主机名校验。SPKI 在发送 HTTP 数据前按实际握手证书验证。重定向目标也经过校验，继承现有一律禁止跟随重定向的契约。Legacy SSE 发布的 POST 地址仍须同源。

本地出口要求 `sandbox.enabled: true`、`network: outbound` 和 Linux bubblewrap。独立网络命名空间只提供回环，Drongo 在沙箱外持有沙箱内回环监听描述符。支持 HTTP CONNECT TCP 隧道，地址为 `127.0.0.1:17863`，沙箱代理环境变量指向该入口。上游需支持 CONNECT 才能访问外部服务。直连外部网络、UDP 出口和通用的 HTTP 转发请求均无法通过。沙箱内的 TLS 隧道由应用验证对端身份，网关约束 CONNECT 目标及实际拨号地址，端口跟随 CONNECT 请求。经已允许的目标再次转发、由应用加密的协议内容和宿主解析器本身的 DNS 流量在此边界之外。

白名单拒绝及解析失败拒绝连接。MCP 响应使用 `-32003`，审计记服务名与固定代码。沙箱网关无法把出站连接归属到单个 MCP 请求，拒绝会终止其上游会话，可能已派发的未完成调用保留 `UNKNOWN`。远程连接若在派发后才遭遇被拒的重定向或重放目标，同样保留 `UNKNOWN`。配置与沙箱建立失败返回 `3`。

## M45 · 发布候选

GT-119–GT-124 分别覆盖离线模拟、Pi、独立 Seccomp、独立出口白名单、联动和 v1.3.0 升级。发布候选须通过依赖门禁、Python 3.12/3.13 各两次全量测试、构建归档检查和隔离 wheel CLI 冒烟。

## 后续增量

[内置服务安全画像增量契约](SPEC-PRESETS.md) 定义在本基线上新增的显式画像选择、配置展开、预览与既有锁的兼容规则。
