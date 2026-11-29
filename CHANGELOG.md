# Changelog

## [1.4.0]

- **M42.** Added read-only `drongo policy test` for tools, resources and prompts, including response masking previews. Added opt-in transactional Pi sync for the `pi-mcp-adapter` extension.
- **M43.** Added independent Linux bubblewrap Seccomp profiles, additional syscall denials, workspace tightening, and fail-closed launch and `doctor` checks.
- **M44.** Added domain and CIDR egress admission for remote HTTP/SSE, OAuth requests and Linux sandbox TCP CONNECT. Denials are audited without target or credential values.
- **M45.** Verified quota, Seccomp, egress, redaction and policy simulation together, plus v1.3.0 lock, SQLite v3 ledger and SSE cursor continuity.

## [1.3.0]

- **M39.** Added Linux bubblewrap resource limits, per-instance cgroup task budgets, workspace tightening and fail-closed readiness checks. Existing L1 hashes carry forward when limits are absent.
- **M40.** Added global and per-server structured and bounded-regex output masking for governed replies, audit and SSE replay. Credential masking remains mandatory.
- **M41.** Verified native quota, panic and manual `UNKNOWN` recovery together. Existing v1.2.0 locks, SQLite v3 history, timed leases and replay cursors carry forward.

## [1.2.0]

- **M36.** Added pure lexical resource and prompt policy rules with monotonic workspace overlays and default-deny evaluation.
- **M37.** Routed `resources/read` and `prompts/get` through scoped approval leases, audit, redaction, emergency controls and the `UNKNOWN` ledger.
- **M38.** Added native sandbox coverage for tool, resource and prompt calls in one session. Verified v1.1.0 lock, execution history, emergency state and SSE replay compatibility.

## [1.1.0]

- **M33.** Added `audit tail` filters and `audit stats` summaries for decisions, approval waits, sandbox startup and unresolved executions. Retained the existing audit flags.
- **M34.** Added same-user UDS emergency controls for persistent freeze, lease revocation and managed upstream termination. Interrupted dispatches remain blocked by `-32010` until resolved by an operator.
- **M35.** Added native sandbox panic and v1.0.0 upgrade regression coverage. Existing locks and SQLite v3 history carry forward without a relock.

## [1.0.0]

- **M31.** Froze the 1.x contract for configuration, integrity locks, the SQLite v3 ledger, CLI and JSON-RPC, client sync, OAuth, SSE replay and OS sandboxes. The deprecated `hub` invocation retains its successful exit and points to `daemon`. It is hidden from public help.
- **M32.** Added GT-99 for reading the v0.6.0 lock, encrypted credentials, execution history, timed lease and replay cursor without a relock, and GT-100 for the public command tree, CLI exit codes and JSON output, JSON-RPC error codes and workspace policy.

## [0.6.0]

- **M27.** Added remote OAuth configuration bound into L1, authenticated private credential storage, and a transactional SQLite v3 upgrade with a bounded SSE event table.
- **M28.** Added `drongo auth login/status/logout`, PKCE `S256` loopback and manual login, single-flight refresh, and fail-closed handling for expired or revoked credentials.
- **M29.** Added upstream SSE `Last-Event-ID` resume and downstream redacted replay across daemon restarts. Expired or unknown cursors fail explicitly and replay never resends a tool call.
- **M30.** Added GT-91 through GT-98 with OAuth, SSE, parameter policy, lease approvals, `UNKNOWN` recovery, OS sandbox, and v0.5.0 upgrade coverage.

## [0.5.0]

- **M22.** Added opt-in stdio sandbox policies, a global `require_sandbox` gate, and normalized sandbox declarations in L1. Existing unsandboxed locks retain their hashes.
- **M23.** Added Linux bubblewrap isolation for filesystem mounts, processes and network access, with sensitive paths hidden by default and fail-closed startup.
- **M24.** Added macOS Seatbelt support with default-deny profiles and private, credential-free temporary policy files.
- **M25.** Bound pooled sandbox instances to workspace identity, added backend diagnostics through `doctor` and `verify`, and integrated sandbox lifecycle cleanup with the daemon.
- **M26.** Completed GT-76 through GT-90, including v0.4 ledger and lease compatibility, concurrent workspace isolation, lexical versus kernel path checks and crash recovery. CI requires the native sandbox backend on Linux and macOS and tests Python 3.12 and 3.13.

## [0.4.0]

- **M17.** Added v0.4 configuration for parameter rules, workspace restrictions, lease limits, and client adapter identifiers.
- **M18.** Added parameter policy for lexical paths, hosts, equality, set membership, globs, and length. Malformed operands fail closed. Workspace rules can only tighten policy. The audit records matched rule names, and governed approval previews omit raw arguments.
- **M19.** Added session and timed workspace leases with tool and path-prefix scopes, listing, and revocation. Forwarded leases leave their ID in the ledger and audit. Drift revokes active leases, and live policy, replay protection, and egress redaction still apply. SQLite schema v2 preserves legacy history.
- **M20.** Added lossless sync, loopback HTTP entries, and credential-redacting import for OpenCode, Antigravity, ZCode, Qoder, and Hermes. Pi remains disabled pending an installed extension with a verified configuration schema.
- **M21.** Added GT-74 for v0.3 upgrade compatibility and GT-75 for concurrent pooled policy, leases, and redaction. v0.4 Golden Tests span GT-61 through GT-75.

## [0.3.0]

- **M12.** Froze the v0.3 configuration and lock contracts, including remote L1 hashes, TLS channel evidence, secret-based pool keys, and compatibility with existing stdio locks. Added `httpx` solely for the remote upstream client.
- **M13.** Added Streamable HTTP and legacy SSE upstreams, redirect refusal, TLS SPKI and CA verification, remote secret redaction, and conservative `UNKNOWN` handling when a dispatched call loses its response.
- **M14.** Added `drongod` with start, stop, status, and reload commands, same-user Unix sockets, and optional authenticated loopback HTTP. Added four isolation levels with idle reclamation and pool-wide drift propagation. `wrap` now automatically attaches, with explicit standalone and daemon-required modes.
- **M15.** Added stateful downstream Streamable HTTP with JSON and SSE, policy-filtered progressive discovery after complete L3/L4 verification, dual token estimates, and journaled HTTP endpoint sync and preview for Codex, Claude Code, and VS Code.
- **M16.** Added v0.2.0 upgrade coverage using the legacy lock and SQLite schema. Runs GT-46 through GT-60 alongside the previous Golden Tests in the Linux/macOS Python 3.12 and 3.13 matrix, with isolated wheel smoke checks.

## [0.2.0]

- Three-state tool policy: `require_approval` in profiles and `extra_require_approval` in workspace configs, judged after explicit deny and before explicit allow, with workspace overrides only ever tightening permissions.
- One-shot approval queue in a private SQLite ledger (`state.db`, WAL, `0600`) shared by the proxy and the terminal: `drongo approve list`, `allow`, `deny`, and interactive `watch`, with a watchdog that denies by default and CAS-serialized decisions so a human and a timeout race to exactly one outcome.
- Approvals bind the session, the verified tool definition hash, and the RFC 8785 arguments hash; argument previews are redacted and capped at 512 characters, and no plaintext parameters reach the ledger or the audit log.
- Crash replay protection: every forwarded call is ledgered `DISPATCHED` before its frame reaches the upstream and closed `COMPLETED`/`FAILED` on the response; after a crash the record becomes `UNKNOWN` and identical retries are refused with `-32010` until `drongo state resolve` records the human verification.
- Egress redaction replaces injected secret values and their Base64/URL-encoding variants in `tools/call` responses with `[REDACTED:SECRET:KEY_NAME]`, audited by key name and count.
- New CLI surfaces `drongo approve list/allow/deny/watch` and `drongo state list/resolve`; error codes `-32006` (`APPROVAL_DENIED`/`APPROVAL_TIMEOUT`) and `-32010` (`EXECUTION_STATE_UNKNOWN`) enabled.
- Golden Tests GT-31 through GT-45 covering tri-state precedence, workspace tightening, approval races, SIGKILL crash sweeps, ledger corruption fail-closed behavior, egress redaction, and v0.1.0 upgrade compatibility.

## [0.1.0]

- Declarative server and client configuration, workspace trust, profile intersection, and default-deny tool policy.
- stdio MCP proxy with bidirectional method checks and request-ID translation, isolated upstream environments, process-group cleanup, and structured local auditing.
- Four-layer integrity lock, explicit probe trust, local executable pins, complete paginated tool snapshots, drift detection, and offline token estimates.
- Runtime tool filtering and call enforcement, startup verification, serialized re-verification, drift locks, and a zero-tool response for servers outside the effective profile.
- Format-preserving sync for Codex TOML, Claude Code JSON, and VS Code JSONC, with ownership and concurrent-edit checks, private backups, journaled recovery, and rollback.
- Client import with secret references and redacted integrity and sync plans. `sync` defaults to all enabled clients and reports launch fields it clears during explicit adoption.
- Apache-2.0 packaging, Linux and macOS CI on Python 3.12 and 3.13, isolated wheel smoke tests, and Trusted Publishing workflows for TestPyPI and PyPI.

[1.4.0]: https://github.com/1an-y/Drongo/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/1an-y/Drongo/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/1an-y/Drongo/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/1an-y/Drongo/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/1an-y/Drongo/compare/v0.6.0...v1.0.0
[0.6.0]: https://github.com/1an-y/Drongo/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/1an-y/Drongo/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/1an-y/Drongo/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/1an-y/Drongo/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/1an-y/Drongo/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/1an-y/Drongo/releases/tag/v0.1.0
