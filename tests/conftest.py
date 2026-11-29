"""Shared fixtures: an isolated Drongo sandbox that drives the real CLI against the mock upstream."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from drongo.cli import run_cli
from drongo.cli.wrap import run_wrap
from drongo.config import ConfigError
from drongo.protocol import FrameTooLargeError, InvalidJsonRpcError, JsonRpcMessage, MessageKind
from drongo.runtime import RuntimeSession
from drongo.sync.adapters import PROXY_ENV_VARS, CodexTomlAdapter
from drongo.transport import StdioFrameReader, StdioFrameWriter

MOCK_MCP = Path(__file__).resolve().parent / "mock_mcp.py"

DEFAULT_TOOL_NAMES: tuple[str, ...] = ("read_file", "write_file", "delete_file")

DEFAULT_PROFILES_YAML = """  default:
    description: "Read-only baseline"
    servers: ["mock"]
    allow: ["mock.read_*"]
    deny: []

  coding:
    description: "Read and write"
    servers: ["mock"]
    allow: ["mock.read_*", "mock.write_*"]
    deny: ["mock.delete_*"]
"""

#: `write_file` needs a human, everything else is as in v0.1 (SPEC-v0.2 examples).
APPROVAL_PROFILES_YAML = """  default:
    description: "Read-only baseline; writes need a human"
    servers: ["mock"]
    allow: ["mock.read_*"]
    deny: []
    require_approval: ["mock.write_*"]

  coding:
    description: "Read and write"
    servers: ["mock"]
    allow: ["mock.read_*", "mock.write_*"]
    deny: ["mock.delete_*"]
"""


def make_tool(name: str, description: str | None = None) -> dict[str, Any]:
    """Build a deterministic tool definition with nested inputSchema objects."""
    return {
        "name": name,
        "description": description if description is not None else f"{name} tool.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": f"Path used by {name}."}
            },
            "required": ["path"],
        },
    }


def quote_yaml(value: Any) -> str:
    """Render a scalar as a YAML double-quoted string (JSON strings are valid YAML)."""
    return json.dumps(str(value))


# -- client configuration files (Codex, Claude Code, VS Code) ----------------------------

#: adapter id and file location, relative to `DrongoSandbox.root / "clients"`.
CLIENT_SPECS: dict[str, tuple[str, str]] = {
    "codex": ("codex-toml", "codex/config.toml"),
    "claude_code": ("claude-code", "claude.json"),
    "vscode": ("vscode-mcp-json", "Code/User/mcp.json"),
}
#: Every client, in the order a full sync writes them (sorted by name).
CLIENT_ORDER: tuple[str, ...] = ("claude_code", "codex", "vscode")

CODEX_AROUND = b'# keep me\nmodel = "gpt-5"\n\n[model_providers.openai]\nname = "OpenAI"\n'
JSON_AROUND = json.dumps(
    {"projects": {"/tmp/x": {"allowedTools": []}}, "inputs": [{"id": "k", "type": "promptString"}]}
).encode("utf-8")


def managed_entry(server: str, client: str = "claude_code") -> dict[str, Any]:
    """The entry Drongo writes for `server`; Codex carries host variable names instead of a type."""
    if client == "codex":
        return {"command": "drongo", "args": ["wrap", server], "env_vars": sorted(set(PROXY_ENV_VARS))}
    return {"type": "stdio", "command": "drongo", "args": ["wrap", server]}


def unmanaged_entry(command: str = "npx") -> dict[str, Any]:
    """An entry somebody else wrote: it launches something that is not `drongo`."""
    return {"command": command, "args": ["-y", "some-server"]}


def render_client_file(client: str, entries: dict[str, Any], around: bytes | None = None) -> bytes:
    """A client file with `entries`, surrounded by content that is no business of Drongo's."""
    if client == "codex":
        tables = ""
        for name, entry in entries.items():
            # Scalars first, then every nested mapping as its own sub-table.
            tables += f"[mcp_servers.{name}]\n"
            tables += "".join(
                f"{key} = {json.dumps(value)}\n" for key, value in entry.items() if not isinstance(value, dict)
            )
            for key, nested in entry.items():
                if isinstance(nested, dict):
                    tables += f"\n[mcp_servers.{name}.{key}]\n" + "".join(
                        f"{sub} = {json.dumps(item)}\n" for sub, item in nested.items()
                    )
        return (CODEX_AROUND if around is None else around) + tables.encode("utf-8")
    document: dict[str, Any] = dict(json.loads(JSON_AROUND if around is None else around))
    document["mcpServers" if client == "claude_code" else "servers"] = entries
    return (json.dumps(document, indent=2) + "\n").encode("utf-8")


def read_client_entries(client: str, path: Path) -> dict[str, Any]:
    """The MCP entries of a client file as plain Python objects ({} when there is no file)."""
    if not path.exists():
        return {}
    if client == "codex":
        adapter = CodexTomlAdapter()
        return adapter.entries(adapter.parse(path.read_bytes()))
    document = json.loads(path.read_text(encoding="utf-8"))
    return document.get("mcpServers" if client == "claude_code" else "servers", {})


@dataclass(frozen=True, slots=True)
class CliResult:
    """Exit code and captured stdout/stderr of one CLI invocation."""

    code: int
    out: str
    err: str


class DrongoSandbox:
    """Isolated HOME / DRONGO_HOME / DRONGO_STATE_DIR plus helpers for the mock upstream."""

    def __init__(self, root: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.root = root
        self.drongo_home = root / "drongo_home"
        self.state_dir = root / "state"
        self.config_path = self.drongo_home / "drongo.yaml"
        self.lock_path = self.drongo_home / "drongo.lock"
        self.behavior_path = root / "behavior.json"
        self.record_path = root / "record.jsonl"
        self.tools_path = root / "tools.json"
        self.control_dir = root / "control"  # mock's deterministic control channel
        self.audit_path = self.state_dir / "audit.jsonl"
        self._capsys = capsys
        self.drongo_home.mkdir(parents=True)
        self.client_paths = {
            name: root / "clients" / relative for name, (_, relative) in CLIENT_SPECS.items()
        }

        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("DRONGO_", "XDG_"))
        }
        env.update(
            {
                "HOME": str(root / "home"),
                "DRONGO_HOME": str(self.drongo_home),
                "DRONGO_STATE_DIR": str(self.state_dir),
            }
        )
        self.env: dict[str, str] = env

    # -- configuration -----------------------------------------------------

    def write_config(
        self,
        servers_yaml: str,
        *,
        profiles_yaml: str = DEFAULT_PROFILES_YAML,
        probe_timeout_ms: int = 3000,
        approval_timeout_ms: int | None = None,
        on_list_changed: str = "reverify",
        clients: Sequence[str] = (),
    ) -> None:
        """Write a complete drongo.yaml around a pre-indented `servers:` block.

        `clients` names the clients to declare (see CLIENT_SPECS); their files live under
        `root/clients` and are written with `write_client`. `approval_timeout_ms` emits
        the M09 defaults field; omitted keeps the config in its v0.1 shape.
        """
        defaults_extra = (
            "" if approval_timeout_ms is None else f"  approval_timeout_ms: {approval_timeout_ms}\n"
        )
        blocks = ""
        for name in clients:
            adapter, _ = CLIENT_SPECS[name]
            path = quote_yaml(self.client_paths[name])
            blocks += (
                f"  {name}:\n"
                "    enabled: true\n"
                f"    adapter: {quote_yaml(adapter)}\n"
                "    config_path:\n"
                f"      linux: {path}\n"
                f"      darwin: {path}\n"
            )
        self.config_path.write_text(
            "schema_version: \"0.1\"\n\n"
            "defaults:\n"
            "  profile: \"default\"\n"
            "  on_unknown_tool: \"deny\"\n"
            "  on_drift: \"block\"\n"
            f"  on_list_changed: \"{on_list_changed}\"\n"
            f"  probe_timeout_ms: {probe_timeout_ms}\n"
            f"{defaults_extra}"
            "  audit_log: \"${DRONGO_STATE_DIR}/audit.jsonl\"\n\n"
            f"servers:\n{servers_yaml}\n"
            f"profiles:\n{profiles_yaml}"
            + ("clients:\n" + blocks if blocks else "clients: {}\n"),
            encoding="utf-8",
        )

    # -- client files -------------------------------------------------------

    def write_client(
        self, client: str, entries: dict[str, Any], around: bytes | None = None, *, mode: int = 0o644
    ) -> Path:
        """Write a client file with `entries` and return its path."""
        path = self.client_paths[client]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(render_client_file(client, entries, around))
        path.chmod(mode)
        return path

    def client_entries(self, client: str) -> dict[str, Any]:
        return read_client_entries(client, self.client_paths[client])

    def sync_state(self) -> dict[tuple[str, str], str]:
        """(client, server) -> digest, from sync-state.json."""
        path = self.state_dir / "sync-state.json"
        if not path.exists():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return {
            (client, server): entry["hash"]
            for client, servers in data["clients"].items()
            for server, entry in servers["servers"].items()
        }

    def journal_states(self) -> list[str]:
        """The state of every transaction in sync-journal.json, oldest first."""
        path = self.state_dir / "sync-journal.json"
        if not path.exists():
            return []
        return [tx["state"] for tx in json.loads(path.read_text(encoding="utf-8"))["transactions"]]

    def run_process(self, *argv: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        """Run the real `drongo` console entrypoint in a separate process with the sandbox environment."""
        return self.run_patched("", *argv, timeout=timeout)

    def run_patched(self, launcher: str, *argv: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
        """`run_process`, after `launcher` (Python source) has patched the engine its way.

        This is the only deterministic way to kill a sync at one exact point (GT-27) or to
        reach an uncaught exception from outside the process (GT-29): the patch lives in the
        test, never in the product. stdin is an empty pipe: `wrap` sees an immediate client
        EOF (a /dev/null fd cannot be registered with the event loop) instead of waiting on
        the test runner's terminal.
        """
        return subprocess.run(
            [sys.executable, "-c", f"{launcher}\nfrom drongo.cli.main import main\nmain()", *argv],
            cwd=self.root,
            env=self.env,
            input="",
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    def mock_server_yaml(
        self,
        *,
        name: str = "mock",
        command: str | None = None,
        env: Mapping[str, str] | None = None,
        secrets: Mapping[str, str] | None = None,
        integrity: str = 'guarantee: "dev_unpinned"',
        extra_args: Sequence[str] = (),
        raw_args: Sequence[str] | None = None,
        env_allowlist: Sequence[str] = ("PATH",),
    ) -> str:
        """YAML for one server entry that runs the deterministic mock upstream.

        `raw_args` replaces the default mock arguments entirely (for launcher wrappers
        that already forward them).
        """
        # `--flag=value` keeps every mock option out of the positional arguments, so a
        # --launch-spec value stays the first positional (as a real uvx/npx spec would be).
        args = list(raw_args) if raw_args is not None else [
            str(MOCK_MCP),
            f"--behavior-file={self.behavior_path}",
            f"--record-file={self.record_path}",
            f"--tools-file={self.tools_path}",
            *extra_args,
        ]
        lines = [
            f"  {name}:",
            "    transport: \"stdio\"",
            f"    command: {quote_yaml(command or sys.executable)}",
            "    args:",
        ]
        if not args:
            lines[-1] = "    args: []"
        lines += [f"      - {quote_yaml(arg)}" for arg in args]
        lines.append("    env_allowlist: [" + ", ".join(quote_yaml(k) for k in env_allowlist) + "]")
        if env:
            lines.append("    env:")
            lines += [f"      {key}: {quote_yaml(value)}" for key, value in sorted(env.items())]
        if secrets:
            lines.append("    secrets:")
            lines += [f"      {key}: {quote_yaml(value)}" for key, value in sorted(secrets.items())]
        lines += ["    integrity:", f"      {integrity}"]
        return "\n".join(lines) + "\n"

    def set_behavior(self, **overrides: Any) -> None:
        """Rewrite the mock's behavior file (outside the hashed launch arguments)."""
        self.behavior_path.write_text(json.dumps(overrides), encoding="utf-8")

    def update_behavior(self, **overrides: Any) -> None:
        """Change some switches while keeping the others (set_behavior replaces everything)."""
        current: dict[str, Any] = {}
        if self.behavior_path.exists():
            current = json.loads(self.behavior_path.read_text(encoding="utf-8"))
        current.update(overrides)
        self.behavior_path.write_text(json.dumps(current), encoding="utf-8")

    def set_tools(self, names: Sequence[str] | None = None) -> list[dict[str, Any]]:
        """Write the mock's tool definitions; returns what was written."""
        tools = [make_tool(name) for name in (names or DEFAULT_TOOL_NAMES)]
        self.tools_path.write_text(json.dumps(tools), encoding="utf-8")
        return tools

    # -- execution and inspection ------------------------------------------

    def run(self, *argv: str) -> CliResult:
        """Run the real CLI in-process with the sandbox environment and capture its output."""
        self._capsys.readouterr()
        code = run_cli(list(argv), env=self.env)
        captured = self._capsys.readouterr()
        return CliResult(code=code, out=captured.out, err=captured.err)

    async def run_async(self, *argv: str) -> CliResult:
        """`run` for use inside a running event loop (the CLI drives asyncio.run itself)."""
        return await asyncio.to_thread(self.run, *argv)

    def lock_json(self) -> dict[str, Any]:
        return json.loads(self.lock_path.read_text(encoding="utf-8"))

    def state_json(self, filename: str) -> dict[str, Any]:
        return json.loads((self.state_dir / filename).read_text(encoding="utf-8"))

    def clear_record(self) -> None:
        """Drop the mock's request log so the next run can be counted in isolation."""
        self.record_path.unlink(missing_ok=True)

    def recorded(self, event: str, method: str | None = None) -> list[dict[str, Any]]:
        """Return recorded mock messages for one event ('request', 'notification', 'response')."""
        if not self.record_path.exists():
            return []
        entries = [json.loads(line) for line in self.record_path.read_text(encoding="utf-8").splitlines()]
        return [
            entry["message"]
            for entry in entries
            if entry["event"] == event and (method is None or entry["message"].get("method") == method)
        ]

    def recorded_requests(self, method: str | None = None) -> list[dict[str, Any]]:
        """Return the JSON-RPC requests the mock recorded, optionally filtered by method."""
        return self.recorded("request", method)

    # -- deterministic mock control (no sleep-based synchronization) ----------

    def control(self, name: str) -> None:
        """Drop a control file: release-<k>, list-changed-<n>, or tamper."""
        self.control_dir.mkdir(parents=True, exist_ok=True)
        (self.control_dir / name).write_text("", encoding="utf-8")

    def withdraw_control(self, name: str) -> None:
        (self.control_dir / name).unlink(missing_ok=True)

    def held_tools_list(self) -> list[int]:
        """Sequence numbers of tools/list requests the mock is currently holding."""
        return [int(entry["seq"]) for entry in self.recorded("hold")]

    def audit_records(self, event: str | None = None) -> list[dict[str, Any]]:
        """Parsed audit.jsonl entries, optionally filtered by event."""
        if not self.audit_path.exists():
            return []
        records = [json.loads(line) for line in self.audit_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return [record for record in records if event is None or record.get("event") == event]

    def captured_stdout(self) -> str:
        """Everything written to this process's stdout since the last call."""
        return self._capsys.readouterr().out


@pytest.fixture
def sandbox(tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> DrongoSandbox:
    """Isolated control-plane + state dirs, with CWD moved into the sandbox."""
    monkeypatch.chdir(tmp_path)
    box = DrongoSandbox(tmp_path, capsys)
    box.set_tools()
    return box


@pytest.fixture
async def sandbox_backend():
    from drongo.config import ConfigError
    from drongo.process import probe_sandbox

    try:
        return await probe_sandbox("none")
    except ConfigError as exc:
        if os.environ.get("DRONGO_CI_REQUIRE_SANDBOX") == "1":
            pytest.fail(str(exc))
        pytest.skip(str(exc))


@dataclass(frozen=True, slots=True)
class Spawn:
    """One subprocess start observed by the spawn_log fixture."""

    argv: tuple[str, ...]
    pid: int


@pytest.fixture
def spawn_log(monkeypatch: pytest.MonkeyPatch) -> list[Spawn]:
    """Record every subprocess start; tests assert on it to prove zero (or N) upstream processes."""
    log: list[Spawn] = []
    real_popen = subprocess.Popen

    def counting_popen(args, *popen_args, **popen_kwargs):
        proc = real_popen(args, *popen_args, **popen_kwargs)
        argv = args if isinstance(args, (list, tuple)) else (str(args),)
        log.append(Spawn(argv=tuple(str(item) for item in argv), pid=proc.pid))
        return proc

    monkeypatch.setattr(subprocess, "Popen", counting_popen)
    return log


async def wait_until(
    predicate: Callable[[], Any],
    *,
    timeout: float = 5.0,
    interval: float = 0.005,
    what: str = "condition",
) -> None:
    """Wait for a condition instead of sleeping for a fixed time; fail loudly on timeout."""
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError(f"Timed out after {timeout}s waiting for: {what}")
        await asyncio.sleep(interval)


def error_code(message: JsonRpcMessage | None) -> int | None:
    """JSON-RPC error code of a message, or None when it carries a result."""
    if message is None or message.error is None:
        return None
    return int(message.error["code"])


class WrapSession:
    """Drives the in-process `drongo wrap` over a socketpair; the test acts as the MCP client."""

    def __init__(
        self,
        sandbox: DrongoSandbox,
        *,
        client_reader: StdioFrameReader,
        client_writer: StdioFrameWriter,
        task: asyncio.Task[int],
        sessions: list[RuntimeSession],
        bridges: list[Any],
    ) -> None:
        self._sandbox = sandbox
        self._reader = client_reader
        self._writer = client_writer
        self._task = task
        self._sessions = sessions
        self._bridges = bridges
        self._next_id = 1000
        self.exit_code: int | None = None
        self._pending: dict[int | str, asyncio.Future[JsonRpcMessage]] = {}
        self.notifications: list[JsonRpcMessage] = []
        self.unmatched: list[JsonRpcMessage] = []
        self._pump_task = asyncio.create_task(self._pump())

    @property
    def session(self) -> RuntimeSession | None:
        """The proxy's RuntimeSession (None when wrap failed before creating one)."""
        return self._sessions[0] if self._sessions else None

    @property
    def bridge(self) -> Any:
        """The proxy's StdioProtocolBridge (None in stub modes or before it is created)."""
        return self._bridges[0] if self._bridges else None

    @property
    def state(self):
        return self.session.state if self.session is not None else None

    async def _pump(self) -> None:
        """Single reader: route every response to the request waiting for its id."""
        while True:
            try:
                message = await self._reader.read_message()
            except (InvalidJsonRpcError, FrameTooLargeError):
                continue
            if message is None:
                break
            if message.kind is MessageKind.RESPONSE:
                waiter = self._pending.pop(message.id, None)
                if waiter is not None and not waiter.done():
                    waiter.set_result(message)
                else:
                    self.unmatched.append(message)
            else:
                self.notifications.append(message)
        for waiter in self._pending.values():
            if not waiter.done():
                waiter.cancel()
        self._pending.clear()

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        await self._writer.write_message(payload)

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 5.0,
        request_id: int | str | None = None,
    ) -> JsonRpcMessage:
        """Send a request and wait for the response carrying exactly its id (concurrency-safe)."""
        if request_id is None:
            self._next_id += 1
            request_id = self._next_id
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        waiter: asyncio.Future[JsonRpcMessage] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = waiter
        await self._writer.write_message(payload)
        try:
            return await asyncio.wait_for(waiter, timeout)
        finally:
            self._pending.pop(request_id, None)

    async def wait_notification(self, method: str, timeout: float = 5.0) -> JsonRpcMessage:
        """Wait for a server notification with the given method."""
        await wait_until(lambda: any(n.method == method for n in self.notifications), timeout=timeout, what=method)
        return next(n for n in self.notifications if n.method == method)

    async def initialize(self, protocol_version: str = "2025-11-25") -> JsonRpcMessage:
        return await self.request(
            "initialize",
            {"protocolVersion": protocol_version, "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
        )

    async def initialized(self) -> None:
        await self.notify("notifications/initialized")

    async def list_tools(self, *, timeout: float = 5.0) -> JsonRpcMessage:
        return await self.request("tools/list", timeout=timeout)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None, *, timeout: float = 5.0) -> JsonRpcMessage:
        return await self.request("tools/call", {"name": name, "arguments": arguments or {}}, timeout=timeout)

    async def reach_ready(self) -> list[str]:
        """Handshake, then tools/list: returns the tool names the proxy exposes."""
        await self.initialize()
        await self.initialized()
        listed = await self.list_tools()
        assert listed.error is None, listed.error
        return [tool["name"] for tool in listed.result["tools"]]

    async def finish(self, *, timeout: float = 5.0) -> int:
        """Close the client side, collect the proxy's exit code, and prove stdout stayed clean."""
        await self._writer.close()
        try:
            exit_code = await asyncio.wait_for(self._task, timeout)
        except ConfigError as exc:
            exit_code = exc.exit_code
        self._pump_task.cancel()
        await asyncio.gather(self._pump_task, return_exceptions=True)
        assert self._sandbox.captured_stdout() == "", "drongo wrap wrote non-JSON-RPC bytes to stdout"
        return exit_code


async def start_wrap(
    sandbox: DrongoSandbox, *, server: str = "mock", profile: str | None = None,
    daemon_mode: str = "auto", cwd: Path | None = None,
) -> WrapSession:
    """Start `drongo wrap` in-process with a socketpair standing in for the client's stdio."""
    client_sock, proxy_sock = socket.socketpair()
    client_raw_reader, client_raw_writer = await asyncio.open_connection(sock=client_sock)
    proxy_raw_reader, proxy_raw_writer = await asyncio.open_connection(sock=proxy_sock)
    sessions: list[RuntimeSession] = []
    bridges: list[Any] = []
    task = asyncio.create_task(
        run_wrap(
            drongo_home=sandbox.drongo_home,
            state_dir=sandbox.state_dir,
            env=sandbox.env,
            server_name=server,
            profile=profile,
            cwd=cwd,
            client_reader=StdioFrameReader(proxy_raw_reader),
            client_writer=StdioFrameWriter(proxy_raw_writer),
            session_observer=sessions.append,
            bridge_observer=bridges.append,
            daemon_mode=daemon_mode,
        )
    )
    return WrapSession(
        sandbox,
        client_reader=StdioFrameReader(client_raw_reader),
        client_writer=StdioFrameWriter(client_raw_writer),
        task=task,
        sessions=sessions,
        bridges=bridges,
    )


@asynccontextmanager
async def wrapped(
    sandbox: DrongoSandbox, *, server: str = "mock", profile: str | None = None,
    daemon_mode: str = "auto", cwd: Path | None = None,
):
    """Start wrap, yield the client-side session, and always close it and collect the exit code."""
    proxy = await start_wrap(sandbox, server=server, profile=profile, daemon_mode=daemon_mode, cwd=cwd)
    try:
        yield proxy
    finally:
        proxy.exit_code = await proxy.finish()


async def lock_for_wrap(sandbox: DrongoSandbox, **behavior: Any) -> None:
    """Lock the mock server with explicit consent, arming the mock's control channel.

    `hold_tools_list` must be armed afterwards (see `hold_reverification`): arming it
    here would hold the lock's own probe.
    """
    sandbox.set_behavior(control_dir=str(sandbox.control_dir), **behavior)
    locked = await sandbox.run_async("lock", "--trust-new")
    assert locked.code == 0, locked.err


def hold_tools_list(sandbox: DrongoSandbox, *, burst: int = 1) -> None:
    """Make every later tools/list wait for release-<k>; list-changed-<n> emits `burst`."""
    sandbox.update_behavior(
        control_dir=str(sandbox.control_dir), hold_tools_list=True, list_changed_burst=burst
    )
