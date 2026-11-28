"""`drongo plan [--json] [--verbose] [--trust-new]`: what `drongo lock` and `drongo sync` would change.

[1/2] Lockfile Integrity Plan reuses the trust gate and the probe of `lock` / `verify`;
[2/2] Client Sync Plan is the ownership matrix over every client file. Nothing is written.

Exit codes, the most severe first: 6 a server is not trusted for probing, 5 an ownership
conflict only the user can settle (or a client file that cannot be read), 4 a probe failed
or timed out, 2 something would
change or cannot be verified on this machine, 0 nothing to do.

As for `lock`, the trust gate comes before any probe: when one server is not trusted, no
upstream process is started at all.

Nothing sensitive reaches the output: the JSON document goes through `redact` as a whole,
entries are shown masked, and the secrets in client files and in drongo.yaml are
registered when they are read, so they are masked in free text as well.
"""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from drongo.cli.probe import ProbeFailureError, probe_server
from drongo.cli.servers import (
    ServerStatus,
    compute_server_status,
    evaluate_local_exec,
    format_warnings,
)
from drongo.cli.sync_cmd import conflict_hint, format_client
from drongo.config import (
    EXIT_CONFLICT,
    EXIT_DRIFT,
    EXIT_OK,
    EXIT_PROBE_TIMEOUT,
    EXIT_UNTRUSTED_PROBE,
    ConfigError,
    DrongoConfig,
    load_config,
    lookup_local_exec_pin,
    lookup_trusted_server_hash,
)
from drongo.integrity import (
    LOCK_FILENAME,
    STATE_DRIFT,
    STATE_UNVERIFIED,
    IntegrityError,
    LockEntry,
    LockFile,
    authorize_probe,
    build_lock_entry,
    check_host_binary_digest,
    describe_l2,
    diff_capabilities,
    diff_launch,
    host_platform_key,
    load_lock_if_present,
)
from drongo.process import ProcessTimeoutError
from drongo.storage import (
    redact,
    register_secret_values,
    register_secrets_in,
    scrub_text,
)
from drongo.sync.engine import ClientPlan, SyncEngine
from drongo.sync.errors import SyncError
from drongo.sync.matrix import CONFLICTS

_PROBE_ERRORS = (IntegrityError, ConfigError, ProbeFailureError, ProcessTimeoutError)


@dataclass(slots=True)
class ServerPlan:
    """What `drongo lock` (or `drongo trust server`) would do about one server."""

    name: str
    changes: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)
    untrusted: str | None = None
    failure: BaseException | None = None
    #: True once the offline checks and the trust gate let this server be probed.
    probe_ready: bool = False
    lines: list[str] = field(default_factory=list)
    detail: dict[str, Any] = field(default_factory=dict)
    status: ServerStatus | None = None
    locked: LockEntry | None = None


def _register_config_secrets(config: DrongoConfig, env: Mapping[str, str] | None) -> None:
    """Remember the secrets drongo.yaml points at, by value: the environment of a secret
    reference is the one place the value exists in this process."""
    environ = os.environ if env is None else env
    for server in config.servers.values():
        register_secrets_in(server.env)
        register_secret_values(
            environ[reference[4:]]
            for reference in server.secrets.values()
            if reference.startswith("env:") and reference[4:] in environ
        )


def _assess_server(
    name: str,
    *,
    config: DrongoConfig,
    lock: LockFile | None,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None,
    trust_new: bool,
    host_platform: str,
) -> ServerPlan:
    """The offline half for one server, the way `verify` assesses it, but reporting what
    would change rather than what fails. Nothing is written and nothing is pinned."""
    plan = ServerPlan(name=name)
    server = config.servers.get(name)
    plan.locked = None if lock is None else lock.servers.get(name)
    locked = plan.locked
    if server is None:
        plan.changes.append(f"'{name}' is locked but no longer defined; 'drongo lock' drops the entry")
        plan.detail = {"name": name, "defined": False, "changes": plan.changes}
        return plan

    if locked is None:
        plan.changes.append("not locked yet; 'drongo lock' creates the entry")
    status = compute_server_status(server, env=env, cwd=cwd)
    plan.status = status
    launch_drifts = (
        diff_launch(locked, l1_launch_hash=status.l1_launch_hash, l2=status.l2.payload)
        if locked is not None
        else []
    )
    plan.changes.extend(f"{drift.layer} {drift.detail}" for drift in launch_drifts)
    l1_drift = next((drift for drift in launch_drifts if drift.layer == "L1"), None)
    l2_drift = next((drift for drift in launch_drifts if drift.layer == "L2"), None)
    l2_line = f"  L2 guarantee: {describe_l2(status.l2)}"
    if l2_drift is not None:
        l2_line += f" | DRIFT - {l2_drift.detail}"
    plan.lines.extend(
        [
            f"[{name}]",
            (
                f"  L1 launch config: DRIFT - {l1_drift.detail}"
                if l1_drift is not None
                else f"  L1 launch config: {'OK' if locked is not None else 'NEW'} ({status.l1_launch_hash})"
            ),
            l2_line,
        ]
    )
    plan.detail.update(
        name=name,
        defined=True,
        locked=locked is not None,
        l1_launch_hash=status.l1_launch_hash,
        l1="drift" if l1_drift is not None else "ok",
        l2=describe_l2(status.l2),
        probe="skipped",
    )

    digest_check = check_host_binary_digest(
        status.l2,
        host_platform=host_platform,
        local_sha256=status.local.sha256 if status.local is not None else None,
        local_error=status.local_error,
    )
    if digest_check is not None:
        digest_state, digest_detail = digest_check
        plan.lines.append(f"  L2 artifact digest: {digest_state.upper()} - {digest_detail}")
        plan.detail["l2_digest"] = {"state": digest_state, "detail": digest_detail}
        if digest_state == STATE_DRIFT:
            plan.changes.append(f"L2 artifact digest: {digest_detail}")
        elif digest_state == STATE_UNVERIFIED:
            plan.unverified.append(f"L2 artifact digest: {digest_detail}")

    if server.is_remote:
        # Remote upstreams (SPEC-v0.3 §2.4): the local-exec pin and binary digests do
        # not apply; the plan shows the L1/L2 story and probes like any other server.
        plan.lines.append("  Local exec: N/A - not applicable (remote transport)")
        plan.detail["local_exec"] = {"state": "n/a", "detail": "remote transport"}
        try:
            authorize_probe(
                server,
                current_l1_launch_hash=status.l1_launch_hash,
                locked_l1_launch_hash=locked.l1_launch_hash if locked is not None else None,
                trusted_l1_launch_hash=lookup_trusted_server_hash(state_dir, name, read_only=True),
                trust_new=trust_new,
            )
        except IntegrityError as exc:
            plan.untrusted = str(exc)
            plan.lines.append(f"  L3 tools / L4 capabilities: NOT PROBED - {exc}")
            plan.detail.update(probe="untrusted", untrusted=str(exc))
            return plan
        if launch_drifts:
            plan.lines.append("  L3 tools / L4 capabilities: not probed (settle the drift above first)")
            return plan
        plan.probe_ready = True
        return plan

    local_status = evaluate_local_exec(status, lookup_local_exec_pin(state_dir, name, read_only=True))
    plan.lines.append(f"  Local exec: {local_status.state.upper()} - {local_status.detail}")
    plan.detail["local_exec"] = {"state": local_status.state, "detail": local_status.detail}
    if local_status.state == STATE_DRIFT:
        plan.changes.append(f"local executable: {local_status.detail}")
    elif local_status.state == STATE_UNVERIFIED:
        plan.unverified.append(f"local executable: {local_status.detail}")

    try:
        authorize_probe(
            server,
            current_l1_launch_hash=status.l1_launch_hash,
            locked_l1_launch_hash=locked.l1_launch_hash if locked is not None else None,
            trusted_l1_launch_hash=lookup_trusted_server_hash(state_dir, name, read_only=True),
            trust_new=trust_new,
        )
    except IntegrityError as exc:
        plan.untrusted = str(exc)
        plan.lines.append(f"  L3 tools / L4 capabilities: NOT PROBED - {exc}")
        plan.detail.update(probe="untrusted", untrusted=str(exc))
        return plan

    if launch_drifts or local_status.state == STATE_DRIFT or (
        digest_check is not None and digest_check[0] in {STATE_DRIFT, STATE_UNVERIFIED}
    ):
        # Never probe while the configuration and the lock disagree, never run a binary
        # that no longer matches its pin.
        plan.lines.append("  L3 tools / L4 capabilities: not probed (settle the drift above first)")
        return plan
    plan.probe_ready = True
    return plan


def _probe(plan: ServerPlan, *, config: DrongoConfig, env: Mapping[str, str] | None, cwd: Path | None) -> None:
    """The online half: probe the server and report what `drongo lock` would change."""
    server = plan.status.server
    locked = plan.locked
    try:
        result = asyncio.run(
            probe_server(server, env=env, cwd=cwd, timeout_ms=config.defaults.probe_timeout_ms)
        )
    except _PROBE_ERRORS as exc:
        plan.failure = exc
        plan.lines.append(f"  L3 tools / L4 capabilities: PROBE FAILED - {exc}")
        plan.detail.update(probe="failed", failure=str(exc))
        return

    observed = build_lock_entry(
        l1_launch_hash=plan.status.l1_launch_hash,
        l2=(
            replace(plan.status.l2, server_info=result.server_info)
            if result.server_info is not None
            else plan.status.l2
        ),
        protocol_version=result.protocol_version,
        capabilities=result.capabilities,
        tools=result.tools,
    )
    online_drifts = diff_capabilities(locked, observed) if locked is not None else []
    plan.changes.extend(f"{drift.layer} {drift.detail}" for drift in online_drifts)
    if locked is None:
        plan.changes.append(f"'drongo lock' will lock {len(observed.l3_tools)} tool(s)")
    l3_drift = next((drift for drift in online_drifts if drift.layer == "L3"), None)
    l4_drift = next((drift for drift in online_drifts if drift.layer == "L4"), None)
    state = "OK" if locked is not None else "NEW"
    plan.lines.append(
        f"  L3 tools: DRIFT - {l3_drift.detail}"
        if l3_drift is not None
        else f"  L3 tools: {state} ({len(observed.l3_tools)} tools across {result.pages} page(s))"
    )
    plan.lines.append(
        f"  L4 capabilities: DRIFT - {l4_drift.detail}"
        if l4_drift is not None
        else f"  L4 capabilities: {state} (protocol {result.protocol_version})"
    )
    plan.lines.extend(format_warnings(observed.static_warnings))
    plan.detail.update(
        probe="ok",
        l3={"state": "drift" if l3_drift is not None else "ok", "tools": len(observed.l3_tools), "pages": result.pages},
        l4={
            "state": "drift" if l4_drift is not None else "ok",
            "protocol_version": result.protocol_version,
        },
        static_warnings=len(observed.static_warnings),
    )


def _plan_clients(
    config: DrongoConfig, engine: SyncEngine
) -> list[tuple[str, ClientPlan | None, SyncError | None]]:
    """The ownership matrix for every enabled client; a file that cannot be read is reported
    in its own row instead of hiding the rows of the other clients."""
    rows: list[tuple[str, ClientPlan | None, SyncError | None]] = []
    for name in sorted(config.clients):
        if not config.clients[name].enabled:
            continue
        try:
            rows.append((name, engine.plan(only=name).clients[0], None))
        except SyncError as exc:
            rows.append((name, None, exc))
    return rows


def _client_row(name: str, plan: ClientPlan | None, exc: SyncError | None) -> dict[str, Any]:
    """One client as the JSON document shows it (values are masked later, as a whole)."""
    if plan is None:
        return {"client": name, "error": str(exc)}
    return {
        "client": name,
        "path": str(plan.path),
        "exists": plan.existed,
        "file_change": plan.file_change,
        "actions": [
            {
                "server": action.server,
                "action": action.kind.value,
                "reason": action.reason,
                "settles_with": list(action.settles_with),
                "current": action.entry,
                "declared": action.declared,
            }
            for action in plan.actions
        ],
    }


def run_plan(
    *,
    drongo_home: Path,
    state_dir: Path,
    env: Mapping[str, str] | None,
    cwd: Path | None = None,
    as_json: bool,
    verbose: bool,
    trust_new: bool,
    endpoint: str | None = None,
) -> int:
    """Print what `drongo lock` and `drongo sync` would change; write nothing."""
    lock = load_lock_if_present(drongo_home / LOCK_FILENAME)
    config = load_config(drongo_home / "drongo.yaml", cwd=cwd, env=env)
    engine = SyncEngine(config=config, state_dir=state_dir, env=env, cwd=cwd, endpoint=endpoint)
    _register_config_secrets(config, env)
    host_platform = host_platform_key()
    servers = [
        _assess_server(
            name,
            config=config,
            lock=lock,
            state_dir=state_dir,
            env=env,
            cwd=cwd,
            trust_new=trust_new,
            host_platform=host_platform,
        )
        for name in sorted(set(config.servers) | set(lock.servers if lock is not None else ()))
    ]
    untrusted = [item for item in servers if item.untrusted is not None]
    if untrusted:
        # The gate comes before any probe, as for `lock`: one untrusted server, none started.
        for item in servers:
            if item.probe_ready:
                item.lines.append(
                    "  L3 tools / L4 capabilities: not probed: another server is not trusted "
                    "for probing, so no upstream is started"
                )
    else:
        for item in servers:
            if item.probe_ready:
                _probe(item, config=config, env=env, cwd=cwd)
    journal_error = None
    try:
        engine.check_pending()
    except SyncError as exc:
        journal_error = str(exc)
    clients = _plan_clients(config, engine)

    failed = [item for item in servers if item.failure is not None]
    unreadable = [(name, exc) for name, _, exc in clients if exc is not None]
    conflicts = [
        (name, action) for name, plan, _ in clients if plan is not None for action in plan.actions if action.kind in CONFLICTS
    ]
    conflicting = {name for name, _ in conflicts}
    # A client changes when its file would be rewritten or an ownership record would move;
    # one with a conflict is never written, whatever else its plan holds.
    client_changes = [
        plan
        for name, plan, _ in clients
        if plan is not None and name not in conflicting and (plan.file_change or plan.changed_actions)
    ]
    server_changes = [item for item in servers if item.changes]
    unverified = [item for item in servers if item.unverified]

    if untrusted:
        code = EXIT_UNTRUSTED_PROBE
    elif conflicts or unreadable or journal_error:
        code = EXIT_CONFLICT
    elif failed:
        code = EXIT_PROBE_TIMEOUT
    elif server_changes or client_changes or unverified:
        code = EXIT_DRIFT
    else:
        code = EXIT_OK

    if as_json:
        document = {
            "lockfile": {
                "lock_present": lock is not None,
                "servers": [item.detail for item in servers],
                "changes": sum(len(item.changes) for item in servers),
                "unverified": sum(len(item.unverified) for item in servers),
                "untrusted": [item.name for item in untrusted],
                "probe_failures": [item.name for item in failed],
            },
            "sync": {
                "journal_error": journal_error,
                "clients": [_client_row(name, plan, exc) for name, plan, exc in clients],
                "clients_to_change": [plan.client for plan in client_changes],
                "conflicts": [
                    {"client": name, "server": action.server, "action": action.kind.value}
                    for name, action in conflicts
                ],
            },
            "exit_code": code,
        }
        print(json.dumps(redact(document), indent=2, sort_keys=True))
        return code

    print("[1/2] Lockfile Integrity Plan")
    for item in servers:
        if item.lines:
            print(scrub_text("\n".join(item.lines)))
        if item.untrusted is not None or item.failure is not None:
            continue
        if item.changes:
            print(f"  -> {len(item.changes)} change(s) for 'drongo lock':")
            print(scrub_text("\n".join(f"     - {change}" for change in item.changes)))
        elif item.unverified:
            print("  -> cannot be verified on this machine:")
            print(scrub_text("\n".join(f"     - {reason}" for reason in item.unverified)))
        else:
            print("  -> up to date")
    if lock is None:
        print(f"  ({drongo_home / LOCK_FILENAME} does not exist yet; 'drongo lock' creates it)")

    print("\n[2/2] Client Sync Plan")
    if journal_error:
        print(f"  {scrub_text(journal_error)}")
    for name, plan, exc in clients:
        if plan is None:
            print(scrub_text(f"  {name}  cannot be planned: {exc}"))
        else:
            print(scrub_text("\n".join(format_client(plan, verbose=verbose))))
    if conflicts:
        print(f"  to settle the conflicts: {conflict_hint([plan for _, plan, _ in clients if plan is not None])}")

    counted = [
        text
        for text, count in (
            (f"{len(untrusted)} server(s) not trusted for probing", len(untrusted)),
            (f"{len(conflicts)} conflict(s) in client files", len(conflicts)),
            ("unfinished sync transaction or unreadable journal", journal_error),
            (f"{len(unreadable)} client file(s) that cannot be read", len(unreadable)),
            (f"{len(failed)} probe failure(s)", len(failed)),
            (f"{len(server_changes)} server(s) to re-lock", len(server_changes)),
            (f"{len(client_changes)} client file(s) to change", len(client_changes)),
            (f"{len(unverified)} server(s) that cannot be verified here", len(unverified)),
        )
        if count
    ]
    print(f"plan: {'; '.join(counted) or 'nothing to change'} (exit code {code})")
    return code
