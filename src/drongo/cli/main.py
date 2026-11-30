"""CLI entrypoint and command dispatch."""

from __future__ import annotations

import argparse
import asyncio
import sys
import traceback
from collections.abc import Mapping, Sequence
from pathlib import Path

from drongo import __version__
from drongo.cli.approve_cmd import (
    run_approve_decision,
    run_approve_leases,
    run_approve_list,
    run_approve_revoke,
    run_approve_watch,
)
from drongo.cli.audit import run_audit, run_report
from drongo.cli.auth import run_auth
from drongo.cli.daemon import (
    run_daemon_reload,
    run_daemon_start,
    run_daemon_status,
    run_daemon_stop,
    run_emergency,
)
from drongo.cli.doctor import run_doctor
from drongo.cli.import_cmd import run_import
from drongo.cli.lock import run_lock
from drongo.cli.plan import run_plan
from drongo.cli.policy_cmd import add_policy_command, run_policy_test
from drongo.cli.probe import ProbeFailureError
from drongo.cli.servers import run_trust_server
from drongo.cli.state_cmd import run_state_list, run_state_resolve
from drongo.cli.sync_cmd import SyncOptions, run_sync
from drongo.cli.tokens import run_tokens
from drongo.cli.verify import run_verify
from drongo.cli.wrap import run_wrap
from drongo.config import (
    EXIT_CONFIG_ERROR,
    EXIT_CONFLICT,
    EXIT_OK,
    EXIT_PROBE_TIMEOUT,
    ConfigError,
    init_config,
    load_config,
    resolve_drongo_home,
    resolve_drongo_state_dir,
    trust_workspace,
)
from drongo.config.preview import render_config_preview
from drongo.integrity import IntegrityError
from drongo.process import ProcessTimeoutError
from drongo.storage import StateStoreError, scrub_text
from drongo.sync.errors import SyncError

#: Not in the per-command contract: an uncaught exception is a bug, and Ctrl-C is 128 + SIGINT.
EXIT_INTERNAL_ERROR = 70
EXIT_INTERRUPTED = 130

def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for the drongo CLI."""
    parser = argparse.ArgumentParser(
        prog="drongo",
        description="Declarative MCP control plane and runtime security gateway.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init",
        help="Initialize DRONGO_HOME with a minimal valid drongo.yaml.",
    )
    init_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing drongo.yaml.",
    )

    config_parser = subparsers.add_parser("config", help="Preview the user configuration.")
    config_sub = config_parser.add_subparsers(dest="config_command", required=True)
    expand = config_sub.add_parser("expand", help="Preview validated preset expansion as YAML.")
    expand.add_argument("--dry-run", action="store_true", help="Print only, the default behavior.")
    expand.add_argument("--recommendations", action="store_true", help="Show inactive review examples instead of effective configuration.")

    import_parser = subparsers.add_parser(
        "import",
        help="Turn a client's MCP entries into a draft for the servers in drongo.yaml.",
    )
    import_parser.add_argument(
        "--client",
        required=True,
        metavar="NAME",
        help="Client file to read, as named under `clients:` in drongo.yaml.",
    )
    import_parser.add_argument(
        "--write",
        action="store_true",
        help="Merge the draft into drongo.yaml instead of printing it.",
    )

    plan_parser = subparsers.add_parser(
        "plan",
        help="Show what `drongo lock` and `drongo sync` would change (writes nothing).",
    )
    plan_parser.add_argument("--endpoint", help="Use a loopback drongod HTTP origin.")
    plan_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Print the plan as one JSON document instead of text.",
    )
    plan_parser.add_argument(
        "--verbose",
        action="store_true",
        help="Also list the entries that would not change, and show each entry masked.",
    )
    plan_parser.add_argument(
        "--trust-new",
        action="store_true",
        dest="trust_new",
        help="Consent to probing servers whose current l1_launch_hash is not trusted yet.",
    )

    trust_parser = subparsers.add_parser(
        "trust",
        help="Explicitly authorize trusted workspaces or upstream servers.",
    )
    trust_sub = trust_parser.add_subparsers(dest="trust_target", required=True)

    trust_ws_parser = trust_sub.add_parser(
        "workspace",
        help="Bind a workspace directory to a maximum profile cap (P_user).",
    )
    trust_ws_parser.add_argument("path", help="Workspace directory path.")
    trust_ws_parser.add_argument(
        "--max-profile",
        required=True,
        dest="max_profile",
        help="Maximum profile name granted to this workspace.",
    )

    trust_srv_parser = trust_sub.add_parser(
        "server",
        help="Authorize online probing for a configured server.",
    )
    trust_srv_parser.add_argument("name", help="Server name defined in drongo.yaml.")

    lock_parser = subparsers.add_parser(
        "lock",
        help="Probe trusted servers and atomically update drongo.lock.",
    )
    lock_parser.add_argument(
        "--server",
        default=None,
        help="Lock only this server (default: every server in drongo.yaml).",
    )
    lock_parser.add_argument(
        "--trust-new",
        action="store_true",
        dest="trust_new",
        help="Consent to probing servers whose current l1_launch_hash is not trusted yet.",
    )

    subparsers.add_parser("doctor", help="Check sandbox host support and enabled services.")

    verify_parser = subparsers.add_parser(
        "verify",
        help="Verify servers against drongo.lock (L1 offline, L2/L3/L4 online).",
    )
    verify_parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip online probing entirely (no upstream subprocess is started).",
    )
    verify_parser.add_argument(
        "--trust-local-exec",
        action="store_true",
        dest="trust_local_exec",
        help="Record local-exec pins for servers that have none, if verification passes.",
    )

    tokens_parser = subparsers.add_parser(
        "tokens",
        help="Estimate tool definition tokens offline from drongo.lock.",
    )
    tokens_parser.add_argument(
        "--profile",
        default=None,
        help="Profile used for the pruned estimate (default: current effective profile).",
    )

    add_policy_command(subparsers)

    wrap_parser = subparsers.add_parser(
        "wrap",
        help="Run the stdio interception proxy for one server.",
    )
    wrap_parser.add_argument("server", help="Server name defined in drongo.yaml.")
    wrap_parser.add_argument(
        "--profile",
        default=None,
        help="User-level profile cap (P_user); the workspace config can only narrow it.",
    )
    wrap_parser.add_argument(
        "--standalone",
        action="store_true",
        dest="standalone",
        help="Run the self-contained proxy; never attach to drongod.",
    )
    wrap_parser.add_argument(
        "--require-daemon",
        action="store_true",
        dest="require_daemon",
        help="Attach to drongod or fail (exit 3); never fall back to standalone.",
    )

    daemon_parser = subparsers.add_parser(
        "daemon",
        help="Control the drongod local daemon (v0.3).",
    )
    daemon_sub = daemon_parser.add_subparsers(dest="daemon_command", required=True)
    daemon_start_parser = daemon_sub.add_parser("start", help="Start drongod in the foreground.")
    daemon_start_parser.add_argument(
        "--detach",
        action="store_true",
        dest="detach",
        help="Run in the background; writes drongod.pid (0600).",
    )
    daemon_sub.add_parser("stop", help="Gracefully stop drongod and reclaim every pooled upstream.")
    daemon_sub.add_parser("status", help="Show run state and pooled instances.")
    daemon_sub.add_parser("reload", help="Re-read drongo.yaml; new servers lazy-create their pools.")

    audit_parser = subparsers.add_parser(
        "audit",
        help="Show the structured audit log (audit.jsonl).",
    )
    audit_parser.add_argument(
        "--tail",
        type=int,
        default=None,
        metavar="N",
        help="Show only the last N records.",
    )
    audit_parser.add_argument(
        "--denied-only",
        action="store_true",
        dest="denied_only",
        help="Show only denied or blocked events.",
    )

    audit_sub = audit_parser.add_subparsers(dest="audit_command")
    audit_tail = audit_sub.add_parser("tail", help="Show recent matching audit events.")
    audit_tail.add_argument("--n", type=int, default=20)
    audit_tail.add_argument("--server")
    audit_tail.add_argument("--tool")
    audit_tail.add_argument("--decision", choices=("ALLOW", "DENY", "REQUIRE_APPROVAL", "UNKNOWN"))
    audit_tail.add_argument("--code", type=int)
    audit_tail.add_argument("--json", action="store_true", dest="as_json")
    audit_stats = audit_sub.add_parser("stats", help="Aggregate audited requests and timings.")
    audit_stats.add_argument("--window", choices=("1h", "24h", "7d", "all"), default="24h")
    audit_stats.add_argument("--by", choices=("server", "tool"), default="server")
    audit_stats.add_argument("--json", action="store_true", dest="as_json")

    approve_parser = subparsers.add_parser(
        "approve",
        help="Review and decide the one-shot approval queue (SPEC-v0.2 §5).",
    )
    approve_sub = approve_parser.add_subparsers(dest="approve_command", required=True)
    approve_list_parser = approve_sub.add_parser(
        "list",
        help="List the still-pending approvals with their masked argument previews.",
    )
    approve_list_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Print one JSON array instead of text.",
    )
    approve_allow_parser = approve_sub.add_parser(
        "allow",
        help="Approve a pending call; the proxy forwards it on its next poll.",
    )
    approve_allow_parser.add_argument("approval_id", metavar="APPROVAL_ID")
    approve_allow_parser.add_argument(
        "--reason", default=None, metavar="TEXT", help="Why it was approved (max 1000 characters)."
    )
    approve_allow_parser.add_argument("--lease", metavar="SESSION_OR_DURATION")
    approve_allow_parser.add_argument("--lease-scope", choices=("tool", "path_prefix"))
    approve_leases_parser = approve_sub.add_parser("leases", help="List active approval leases.")
    approve_leases_parser.add_argument("--json", dest="as_json", action="store_true")
    approve_revoke_parser = approve_sub.add_parser("revoke", help="Revoke one lease or all leases.")
    approve_revoke_parser.add_argument("lease_id", nargs="?")
    approve_revoke_parser.add_argument("--all", dest="all_leases", action="store_true")
    approve_deny_parser = approve_sub.add_parser(
        "deny",
        help="Refuse a pending call; the client gets -32006.",
    )
    approve_deny_parser.add_argument("approval_id", metavar="APPROVAL_ID")
    approve_deny_parser.add_argument(
        "--reason", default=None, metavar="TEXT", help="Why it was refused (max 1000 characters)."
    )
    approve_sub.add_parser(
        "watch",
        help="Interactive terminal over the queue: answer new approvals with y / n / q.",
    )

    sync_parser = subparsers.add_parser(
        "sync",
        help="Write the managed entries into the client files, or recover / roll back a sync.",
    )
    # Scope is checked by SyncOptions, so that a wrong combination is a validation error (3)
    # with a plain message, like every other one, and not an argparse usage error.
    sync_parser.add_argument("--endpoint", help="Use a loopback drongod HTTP origin.")
    sync_parser.add_argument(
        "--client",
        default=None,
        metavar="NAME",
        help="Sync only this client (with --rollback: roll back only this client's file).",
    )
    sync_parser.add_argument(
        "--all",
        action="store_true",
        help="Sync every client that is enabled in drongo.yaml (the default).",
    )
    sync_parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Print what would be written and write nothing.",
    )
    sync_parser.add_argument(
        "--create-missing",
        dest="create_missing",
        action="store_true",
        help="Create a client file that does not exist yet (0600).",
    )
    sync_parser.add_argument(
        "--adopt",
        action="store_true",
        help="Take over unmanaged entries defined in drongo.yaml and clear their old launch settings.",
    )
    sync_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite entries that were changed outside Drongo (sync), or restore a backup "
        "over a file that changed afterwards (--recover, --rollback).",
    )
    sync_parser.add_argument(
        "--detach",
        action="store_true",
        help="Stop managing entries that were removed from drongo.yaml and changed afterwards.",
    )
    sync_parser.add_argument(
        "--recover",
        action="store_true",
        help="Finish a sync a crashed run left behind: put its files back and close the journal.",
    )
    sync_parser.add_argument(
        "--abandon",
        action="store_true",
        help="With --recover: keep the files as they are now instead of putting them back.",
    )
    sync_parser.add_argument(
        "--rollback",
        action="store_true",
        help="Put the files of the last committed sync back to what they were before it.",
    )
    sync_parser.add_argument(
        "--tx",
        default=None,
        metavar="ID",
        help="With --rollback: the committed transaction to roll back (default: the latest).",
    )

    state_parser = subparsers.add_parser(
        "state",
        help="Review the authoritative state ledger: crashed dispatches and their resolution.",
    )
    state_sub = state_parser.add_subparsers(dest="state_command", required=True)
    state_list_parser = state_sub.add_parser(
        "list",
        help="Run the crash sweep, then show sessions and execution records.",
    )
    state_list_parser.add_argument(
        "--unknown-only",
        dest="unknown_only",
        action="store_true",
        help="Show only the UNKNOWN records a human still has to resolve.",
    )
    state_list_parser.add_argument(
        "--json",
        dest="as_json",
        action="store_true",
        help="Print one JSON document instead of text.",
    )
    state_resolve_parser = state_sub.add_parser(
        "resolve",
        help="Record what actually happened to an UNKNOWN execution and unblock the call.",
    )
    state_resolve_parser.add_argument("exec_id", metavar="EXEC_ID", help="The UNKNOWN record to resolve.")
    state_resolve_parser.add_argument(
        "--note",
        default=None,
        metavar="TEXT",
        help="What the external system actually did (required, non-blank, max 1000 characters; "
        "a missing or blank note is a usage error).",
    )

    auth = subparsers.add_parser("auth", help="Manage upstream OAuth authorization.")
    auth_sub = auth.add_subparsers(dest="auth_action", required=True)
    login = auth_sub.add_parser("login", help="Authorize an upstream interactively.")
    login.add_argument("server", metavar="SERVER_NAME")
    login.add_argument("--manual", action="store_true", help="Paste an authorization code or callback URL.")
    auth_sub.add_parser("status", help="Check local OAuth authorization status.")
    logout = auth_sub.add_parser("logout", help="Clear local OAuth authorization.")
    logout.add_argument("server", metavar="SERVER_NAME")

    for operation, help_text in (
        ("freeze", "Refuse new tool calls and revoke active leases."),
        ("panic", "Freeze Drongo and terminate managed upstreams."),
        ("unfreeze", "Resume tool calls under normal policy."),
    ):
        emergency = subparsers.add_parser(operation, help=help_text)
        emergency.add_argument("--reason", help="Operator reason (required for unfreeze).")
        emergency.add_argument("--json", action="store_true", dest="as_json")
        if operation == "freeze":
            emergency.add_argument("--terminate-inflight", action="store_true")

    return parser


def _fail(exc: BaseException, code: int | None = None) -> int:
    """Report an error the way every command does; the message is scrubbed of known secrets."""
    print(f"drongo: error: {scrub_text(str(exc))}", file=sys.stderr)
    for client, lines in getattr(exc, "drift", {}).items():
        print(f"  how '{client}' differs from the backup of its original (names only):", file=sys.stderr)
        for line in lines:
            print(f"    - {scrub_text(line)}", file=sys.stderr)
    return code if code is not None else getattr(exc, "exit_code", EXIT_CONFIG_ERROR)


def report_unexpected(exc: BaseException) -> int:
    """An uncaught exception is a bug: show its traceback with every known secret masked."""
    text = scrub_text("".join(traceback.format_exception(exc))).rstrip()
    print(
        f"drongo: internal error (exit code {EXIT_INTERNAL_ERROR}); this is a bug in drongo:\n{text}",
        file=sys.stderr,
    )
    return EXIT_INTERNAL_ERROR


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> int:
    """Parse CLI arguments, execute the command, and return the standardized exit code."""
    arguments = list(argv) if argv is not None else sys.argv[1:]
    if arguments[:1] == ["hub"]:
        notice = "drongo hub is deprecated. Use drongo daemon start, stop, status, or reload."
        legacy = argparse.ArgumentParser(prog="drongo hub", description=notice)
        legacy.parse_args(arguments[1:])
        print(notice)
        return EXIT_OK

    args = build_parser().parse_args(arguments)

    drongo_home = resolve_drongo_home(env)
    state_dir = resolve_drongo_state_dir(env)

    try:
        if args.command == "policy":
            return run_policy_test(args, drongo_home=drongo_home, state_dir=state_dir, env=env, cwd=cwd)

        if args.command == "config":
            print(render_config_preview(drongo_home=drongo_home, cwd=cwd, env=env,
                                        recommendations=args.recommendations), end="")
            return EXIT_OK

        if args.command == "init":
            config_path = init_config(drongo_home, force=bool(args.force))
            print(f"Initialized Drongo configuration at {config_path}")
            return EXIT_OK

        if args.command == "import":
            return run_import(
                drongo_home=drongo_home,
                state_dir=state_dir,
                env=env,
                cwd=cwd,
                client_name=args.client,
                write=bool(args.write),
            )

        if args.command == "plan":
            return run_plan(
                drongo_home=drongo_home,
                state_dir=state_dir,
                env=env,
                cwd=cwd,
                as_json=bool(args.as_json),
                endpoint=args.endpoint,
                verbose=bool(args.verbose),
                trust_new=bool(args.trust_new),
            )

        if args.command == "sync":
            return run_sync(
                drongo_home=drongo_home,
                state_dir=state_dir,
                env=env,
                cwd=cwd,
                options=SyncOptions(
                    client=args.client,
                    all_clients=bool(args.all),
                    dry_run=bool(args.dry_run),
                    create_missing=bool(args.create_missing),
                    adopt=bool(args.adopt),
                    force=bool(args.force),
                    detach=bool(args.detach),
                    recover=bool(args.recover),
                    abandon=bool(args.abandon),
                    rollback=bool(args.rollback),
                    tx_id=args.tx,
                    endpoint=args.endpoint,
                ),
            )

        if args.command == "auth":
            return asyncio.run(run_auth(
                drongo_home=drongo_home, env=env, cwd=cwd, action=args.auth_action,
                name=getattr(args, "server", None), manual=getattr(args, "manual", False),
            ))

        if args.command == "state":
            if args.state_command == "list":
                return run_state_list(
                    state_dir=state_dir,
                    unknown_only=bool(args.unknown_only),
                    as_json=bool(args.as_json),
                )
            return run_state_resolve(state_dir=state_dir, exec_id=args.exec_id, note=args.note)

        if args.command == "approve":
            if args.approve_command == "list":
                return run_approve_list(state_dir=state_dir, as_json=bool(args.as_json))
            if args.approve_command == "watch":
                return run_approve_watch(state_dir=state_dir)
            if args.approve_command == "leases":
                return run_approve_leases(state_dir=state_dir, as_json=bool(args.as_json))
            if args.approve_command == "revoke":
                return run_approve_revoke(
                    state_dir=state_dir, lease_id=args.lease_id, all_leases=args.all_leases,
                )
            lease = getattr(args, "lease", None)
            return run_approve_decision(
                state_dir=state_dir,
                approval_id=args.approval_id,
                decision="APPROVED" if args.approve_command == "allow" else "DENIED",
                reason=args.reason,
                lease=lease,
                lease_scope=getattr(args, "lease_scope", None),
                **({"max_lease_ttl_ms": load_config(drongo_home / "drongo.yaml", env=env).defaults.max_lease_ttl_ms}
                   if lease is not None else {}),
            )

        if args.command == "trust":
            if args.trust_target == "workspace":
                config = load_config(drongo_home / "drongo.yaml", env=env)
                bound_path = trust_workspace(
                    state_dir,
                    Path(args.path),
                    args.max_profile,
                    config,
                )
                print(
                    f"Trusted workspace {bound_path} with max-profile '{args.max_profile}'"
                )
                return EXIT_OK

            if args.trust_target == "server":
                return run_trust_server(
                    drongo_home=drongo_home,
                    state_dir=state_dir,
                    env=env,
                    server_name=args.name,
                )

        if args.command == "lock":
            return run_lock(
                drongo_home=drongo_home,
                state_dir=state_dir,
                env=env,
                server_name=args.server,
                trust_new=bool(args.trust_new),
            )

        if args.command == "doctor":
            return asyncio.run(run_doctor(drongo_home=drongo_home, env=env))

        if args.command == "verify":
            return run_verify(
                drongo_home=drongo_home,
                state_dir=state_dir,
                env=env,
                offline=bool(args.offline),
                trust_local_exec=bool(args.trust_local_exec),
            )

        if args.command == "tokens":
            return run_tokens(
                drongo_home=drongo_home,
                env=env,
                profile=args.profile,
            )

        if args.command == "daemon":
            if args.daemon_command == "start":
                return run_daemon_start(
                    drongo_home=drongo_home,
                    state_dir=state_dir,
                    env=env,
                    cwd=cwd,
                    detach=bool(args.detach),
                )
            if args.daemon_command == "stop":
                return run_daemon_stop(state_dir=state_dir)
            if args.daemon_command == "status":
                return run_daemon_status(state_dir=state_dir)
            if args.daemon_command == "reload":
                return run_daemon_reload(state_dir=state_dir)
            raise ConfigError(f"Unsupported command: {args.command}")

        if args.command == "wrap":
            if args.standalone and args.require_daemon:
                raise ConfigError(
                    "--standalone and --require-daemon are mutually exclusive."
                )
            daemon_mode = (
                "require" if args.require_daemon else "standalone" if args.standalone else "auto"
            )
            return asyncio.run(
                run_wrap(
                    drongo_home=drongo_home,
                    state_dir=state_dir,
                    env=env,
                    server_name=args.server,
                    profile=args.profile,
                    daemon_mode=daemon_mode,
                )
            )

        if args.command in {"freeze", "panic", "unfreeze"}:
            return run_emergency(
                state_dir=state_dir, operation=args.command, reason=args.reason,
                terminate_inflight=getattr(args, "terminate_inflight", False), as_json=args.as_json,
            )

        if args.command == "audit":
            if args.audit_command:
                return run_report(args, drongo_home=drongo_home, state_dir=state_dir, env=env, cwd=cwd)
            return run_audit(
                drongo_home=drongo_home,
                env=env,
                tail=args.tail,
                denied_only=bool(args.denied_only),
            )

        raise ConfigError(f"Unsupported command: {args.command}")
    except ConfigError as exc:
        return _fail(exc)
    except IntegrityError as exc:
        return _fail(exc, exc.exit_code)
    except SyncError as exc:
        return _fail(exc, exc.exit_code)
    except StateStoreError as exc:
        # state.db refuses to work: `wrap` fails like a broken configuration, the ledger
        # commands report it as a blocked ledger (SPEC-v0.2 §2, §4.5).
        return _fail(exc, EXIT_CONFLICT if args.command in {"state", "approve"} else EXIT_CONFIG_ERROR)
    except (ProbeFailureError, ProcessTimeoutError) as exc:
        return _fail(exc, EXIT_PROBE_TIMEOUT)
    except OSError as exc:
        return _fail(exc, EXIT_CONFIG_ERROR)


def main() -> None:
    """Console script entrypoint."""
    try:
        code = run_cli()
    except KeyboardInterrupt:
        print("drongo: interrupted", file=sys.stderr)
        code = EXIT_INTERRUPTED
    except Exception as exc:
        code = report_unexpected(exc)
    raise SystemExit(code)
