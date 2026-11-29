"""Read-only CLI for evaluating configured policy and previewing response masks."""

import argparse
import json
from pathlib import Path

from drongo.config import ConfigError, build_placeholder_context, load_config, resolve_effective_policy, resolve_server_secrets
from drongo.policy.engine import evaluate_call, evaluate_target_details
from drongo.runtime.egress import mask_response, redact_secret_values
from drongo.storage.redact import REDACTED, known_secret_values, redact, register_secrets_in

METHODS = ("tools/call", "resources/read", "prompts/get")


def add_policy_command(subparsers) -> None:
    policy = subparsers.add_parser("policy", help="Inspect configured policy offline.")
    commands = policy.add_subparsers(dest="policy_command", required=True)
    test = commands.add_parser("test", help="Evaluate a request and preview response masking.")
    test.add_argument("--server", required=True)
    test.add_argument("--method", required=True, choices=METHODS)
    test.add_argument("--target", required=True, help="Tool name, resource URI or prompt name.")
    test.add_argument("--args-json", default="{}", help="Tool or prompt arguments as a JSON object.")
    test.add_argument("--response-json", help="Sample JSON result value to mask.")
    test.add_argument("--workspace", type=Path, help="Use this workspace instead of the current directory.")
    test.add_argument("--json", dest="as_json", action="store_true")


def _parse_json(raw: str, flag: str):
    def pairs(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate keys")
        return result

    try:
        value = json.loads(raw, object_pairs_hook=pairs)
        json.dumps(value, allow_nan=False, ensure_ascii=False).encode("utf-8")
        return value
    except (ValueError, RecursionError):
        raise ConfigError(f"{flag} must contain valid JSON without duplicate keys.") from None


def run_policy_test(args: argparse.Namespace, *, drongo_home: Path, state_dir: Path, env, cwd) -> int:
    workspace = args.workspace if args.workspace is not None else cwd
    if workspace is not None and not workspace.is_dir():
        raise ConfigError("--workspace must be an existing directory.")
    config = load_config(drongo_home / "drongo.yaml", env=env)
    server = config.servers.get(args.server)
    if server is None:
        raise ConfigError("--server must name a configured server.")
    resolved = resolve_effective_policy(config, cwd=workspace, env=env, read_only=True)
    policy = resolved.effective_policy
    arguments = _parse_json(args.args_json, "--args-json")
    if not isinstance(arguments, dict):
        raise ConfigError("--args-json must be a JSON object.")
    if not args.target or any(ord(char) < 32 or ord(char) == 127 for char in args.target):
        raise ConfigError("--target must be nonempty and free of control characters.")

    if args.method == "tools/call":
        decision, _, failures = evaluate_call(policy, server.name, args.target, arguments, str(resolved.workspace_dir))
        action = decision.action
        rules = [decision.matched_rule] if decision.matched_rule is not None else []
        reason = decision.reason.value
    else:
        if args.method == "resources/read" and arguments:
            raise ConfigError("resources/read does not take --args-json arguments.")
        params = {"uri": args.target} if args.method == "resources/read" else {"name": args.target, "arguments": arguments}
        action, target, matched, failures = evaluate_target_details(
            policy, args.method, server.name, params, str(resolved.workspace_dir),
        )
        rules = [rule.name for rule in matched]
        reason = "target_rules" if rules else "invalid_or_excluded_target" if target is None else "default_deny"

    result = {"decision": action.value, "reason": reason, "matched_rules": rules, "assertion_failures": failures}
    if args.response_json is not None:
        sample = _parse_json(args.response_json, "--response-json")
        context = build_placeholder_context(cwd=resolved.workspace_dir, env=env)
        paths = (state_dir, drongo_home, *(Path(context["HOME"]) / name for name in (".ssh", ".gnupg", ".aws")))
        try:
            register_secrets_in(sample)
            baseline, _ = redact_secret_values(sample, {
                **{f"VALUE_{i}": value for i, value in enumerate(sorted(known_secret_values()))},
                **resolve_server_secrets(server, env=env),
                **{f"PATH_{i}": str(path) for i, path in enumerate(paths)},
            }, redact_keys=True)
            baseline = redact(baseline, scrub_keys=True)
        except (RecursionError, UnicodeError):
            raise ConfigError("Cannot safely redact the sample response.") from None
        masked = mask_response({"id": 0, "result": baseline}, config.redaction + server.redaction).get("result", REDACTED)
        result["response"] = {"built_in": baseline, "built_in_and_custom": masked, "changed": baseline != sample or masked != baseline}

    if args.as_json:
        print(json.dumps(result, ensure_ascii=True))
    else:
        print(f"{action.value} ({reason})")
        print("Matched rules:", ", ".join(rules) or "none")
        print("Assertion failures:", ", ".join(failures) or "none")
        if "response" in result:
            print(json.dumps(result["response"], indent=2))
    return 0
