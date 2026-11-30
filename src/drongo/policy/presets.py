"""Pure expansion of immutable, versioned defaults for built-in MCP services."""

from dataclasses import dataclass
import re


@dataclass(frozen=True, slots=True)
class Preset:
    allow: tuple[str, ...]
    require_approval: tuple[str, ...] = ()
    # Rule names are scoped to the configured service name during expansion.
    image_path_tool: str | None = None
    resource_rules: tuple[tuple[str, str, str], ...] = ()
    prompt_rules: tuple[tuple[str, str, str], ...] = ()
    stdio_only: bool = False


_PRESETS = {
    "context7@v1": Preset(("query-docs", "resolve-library-id")),
    "deepwiki@v1": Preset(("ask_wiki_question", "read_wiki_contents", "read_wiki_structure")),
    "huggingface@v1": Preset(("hf_whoami", "hub_repo_details", "hub_repo_search"), ("hf_fs",)),
    "zai-mcp-server@v1": Preset(
        ("analyze_data_visualization", "analyze_image", "analyze_video", "diagnose_error_screenshot",
         "extract_text_from_screenshot", "ui_diff_check", "understand_technical_diagram"),
        ("ui_to_artifact",), image_path_tool="ui_to_artifact", stdio_only=True,
    ),
}
_SERVICE_NAME = re.compile(r"[A-Za-z0-9_-]{1,40}")


def _preset_for(name: str, server: dict) -> Preset:
    reference = server["preset"]
    if not isinstance(reference, str) or reference not in _PRESETS:
        raise ValueError(f"Field 'servers.{name}.preset' must be a supported versioned preset.")
    if not _SERVICE_NAME.fullmatch(name):
        raise ValueError("A preset service name must have 1–40 ASCII letters, digits, underscores or hyphens.")
    preset = _PRESETS[reference]
    if preset.stdio_only and server.get("transport", "stdio") != "stdio":
        raise ValueError(f"Field 'servers.{name}.preset' requires stdio transport.")
    return preset


def _overlay_rules(defaults: list[dict], explicit: object) -> object:
    if not defaults or not isinstance(explicit, list) or not explicit:
        return explicit
    # Keep duplicate and malformed user rules intact for the ordinary validator.
    names = {rule.get("name") for rule in explicit
             if isinstance(rule, dict) and isinstance(rule.get("name"), str)}
    return [*(rule for rule in defaults if rule["name"] not in names), *explicit]


def _profile_rules(name: str, preset: Preset) -> dict[str, list]:
    params = []
    if preset.image_path_tool is not None:
        for suffix, operator, value in (
            ("image-absolute", "glob", "/*"), ("image-in-workspace", "path_under", "${WORKSPACE}"),
        ):
            params.append({"name": f"{name}-{suffix}", "tool": f"{name}.{preset.image_path_tool}",
                           "argument": "image_source", "operator": operator, "value": value,
                           "on_failure": "deny"})
    return {
        "allow": [f"{name}.{tool}" for tool in preset.allow],
        "require_approval": [f"{name}.{tool}" for tool in preset.require_approval],
        "param_rules": params,
        "resource_rules": [{"name": f"{name}-{rule}", "server": name, "target": target, "decision": decision}
                           for rule, target, decision in preset.resource_rules],
        "prompt_rules": [{"name": f"{name}-{rule}", "server": name, "target": target, "decision": decision}
                         for rule, target, decision in preset.prompt_rules],
    }


def _expand_server(server: dict) -> dict:
    expanded = {key: value for key, value in server.items() if key != "preset"}
    if server.get("transport", "stdio") == "stdio":
        sandbox = server.get("sandbox", {})
        if isinstance(sandbox, dict):
            expanded["sandbox"] = {"enabled": True, "network": "none", **sandbox}
    block = server.get("redaction", {})
    if isinstance(block, dict):
        rules = [{"name": "preset-private-ref", "fields": ["private_ref"], "replacement": "[REDACTED:REFERENCE]"}]
        expanded["redaction"] = {**block, "rules": _overlay_rules(rules, block["rules"]) if "rules" in block else rules}
    return expanded


def expand_presets(root: dict) -> dict:
    """Expand only explicitly selected services. Leave schema validation to the loader."""
    servers = root.get("servers")
    if not isinstance(servers, dict):
        return root
    selected = {name: _preset_for(name, entry) for name, entry in servers.items()
                if isinstance(name, str) and isinstance(entry, dict) and "preset" in entry}
    if not selected:
        return root
    expanded = {**root, "servers": {name: _expand_server(entry) if name in selected else entry
                                     for name, entry in servers.items()}}
    profiles = root.get("profiles")
    if not isinstance(profiles, dict):
        return expanded
    expanded["profiles"] = dict(profiles)
    for profile, explicit in profiles.items():
        members = explicit.get("servers") if isinstance(explicit, dict) else None
        if not isinstance(members, list) or not all(isinstance(name, str) for name in members):
            continue
        defaults = [_profile_rules(name, selected[name]) for name in dict.fromkeys(members) if name in selected]
        if not defaults:
            continue
        merged = {**explicit}
        for field in defaults[0]:
            values = [value for default in defaults for value in default[field]]
            if field == "param_rules" and field in explicit:
                merged[field] = _overlay_rules(values, explicit[field])
            elif field not in explicit and (field == "allow" or values):
                merged[field] = values
        expanded["profiles"][profile] = merged
    return expanded


def preset_recommendations(root: dict) -> dict:
    """Return opt-in review examples. These values never participate in expansion."""
    recommendations = {}
    for name, server in root["servers"].items():
        if "preset" not in server:
            continue
        preset = _preset_for(name, server)
        review = {"egress_allowlist": ["replace-with-approved.example.invalid", "192.0.2.0/24", "2001:db8::/32"]}
        if server.get("transport", "stdio") == "stdio":
            review = {"sandbox": {"enabled": True, "network": "outbound", **review,
                                  "resources": {"max_open_files": 256},
                                  "seccomp": {"profile": "strict" if preset.stdio_only else "default"}}}
        recommendations[name] = review
    return recommendations
