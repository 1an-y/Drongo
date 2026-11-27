"""Directory resolution and four-variable placeholder whitelist validation."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path

from drongo.config.errors import ConfigError

ALLOWED_PLACEHOLDERS: frozenset[str] = frozenset(
    {"HOME", "WORKSPACE", "XDG_CONFIG_HOME", "DRONGO_STATE_DIR"}
)


def _env_or_os(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def resolve_home_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve HOME from env mapping or OS default."""
    environ = _env_or_os(env)
    home_val = environ.get("HOME")
    if home_val:
        return Path(home_val)
    return Path.home()


def resolve_xdg_config_home(env: Mapping[str, str] | None = None) -> Path:
    """Resolve XDG_CONFIG_HOME with fallback to ${HOME}/.config."""
    environ = _env_or_os(env)
    xdg_val = environ.get("XDG_CONFIG_HOME")
    if xdg_val:
        return Path(xdg_val)
    return resolve_home_dir(environ) / ".config"


def resolve_drongo_home(env: Mapping[str, str] | None = None) -> Path:
    """Resolve DRONGO_HOME with fallback to ${XDG_CONFIG_HOME}/drongo."""
    environ = _env_or_os(env)
    home_override = environ.get("DRONGO_HOME")
    if home_override:
        return Path(home_override)
    return resolve_xdg_config_home(environ) / "drongo"


def resolve_drongo_state_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve DRONGO_STATE_DIR -> ${XDG_STATE_HOME}/drongo -> ${HOME}/.local/state/drongo."""
    environ = _env_or_os(env)
    state_override = environ.get("DRONGO_STATE_DIR")
    if state_override:
        return Path(state_override)
    xdg_state = environ.get("XDG_STATE_HOME")
    if xdg_state:
        return Path(xdg_state) / "drongo"
    return resolve_home_dir(environ) / ".local" / "state" / "drongo"


def resolve_workspace_dir(cwd: Path | None = None) -> Path:
    """Resolve WORKSPACE strictly as realpath(CWD)."""
    target = Path.cwd() if cwd is None else cwd
    return Path(os.path.realpath(target))


def build_placeholder_context(
    *,
    cwd: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build the four-variable context allowed for config string expansion."""
    environ = _env_or_os(env)
    return {
        "HOME": str(resolve_home_dir(environ)),
        "WORKSPACE": str(resolve_workspace_dir(cwd)),
        "XDG_CONFIG_HOME": str(resolve_xdg_config_home(environ)),
        "DRONGO_STATE_DIR": str(resolve_drongo_state_dir(environ)),
    }


def validate_placeholders(value: str, *, field_name: str) -> None:
    """Validate that all ${VAR} tokens in value belong to ALLOWED_PLACEHOLDERS."""
    idx = 0
    while True:
        start = value.find("${", idx)
        if start == -1:
            return
        end = value.find("}", start + 2)
        if end == -1:
            raise ConfigError(f"Unclosed placeholder in '{field_name}': {value!r}")
        var_name = value[start + 2 : end]
        if var_name not in ALLOWED_PLACEHOLDERS:
            raise ConfigError(
                f"Unsupported placeholder '${{{var_name}}}' in '{field_name}'; "
                f"allowed placeholders: {sorted(ALLOWED_PLACEHOLDERS)}."
            )
        idx = end + 1


def expand_placeholders(
    value: str,
    context: Mapping[str, str],
    *,
    field_name: str = "value",
) -> str:
    """Validate placeholders against whitelist and substitute values from context."""
    validate_placeholders(value, field_name=field_name)
    out: list[str] = []
    idx = 0
    while True:
        start = value.find("${", idx)
        if start == -1:
            out.append(value[idx:])
            break
        end = value.find("}", start + 2)
        out.append(value[idx:start])
        var_name = value[start + 2 : end]
        out.append(context[var_name])
        idx = end + 1
    return "".join(out)
