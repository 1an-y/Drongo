"""Read-only preset expansion preview."""

from collections.abc import Mapping
from pathlib import Path

import yaml

from drongo.config.loader import load_config_preview
from drongo.storage.redact import REDACTED, redact, register_secrets_in


# Some existing configurations pass credentials in argv or other opaque launch values.
_OMIT_LAUNCH_VALUES = {"command", "args", "env", "headers", "url", "oauth"}


def render_config_preview(*, drongo_home: Path, cwd: Path | None, env: Mapping[str, str] | None,
                          recommendations: bool) -> str:
    document = load_config_preview(drongo_home / "drongo.yaml", cwd=cwd, env=env,
                                   recommendations=recommendations)
    if recommendations:
        note = "# Inactive examples. Replace placeholder destinations and review before use."
        document = {"servers": document}
    else:
        note = "# Expanded user configuration preview. Launch values are masked. Workspace overlays apply at use time."
        register_secrets_in(document, all_env=True)
        servers = {name: {key: REDACTED if key in _OMIT_LAUNCH_VALUES else value for key, value in server.items()}
                   for name, server in document["servers"].items()}
        document = redact({**document, "servers": servers}, scrub_keys=True)
    return note + "\n" + yaml.safe_dump(document, sort_keys=True, allow_unicode=True)
