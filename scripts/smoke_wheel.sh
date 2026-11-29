#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: bash scripts/smoke_wheel.sh PATH_TO_WHEEL" >&2
    exit 2
fi

wheel="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
smoke_dir="$(mktemp -d "${TMPDIR:-/tmp}/drongo-wheel.XXXXXX")"
trap 'rm -rf "$smoke_dir"' EXIT
uv venv --python "${UV_PYTHON:-3.12}" "$smoke_dir/venv"
uv pip install --python "$smoke_dir/venv/bin/python" "$wheel"

mkdir "$smoke_dir/home" "$smoke_dir/workspace"
cd "$smoke_dir/workspace"
export HOME="$smoke_dir/home"
export DRONGO_HOME="$HOME/config"
export DRONGO_STATE_DIR="$HOME/state"
unset PYTHONPATH PYTHONHOME VIRTUAL_ENV

python="$smoke_dir/venv/bin/python"
drongo="$smoke_dir/venv/bin/drongo"
expected="$("$python" -I -c 'from importlib.metadata import version; from drongo import __version__; assert version("mcp-drongo") == __version__; print(__version__)')"

"$drongo" --help
"$drongo" daemon --help
"$drongo" auth --help
"$drongo" doctor --help
"$drongo" verify --help
"$drongo" approve --help
"$drongo" sync --help
"$drongo" state --help
version="$("$drongo" --version)"
printf '%s\n' "$version"
[[ "$version" == "drongo $expected" ]]
"$drongo" init
test -s "$DRONGO_HOME/drongo.yaml"
hub="$("$drongo" hub)"
printf '%s\n' "$hub"
[[ "$hub" == *"not implemented"* ]]
printf 'Isolated wheel smoke passed: %s\n' "$(basename "$wheel")"
