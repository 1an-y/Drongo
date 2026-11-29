"""Stdio test server that performs actual filesystem operations in its sandbox."""

import json
import os
import sys
from pathlib import Path

TOOL = {"name": "access_file", "inputSchema": {"type": "object"}}

for line in sys.stdin:
    request = json.loads(line)
    if "id" not in request:
        continue
    method = request["method"]
    if method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}
    elif method == "tools/list":
        result = {"tools": [TOOL]}
    elif method == "tools/call":
        arguments = request["params"]["arguments"]
        try:
            crash = Path("crash-once")
            if crash.exists():
                crash.unlink()
                os._exit(71)
            target = Path(arguments["path"])
            if "write" in arguments:
                target.write_text(arguments["write"], encoding="utf-8")
            result = {"value": target.read_text(encoding="utf-8"), "cwd": str(Path.cwd())}
        except OSError as exc:
            result = {"errno": exc.errno}
    else:
        raise AssertionError(method)
    print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)
