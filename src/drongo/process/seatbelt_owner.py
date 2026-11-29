"""Keep the Seatbelt process group tied to the launching Drongo process."""

from __future__ import annotations

import os
import selectors
import signal
import subprocess
import sys
import time
from pathlib import Path


def main() -> int:
    owner_fd = int(sys.argv[1])
    argv = sys.argv[2:]
    profile = Path(argv[2])
    stopping = False

    def stop(_sig, _frame):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    child = None
    try:
        with selectors.DefaultSelector() as owner:
            owner.register(owner_fd, selectors.EVENT_READ)
            if stopping or owner.select(timeout=0):
                return 1
            child = subprocess.Popen(argv, start_new_session=True)
            while not stopping and child.poll() is None:
                if owner.select(timeout=0.05):
                    break
    finally:
        try:
            if child is not None:
                try:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGTERM)
                        deadline = time.monotonic() + 0.75
                        while time.monotonic() < deadline:
                            child.poll()
                            try:
                                os.killpg(child.pid, 0)
                            except ProcessLookupError:
                                break
                            time.sleep(0.02)
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
        finally:
            # The owner normally removes this after the sandbox acknowledges startup.
            profile.unlink(missing_ok=True)
            try:
                profile.parent.rmdir()
            except FileNotFoundError:
                pass
    if child is None:
        return 1
    code = child.returncode
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main())
