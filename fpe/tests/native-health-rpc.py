#!/usr/bin/env python3
"""Check metrics readback with an isolated OpenWrt ucode root."""
import json
from pathlib import Path
import subprocess
import sys
import time

root = Path(sys.argv[1]).resolve()
status = root / "var/run/fpe-native/enforcement.json"
assert root != Path("/") and not status.exists()
status.parent.mkdir(parents=True, exist_ok=True)
command = ["chroot", str(root), "/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "call", "metrics"]


def metrics(data):
    status.write_text(data)
    return json.loads(subprocess.check_output(command, input="{}", text=True, timeout=3))


try:
    now = int(time.time())
    stock = {"updated": now, "installs": 1}
    assert metrics(json.dumps(stock)) == {"available": True, "status": stock}
    native = {**stock, "native_runtime": {"effective_workers": 8}, "native_health": {
        "owners": [{"worker": worker, "recovery_discards": worker} for worker in range(8)]}}
    assert metrics(json.dumps(native) + " " * 9000) == {"available": True, "status": native}
    assert metrics(json.dumps(native) + " " * 32768) == {"available": False}
    assert metrics(json.dumps({**native, "updated": now - 10})) == {"available": False}
    assert metrics(json.dumps({**native, "updated": now + 3600})) == {"available": False}
    assert metrics('{"updated":') == {"available": False}
    print("Metrics RPC passed native, stock, large, oversized, stale, future and malformed samples.")
finally:
    status.unlink(missing_ok=True)
