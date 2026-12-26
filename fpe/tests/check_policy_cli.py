#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Verify fped --check-policy rejects v1, trailing garbage, and unsupported selectors."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

fped = str(Path(sys.argv[1]).resolve())


def check(path):
    return subprocess.run([fped, "--check-policy", str(path)],
                          capture_output=True, text=True)


valid_v2 = {
    "version": 2,
    "rules": [
        {
            "name": "DNS observe",
            "priority": 10,
            "match": "all",
            "dscp": None,
            "when": [{"path": "/app", "op": "eq", "value": "DNS"}],
        }
    ],
}

with tempfile.TemporaryDirectory(prefix="fpe-check-policy.") as tmp:
    root = Path(tmp)

    # 1. Valid v2 with trailing whitespace/newlines succeeds.
    p_ok = root / "ok.json"
    p_ok.write_text(json.dumps(valid_v2) + "\n  \n")
    r = check(p_ok)
    assert r.returncode == 0 and "Valid policy" in r.stdout, (r.returncode, r.stdout, r.stderr)

    # 2. v1 policy rejected.
    p_v1 = root / "v1.json"
    p_v1.write_text(json.dumps({"rules": [{"name": "v1", "dscp": 26, "match": {"application": "DNS"}}]}))
    r = check(p_v1)
    assert r.returncode != 0 and ("v2 policy" in r.stderr or "version 2" in r.stderr), (r.returncode, r.stdout, r.stderr)

    # 3. Trailing garbage rejected.
    p_junk = root / "junk.json"
    p_junk.write_text(json.dumps(valid_v2) + "{}")
    r = check(p_junk)
    assert r.returncode != 0, (r.returncode, r.stdout, r.stderr)

    # 4. Unsupported selector rejected.
    bad_sel = json.loads(json.dumps(valid_v2))
    bad_sel["rules"][0]["when"] = [{"path": "/not_a_real_field", "op": "eq", "value": "x"}]
    p_bad = root / "bad_sel.json"
    p_bad.write_text(json.dumps(bad_sel))
    r = check(p_bad)
    assert r.returncode != 0 and "/not_a_real_field" in r.stderr, (r.returncode, r.stdout, r.stderr)

    # 5. Symlink policy path rejected (O_NOFOLLOW).
    p_link = root / "link.json"
    p_link.symlink_to(p_ok)
    r = check(p_link)
    assert r.returncode != 0, (r.returncode, r.stdout, r.stderr)

    # 6. FIFO policy path rejected without blocking (O_NONBLOCK + S_ISREG).
    p_fifo = root / "fifo.json"
    os.mkfifo(p_fifo)
    r = subprocess.run([fped, "--check-policy", str(p_fifo)],
                       capture_output=True, text=True, timeout=5)
    assert r.returncode != 0 and "regular file" in r.stderr, (r.returncode, r.stdout, r.stderr)

print("check_policy_cli: ok")
