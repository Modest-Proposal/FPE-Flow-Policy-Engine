#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify queue-stats.uc argv-based execution, timeout, size limit, and cleanup."""
import json
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1]).resolve()
assert root != Path("/")

tc = root / "sbin/tc"
tc.parent.mkdir(parents=True, exist_ok=True)
mode_file = root / "tmp/tc-mode"
argv_log = root / "tmp/tc-argv.log"
(root / "tmp").mkdir(parents=True, exist_ok=True)

tc.write_text("""#!/bin/sh
printf '%s\\n' "$*" >> /tmp/tc-argv.log
mode=ok
[ -f /tmp/tc-mode ] && read -r mode < /tmp/tc-mode
case "$mode" in
  timeout)
    sleep 2
    echo '[]'
    ;;
  oversize)
    dd if=/dev/zero bs=1024 count=140 2>/dev/null | tr '\\0' ' '
    ;;
  badjson)
    echo '{not-json'
    ;;
  ok)
    case "$*" in
      "-s -j qdisc show")
        cat <<'EOF'
[
  {"kind":"cake","handle":"8001:","dev":"ifb-eth1","parent":"ffff:fff1","bytes":1000,"packets":10,"drops":1,"backlog":0,"options":{"diffserv":"diffserv4"},"tins":[{"sent_bytes":1000,"sent_packets":10,"drops":1,"ecn_mark":0,"backlog_bytes":0,"avg_delay_us":100,"peak_delay_us":200,"base_delay_us":50,"target_us":5000,"threshold_rate":10000000}]},
  {"kind":"ingress","handle":"ffff:","dev":"eth1","parent":"ffff:fff1"}
]
EOF
        ;;
      "-j filter show dev eth1 ingress")
        cat <<'EOF'
[
  {"options":{"actions":[{"kind":"mirred","mirred_action":"redirect","direction":"egress","to_dev":"ifb-eth1"}]}}
]
EOF
        ;;
      *)
        echo '[]'
        ;;
    esac
    ;;
esac
""")
tc.chmod(0o755)

def run_snapshot(mode):
    mode_file.write_text(mode + "\n")
    out = subprocess.check_output(
        ["chroot", str(root), "/usr/bin/ucode", "-e",
         "import * as qs from 'fpe.queue-stats'; print(sprintf('%J\\n', qs.snapshot()));"],
        text=True,
    )
    return json.loads(out)

# 1. Valid snapshot + ingress redirect lookup via argv
res = run_snapshot("ok")
assert "error" not in res, res
assert len(res["queues"]) == 1
assert res["queues"][0]["device"] == "ifb-eth1"
assert res["queues"][0]["ingress_from"] == ["eth1"]
lines = argv_log.read_text().splitlines()
assert "-s -j qdisc show" in lines
assert "-j filter show dev eth1 ingress" in lines

# 2. Timeout fails cleanly
res_to = run_snapshot("timeout")
assert "error" in res_to

# 3. Oversized output fails cleanly
res_big = run_snapshot("oversize")
assert "error" in res_big

# 4. Malformed JSON fails cleanly
res_bad = run_snapshot("badjson")
assert "error" in res_bad

# 5. No leaked /tmp/fpe-tc-* directories
leaked = list((root / "tmp").glob("fpe-tc-*"))
assert not leaked, f"Leaked temp dirs: {leaked}"

print("queue-stats.uc argv execution, redirect lookup, timeout, size limit, and temp cleanup passed.")
