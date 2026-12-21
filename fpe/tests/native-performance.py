#!/usr/bin/env python3
"""Focused native recorder and LuCI RPC check with a disposable staged ucode root."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import time
from uuid import uuid4

fped, mark, pair, root = (Path(arg).resolve() for arg in sys.argv[1:5])
provenance_only = sys.argv[5:] == ["--provenance-only"]
assert provenance_only or len(sys.argv) == 5
assert root != Path("/")
status = root / "var/run/fpe-native/enforcement.json"
state = root / "var/run/fpe-native-performance/state.json"
legacy = root / "var/run/fpe-performance"
assert not status.exists() and not state.exists() and not legacy.exists()
status.parent.mkdir(parents=True, exist_ok=True)
legacy.mkdir()
packages = root / "lib/apk/db/installed"
packages.parent.mkdir(parents=True, exist_ok=True)
with packages.open("x") as db:
    db.write("P:fpe\nV:0.1.0-r99\n\nP:luci-app-fpe\nV:0.1.0-r70\n\nP:qosmate\nV:1.9.0\n")
legacy_id = str(uuid4())
legacy_request = {"id": legacy_id, "mode": "sampled", "started": 10, "deadline": 15, "started_at": 100}
legacy_result = {"id": legacy_id, "reason": "timeout", "processes": {"live_flows": {"user_ticks": 7}}}
for name, contents in (("request", legacy_request), ("fpe", legacy_result)):
    (legacy / (name + ".json")).write_text(json.dumps(contents))


def run(*cmd, **options):
    result = subprocess.run(cmd, text=True, **options)
    assert result.returncode == 0, (cmd, result.stderr)
    return result


def rpc(method, args=None):
    output = run("chroot", str(root), "/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "call", method,
                 input=json.dumps(args or {}), capture_output=True, timeout=5)
    return json.loads(output.stdout)


def until(read, condition, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = read()
        if condition(value):
            return value
        time.sleep(0.05)
    raise AssertionError(f"condition not met: {value}")


def fingerprint(document):
    value = 14695981039346656037
    for byte in json.dumps(document, separators=(",", ":")).encode():
        value = ((value ^ byte) * 1099511628211) % (1 << 64)
    return f"fnv1a64:{value:016x}"


def begin(seconds):
    result = rpc("performance_control", {"action": "start", "seconds": seconds, "mode": "aggregate"})
    assert result.get("ok") is True, result
    return result["id"]


def completion(id, state_name):
    return until(lambda: rpc("performance_status"), lambda reply: reply.get("status") == state_name
                 and reply.get("id") == id, seconds=8)


def report(id):
    return rpc("performance_report", {"id": id})["report"]


def in_ns(ns, *cmd, **kwargs):
    return run("ip", "netns", "exec", ns, *cmd, **kwargs)


def terminate(process):
    if process.poll() is None:
        process.terminate()
    process.wait(timeout=5)


probe = """
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(4)
if sys.argv[1] == 'server':
    s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
    s.bind(('192.0.2.6', 53))
    print('ready', flush=True)
    for _ in range(2):
        data, anc, _, peer = s.recvmsg(512, 128)
        print(next(value[0] >> 2 for level, kind, value in anc
                   if level == socket.IPPROTO_IP and kind == socket.IP_TOS), flush=True)
        s.sendto(data[:2] + bytes.fromhex('8180') + data[4:], peer)
else:
    data = struct.pack('!6H', 0x4242, 0x0100, 1, 0, 0, 0) + bytes.fromhex('04746573740000010001')
    s.sendto(data, ('192.0.2.6', 53))
    s.recv(512)
    time.sleep(.15)
    s.sendto(data, ('192.0.2.6', 53))
    s.recv(512)
"""

with ExitStack() as cleanup:
    suffix = uuid4().hex[:6]
    lan, edge, wan = (name + suffix for name in ("lan59", "edge59", "wan59"))
    for ns in (lan, edge, wan):
        run("ip", "netns", "add", ns)
        cleanup.callback(run, "ip", "netns", "del", ns)

    run("ip", "link", "add", "left", "netns", lan, "type", "veth", "peer", "name", "lan0", "netns", edge)
    run("ip", "link", "add", "right", "netns", wan, "type", "veth", "peer", "name", "wan0", "netns", edge)
    for ns, interface, address in ((lan, "left", "192.0.2.2/30"), (edge, "lan0", "192.0.2.1/30"),
                                   (edge, "wan0", "192.0.2.5/30"), (wan, "right", "192.0.2.6/30")):
        run("ip", "-n", ns, "addr", "add", address, "dev", interface)
        run("ip", "-n", ns, "link", "set", interface, "up")
    run("ip", "-n", lan, "route", "add", "default", "via", "192.0.2.1")
    run("ip", "-n", wan, "route", "add", "default", "via", "192.0.2.5")
    in_ns(edge, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    in_ns(edge, "nft", "add table inet fixture; add chain inet fixture forward "
          "{ type filter hook forward priority 0; policy accept; }; "
          "add rule inet fixture forward ct state new,established,related accept")
    in_ns(lan, "ping", "-c1", "-W1", "192.0.2.6", stdout=subprocess.DEVNULL)

    policy = root / "tmp/performance-policy.json"
    policy_document = {"version": 2, "rules": [
        {"name": "DNS-Mark", "dscp": 40, "match": "all",
         "when": [{"path": "/app_name", "op": "eq", "value": "DNS"}]}
    ]}
    profile = root / "tmp/performance-profile.json"
    profile_document = {"options": []}
    policy.write_text(json.dumps(policy_document))
    profile.write_text(json.dumps(profile_document))
    daemon = subprocess.Popen(["ip", "netns", "exec", edge, str(fped), "--native-capture", "lan0",
        "--native-capture-side", "lan", "--policy", str(policy), "--native-profile", str(profile),
        "--conntrack-zone", "0", "--mark-ttl", "90",
        "--wan-interface", "wan0", "--tc-bpf-object", str(mark), "--tc-upload-interface", "lan0",
        "--tc-wan-interface", "wan0", "--native-conntrack-mode", "standard", "--native-workers", "2",
        "--native-fanout-object", str(pair)], env=dict(os.environ, FPE_STATUS_FILE=str(status)))
    cleanup.callback(terminate, daemon)

    until(lambda: rpc("performance_status"), lambda reply: reply.get("available") is True)
    assert report(legacy_id)["process_cpu"]["live_flows"]["user_ticks"] == 7
    policy.write_text('{"version":2,"rules":[]}')
    profile.write_text('{"options":[{"name":"packets_limit_per_flow","value":"16"}]}')
    captured = begin(20)
    packages.write_text(packages.read_text().replace("0.1.0-r70", "0.1.0-r71"))
    snapshot = status.stat()
    assert rpc("performance_status")["status"] == "recording"
    assert rpc("performance_control", {"action": "start", "seconds": 5}).get("error")
    assert rpc("performance_control", {"action": "stop", "id": str(uuid4())}).get("error")

    server = subprocess.Popen(["ip", "netns", "exec", wan, sys.executable, "-c", probe, "server"],
                              stdout=subprocess.PIPE, text=True)
    cleanup.callback(terminate, server)
    assert server.stdout.readline().strip() == "ready"
    in_ns(lan, sys.executable, "-c", probe, "client")
    output, _ = server.communicate(timeout=5)
    assert list(map(int, output.split())) == [0, 40], output
    still = status.stat()
    assert (still.st_ino, still.st_mtime_ns) == (snapshot.st_ino, snapshot.st_mtime_ns)
    assert rpc("performance_control", {"action": "stop", "id": captured}).get("ok")
    assert completion(captured, "finished")["report_id"] == captured
    first = report(captured)
    assert first["schema_version"] == 2 and first["completion"] == "stopped"
    assert first["counter_deltas"]["enforcement"]["installs"] == 1, first
    assert first["counter_deltas"]["tc_buffers"]["rewritten"] >= 1, first
    assert first["counter_deltas"]["query"]["requests"] is None
    assert first["start_endpoint"]["capture_sample_complete"] and first["end_endpoint"]["capture_sample_complete"]
    tids = {owner["tid"] for owner in first["owners"]}
    assert len(tids) == 2 and first["writer_tid"] not in tids
    assert all(owner["cpu"]["elapsed_ns"] > 0 for owner in first["owners"])
    assert state.parent.stat().st_mode & 0o777 == 0o700
    assert stat.S_IMODE((state.parent / "report.json").stat().st_mode) == 0o600

    applied, provenance = first["runtime"]["applied"], first["provenance"]
    assert applied["policy_id"] == fingerprint(policy_document), applied
    assert applied["profile_id"] == fingerprint(profile_document), applied
    assert applied["policy_rule_count"] == 1 and applied["profile_override_count"] == 0
    assert applied["profile_source"] == "override_document" and applied["libndpi_revision"]
    assert applied["capture_interface"] == "lan0" and applied["capture_side"] == "lan"
    assert applied["wan_interface"] == "wan0" and applied["backend"] == "tc-bpf"
    assert applied["conntrack_zone"] == 0 and applied["mark_ttl_seconds"] == 90
    assert applied["retention_default"] is True
    assert provenance["installed_versions_at_start"] == {
        "fpe": "0.1.0-r99", "luci-app-fpe": "0.1.0-r70"
    }
    assert provenance["installed_version_sources_at_start"] == {
        "fpe": "apk_installed", "luci-app-fpe": "apk_installed"
    }
    assert provenance["helper_build_version"] == applied["fpe_build_version"]
    assert provenance["helper_source_revision"] is None and applied["fpe_source_revision"] is None
    assert applied["libndpi_commit"] is None
    assert "source_revision" in first["unavailable"]
    assert provenance["policy_matcher"] in ("compiled", "interpreted")
    assert {hook["device"] for hook in provenance["tc_hooks_start"]} == {"lan0", "wan0"}
    assert provenance["tc_hooks_end"] == provenance["tc_hooks_start"]
    assert {"shaper_configuration", "native_stage_cpu", "evidence_cpu"} <= first["unavailable"].keys()
    print("Applied policy/profile IDs survived on-disk edits; component versions were frozen at Start.")
    if provenance_only:
        sys.exit(0)

    timed = begin(5)
    assert completion(timed, "finished")["report_id"] == timed
    assert report(timed)["completion"] == "timeout"
    assert report(timed)["cpu"]["process"]["elapsed_ns"] >= 4_900_000_000

    interrupted = begin(20)
    terminate(daemon)
    assert completion(interrupted, "interrupted")["report_id"] == timed
    assert rpc("performance_report", {"id": interrupted}).get("error")
    assert report(legacy_id)["schema_version"] == 1
    assert json.loads((legacy / "request.json").read_text()) == legacy_request
    print("Passed RPC start/stop, timeout, single capture, stale stop, exit rejection, private output, schema-1 readback.")
    print("Routed DNS wire DSCP 0 → 40; exactly 1 install, no interim status write, two distinct owner TIDs.")
