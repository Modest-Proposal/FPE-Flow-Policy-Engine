#!/usr/bin/env python3
"""Run the LuCI RPC against real ucode/UCI in a disposable OpenWrt sysroot."""
import json
from pathlib import Path
import socket
import subprocess
import sys

root = Path(sys.argv[1]).resolve()
assert root != Path("/")
config = root / "etc/config/fpe"
init = root / "etc/init.d/fpe"
status = root / "var/run/fpe-native/enforcement.json"
trace = root / "var/run/test-trace"
fail = root / "var/run/test-fail-activation"
capability = root / "var/run/test-native-build"
daemon = root / "usr/sbin/fped"
assert not any(path.exists() for path in (init, config, status, trace, fail, capability, daemon))
for path in (config, init, status, daemon):
    path.parent.mkdir(exist_ok=True, parents=True)

init.write_text("""#!/bin/sh
printf '%s\\n' "$*" >> /var/run/test-trace
case "$1" in
  native_single_supported)
    read -r build < /var/run/test-native-build
    [ "$build" != stock ];;
  native_parallel_supported)
    read -r build < /var/run/test-native-build
    [ "$build" = parallel ];;
  check_runtime)
    case "$*" in *unavailable*|*999*) exit 1;; esac
    exit 0;;
  reload|restart)
    [ "$1" != reload ] || [ ! -f /var/run/test-fail-activation ] || exit 1
    pid=500
    [ ! -f /var/run/test-pid ] || read -r pid < /var/run/test-pid
    pid=$((pid + 1))
    printf '%s\n' "$pid" > /var/run/test-pid
    source=$(/sbin/uci -q get fpe.main.dpi_source)
    workers=$(/sbin/uci -q get fpe.main.native_workers)
    runtime=
    if [ "${source:-native}" = native ]; then
        mode=$(/sbin/uci -q get fpe.main.native_conntrack_mode)
        early=$(/sbin/uci -q get fpe.main.early_marking)
        wash=false
        [ "$(/sbin/uci -q get fpe.main.strict_wash)" != 1 ] || wash=true
        if [ "${early:-0}" = 1 ]; then
            runtime=',"native_runtime":{"effective_workers":'${workers:-1}',"conntrack_mode":"'${mode:-timestamp}'","marking_mode":"early"},"tc_bpf":{"strict_wash":'$wash',"marking_mode":"early","early_rules":3}'
        else
            runtime=',"native_runtime":{"effective_workers":'${workers:-1}',"conntrack_mode":"'${mode:-timestamp}'","marking_mode":"stock"},"tc_bpf":{"strict_wash":'$wash',"marking_mode":"stock","early_reason":"disabled","early_rules":0}'
        fi
    fi
    printf '{"pid":%s,"updated":%s%s}\\n' "$pid" "$(/bin/busybox date +%s)" "$runtime" > /var/run/fpe-native/enforcement.json;;
  *) exit 0;;
esac
""")
init.chmod(0o755)
daemon.write_text("""#!/bin/sh
case "$1" in
  --check-policy) exit 0;;
  --check-native-profile)
    [ -f "$2" ] && ! /bin/busybox grep -q "reject-me" "$2";;
  *) exit 1;;
esac
""")
daemon.chmod(0o755)
capability.write_text("parallel\n")
config.write_text("""config fpe 'main'
	option enabled '1'
	option backend 'tc-bpf'
	option wan 'wan-fixture'
	option policy '/etc/fpe/test.json'
	option native_profile '/etc/fpe/native-profile.json'
	option native_workers '4'
	option native_ring_blocks '12'
	option native_ring_retire_ms '10'
	option native_worker_cpus '1;inherit;2-3;inherit'
	option custom 'retained'
""")
distributor = socket.socket(socket.AF_UNIX)
ndpid_dir = root / "var/run/ndpid"
ndpid_dir.mkdir(exist_ok=True)
distributor.bind(str(ndpid_dir / "distributor.sock"))
query = socket.socket(socket.AF_UNIX)
query_dir = root / "var/run/fpe-native"
query_dir.mkdir(exist_ok=True)
query.bind(str(query_dir / "flows.sock"))


def call(method, **args):
    command = ["chroot", str(root), "/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "call", method]
    raw = subprocess.check_output(command, input=json.dumps(args), text=True, timeout=30)
    return json.loads(raw)


def save(**values):
    return call("save_settings", component="native-runtime", values=values)


def read():
    return call("settings")["state"]["fpe"]["runtime"]


# A default route can make a saved LAN port look like a WAN. Explicit WANs win.
ubus = root / "usr/bin/ubus"
assert not ubus.exists()
interfaces = [{"interface": "uplink", "l3_device": device,
               "route": [{"target": "0.0.0.0", "mask": 0}]}
              for device in ("saved-lan", "saved-wan", "wan-fixture", "inferred-wan")]
ubus.write_text("#!/bin/sh\necho '" + json.dumps({"interface": interfaces}) + "'\n")
ubus.chmod(0o755)
original = config.read_text()
config.write_text(original + """	list tc_upload 'saved-lan'
	list tc_upload 'wan-fixture'
	list tc_upload 'saved-wan'
	list tc_wan 'saved-wan'
""")
roles = call("settings")["config"]["fpe"]["marking_interfaces"]
assert {item["name"] for item in roles["wan"]} == {"saved-wan", "wan-fixture", "inferred-wan"}, roles
assert [item["name"] for item in roles["lan"]] == ["saved-lan"], roles
ubus.unlink()
config.write_text(original)

candidate = dict(dpi_source="native", native_capture="lan-fixture", native_capture_side="lan",
                 native_conntrack_mode="standard", native_workers="1", native_flow_query="1",
                 live_source="native", native_writer_cpus="inherit")
capability.write_text("stock\n")
assert not read()["single"] and "error" in save(**candidate)
capability.write_text("single\n")
assert read()["single"] and not read()["parallel"]
assert "error" in save(**{**candidate, "native_workers": "4"})
capability.write_text("parallel\n")
assert read()["parallel"]
netfilter = root / "proc/sys/net/netfilter"
netfilter.mkdir(parents=True)
states = {"unavailable": None, "disabled": "0", "enabled": "1"}
for ts in states:
    for acct in states:
        for key, state in (("timestamp", ts), ("acct", acct)):
            path = netfilter / ("nf_conntrack_" + key)
            if states[state] is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(states[state] + "\n")
        runtime = read()
        assert runtime["conntrack_timestamp_state"] == ts
        assert runtime["conntrack_acct_state"] == acct
        assert runtime["timestamp_supported"] == (ts == acct == "enabled")
for key in ("timestamp", "acct"):
    (netfilter / ("nf_conntrack_" + key)).unlink()
assert "Timestamp conntrack mode requires" in save(**{**candidate, "native_conntrack_mode": "timestamp"})["error"]

before = config.read_text()
assert "preflight rejected" in save(**{**candidate, "native_writer_cpus": "999"})["error"]
assert config.read_text() == before
assert "reload" not in trace.read_text()
assert save(**candidate)["ok"]
report = read()
assert report["running_source"] == "native"
assert report["configured"]["native_conntrack_mode"] == "standard"
assert report["effective"]["conntrack_mode"] == "standard"
assert report["configured"]["native_workers"] == "1"
assert report["effective"]["effective_workers"] == 1
assert report["configured"]["native_ring_blocks"] == "12"
assert report["configured"]["native_ring_retire_ms"] == "10"
assert report["configured"]["native_worker_cpus"] == "1;inherit;2-3;inherit"
parallel_candidate = {**candidate, "native_workers": "4", "native_ring_blocks": "12",
                      "native_ring_retire_ms": "10", "native_worker_cpus": "1;inherit;2-3;inherit"}
for bad_retire in ("0", "1", "21", "abc"):
    assert "retirement timeout" in save(**{**parallel_candidate, "native_ring_retire_ms": bad_retire})["error"]
# Effective-default equivalence: '' vs '20' vs '020' must be a no-op without reload.
assert save(**{**parallel_candidate, "native_ring_retire_ms": "20"})["ok"]
assert save(**{**parallel_candidate, "native_ring_retire_ms": ""})["unchanged"]
assert save(**{**parallel_candidate, "native_ring_retire_ms": "020"})["unchanged"]
assert save(**{**parallel_candidate, "native_ring_retire_ms": "10"})["ok"]
assert save(**candidate)["ok"]
assert read()["configured"]["native_ring_retire_ms"] == "10"
assert report["profile"] == "/etc/fpe/native-profile.json"
assert report["profile_state"]["mode"] == "managed"
assert report["profile_state"]["missing"] and not report["profile_state"]["readable"] and not report["profile_state"]["editable"]
assert report["profile_state"]["core"]["packets_limit"]["predicted"] is None
assert "missing" in call("save_settings", component="native-profile", values={
    "profile_revision": "", "changes": {"packets_limit": "16"}, "acknowledged": False
})["error"]
assert save(**candidate)["unchanged"]

# Unselected existing managed file must not be overwritten or lost when UCI native_profile is unset.
managed = root / "etc/fpe/native-profile.json"
managed.parent.mkdir(parents=True, exist_ok=True)
unselected_bytes = '{"options":[{"protocol":"custom","name":"keep_me","value":"1"}]}\n'
managed.write_text(unselected_bytes)
subprocess.check_call(["chroot", str(root), "/sbin/uci", "delete", "fpe.main.native_profile"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])
unsel = read()["profile_state"]
assert unsel["mode"] == "unselected_file" and unsel["unselected_file"] and not unsel["editable"]
assert "unselected file" in call("save_settings", component="native-profile", values={
    "profile_revision": "", "changes": {"packets_limit": "16"}, "acknowledged": False
})["error"]
assert managed.read_text() == unselected_bytes
subprocess.check_call(["chroot", str(root), "/sbin/uci", "set", "fpe.main.native_profile=/etc/fpe/native-profile.json"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])

# Managed native profile save, acknowledgement guard, stale revision, custom option preservation and rollback.
pstate = read()["profile_state"]
assert pstate["mode"] == "managed" and pstate["editable"] and pstate["extra_count"] == 1
assert "Acknowledge" in call("save_settings", component="native-profile", values={
    "profile_revision": pstate["revision"], "changes": {"advanced": {"tls/application_blocks_tracking": "disable"}},
    "acknowledged": False
})["error"]
assert "changed" in call("save_settings", component="native-profile", values={
    "profile_revision": "stale", "changes": {"packets_limit": "16"}, "acknowledged": False
})["error"]
assert call("save_settings", component="native-profile", values={
    "profile_revision": pstate["revision"],
    "changes": {"packets_limit": "16", "advanced": {"tls/application_blocks_tracking": "disable"}},
    "acknowledged": True
})["ok"]
updated = read()["profile_state"]
assert updated["core"]["packets_limit"]["predicted"] == "16"
assert updated["extra_count"] == 1
tls_opt = [o for o in updated["advanced"]["options"] if o["key"] == "tls/application_blocks_tracking"][0]
assert tls_opt["configured"] == "disable" and tls_opt["predicted"] == "disable"

fail.touch()
assert "previous profile and running service were restored" in call("save_settings", component="native-profile", values={
    "profile_revision": updated["revision"], "changes": {"packets_limit": "8"}, "acknowledged": False
})["error"]
assert read()["profile_state"]["core"]["packets_limit"]["predicted"] == "16"
fail.unlink()

# Stale/missing runtime status must report running_source=unknown and skip reload on profile save.
saved_status = status.read_text()
status.write_text('{"pid":999,"updated":1}\n')
assert read()["running_source"] == "unknown"
trace_before = trace.read_text()
stale_save = call("save_settings", component="native-profile", values={
    "profile_revision": read()["profile_state"]["revision"], "changes": {"packets_limit": "20"}, "acknowledged": False
})
assert stale_save["ok"] and stale_save.get("reload_skipped") and "could not be verified" in stale_save.get("warning", "")
assert trace.read_text().count("reload") == trace_before.count("reload")
status.write_text(saved_status)

# External profile protection: must not overwrite.
ext = root / "etc/fpe/external-native.json"
ext.write_text('{"options":[{"name":"packets_limit_per_flow","value":"24"}]}\n')
subprocess.check_call(["chroot", str(root), "/sbin/uci", "set", "fpe.main.native_profile=/etc/fpe/external-native.json"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])
ext_state = read()["profile_state"]
assert ext_state["mode"] == "external" and not ext_state["editable"]
assert ext_state["core"]["packets_limit"]["predicted"] == "24"
assert "externally managed" in call("save_settings", component="native-profile", values={
    "profile_revision": ext_state["revision"], "changes": {"packets_limit": "12"}, "acknowledged": False
})["error"]
assert "24" in ext.read_text()
subprocess.check_call(["chroot", str(root), "/sbin/uci", "set", "fpe.main.native_profile=/etc/fpe/native-profile.json"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])

fail.touch()
assert "running service were restored" in save(**{**candidate, "native_capture_side": "wan"})["error"]
assert read()["configured"]["native_capture_side"] == "lan"
assert read()["effective"]["effective_workers"] == 1
fail.unlink()

# Early IPv4 and IPv6 first-packet marking: default '0', opt-in save '1'/'0', invalid rejection, and status readback.
assert read()["configured"]["early_marking"] == "0"
assert read()["marking"] == {"strict_wash": False, "mode": "stock", "early_reason": "disabled", "early_rules": 0}
assert read()["configured"]["strict_wash"] == "0"
for bad in ("2", "yes", ""):
    assert "strict wash" in save(**{**candidate, "strict_wash": bad})["error"]
assert save(**{**candidate, "strict_wash": "1"})["ok"]
assert read()["configured"]["strict_wash"] == "1" and read()["marking"]["strict_wash"] is True
assert save(**{**candidate, "strict_wash": "0"})["ok"]
assert read()["marking"]["strict_wash"] is False
for bad_early in ("2", "yes", ""):
    assert "early marking" in save(**{**candidate, "early_marking": bad_early})["error"]
assert save(**{**candidate, "early_marking": "0"}).get("unchanged") is True
assert save(**{**candidate, "early_marking": "1"})["ok"]
early_report = read()
assert early_report["configured"]["early_marking"] == "1"
assert early_report["effective"]["marking_mode"] == "early"
assert early_report["marking"] == {"strict_wash": False, "mode": "early", "early_reason": None, "early_rules": 3}
assert save(**{**candidate, "early_marking": "1"}).get("unchanged") is True
# Simulate stock fallback with early_reason while early_marking='1' is enabled.
saved_early_status = status.read_text()
status.write_text(json.dumps({
    "pid": json.loads(saved_early_status)["pid"],
    "updated": json.loads(saved_early_status)["updated"],
    "native_runtime": {"effective_workers": 1, "conntrack_mode": "standard", "marking_mode": "stock"},
    "tc_bpf": {"marking_mode": "stock", "early_reason": "missing_capability", "early_rules": 0},
}) + "\n")
fallback_report = read()
assert fallback_report["configured"]["early_marking"] == "1"
assert fallback_report["marking"] == {"strict_wash": None, "mode": "stock", "early_reason": "missing_capability", "early_rules": 0}
status.write_text(saved_early_status)
assert save(**{**candidate, "early_marking": "0"})["ok"]
assert read()["configured"]["early_marking"] == "0"
assert read()["marking"] == {"strict_wash": False, "mode": "stock", "early_reason": "disabled", "early_rules": 0}

# Native Recent Flows settings: bounds rejection, save, no-op, and preservation when queries disabled.
assert "Check the capture interface" in save(**{**candidate, "native_recent_flows": "513"})["error"]
assert "Check the capture interface" in save(**{**candidate, "native_recent_ttl": "3601"})["error"]
assert save(**{**candidate, "native_recent_flows": "64", "native_recent_ttl": "180"})["ok"]
assert read()["configured"]["native_recent_flows"] == "64"
assert read()["configured"]["native_recent_ttl"] == "180"
assert save(**{**candidate, "native_recent_flows": "64", "native_recent_ttl": "180"}).get("unchanged") is True
assert save(**{**candidate, "native_flow_query": "0", "native_recent_flows": "64", "native_recent_ttl": "180"})["ok"]
assert read()["configured"]["native_recent_flows"] == "64"
assert save(**{**candidate, "native_recent_flows": "0", "native_recent_ttl": "300"})["ok"]

# CPU-list allowlist (#274): reject shell metacharacters/invalid tokens, accept numeric ranges and 'inherit'.
for bad_writer in ("0;1", "0$(id)", "0|1", "foo", "0\n1"):
    assert "writer CPU list" in save(**{**candidate, "native_writer_cpus": bad_writer})["error"]
for bad_worker in ("0;rm -rf /", "0$(id)", "0|1", "0;foo", "0`id`"):
    assert "worker CPU list" in save(**{**candidate, "native_workers": "2", "native_ring_blocks": "", "native_worker_cpus": bad_worker})["error"]
assert save(**{**candidate, "native_workers": "2", "native_ring_blocks": "", "native_worker_cpus": "inherit;0,2-3", "native_writer_cpus": "inherit"})["ok"]
assert save(**{**candidate, "native_workers": "1", "native_worker_cpus": "", "native_writer_cpus": ""})["ok"]

# Retired distributor/collector paths are explicitly rejected while legacy UCI keys surface warnings.
assert "retired" in save(dpi_source="distributor")["error"]
assert "retired" in save(**{**candidate, "live_source": "collector"})["error"]
assert "retired" in call("save_settings", component="ndpid", values={})["error"]
assert "retired" in call("save_settings", component="fpe-live", values={})["error"]
assert "Native evidence recording is not active" in call("evidence_control", action="start", id="e1", mode="compact", device="", minutes=1, mib=1)["error"]
methods = json.loads(subprocess.check_output(["chroot", str(root), "/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "list"]))
assert "mapping_report" not in methods and "mapping_session" not in methods
assert "Start a compatible FPE service" in call("performance_control", action="start", mode="sampled", seconds=10, id="")["error"]
subprocess.check_call(["chroot", str(root), "/sbin/uci", "set", "fpe.main.wan_owner=0x40000000"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])
assert any("wan_owner" in w for w in read().get("legacy_config", []))
subprocess.check_call(["chroot", str(root), "/sbin/uci", "delete", "fpe.main.wan_owner"])
subprocess.check_call(["chroot", str(root), "/sbin/uci", "commit", "fpe"])
stock = call("settings")["config"]["fpe"]
for key in ("tc_upload", "tc_wan"):
    stock.pop(key)
stock["mark_ttl"] = "240"
assert call("save_settings", component="fpe", values=stock)["ok"]
assert "'retained'" in config.read_text()
assert not (root / "var/run/fpe-runtime-settings.lock").exists()
print("Native and stock capability readback, preflight non-mutation, rollback, parallel retention, retired-path rejection and stock save passed.")
