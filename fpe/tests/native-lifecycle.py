#!/usr/bin/env python3
"""Run as root under unshare --net, using a distribution's installed native build."""
from collections import Counter
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

binary, bpf, policy = map(lambda value: str(Path(value).resolve()), sys.argv[1:4])
mode = sys.argv[4] if len(sys.argv) in (5, 6) else None
selector = str(Path(sys.argv[5]).resolve()) if len(sys.argv) == 6 and mode in ("--placement", "--health") else None
assert selector or sys.argv[4:] in ([], ["--stock"]), "Usage: native-lifecycle.py FPED MARK POLICY [--stock | --placement SELECTOR | --health SELECTOR]"
assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net"), "Use a disposable network namespace"
lan, wan = "life-lan", "life-wan"


def ip(*arguments):
    subprocess.run(["ip", *arguments], check=True)


def tc_links(device):
    report = json.loads(subprocess.check_output(["bpftool", "-j", "net", "show", "dev", device], text=True))
    return report[0].get("tc", [])


def stop(process, sig=signal.SIGTERM):
    process.send_signal(sig)
    assert process.wait(timeout=8) == (0 if sig == signal.SIGTERM else -sig)


def verify_placement(command, opts, selector, status, env):
    allowed = sorted(os.sched_getaffinity(0))
    count = min(len(allowed), 4)
    assert count >= 2, "The parallel check needs at least two allowed CPUs"
    worker0, writer = allowed[0], allowed[-1]
    lists = [f"{worker0},{writer}"] + ["inherit"] * (count - 2) + [str(worker0)]
    expected_workers = [tuple(sorted({worker0, writer}))] + [tuple(allowed)] * (count - 2) + [(worker0,)]
    common = opts + ["--flow-limit", "67", "--native-workers", str(count), "--native-fanout-object", selector]
    explicit = common + ["--native-ring-blocks", "11", "--native-ring-retire-ms", "10",
                         "--native-worker-cpus", ";".join(lists), "--native-writer-cpus", str(writer)]
    preflight = ["--check-native"]
    command(explicit + preflight)
    command(common + ["--native-worker-cpus", "inherit"] + preflight, "exactly one CPU list")
    command(common + ["--native-ring-blocks", str(count - 1)] + preflight, "Flow and ring limits")
    command(opts + ["--native-workers", "1", "--native-ring-blocks", "11"] + preflight, "Flow and ring limits")
    command(opts + ["--native-workers", "1", "--native-ring-retire-ms", "10"] + preflight, "Flow and ring limits")
    for invalid_retire in ("0", "1", "21", "abc"):
        command(common + ["--native-ring-retire-ms", invalid_retire] + preflight, "Usage:")
    for invalid in ("", "0,,1", "3-1", "1048576"):
        command(common + ["--native-writer-cpus", invalid] + preflight, "CPU list")
    try:
        os.sched_setaffinity(0, {worker0})
        command(common + ["--native-writer-cpus", str(writer)] + preflight, "unavailable native writer")
        command(explicit + preflight, "unavailable native writer")
        restricted = [str(writer)] + ["inherit"] * (count - 1)
        command(common + ["--native-worker-cpus", ";".join(restricted)] + preflight,
                "unavailable CPU list for native worker 0")
    finally:
        os.sched_setaffinity(0, allowed)
    assert not status.exists() and not tc_links(lan) and not tc_links(wan)

    def parse_set(text):
        if text is None:
            return None
        result = []
        for part in text.split(","):
            first, divider, end = part.partition("-")
            result.extend(range(int(first), int(end if divider else first) + 1))
        return tuple(result)

    def check_run(args, writer_cpus, masks, blocks, configured_writer, configured_owners, retire_ms=20):
        with subprocess.Popen(args, env=env, stderr=subprocess.PIPE, text=True) as process:
            try:
                deadline = time.monotonic() + 5
                while not status.exists() and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(.025)
                if not status.exists():
                    raise AssertionError(process.stderr.read() if process.poll() is not None else "No startup status")
                runtime = json.loads(status.read_text())["native_runtime"]
                assert runtime["configured_workers"] == runtime["effective_workers"] == len(masks), runtime
                assert parse_set(runtime["writer"]["configured_cpus"]) == parse_set(configured_writer), runtime
                assert parse_set(runtime["writer"]["effective_cpus"]) == writer_cpus, runtime
                assert tuple(sorted(os.sched_getaffinity(process.pid))) == writer_cpus
                owners = runtime["owners"]
                expected_threads = [writer_cpus] + (masks if len(masks) > 1 else [])
                tids = Path(f"/proc/{process.pid}/task").iterdir()
                actual_threads = [tuple(sorted(os.sched_getaffinity(int(tid.name)))) for tid in tids]
                assert Counter(expected_threads) == Counter(actual_threads), actual_threads
                assert [entry["worker"] for entry in owners] == list(range(len(masks))), owners
                assert [parse_set(entry["effective_cpus"]) for entry in owners] == masks, owners
                assert [parse_set(entry["configured_cpus"]) for entry in owners] == [
                    parse_set(value) for value in configured_owners], owners
                expected_resources = {"flow_slots": 67, "ring_blocks": blocks, "pending_slots": 64}
                for key, total in expected_resources.items():
                    assert runtime[key] == total
                    assert [entry[key] for entry in owners] == [
                        total // len(masks) + (index < total % len(masks)) for index in range(len(masks))]
                assert runtime["ring_block_bytes"] == (131072 if blocks else None), runtime
                assert runtime["ring_retire_ms"] == (retire_ms if blocks else None), runtime
                assert runtime["ring_quiet_guard_ms"] == (40 if blocks else None), runtime
                assert runtime["ring_recovery_poll_ms"] == (20 if blocks else None), runtime
                assert runtime["ring_clock_guard_ms"] == (50 if blocks else None), runtime
                assert isinstance(runtime["kernel_release"], str) and runtime["kernel_release"], runtime
                if blocks:
                    assert runtime["ring_retire_timer"] in ("hrtimer_expected", "jiffies_expected", "unknown"), runtime
                else:
                    assert runtime["ring_retire_timer"] is None, runtime
            finally:
                if process.poll() is None:
                    stop(process)
        assert not status.exists() and not tc_links(lan) and not tc_links(wan)

    check_run(explicit, (writer,), expected_workers, 11, str(writer),
              [None if value == "inherit" else value for value in lists], retire_ms=10)
    check_run(common, tuple(allowed), [tuple(allowed)] * count, 16, None, [None] * count, retire_ms=20)
    check_run(opts + ["--flow-limit", "67", "--native-workers", "1"], tuple(allowed), [tuple(allowed)], 0, None, [None], retire_ms=None)
    print(f"Native placement passed for {count} real workers, inherited masks and single-owner fallback.")


def verify_live_health(args, opts, selector, status, endpoint, env):
    def request_detailed(process):
        os.kill(process.pid, signal.SIGUSR1)

    for with_query in (True, False):
        base = args if with_query else opts
        for workers in (1, 2):
            options = base + ["--native-conntrack-mode", "standard"]
            if workers > 1:
                options += ["--native-workers", str(workers), "--native-fanout-object", selector]
            with subprocess.Popen(options, env=env) as process:
                def wait_for(predicate, trigger=False):
                    until = time.monotonic() + 7
                    next_signal = 0.0
                    while process.poll() is None and time.monotonic() < until:
                        if trigger and time.monotonic() >= next_signal:
                            request_detailed(process)
                            next_signal = time.monotonic() + 0.3
                        if status.exists():
                            snapshot = json.loads(status.read_text())
                            if predicate(snapshot):
                                assert snapshot["pid"] == process.pid
                                return snapshot
                        time.sleep(.05)
                    raise AssertionError("Native health status did not arrive")

                try:
                    startup = wait_for(lambda s: s.get("pid") == process.pid)
                    assert startup.get("status_protocol") == 2 and startup.get("detailed_trigger") == "sigusr1", startup
                    assert isinstance(startup.get("pid_start_ticks"), int) and startup["pid_start_ticks"] > 0, startup
                    assert startup.get("detailed") is False, startup
                    assert "native_health" not in startup and "packets" not in startup.get("tc_bpf", {}), startup
                    assert startup["tc_bpf"]["attached"] == 2 and "native_runtime" in startup, startup
                    runtime = startup["native_runtime"]
                    assert runtime["conntrack_effective_mode"] == "standard"
                    for key in ("conntrack_timestamp_state", "conntrack_acct_state"):
                        assert runtime[key] in ("unavailable", "disabled", "enabled")
                    for key in ("btf_vmlinux", "btf_nf_conntrack", "kallsyms_available"):
                        assert isinstance(runtime[key], bool)
                    before_stat = status.stat()
                    time.sleep(2.5)
                    after_stat = status.stat()
                    assert (before_stat.st_ino, before_stat.st_mtime_ns) == (after_stat.st_ino, after_stat.st_mtime_ns), (
                        "Idle daemon rewrote status file without a diagnostics request")

                    sample = wait_for(lambda s: s.get("detailed") is True and "aggregate" in s.get("native_health", {}),
                                      trigger=True)
                    assert sample["pid_start_ticks"] == startup["pid_start_ticks"], sample
                    assert "packets" in sample["tc_bpf"], sample
                    health = sample["native_health"]
                    if workers == 1:
                        assert "pcap_drops" in health["aggregate"] and "native_intake" in sample
                        assert "owners" not in health
                        if with_query:
                            # Exercise two reset-on-read statistics intervals on the veth peer.
                            received = health["aggregate"]["pcap_received"]
                            with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as sender:
                                sender.bind((wan, 0))
                                for count in (130, 1):
                                    for _ in range(count):
                                        sender.send(b"\xff" * 6 + b"\x02" + bytes(5) + b"\x88\xb5" + bytes(46))
                                    received += count
                                    wait_for(lambda s: s["native_health"]["aggregate"]["pcap_received"] >= received,
                                             trigger=True)
                    else:
                        assert health["sampled_workers"] == 2 and health["sample_complete"] is True and len(health["owners"]) == 2
                        assert all(isinstance(o.get("sampled_at"), int) and o["sampled_at"] > 0 for o in health["owners"]), health
                        assert "ring_drops" in health["aggregate"] and health["writer"]["destroy_overflows"] == 0
                    if with_query:
                        for request in (b"list", b"invalid"):
                            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                                client.settimeout(2)
                                client.connect(str(endpoint))
                                client.sendall(request)
                                result = json.loads(client.recv(65536))
                                assert ("flows" if request == b"list" else "error") in result, result
                        query = wait_for(lambda s: s.get("native_health", {}).get("query", {}).get("requests") == 2,
                                         trigger=True)["native_health"]["query"]
                        assert query["pages"] == 1 and query["errors"] == 1 and query["send_failures"] == 0, query
                    else:
                        assert "query" not in health, health
                finally:
                    if process.poll() is None:
                        stop(process)
    print("Single and parallel daemon status stayed quiet while idle and published demand-driven capture, TC and query counters with and without the query socket.")


def mask_enhancements(root, command, args):
    # Only the disposable files below are written, never a real sysctl.
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    controls = root / "controls"
    controls.mkdir()
    empty = root / "empty"
    empty.touch()
    for source, target in ((controls, "/proc/sys/net/netfilter"), (empty, "/proc/kallsyms"),
                           (controls, "/sys/kernel/btf")):
        if Path(target).exists():
            subprocess.run(["mount", "--bind", source, target], check=True)
    states = {"enabled": "1", "disabled": "0", "unavailable": None}
    for ts in states:
        for acct in states:
            for key, state in (("timestamp", ts), ("acct", acct)):
                path = controls / ("nf_conntrack_" + key)
                if states[state] is None:
                    path.unlink(missing_ok=True)
                else:
                    path.write_text(states[state] + "\n")
            expected = None if ts == acct == "enabled" else f"timestamp={ts}, accounting={acct}"
            command(args + ["--native-conntrack-mode", "timestamp", "--check-native"], expected)
    assert not list(controls.iterdir())


if mode == "--stock":
    for ns in ("mnt", "net"):
        if os.path.samefile(f"/proc/1/ns/{ns}", f"/proc/self/ns/{ns}"):
            sys.exit("Stock check requires isolated mount and network namespaces")

ip("link", "add", lan, "type", "veth", "peer", "name", wan)
try:
    ip("link", "set", lan, "up")
    ip("link", "set", wan, "up")
    with tempfile.TemporaryDirectory(prefix="fpe-lifecycle.") as tmp:
        root = Path(tmp)
        endpoint = root / "query/flows.sock"
        status = root / "status.json"
        owner = endpoint.with_suffix(".sock.owner")
        profile = root / "profile.json"
        profile.write_text('{"options":[]}')
        env = dict(os.environ, FPE_STATUS_FILE=str(status))
        opts = [binary, "--native-capture", lan, "--native-capture-side", "lan", "--policy", policy,
                "--conntrack-zone", "0", "--wan-interface", wan, "--tc-bpf-object", bpf,
                "--tc-upload-interface", lan, "--tc-wan-interface", wan, "--native-profile", str(profile)]
        args = opts + ["--native-flow-socket", str(endpoint)]

        def command(arguments, expected=None):
            result = subprocess.run(arguments, env=env, capture_output=True, text=True, timeout=8)
            if expected is None:
                assert result.returncode == 0, result.stderr
            else:
                assert result.returncode != 0 and expected in result.stderr, result.stderr
            return result

        if mode == "--health":
            verify_live_health(args, opts, selector, status, endpoint, env)
            sys.exit(0)

        if selector:
            for key in ("nf_conntrack_acct", "nf_conntrack_timestamp"):
                subprocess.run(["sysctl", "-qw", f"net.netfilter.{key}=1"], check=True)
            verify_placement(command, opts, selector, status, env)
            sys.exit(0)

        if mode == "--stock":
            mask_enhancements(root, command, args)
        args += ["--native-conntrack-mode", "standard"]
        assert "configuration valid" in command(args + ["--check-native"]).stdout
        assert not endpoint.parent.exists() and not status.exists() and not tc_links(lan)
        bad_policy = root / "bad-policy.json"
        bad_policy.write_text('{"version":2,"rules":"invalid"}')
        policy_args = [str(bad_policy) if value == policy else value for value in args]
        command(policy_args + ["--check-native"], "expected a v2 policy")
        profile_error = "nDPI rejected global.packets_limit_per_flow"
        profile.write_text('{"options":[{"name":"packets_limit_per_flow","value":"256"}]}')
        command(args + ["--check-native"], profile_error)
        # A down Ethernet interface passes the read-only device check but
        # fails capture activation. The invalid profile must fail first.
        ip("link", "set", lan, "down")
        try:
            command(args, profile_error)
            profile.write_text('{"options":[]}')
            command(args, "Native capture requires a selectable Ethernet device")
        finally:
            ip("link", "set", lan, "up")
        object_args = [str(profile) if value == bpf else value for value in args]
        command(object_args + ["--check-native"], str(profile))
        assert not endpoint.parent.exists() and not status.exists() and not tc_links(lan)

        endpoint.parent.mkdir(mode=0o700)
        with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as foreign:
            foreign.bind(str(endpoint))
            endpoint.chmod(0o600)
            inode = endpoint.stat().st_ino
            command(args + ["--check-native"], "unowned native flow socket")
            command(args, "unowned native flow socket")
            assert endpoint.stat().st_ino == inode
        endpoint.unlink()
        endpoint.parent.rmdir()

        instances = set()

        def wait_ready(process, log):
            for _ in range(100):
                assert process.poll() is None, log.read_text()
                if status.exists() and endpoint.exists():
                    health = json.loads(status.read_text())
                    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                        client.settimeout(2)
                        client.connect(str(endpoint))
                        client.sendall(b"list")
                        page = json.loads(client.recv(65536))
                    assert health["tc_bpf"]["attached"] == 2 and page["flows"] == [], (health, page)
                    runtime = health["native_runtime"]
                    assert runtime["conntrack_effective_mode"] == runtime["conntrack_mode"] == "standard"
                    if mode == "--stock":
                        assert runtime["conntrack_timestamp_state"] == runtime["conntrack_acct_state"] == "unavailable"
                        for key in ("btf_vmlinux", "btf_nf_conntrack", "kallsyms_available"):
                            assert runtime[key] is False, runtime
                    assert page["instance"] not in instances
                    instances.add(page["instance"])
                    return
                time.sleep(0.05)
            raise AssertionError(log.read_text())

        for sig in (signal.SIGTERM, signal.SIGKILL, signal.SIGTERM):
            # A killed instance may leave a status file. Wait for the new ready log
            # before reading either the status or its new listener.
            log = root / "daemon.log"
            with log.open("w") as stream:
                process = subprocess.Popen(args, env=env, stdout=stream, stderr=stream)
                try:
                    for _ in range(100):
                        assert process.poll() is None, log.read_text()
                        if "Native FPE ready" in log.read_text():
                            break
                        time.sleep(0.05)
                    wait_ready(process, log)
                    assert tc_links(lan) and tc_links(wan)
                    command(args + ["--check-native"])
                    command(opts + ["--native-conntrack-mode", "standard"], "Another FPE writer")
                    stop(process, sig)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            assert not tc_links(lan) and not tc_links(wan)
            if sig == signal.SIGTERM:
                assert not endpoint.exists() and not owner.exists() and not status.exists()
            else:
                assert endpoint.exists() and owner.exists() and status.exists()
                command(args + ["--check-native"])
                assert endpoint.exists() and owner.exists()
        print("Native preflight, writer exclusion, graceful restart, stale-socket recovery and hook cleanup passed.")
finally:
    ip("link", "del", lan)
