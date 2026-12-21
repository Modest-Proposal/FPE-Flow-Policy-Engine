#!/usr/bin/env python3
"""Verify demand-driven status protocol capability, process identity, legacy safety,
and SIGUSR1 handoff/coalescing in an isolated OpenWrt ucode sysroot."""
import json
from pathlib import Path
import subprocess
import sys
import time

root = Path(sys.argv[1]).resolve()
assert root != Path("/")

status = root / "var/run/fpe-native/enforcement.json"
sigcount = root / "var/run/test-sigusr1-count"
mode_file = root / "var/run/test-usr1-mode"
fake_fped = root / "usr/sbin/fped"
init_fpe = root / "etc/init.d/fpe"
cfg_fpe = root / "etc/config/fpe"
proc_root = root / "proc"


def fake_proc_stat(pid, comm, state="S", start_ticks=123456):
    # Fields 3..22 after "(comm) ": state + 18 placeholders + starttime (field 22).
    fields = [state] + ["0"] * 18 + [str(start_ticks), "0"]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def write_proc_stat(pid, comm, state="S", start_ticks=123456):
    path = proc_root / str(pid) / "stat"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(fake_proc_stat(pid, comm, state, start_ticks))
    return path


def rpc(method):
    return json.loads(subprocess.check_output(
        ["chroot", str(root), "/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "call", method],
        input="{}", text=True, timeout=5))


def cleanup_paths(paths):
    for p in paths:
        if p and p.exists():
            p.unlink()
            if p.parent.parent == proc_root:
                try:
                    p.parent.rmdir()
                except OSError:
                    pass


created_proc = []
try:
    for p in (status, sigcount, mode_file, fake_fped, init_fpe, cfg_fpe):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.unlink(missing_ok=True)

    cfg_fpe.write_text(
        "config fpe 'main'\n\toption enabled '1'\n\toption backend 'tc-bpf'\n\toption dpi_source 'native'\n")
    init_fpe.write_text("#!/bin/sh\nexit 0\n")
    init_fpe.chmod(0o755)

    # 1. Legacy pre-r45 mock with NO SIGUSR1 handler (default SIGUSR1 kills process).
    legacy_bin = root / "usr/sbin/fped"
    legacy_bin.write_text("#!/bin/sh\nwhile true; do /bin/busybox sleep 5; done\n")
    legacy_bin.chmod(0o755)
    legacy = subprocess.Popen(["chroot", str(root), "/usr/sbin/fped"])
    try:
        # Find its real PID inside the chroot (same PID namespace).
        lpid = legacy.pid
        created_proc.append(write_proc_stat(lpid, "fped", "S", 424242))
        now = int(time.time())
        # Fresh legacy status (no status_protocol / detailed_trigger): must NOT signal.
        legacy_fresh = {"pid": lpid, "updated": now, "installs": 3, "native_runtime": {"effective_workers": 2}}
        old_path = root / "var/run/fpe-enforcement.json"
        assert not old_path.exists()
        old_path.write_text(json.dumps(legacy_fresh))
        try:
            assert rpc("metrics") == {"available": True, "status": legacy_fresh}
        finally:
            old_path.unlink()
        status.write_text(json.dumps(legacy_fresh))
        res = rpc("metrics")
        assert res == {"available": True, "status": legacy_fresh}, res
        assert legacy.poll() is None, "Legacy fped was killed by unexpected SIGUSR1 on fresh status"
        # Stale legacy status: must return available=False and still NOT signal.
        legacy_stale = {**legacy_fresh, "updated": now - 15}
        status.write_text(json.dumps(legacy_stale))
        res = rpc("metrics")
        assert res == {"available": False}, res
        assert legacy.poll() is None, "Legacy fped was killed by unexpected SIGUSR1 on stale status"
    finally:
        legacy.terminate()
        legacy.wait(timeout=3)

    # 2. New-format (status_protocol: 2) mock with SIGUSR1 handler and identity validation.
    status.unlink(missing_ok=True)
    fake_fped.write_text("""#!/bin/sh
count=0
echo 0 > /var/run/test-sigusr1-count
now=$(/bin/busybox date +%s)
old=$((now - 60))
printf '{"pid":%s,"pid_start_ticks":777888,"status_protocol":2,"detailed_trigger":"sigusr1","updated":%s,"detailed":false,"native_runtime":{"effective_workers":2}}\n' "$$" "$old" > /var/run/fpe-native/enforcement.json
on_usr1() {
    count=$((count + 1))
    echo "$count" > /var/run/test-sigusr1-count
    mode=$(/bin/busybox cat /var/run/test-usr1-mode 2>/dev/null || echo normal)
    now=$(/bin/busybox date +%s)
    if [ "$mode" = "wrong_ticks" ]; then
        printf '{"pid":%s,"pid_start_ticks":999999,"status_protocol":2,"detailed_trigger":"sigusr1","updated":%s,"detailed":true}\n' "$$" "$now" > /var/run/fpe-native/enforcement.json.next
        /bin/busybox mv /var/run/fpe-native/enforcement.json.next /var/run/fpe-native/enforcement.json
    elif [ "$mode" != "hang" ]; then
        printf '{"pid":%s,"pid_start_ticks":777888,"status_protocol":2,"detailed_trigger":"sigusr1","updated":%s,"detailed":true,"native_runtime":{"effective_workers":2},"native_health":{"sampled_workers":2,"sample_complete":true}}\n' "$$" "$now" > /var/run/fpe-native/enforcement.json.next
        /bin/busybox mv /var/run/fpe-native/enforcement.json.next /var/run/fpe-native/enforcement.json
    fi
}
trap on_usr1 USR1
while true; do /bin/busybox sleep 5 & wait $!; done
""")
    fake_fped.chmod(0o755)
    mode_file.write_text("normal")
    proc = subprocess.Popen(["chroot", str(root), "/usr/sbin/fped"])
    try:
        for _ in range(50):
            if status.exists():
                break
            time.sleep(0.05)
        assert status.exists()
        pid = json.loads(status.read_text())["pid"]
        stat_path = write_proc_stat(pid, "fped", "S", 777888)
        created_proc.append(stat_path)

        # 2a. settings (readStatus) must see running_source == native on 60s-old status with 0 SIGUSR1.
        settings = rpc("settings")
        assert settings["state"]["fpe"]["runtime"]["running_source"] == "native", settings["state"]["fpe"]["runtime"]
        assert int(sigcount.read_text().strip()) == 0, "settings unexpectedly sent SIGUSR1"

        # 2b. metrics (readMetrics) must send 1 SIGUSR1 and return fresh detailed status.
        m1 = rpc("metrics")
        assert m1["available"] is True and m1["status"]["detailed"] is True, m1
        assert m1["status"]["native_health"]["sample_complete"] is True, m1
        assert int(sigcount.read_text().strip()) == 1, sigcount.read_text()

        # 2c. Immediate repeat metrics (<1s) must coalesce without another SIGUSR1.
        m2 = rpc("metrics")
        assert m2["available"] is True and m2["status"]["detailed"] is True, m2
        assert int(sigcount.read_text().strip()) == 1, sigcount.read_text()

        # 2c-ii. Backward wall-clock step (future updated) on live matching protocol-2 instance:
        # settings remains discoverable (0 signals), and metrics treats future startup/detailed as
        # invalid cache and triggers a fresh SIGUSR1 sample.
        future_ts = int(time.time()) + 3600
        status.write_text(json.dumps({
            "pid": pid, "pid_start_ticks": 777888, "status_protocol": 2,
            "detailed_trigger": "sigusr1", "updated": future_ts, "detailed": False,
            "native_runtime": {"effective_workers": 2}
        }))
        assert rpc("settings")["state"]["fpe"]["runtime"]["running_source"] == "native"
        assert int(sigcount.read_text().strip()) == 1, "settings signaled on future-timestamp readiness"
        m_future_startup = rpc("metrics")
        assert m_future_startup["available"] is True and m_future_startup["status"]["updated"] <= int(time.time()), m_future_startup
        assert int(sigcount.read_text().strip()) == 2, sigcount.read_text()

        status.write_text(json.dumps({
            "pid": pid, "pid_start_ticks": 777888, "status_protocol": 2,
            "detailed_trigger": "sigusr1", "updated": future_ts, "detailed": True,
            "native_runtime": {"effective_workers": 2}
        }))
        m_future_detailed = rpc("metrics")
        assert m_future_detailed["available"] is True and m_future_detailed["status"]["updated"] <= int(time.time()), m_future_detailed
        assert int(sigcount.read_text().strip()) == 3, sigcount.read_text()

        # 2d. Hung daemon (ignores SIGUSR1) must NOT present stale startup snapshot as available metrics.
        mode_file.write_text("hang")
        status.write_text(json.dumps({
            "pid": pid, "pid_start_ticks": 777888, "status_protocol": 2,
            "detailed_trigger": "sigusr1", "updated": int(time.time()), "detailed": False
        }))
        assert rpc("metrics") == {"available": False}
        assert int(sigcount.read_text().strip()) == 4

        # 2e. Unrelated replacement file (mismatched pid_start_ticks) must be rejected.
        mode_file.write_text("wrong_ticks")
        status.write_text(json.dumps({
            "pid": pid, "pid_start_ticks": 777888, "status_protocol": 2,
            "detailed_trigger": "sigusr1", "updated": int(time.time()), "detailed": False
        }))
        assert rpc("metrics") == {"available": False}
        assert int(sigcount.read_text().strip()) == 5

        # 2f. Reused PID (different starttime in /proc/<pid>/stat) rejected even with fresh updated, 0 SIGUSR1!
        stat_path.write_text(fake_proc_stat(pid, "fped", "S", 555555))
        status.write_text(json.dumps({
            "pid": pid, "pid_start_ticks": 777888, "status_protocol": 2,
            "detailed_trigger": "sigusr1", "updated": int(time.time()), "detailed": False,
            "native_runtime": {"effective_workers": 2}
        }))
        assert rpc("metrics") == {"available": False}
        assert rpc("settings")["state"]["fpe"]["runtime"]["running_source"] == "unknown"
        assert int(sigcount.read_text().strip()) == 5, "Signaled reused PID"

        # 2g. Foreign process (comm != fped) rejected even with matching ticks & fresh updated, 0 SIGUSR1!
        stat_path.write_text(fake_proc_stat(pid, "dropbear", "S", 777888))
        assert rpc("metrics") == {"available": False}
        assert rpc("settings")["state"]["fpe"]["runtime"]["running_source"] == "unknown"
        assert int(sigcount.read_text().strip()) == 5, "Signaled foreign process"

        # 2h. Zombie fped rejected, 0 SIGUSR1!
        stat_path.write_text(fake_proc_stat(pid, "fped", "Z", 777888))
        assert rpc("metrics") == {"available": False}
        assert int(sigcount.read_text().strip()) == 5, "Signaled zombie process"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    print("Demand-driven RPC protocol, identity, legacy safety, coalescing and rejection checks passed.")
finally:
    cleanup_paths(created_proc)
    try:
        proc_root.rmdir()
    except OSError:
        pass
    for p in (status, sigcount, mode_file, fake_fped, init_fpe, cfg_fpe):
        p.unlink(missing_ok=True)
