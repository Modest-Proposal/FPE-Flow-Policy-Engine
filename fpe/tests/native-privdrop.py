"""Run with unshare --mount --net python3 tests/native-privdrop.py BUILD (from fpe)."""
import json
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import sys
import tempfile
import time

build = Path(sys.argv[1]).resolve()
policy = Path(__file__).resolve().parent / "fixtures/runtime-policy.json"
assert os.readlink("/proc/self/ns/net") != os.readlink("/proc/1/ns/net")
account = pwd.getpwnam("nobody")
subprocess.run(["ip", "link", "add", "lan", "type", "veth", "peer", "name", "wan"], check=True)
for dev in ("lan", "wan"):
    subprocess.run(["ip", "link", "set", dev, "up"], check=True)


def wait(check):
    for _ in range(200):
        assert daemon.poll() is None
        if check():
            return
        time.sleep(.02)
    raise AssertionError("runtime did not become ready")


with tempfile.TemporaryDirectory(dir="/tmp") as parent:
    Path(parent).chmod(0o755)
    for workers, switch in [(1, False), (1, True), (2, True)]:
        runtime = Path(parent) / "fpe-native"
        if not switch:
            runtime.mkdir(mode=0o700)
        status = runtime / "enforcement.json"
        query = runtime / "flows.sock"
        evidence = runtime / "evidence"
        command = [build / "fped", "--native-capture", "lan", "--native-capture-side", "lan",
                   "--policy", str(policy), "--conntrack-zone", "0",
                   "--wan-interface", "wan", "--tc-bpf-object", build / "fpe-mark.bpf.o",
                   "--tc-upload-interface", "lan", "--tc-wan-interface", "wan",
                   "--native-conntrack-mode", "standard", "--native-flow-socket", query,
                   "--native-evidence-dir", evidence, "--native-workers", str(workers)]
        if workers > 1:
            command += ["--native-fanout-object", build / "fpe-pair.bpf.o"]
        if switch:
            command += ["--user", account.pw_name, "--tc-strict-wash"]
        env = dict(os.environ, FPE_STATUS_FILE=str(status), FPE_RESTART_STATE=str(runtime / "restart.state"))
        subprocess.run(command + ["--check-native"], env=env, check=True)
        daemon = subprocess.Popen(command, env=env)
        try:
            wait(status.exists)
            uid = account.pw_uid if switch else 0
            for path in (runtime, status, query, evidence):
                assert path.stat().st_uid == uid, path
            tasks = list(Path(f"/proc/{daemon.pid}/task").glob("*/status"))
            assert len(tasks) >= workers + 1
            for task in tasks:
                fields = dict(line.split(":", 1) for line in task.read_text().splitlines())
                assert set(map(int, fields["Uid"].split())) == {uid}
                if switch:
                    assert not fields["Groups"].strip()
                    assert set(map(int, fields["Gid"].split())) == {account.pw_gid}
                for name in ("CapEff", "CapPrm", "CapBnd"):
                    assert int(fields[name], 16) == (1 << 12) | (1 << 39), fields[name]
                assert int(fields["NoNewPrivs"]) == 1
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
                client.settimeout(2)
                client.connect(str(query))
                client.sendall(b"list")
                assert json.loads(client.recv(65536))["flows"] == []
            before = status.stat().st_ino
            daemon.send_signal(signal.SIGUSR1)
            wait(lambda: status.stat().st_ino != before)
            metrics = json.loads(status.read_text())
            assert metrics["native_runtime"]["applied"]["strict_wash"] is switch
            assert metrics["tc_bpf"]["strict_wash"] is switch
            assert "washed" in metrics["tc_bpf"]["packets"]
            if switch:
                for name in ("events.jsonl", "status.json", "request.json"):
                    file = evidence / name
                    if file.exists():
                        if name != "request.json":
                            assert file.stat().st_uid == uid
                        file.unlink()
            request = evidence / "request.next"
            request.write_text(json.dumps(dict(id=str(workers + switch) * 32, active=True,
                                               mode="reduced", mib=8, duration_seconds=1)))
            request.chmod(0o644)
            request.rename(evidence / "request.json")
            report = evidence / "status.json"
            wait(lambda: report.exists() and json.loads(report.read_text())["state"] == "recording")
            assert report.stat().st_uid == uid
            print(f"{workers} workers, uid={uid}, {len(tasks)} tasks, capabilities, query, status and evidence passed")
        finally:
            daemon.terminate()
            assert daemon.wait(timeout=5) == 0
