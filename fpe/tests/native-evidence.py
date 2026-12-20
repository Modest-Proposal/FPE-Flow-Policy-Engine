#!/usr/bin/env python3
"""Focused Stage A corrective verification for #25 native lifecycle evidence recording.

Run as root on Linux with ip, nft, conntrack and a built fped + BPF objects:
  python3 fpe/tests/native-evidence.py FPED MARK_BPF PAIR_BPF
"""
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

FPED, MARK_BPF, PAIR_BPF = [str(Path(p).resolve()) for p in sys.argv[1:4]]

NS_LAN = "fpe25_lan"
NS_RTR = "fpe25_rtr"
NS_WAN = "fpe25_wan"


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=True, text=True, capture_output=True)
    if check and r.returncode != 0:
        raise RuntimeError(f"cmd failed ({r.returncode}): {cmd}\nstdout: {r.stdout}\nstderr: {r.stderr}")
    return r


def cleanup_ns():
    for ns in (NS_LAN, NS_RTR, NS_WAN):
        sh(f"ip netns del {ns}", check=False)


def setup_ns():
    cleanup_ns()
    for ns in (NS_LAN, NS_RTR, NS_WAN):
        sh(f"ip netns add {ns}")
        sh(f"ip -n {ns} link set lo up")
    sh("ip link add veth25_lan type veth peer name veth25_rlan")
    sh("ip link add veth25_wan type veth peer name veth25_rwan")
    sh(f"ip link set veth25_lan netns {NS_LAN}")
    sh(f"ip link set veth25_rlan netns {NS_RTR}")
    sh(f"ip link set veth25_rwan netns {NS_RTR}")
    sh(f"ip link set veth25_wan netns {NS_WAN}")

    sh(f"ip -n {NS_LAN} addr add 10.78.1.2/24 dev veth25_lan")
    sh(f"ip -n {NS_LAN} link set veth25_lan up")
    sh(f"ip -n {NS_LAN} route add default via 10.78.1.1")

    sh(f"ip -n {NS_RTR} addr add 10.78.1.1/24 dev veth25_rlan")
    sh(f"ip -n {NS_RTR} addr add 10.78.2.1/24 dev veth25_rwan")
    sh(f"ip -n {NS_RTR} link set veth25_rlan up")
    sh(f"ip -n {NS_RTR} link set veth25_rwan up")
    sh(f"ip netns exec {NS_RTR} sysctl -q -w net.ipv4.ip_forward=1")
    sh(f"ip netns exec {NS_RTR} nft 'add table inet fpe25; add chain inet fpe25 fchain "
       f"{{ type filter hook forward priority 0; policy accept; }}; "
       f"add rule inet fpe25 fchain ct state new,established,related accept'")

    sh(f"ip -n {NS_WAN} addr add 10.78.2.2/24 dev veth25_wan")
    sh(f"ip -n {NS_WAN} link set veth25_wan up")
    sh(f"ip -n {NS_WAN} route add default via 10.78.2.1")
    sh(f"ip netns exec {NS_LAN} ping -c 1 -W 1 10.78.2.2 >/dev/null")


def start_wan_servers(dscp_log: Path):
    code = f'''
import socket, struct, threading

def udp_dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_RECVTOS, 1)
    s.bind(("10.78.2.2", 53))
    while True:
        data, anc, _, addr = s.recvmsg(2048, 256)
        tos = 0
        for lvl, typ, val in anc:
            if lvl == socket.IPPROTO_IP and typ in (socket.IP_TOS, 1):
                tos = val[0]
        with open({str(dscp_log)!r}, "a") as f:
            f.write(f"{{addr[1]}} {{tos >> 2}}\\n")
        if len(data) >= 12:
            s.sendto(data[:2] + b"\\x81\\x80" + data[4:], addr)

def tcp_http():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("10.78.2.2", 80))
    srv.listen(16)
    while True:
        conn, _ = srv.accept()
        try:
            data = conn.recv(2048)
            if data:
                conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 2\\r\\n\\r\\nok")
        finally:
            conn.close()

threading.Thread(target=udp_dns, daemon=True).start()
tcp_http()
'''
    return subprocess.Popen(["ip", "netns", "exec", NS_WAN, "python3", "-c", code],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def send_dns_flows(count, prefix="e25"):
    code = f'''
import socket, struct
for i in range({count}):
    hdr = struct.pack("!HHHHHH", (0x2000 + i) & 0xffff, 0x0100, 1, 0, 0, 0)
    lbl = f"{prefix}{{i}}".encode()
    qname = bytes([len(lbl)]) + lbl + b"\\x07example\\x03com\\x00"
    payload = hdr + qname + struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.78.1.2", 0))
    s.sendto(payload, ("10.78.2.2", 53))
    s.close()
'''
    subprocess.run(["ip", "netns", "exec", NS_LAN, "python3", "-c", code], check=True)


def send_two_pkt_dns_probe():
    code = '''
import socket, struct, time
hdr = struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0)
payload = hdr + b"\\x05probe\\x07example\\x03com\\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.78.1.2", 0))
sport = s.getsockname()[1]
s.sendto(payload, ("10.78.2.2", 53))
time.sleep(0.06)
s.sendto(payload, ("10.78.2.2", 53))
time.sleep(0.03)
s.close()
print(sport)
'''
    r = subprocess.run(["ip", "netns", "exec", NS_LAN, "python3", "-c", code],
                       text=True, capture_output=True, check=True)
    return int(r.stdout.strip())


def send_http_flow(host):
    code = f'''
import socket, time
s = socket.create_connection(("10.78.2.2", 80), timeout=2)
s.sendall(b"GET / HTTP/1.1\\r\\nHost: {host}\\r\\nConnection: close\\r\\n\\r\\n")
s.recv(512)
time.sleep(0.04)
s.close()
'''
    subprocess.run(["ip", "netns", "exec", NS_LAN, "python3", "-c", code], check=True)


def write_request(ev_dir: Path, payload: dict):
    tmp = ev_dir / "request.json.next"
    tmp.write_text(json.dumps(payload) + "\n")
    os.chmod(tmp, 0o600)
    tmp.rename(ev_dir / "request.json")


def wait_status(ev_dir: Path, expected_state: str, expected_id: str = None, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    st_path = ev_dir / "status.json"
    last = None
    while time.monotonic() < deadline:
        if st_path.exists():
            try:
                last = json.loads(st_path.read_text())
                if last.get("state") == expected_state and (expected_id is None or last.get("id") == expected_id):
                    return last
            except Exception:
                pass
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for state={expected_state} id={expected_id}, last={last}")


def clear_dir(ev_dir: Path):
    for name in ("request.json", "request.json.next", "status.json", "status.json.next",
                 "events.jsonl", "events.jsonl.next"):
        p = ev_dir / name
        if p.exists() or p.is_symlink():
            p.unlink()


def base_cmd(policy_path: Path, ev_dir: Path, workers: int = 2):
    cmd = [
        "ip", "netns", "exec", NS_RTR, FPED,
        "--native-capture", "veth25_rlan",
        "--native-capture-side", "lan",
        "--policy", str(policy_path),
        "--conntrack-zone", "0",
        "--wan-interface", "veth25_rwan",
        "--tc-bpf-object", MARK_BPF,
        "--tc-upload-interface", "veth25_rlan",
        "--tc-wan-interface", "veth25_rwan",
        "--native-conntrack-mode", "standard",
        "--native-evidence-dir", str(ev_dir),
    ]
    if workers > 1:
        cmd += ["--native-workers", str(workers), "--native-fanout-object", PAIR_BPF]
    else:
        cmd += ["--native-workers", "1"]
    return cmd


def start_fped(policy_path: Path, ev_dir: Path, workers: int = 2):
    p = subprocess.Popen(base_cmd(policy_path, ev_dir, workers),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.35)
    if p.poll() is not None:
        out, err = p.communicate()
        raise RuntimeError(f"fped exited early ({p.returncode}):\nstdout: {out}\nstderr: {err}")
    return p


def stop_fped(p):
    p.send_signal(signal.SIGTERM)
    out, err = p.communicate(timeout=5)
    assert p.returncode == 0, f"fped exit {p.returncode}\nstderr:\n{err}"
    return out, err


def main():
    tmp = Path(tempfile.mkdtemp(prefix="fpe25-"))
    dscp_log = tmp / "wan_dscp.log"
    policy_path = tmp / "policy.json"
    policy_path.write_text(json.dumps({
        "version": 2,
        "rules": [
            {"name": "HTTP-CS0", "dscp": 0, "match": "all",
             "when": [{"path": "/app_name", "op": "eq", "value": "HTTP"},
                      {"path": "/host", "op": "eq", "value": "cs0.example.test"}]},
            {"name": "HTTP-Observe", "dscp": None, "match": "all",
             "when": [{"path": "/app_name", "op": "eq", "value": "HTTP"}]},
            {"name": "DNS-Mark", "dscp": 40, "match": "all",
             "when": [{"path": "/app_name", "op": "eq", "value": "DNS"}]},
        ]
    }))

    setup_ns()
    srv = start_wan_servers(dscp_log)
    time.sleep(0.2)
    try:
        # 1. Private directory mode check: 0755 must be rejected by --check-native
        unsafe_dir = tmp / "unsafe"
        unsafe_dir.mkdir(mode=0o755)
        os.chmod(unsafe_dir, 0o755)
        r = subprocess.run(base_cmd(policy_path, unsafe_dir, workers=2) + ["--check-native"],
                           text=True, capture_output=True)
        assert r.returncode != 0, "expected 0755 evidence dir to be rejected"

        ev_dir = tmp / "evidence"
        ev_dir.mkdir(mode=0o700)
        os.chmod(ev_dir, 0o700)

        # 2. Preserve existing events.jsonl even when status.json is missing or malformed
        legacy_log = '{"type":"capture","version":1,"session":"' + ("a" * 32) + '"}\n'
        (ev_dir / "events.jsonl").write_text(legacy_log)
        (ev_dir / "status.json").write_text("{malformed")
        p = start_fped(policy_path, ev_dir, workers=2)
        try:
            write_request(ev_dir, {"id": "b" * 32, "active": True, "mode": "reduced", "mib": 8})
            time.sleep(0.2)
            assert (ev_dir / "events.jsonl").read_text() == legacy_log, "legacy events.jsonl was overwritten!"
            (ev_dir / "status.json").unlink()
            write_request(ev_dir, {"id": "c" * 32, "active": True, "mode": "reduced", "mib": 8})
            time.sleep(0.2)
            assert (ev_dir / "events.jsonl").read_text() == legacy_log, "events.jsonl without status.json was overwritten!"
        finally:
            stop_fped(p)

        clear_dir(ev_dir)

        # 3. Parallel mode, Live Flows queries DISABLED:
        #    - Unsafe FIFO / unknown-key request.json rejected without blocking enforcement
        #    - Reduced privacy, first_dir/reverse_dir naming, DNS mark (dscp=40), HTTP explicit CS0 (dscp=0),
        #      HTTP observe (dscp=null), retirement, correlated enforcement outcomes
        p = start_fped(policy_path, ev_dir, workers=2)
        try:
            # FIFO at request.json must not block fped or start recording
            os.mkfifo(ev_dir / "request.json", 0o600)
            sport_fifo = send_two_pkt_dns_probe()
            time.sleep(0.05)
            # Wire DSCP check: packet 2 must be marked 40 even with a FIFO at request.json!
            dscp_lines = [tuple(map(int, l.split())) for l in dscp_log.read_text().splitlines()]
            assert (sport_fifo, 40) in dscp_lines, f"expected wire DSCP 40 during FIFO test, got {dscp_lines}"
            (ev_dir / "request.json").unlink()
            assert not (ev_dir / "events.jsonl").exists()

            # Unknown key in request.json must be strictly rejected
            write_request(ev_dir, {"id": "d" * 32, "active": True, "mode": "reduced", "mib": 8, "bogus": 1})
            time.sleep(0.15)
            assert not (ev_dir / "events.jsonl").exists()

            # Real reduced session
            sid1 = "1" * 32
            write_request(ev_dir, {"id": sid1, "active": True, "mode": "reduced", "mib": 8, "duration_seconds": 60})
            st = wait_status(ev_dir, "recording", expected_id=sid1)
            assert st["source"] == "native" and st["mode"] == "reduced"

            sport1 = send_two_pkt_dns_probe()
            send_http_flow("cs0.example.test")
            send_http_flow("obs.example.test")
            time.sleep(0.12)
            sh(f"ip netns exec {NS_RTR} conntrack -F", check=False)
            time.sleep(0.12)

            write_request(ev_dir, {"id": sid1, "active": False, "mode": "reduced", "mib": 8})
            fin = wait_status(ev_dir, "finished", expected_id=sid1)
            assert fin["reason"] == "stopped" and fin["records"] > 0, fin

            lines = [json.loads(line) for line in (ev_dir / "events.jsonl").read_text().splitlines()]
            assert lines[0]["type"] == "capture" and lines[0]["version"] == 2
            assert lines[0]["direction_basis"] == "first_observed"
            assert lines[-1]["type"] == "end" and lines[-1]["reason"] == "stopped"
            assert "dropped_queue" in lines[-1] and "discarded_queued" in lines[-1] and "truncated_records" in lines[-1]
            assert lines[-1]["accounting"] == "best_effort_at_session_boundary"

            flows = [r for r in lines if r["type"] == "flow"]
            enfs = [r for r in lines if r["type"] == "enforcement"]
            enf_map = {(e["worker"], e["epoch"], e["submission"]): e for e in enfs}

            for r in flows:
                assert "first_dir_packets" in r and "reverse_dir_packets" in r
                assert "first_dir_observed_dscp" in r and "reverse_dir_observed_dscp" in r
                assert r["observed_dscp_scope"] == "session"
                assert "src_ip" not in r and "dst_ip" not in r and "hostname" not in r and "vlan" not in r

            dns_match = [r for r in flows if r["rule"] == "DNS-Mark" and r["evaluation"] == "matched"]
            http_cs0 = [r for r in flows if r["rule"] == "HTTP-CS0" and r["evaluation"] == "matched"]
            http_obs = [r for r in flows if r["rule"] == "HTTP-Observe" and r["evaluation"] == "observe"]
            retired = [r for r in flows if r["phase"] == "end" and r["retire_reason"] == "destroy"]
            assert dns_match and dns_match[0]["requested_dscp"] == 40
            assert (dns_match[0]["worker"], dns_match[0]["epoch"], dns_match[0]["submission"]) in enf_map
            assert http_cs0 and http_cs0[0]["requested_dscp"] == 0, f"missing HTTP-CS0 in {flows}"
            assert enf_map[(http_cs0[0]["worker"], http_cs0[0]["epoch"], http_cs0[0]["submission"])]["outcome"] in ("applied", "unchanged")
            assert http_obs and http_obs[0]["requested_dscp"] is None, f"missing HTTP-Observe in {flows}"
            assert retired, "expected destroy retirement records"

            # Verify wire DSCP 40 for the DNS probe during recording
            dscp_lines = [tuple(map(int, l.split())) for l in dscp_log.read_text().splitlines()]
            assert (sport1, 40) in dscp_lines

            # #208 Stop -> Resume -> Stop (same daemon, no restart):
            # - exact prefix bytes preserved, resume marker + segment 1 namespace, cumulative counts,
            #   duplicate resume ignored, out-of-order segment rejected without corrupting file
            prefix_bytes = (ev_dir / "events.jsonl").read_bytes()
            assert len(prefix_bytes) == fin["bytes"] and fin["segment"] == 0 and fin["cap_bytes"] == 8 * 1024 * 1024
            # Out-of-order segment 3 must fail without modifying events.jsonl
            write_request(ev_dir, {"id": sid1, "active": True, "resume": True, "segment": 3})
            time.sleep(0.15)
            bad_st = json.loads((ev_dir / "status.json").read_text())
            assert bad_st["state"] == "finished" and bad_st["segment"] == 0 and bad_st.get("failed_resume_segment") == 3
            assert (ev_dir / "events.jsonl").read_bytes() == prefix_bytes, "out-of-order resume mutated events.jsonl!"
            # Valid Resume to segment 1 (note: last_handled_segment was 3, so test clean Start->Stop->Resume on sid_r below)
            clear_dir(ev_dir)
            sid_r = "6" * 32
            write_request(ev_dir, {"id": sid_r, "active": True, "mode": "reduced", "mib": 8, "duration_seconds": 60})
            wait_status(ev_dir, "recording", expected_id=sid_r)
            send_dns_flows(2, "seg0")
            time.sleep(0.08)
            write_request(ev_dir, {"id": sid_r, "active": False, "segment": 0})
            fin_r0 = wait_status(ev_dir, "finished", expected_id=sid_r)
            prefix_r0 = (ev_dir / "events.jsonl").read_bytes()
            assert fin_r0["segment"] == 0 and fin_r0["records"] > 0 and len(prefix_r0) == fin_r0["bytes"]

            # Resume to segment 1 in same daemon
            write_request(ev_dir, {"id": sid_r, "active": True, "resume": True, "segment": 1})
            rec_r1 = wait_status(ev_dir, "recording", expected_id=sid_r)
            assert rec_r1["segment"] == 1 and rec_r1["mode"] == "reduced" and rec_r1["duration_seconds"] == 60
            send_dns_flows(2, "seg1")
            time.sleep(0.08)
            write_request(ev_dir, {"id": sid_r, "active": False, "segment": 1})
            fin_r1 = wait_status(ev_dir, "finished", expected_id=sid_r)
            assert fin_r1["segment"] == 1 and fin_r1["records"] > fin_r0["records"] and fin_r1["bytes"] > fin_r0["bytes"]
            full_r1 = (ev_dir / "events.jsonl").read_bytes()
            assert full_r1[:len(prefix_r0)] == prefix_r0, "resumed capture did not preserve exact segment 0 prefix!"
            lines_r1 = [json.loads(line) for line in full_r1.decode().splitlines()]
            res_markers = [r for r in lines_r1 if r["type"] == "resume"]
            assert len(res_markers) == 1 and res_markers[0]["segment"] == 1
            assert res_markers[0]["previous_reason"] == "stopped" and res_markers[0]["continuity"] == "same_process"
            seg1_flows = [r for r in lines_r1 if r["type"] == "flow" and r.get("segment") == 1]
            seg1_enfs = [r for r in lines_r1 if r["type"] == "enforcement" and r.get("segment") == 1]
            assert seg1_flows and seg1_enfs, "expected segment 1 flow and enforcement records"
            assert lines_r1[-1]["type"] == "end" and lines_r1[-1]["segment"] == 1 and lines_r1[-1]["records"] == fin_r1["records"]

            # Duplicate resume for segment 1 must be ignored without changing bytes
            write_request(ev_dir, {"id": sid_r, "active": True, "resume": True, "segment": 1})
            time.sleep(0.15)
            assert (ev_dir / "events.jsonl").read_bytes() == full_r1, "duplicate resume mutated events.jsonl!"

            # #208 Duration timeout -> Resume -> Duration timeout
            clear_dir(ev_dir)
            sid_d = "7" * 32
            write_request(ev_dir, {"id": sid_d, "active": True, "mode": "reduced", "mib": 8, "duration_seconds": 1})
            wait_status(ev_dir, "recording", expected_id=sid_d)
            fin_d0 = wait_status(ev_dir, "finished", expected_id=sid_d, timeout=4.0)
            assert fin_d0["reason"] == "duration" and fin_d0["segment"] == 0, fin_d0
            write_request(ev_dir, {"id": sid_d, "active": True, "resume": True, "segment": 1})
            wait_status(ev_dir, "recording", expected_id=sid_d)
            fin_d1 = wait_status(ev_dir, "finished", expected_id=sid_d, timeout=4.0)
            assert fin_d1["reason"] == "duration" and fin_d1["segment"] == 1, fin_d1
            lines_d1 = [json.loads(line) for line in (ev_dir / "events.jsonl").read_text().splitlines()]
            assert any(r["type"] == "resume" and r["previous_reason"] == "duration" for r in lines_d1)

            # Session-transition boundary check: burst right across stop/start must not leak old commands into new session
            send_dns_flows(12, "bnd")
            clear_dir(ev_dir)
            sid_b = "5" * 32
            write_request(ev_dir, {"id": sid_b, "active": True, "mode": "reduced", "mib": 8})
            wait_status(ev_dir, "recording", expected_id=sid_b)
            send_dns_flows(2, "newb")
            time.sleep(0.08)
            write_request(ev_dir, {"id": sid_b, "active": False, "mode": "reduced", "mib": 8})
            wait_status(ev_dir, "finished", expected_id=sid_b)
            lines_b = [json.loads(line) for line in (ev_dir / "events.jsonl").read_text().splitlines()]
            flow_subs_b = {(r["worker"], r["epoch"], r["submission"])
                           for r in lines_b if r["type"] == "flow" and r["submitted"]}
            enfs_b = [r for r in lines_b if r["type"] == "enforcement"]
            assert enfs_b, "expected enforcement records in session 2"
            for e in enfs_b:
                assert (e["worker"], e["epoch"], e["submission"]) in flow_subs_b, f"cross-session leak: {e}"

            # 4. Detailed mode + size-limit (must reject resume and preserve file) + queue pressure
            clear_dir(ev_dir)
            sid2 = "2" * 32
            write_request(ev_dir, {"id": sid2, "active": True, "mode": "detailed", "max_bytes": 4096})
            wait_status(ev_dir, "recording", expected_id=sid2)
            send_dns_flows(40, "det")
            fin2 = wait_status(ev_dir, "finished", expected_id=sid2)
            assert fin2["reason"] == "size-limit" and fin2["bytes"] <= 4096, fin2
            size_limit_bytes = (ev_dir / "events.jsonl").read_bytes()
            write_request(ev_dir, {"id": sid2, "active": True, "resume": True, "segment": 1})
            time.sleep(0.15)
            fin2_after = json.loads((ev_dir / "status.json").read_text())
            assert fin2_after["state"] == "finished" and fin2_after["reason"] == "size-limit"
            assert fin2_after.get("failed_resume_segment") == 1 and fin2_after.get("resume_error")
            assert (ev_dir / "events.jsonl").read_bytes() == size_limit_bytes, "size-limit capture was modified on resume attempt!"
            lines2 = [json.loads(line) for line in size_limit_bytes.decode().splitlines()]
            det_flows = [r for r in lines2 if r["type"] == "flow"]
            assert det_flows and "src_ip" in det_flows[0] and "dst_ip" in det_flows[0]
            assert any(r.get("hostname") for r in det_flows)

            clear_dir(ev_dir)
            sid3 = "3" * 32
            write_request(ev_dir, {"id": sid3, "active": True, "mode": "reduced", "mib": 8, "ring_capacity": 2})
            wait_status(ev_dir, "recording", expected_id=sid3)
            send_dns_flows(120, "prs")
            sport_prs = send_two_pkt_dns_probe()
            time.sleep(0.15)
            write_request(ev_dir, {"id": sid3, "active": False, "mode": "reduced", "mib": 8})
            fin3 = wait_status(ev_dir, "finished", expected_id=sid3)
            assert fin3["reason"] == "stopped" and fin3["records"] > 0 and fin3["dropped_queue"] > 0, fin3
            dscp_lines = [tuple(map(int, l.split())) for l in dscp_log.read_text().splitlines()]
            assert (sport_prs, 40) in dscp_lines, "wire DSCP 40 marking failed under evidence queue pressure!"
        finally:
            _, err = stop_fped(p)
            assert "drops=0" in err, err

        # 5. Single-owner mode (--native-workers 1, queries disabled) + SIGTERM shutdown finalization
        clear_dir(ev_dir)
        p1 = start_fped(policy_path, ev_dir, workers=1)
        sid4 = "4" * 32
        write_request(ev_dir, {"id": sid4, "active": True, "mode": "reduced", "mib": 8})
        wait_status(ev_dir, "recording", expected_id=sid4)
        send_dns_flows(3, "one")
        time.sleep(0.1)
        stop_fped(p1)
        fin4 = json.loads((ev_dir / "status.json").read_text())
        assert fin4["state"] == "finished" and fin4["reason"] == "shutdown" and fin4["records"] > 0, fin4
        lines4 = [json.loads(line) for line in (ev_dir / "events.jsonl").read_text().splitlines()]
        assert lines4[-1]["type"] == "end" and lines4[-1]["reason"] == "shutdown"
        assert any(r["type"] == "enforcement" and r["outcome"] == "applied" for r in lines4)

        # 6. Cross-daemon restart continuity ("restarted") + tampered footer rejection preserving file
        clear_dir(ev_dir)
        sid5 = "8" * 32
        p_a = start_fped(policy_path, ev_dir, workers=2)
        try:
            write_request(ev_dir, {"id": sid5, "active": True, "mode": "reduced", "mib": 8, "duration_seconds": 60})
            wait_status(ev_dir, "recording", expected_id=sid5)
            send_dns_flows(2, "rst0")
            time.sleep(0.08)
            write_request(ev_dir, {"id": sid5, "active": False, "segment": 0})
            fin_a = wait_status(ev_dir, "finished", expected_id=sid5)
            assert fin_a["segment"] == 0 and fin_a["reason"] == "stopped"
        finally:
            stop_fped(p_a)

        p_b = start_fped(policy_path, ev_dir, workers=2)
        try:
            prefix_a = (ev_dir / "events.jsonl").read_bytes()
            write_request(ev_dir, {"id": sid5, "active": True, "resume": True, "segment": 1})
            rec_b = wait_status(ev_dir, "recording", expected_id=sid5)
            assert rec_b["segment"] == 1
            send_dns_flows(2, "rst1")
            time.sleep(0.08)
            write_request(ev_dir, {"id": sid5, "active": False, "segment": 1})
            fin_b = wait_status(ev_dir, "finished", expected_id=sid5)
            assert fin_b["segment"] == 1 and fin_b["records"] > fin_a["records"]
            full_b = (ev_dir / "events.jsonl").read_bytes()
            assert full_b[:len(prefix_a)] == prefix_a
            lines_b2 = [json.loads(line) for line in full_b.decode().splitlines()]
            assert any(r["type"] == "resume" and r["continuity"] == "restarted" for r in lines_b2)

            # Tampered footer (modify last byte before newline) must reject Resume to segment 2 and preserve bytes
            tampered = bytearray(full_b)
            tampered[-2] = ord('X')
            (ev_dir / "events.jsonl").write_bytes(bytes(tampered))
            write_request(ev_dir, {"id": sid5, "active": True, "resume": True, "segment": 2})
            time.sleep(0.15)
            st_tamp = json.loads((ev_dir / "status.json").read_text())
            assert st_tamp["state"] == "finished" and st_tamp["segment"] == 1 and st_tamp.get("failed_resume_segment") == 2
            assert (ev_dir / "events.jsonl").read_bytes() == bytes(tampered), "tampered file was modified on rejected resume!"
        finally:
            stop_fped(p_b)

        print("Stage A/B + #208 Stop/Resume native evidence verification passed.")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=2)
        except Exception:
            srv.kill()
        cleanup_ns()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
