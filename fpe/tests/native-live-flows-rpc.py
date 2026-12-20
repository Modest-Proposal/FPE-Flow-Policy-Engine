#!/usr/bin/env python3
"""Use a disposable OpenWrt sysroot with the RPC files and compiled query fixture."""
import json
import os
from pathlib import Path
import subprocess
import signal
import sys
import time

root = Path(sys.argv[1]).resolve()
assert root != Path("/")
config = root / "etc/config/fpe"
socket = root / "var/run/fpe-native/flows.sock"
assert not config.exists() and not socket.exists()
socket.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
config.parent.mkdir(parents=True, exist_ok=True)

runtime = ["chroot", str(root)]
rpc = runtime + ["/usr/bin/ucode", "/usr/libexec/fpe-rpc.uc", "call"]


def call(method="flows", **args):
    response = subprocess.check_output(rpc + [method], input=json.dumps(args), text=True, timeout=3)
    return json.loads(response)


def page(token=""):
    answer = call(feed="active", native_cursor=token)
    assert answer["source"] == "native" and answer["state"] == "ready", answer
    return answer["page"]


server = None
try:
    config.write_text("config fpe 'main'\n\toption live_source 'native'\n")
    assert call(feed="active", watch=False) == {"source": "native"}
    assert call(feed="recent") == {"source": "native", "state": "unavailable"}
    assert "applications" not in json.loads(subprocess.check_output(rpc[:-1] + ["list"]))
    assert call(feed="active") == {"source": "native", "state": "unavailable"}

    server = subprocess.Popen(runtime + ["/usr/bin/check-native-pagination", "/var/run/fpe-native/flows.sock"],
                              stdout=subprocess.DEVNULL)
    for _ in range(100):
        if socket.is_socket() or server.poll() is not None:
            break
        time.sleep(0.02)
    assert socket.is_socket()
    response = call(feed="active")
    assert response["state"] == "ready", response
    first = response["page"]
    selected = {field: first["flows"][0][field] for field in
                ("id", "source_ip", "destination_ip", "source_port", "destination_port", "ip_protocol", "vlan")}
    selected["instance"] = first["instance"]
    detail = call("inspect_flow", native_key=selected)
    assert detail["state"] == "ready" and detail["flow"]["id"] == selected["id"], detail
    for key, state in [
        ({**selected, "source_port": selected["source_port"] + 100}, "flow_gone"),
        ({**selected, "instance": "0" * 32}, "stale_instance"),
        ({**selected, "source_ip": selected["source_ip"] + "\nlist"}, "invalid_selection"),
    ]:
        assert call("inspect_flow", native_key=key)["state"] == state
    last = page(first["cursor"])
    compact = call(feed="active", native_projection=True)
    assert compact["state"] == "ready" and compact["page"]["projection"] == 1
    assert [row[0] for row in compact["page"]["flows"]] == [str(i) for i in range(1, 19)]
    assert first["version"] == last["version"] == 1 and first["instance"] == last["instance"]
    assert first["device"] == "fixture" and last["capture_side"] == "lan"
    assert len(first["flows"]) == 16 and len(last["flows"]) == 2 and last["cursor"] is None
    assert [row["id"] for row in first["flows"] + last["flows"]] == [str(i) for i in range(1, 19)]
    replaced = page()["cursor"]
    page()
    assert call(feed="active", native_cursor=replaced)["state"] == "stale_cursor"

    server.send_signal(signal.SIGSTOP)
    os.waitpid(server.pid, os.WUNTRACED)
    try:
        assert call(feed="active")["state"] == "timeout"
        assert call("inspect_flow", native_key=selected)["state"] == "timeout"
    finally:
        server.send_signal(signal.SIGCONT)

    server.terminate()
    server.wait(timeout=3)
    server = None
    socket.unlink(missing_ok=True)

    # Verify real ucode feed dispatch for recent disabled, empty, ready, and get_recent detail.
    import socket as py_socket
    import threading
    recent_mode = ["disabled"]
    recent_inst = "a" * 32
    recent_row = {
        "id": "0:7", "worker": 0, "source_ip": "192.0.2.10", "destination_ip": "198.51.100.20",
        "source_port": 51000, "destination_port": 443, "ip_protocol": 6, "ip_family": 4, "vlan": None,
        "first_seen_us": 1000, "last_seen_us": 2000, "ended_us": 2500, "retire_reason": "destroy",
        "identity": "confirmed", "conntrack_id": 77, "first_direction": "original",
        "classification": "detected", "inspection_complete": True, "application": "TLS",
        "protocol": "TLS", "category": "Web", "hostname": "example.com",
        "forward_payload_bytes": 400, "reverse_payload_bytes": 900, "forward_packets": 3, "reverse_packets": 4,
        "forward_dscp": 0, "reverse_dscp": 46, "decision": None,
    }
    srv = py_socket.socket(py_socket.AF_UNIX, py_socket.SOCK_SEQPACKET)
    srv.bind(str(socket))
    srv.listen(4)
    stop_mock = threading.Event()
    def serve_recent():
        srv.settimeout(0.05)
        while not stop_mock.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                cmd = conn.recv(256).decode()
                if cmd == "list_recent":
                    if recent_mode[0] == "disabled":
                        rep = {"version": 1, "error": "disabled"}
                    else:
                        rows = [] if recent_mode[0] == "empty" else [recent_row]
                        rep = {"version": 1, "instance": recent_inst, "device": "br-lan",
                               "capture_side": "lan", "cursor": None, "flows": rows}
                elif cmd == "project_recent":
                    rep = {"version": 1, "projection": 1, "instance": recent_inst, "device": "br-lan",
                           "capture_side": "lan", "cursor": recent_inst + "-1", "flows": [["0:7"]]}
                elif cmd == "next " + recent_inst + "-1":
                    rep = {"version": 1, "projection": 1, "instance": recent_inst, "device": "br-lan",
                           "capture_side": "lan", "cursor": None, "flows": []}
                elif cmd.startswith("get_recent "):
                    if recent_mode[0] == "disabled":
                        rep = {"version": 1, "error": "disabled"}
                    elif f"{recent_inst} 0:7 " in cmd:
                        rep = {"version": 1, "instance": recent_inst, "flow": recent_row}
                    else:
                        rep = {"version": 1, "error": "flow_gone"}
                else:
                    rep = {"version": 1, "error": "bad_request"}
                conn.send(json.dumps(rep).encode())
    thread = threading.Thread(target=serve_recent, daemon=True)
    thread.start()
    try:
        assert call(feed="recent") == {"source": "native", "state": "disabled"}
        recent_mode[0] = "empty"
        empty_recent = call(feed="recent")
        assert empty_recent["state"] == "ready" and empty_recent["page"]["flows"] == [], empty_recent
        recent_mode[0] = "ready"
        ready_recent = call(feed="recent")
        assert ready_recent["state"] == "ready" and len(ready_recent["page"]["flows"]) == 1, ready_recent
        projection = call(feed="recent", native_projection=True)["page"]
        assert projection["projection"] == 1 and projection["flows"] == [["0:7"]]
        projected_next = call(feed="recent", native_projection=True, native_cursor=projection["cursor"])
        assert projected_next["state"] == "ready" and not projected_next["page"]["flows"]
        assert call(feed="recent", native_cursor=projection["cursor"])["state"] == "invalid_reply"
        rkey = {k: recent_row[k] for k in ("id", "source_ip", "destination_ip", "source_port", "destination_port", "ip_protocol", "vlan")}
        rkey["instance"] = recent_inst
        rdetail = call("inspect_flow", feed="recent", native_key=rkey)
        assert rdetail["state"] == "ready" and rdetail["flow"]["retire_reason"] == "destroy", rdetail
        assert call("inspect_flow", feed="recent", native_key={**rkey, "id": "0:99"})["state"] == "flow_gone"
    finally:
        stop_mock.set()
        thread.join(timeout=2)
        srv.close()
        socket.unlink(missing_ok=True)

    config.write_text("config fpe 'main'\n")
    assert call(feed="active", native_cursor="") == {"source": "native", "state": "unavailable"}
    assert call("inspect_flow", native_key=selected) == {"source": "native", "state": "unavailable"}
    assert call("inspect_flow", feed="recent") == {"source": "native", "state": "unsupported"}
    print("Passed real native list/next and Inspector lookup, stale identity, validation, timeout and native-only RPC routing.")
finally:
    if server is not None and server.poll() is None:
        server.terminate()
        server.wait(timeout=3)
    socket.unlink(missing_ok=True)
    config.unlink()
