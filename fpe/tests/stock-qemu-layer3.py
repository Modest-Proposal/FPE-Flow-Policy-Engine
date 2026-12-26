#!/usr/bin/env python3
"""Repeatable stock OpenWrt 25.12.6 armsr/armv8 QEMU Layer 3 verification (#179, #240).

Stdlib-only script that boots an official unmodified stock OpenWrt 25.12.6
armsr/armv8 initramfs kernel in QEMU, installs the supplied fpe and luci-app-fpe
APKs, verifies stock non-BTF kernel properties, runs Cases 1-4 (including
disposable-namespace Packet #1 wire proof for IPv4/IPv6 LAN-upload marking on
stock fpe-mark.bpf.o), and cleans up all temporary scratch.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import queue
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

IMAGE_NAME = "openwrt-25.12.6-armsr-armv8-generic-initramfs-kernel.bin"
IMAGE_URL = (
    "https://downloads.openwrt.org/releases/25.12.6/targets/armsr/armv8/" + IMAGE_NAME
)
IMAGE_SHA256 = "2b1f0796ec31201b609643beca48de20d75f2879104a20adba327cbaf64b5f2b"

DPI_ONLY_POLICY = {
    "version": 2,
    "rules": [
        {
            "name": "DPI HTTP",
            "priority": 10,
            "dscp": 32,
            "match": "all",
            "when": [{"path": "/app_name", "op": "eq", "value": "HTTP"}],
        }
    ],
}

STATIC_EARLY_POLICY = {
    "version": 2,
    "rules": [
        {
            "name": "Stock v4 LAN upload",
            "priority": 10,
            "dscp": 26,
            "match": "all",
            "when": [
                {"path": "/local_ip", "op": "eq", "value": "192.0.2.2"},
                {"path": "/ip_family", "op": "eq", "value": 4},
                {"path": "/ip_protocol", "op": "eq", "value": 17},
                {"path": "/local_port", "op": "eq", "value": 49001},
                {"path": "/other_port", "op": "eq", "value": 49002},
            ],
        },
        {
            "name": "Stock v6 LAN upload",
            "priority": 20,
            "dscp": 26,
            "match": "all",
            "when": [
                {"path": "/local_ip", "op": "eq", "value": "2001:db8:1::2"},
                {"path": "/ip_family", "op": "eq", "value": 6},
                {"path": "/ip_protocol", "op": "eq", "value": 17},
                {"path": "/local_port", "op": "eq", "value": 49001},
                {"path": "/other_port", "op": "eq", "value": 49002},
            ],
        },
        {
            "name": "Stock DPI DNS",
            "priority": 30,
            "dscp": 32,
            "match": "all",
            "when": [{"path": "/app_name", "op": "eq", "value": "DNS"}],
        },
    ],
}

# Executed inside the stock OpenWrt guest via python3 to verify Packet #1
# DSCP, ECN, IP/UDP checksums, and CAKE diffserv8 tin counters across 6 checks.
GUEST_WIRE_CHECK = r'''import json
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

SEGMENT = r"""
import socket, struct, sys

def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535

mode, source, target, sport, dport, dscp, iface = sys.argv[1:]
v6 = ":" in source
af = socket.AF_INET6 if v6 else socket.AF_INET
proto = socket.IPPROTO_UDP
src, dst = (socket.inet_pton(af, ip) for ip in (source, target))
ecn = 3
segment = struct.pack("!HHHH", int(sport), int(dport), 20, 0) + b"fpe-test-udp"
offset = 6
pseudo = src + dst + (struct.pack("!I3xB", 20, proto) if v6 else struct.pack("!BBH", 0, proto, 20))
if mode == "send":
    val = checksum(pseudo + segment) or 65535
    segment = segment[:offset] + struct.pack("!H", val) + segment[offset+2:]
    with socket.socket(af, socket.SOCK_RAW, proto) as sock:
        sock.bind((source, 0))
        level, opt = (socket.IPPROTO_IPV6, socket.IPV6_TCLASS) if v6 else (socket.IPPROTO_IP, socket.IP_TOS)
        sock.setsockopt(level, opt, (8 << 2) | ecn)
        sock.sendto(segment, (target, 0))
else:
    sink = socket.socket(af, socket.SOCK_DGRAM)
    sink.bind((target, int(dport)))
    ether = 0x86dd if v6 else 0x0800
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ether)) as sock:
        sock.bind((iface, ether))
        sock.settimeout(4)
        print("ready", flush=True)
        while True:
            packet, link = sock.recvfrom(65535)
            if link[2] != socket.PACKET_OUTGOING and packet[6 if v6 else 9] == proto:
                break
    if v6:
        assert len(packet) == 60 and (packet[0] >> 4) == 6 and packet[8:40] == src + dst, packet.hex()
        tc = (int.from_bytes(packet[:2], "big") >> 4) & 255
    else:
        assert len(packet) == 40 and packet[0] == 0x45 and packet[12:20] == src + dst, packet.hex()
        assert checksum(packet[:20]) == 0, packet.hex()
        tc = packet[1]
    received = packet[-20:]
    want_tc = (int(dscp) << 2) | ecn
    assert tc == want_tc, (tc, want_tc, packet.hex())
    assert received[:offset] == segment[:offset] and received[offset+2:] == segment[offset+2:]
    assert checksum(pseudo + received) == 0
    sink.settimeout(2)
    assert sink.recv(32) == segment[8:]
    print(f"ok tc={tc} dscp={tc >> 2} ecn={tc & 3} csum=0")
"""

def run(*cmd, check=True):
    res = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed (rc={res.returncode}): {cmd}\nstdout: {res.stdout}\nstderr: {res.stderr}")
    return res

def ns_cmd(name, *cmd):
    return ("ip", "netns", "exec", name) + cmd

def cake_tins(edge, dev):
    out = run(*ns_cmd(edge, "tc", "-s", "qdisc", "show", "dev", dev)).stdout
    pkts = []
    for line in out.splitlines():
        m = re.match(r"\s*pkts\s+(.+)", line)
        if m:
            pkts = [int(x) for x in m.group(1).split()]
            break
    if not pkts:
        raise RuntimeError(f"Could not parse CAKE tin pkts on {dev}: {out}")
    return pkts

def check_packet(label, edge, sender, receiver, qdisc_dev, src, dst, sport, dport, rx_if, exp_dscp, exp_tin):
    before = cake_tins(edge, qdisc_dev)
    with subprocess.Popen(
        ns_cmd(receiver, sys.executable, "-c", SEGMENT, "recv", src, dst, str(sport), str(dport), str(exp_dscp), rx_if),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ) as rx:
        ready = rx.stdout.readline().strip()
        if ready != "ready":
            raise RuntimeError(f"{label}: receiver failed to start: {rx.stderr.read()}")
        run(*ns_cmd(sender, sys.executable, "-c", SEGMENT, "send", src, dst, str(sport), str(dport), str(exp_dscp), rx_if))
        out, err = rx.communicate(timeout=6)
        if rx.returncode != 0:
            raise RuntimeError(f"{label}: receiver failed ({rx.returncode}): {out} {err}")
    after = cake_tins(edge, qdisc_dev)
    delta = after[exp_tin] - before[exp_tin]
    if delta != 1:
        raise RuntimeError(f"{label}: CAKE tin {exp_tin} delta={delta} (before={before}, after={after})")
    print(f"WIRE_OK {label} dev={qdisc_dev} dscp={exp_dscp} ecn=3 csum=0 tin={exp_tin}+1")

def main():
    tag = os.getpid()
    edge, cli, srv = f"fpe-e-{tag}", f"fpe-c-{tag}", f"fpe-s-{tag}"
    scratch = Path(tempfile.mkdtemp(prefix="fpe-wire-"))
    daemon = None
    try:
        for n in (edge, cli, srv):
            run("ip", "netns", "add", n)
            run(*ns_cmd(n, "ip", "link", "set", "lo", "up"))
        run("ip", "link", "add", f"flan{tag}", "type", "veth", "peer", "name", f"fcli{tag}")
        run("ip", "link", "set", f"flan{tag}", "netns", edge, "name", "lan0")
        run("ip", "link", "set", f"fcli{tag}", "netns", cli, "name", "eth0")
        run("ip", "link", "add", f"fwan{tag}", "type", "veth", "peer", "name", f"fsrv{tag}")
        run("ip", "link", "set", f"fwan{tag}", "netns", edge, "name", "wan0")
        run("ip", "link", "set", f"fsrv{tag}", "netns", srv, "name", "eth0")

        for n, dev, v4, v6 in (
            (edge, "lan0", "192.0.2.1/24", "2001:db8:1::1/64"),
            (cli, "eth0", "192.0.2.2/24", "2001:db8:1::2/64"),
            (edge, "wan0", "198.18.0.1/24", "2001:db8:2::1/64"),
            (srv, "eth0", "198.18.0.2/24", "2001:db8:2::2/64"),
        ):
            run(*ns_cmd(n, "ip", "addr", "add", v4, "dev", dev))
            run(*ns_cmd(n, "ip", "-6", "addr", "add", v6, "dev", dev, "nodad"))
            run(*ns_cmd(n, "ip", "link", "set", dev, "up"))

        run(*ns_cmd(cli, "ip", "route", "add", "default", "via", "192.0.2.1"))
        run(*ns_cmd(cli, "ip", "-6", "route", "add", "default", "via", "2001:db8:1::1"))
        run(*ns_cmd(srv, "ip", "route", "add", "default", "via", "198.18.0.1"))
        run(*ns_cmd(srv, "ip", "-6", "route", "add", "default", "via", "2001:db8:2::1"))
        run(*ns_cmd(edge, "sysctl", "-qw", "net.ipv4.ip_forward=1"))
        run(*ns_cmd(edge, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"))

        # CAKE diffserv8 on wan0 egress (upload) and lan0 egress (download).
        run(*ns_cmd(edge, "tc", "qdisc", "add", "dev", "wan0", "root", "cake", "bandwidth", "100mbit", "diffserv8"))
        run(*ns_cmd(edge, "tc", "qdisc", "add", "dev", "lan0", "root", "cake", "bandwidth", "100mbit", "diffserv8"))

        status_path = scratch / "status.json"
        env = os.environ.copy()
        env["FPE_STATUS_FILE"] = str(status_path)
        daemon = subprocess.Popen(
            ns_cmd(
                edge, "/usr/sbin/fped",
                "--native-capture", "lan0",
                "--native-capture-side", "lan",
                "--native-conntrack-mode", "standard",
                "--policy", "/etc/fpe/policy.json",
                "--conntrack-zone", "0",
                "--wan-interface", "wan0",
                "--tc-bpf-object", "/usr/lib/bpf/fpe-mark.bpf.o",
                "--tc-upload-interface", "lan0",
                "--tc-wan-interface", "wan0",
            ),
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if daemon.poll() is not None:
                raise RuntimeError(f"fped exited early: {daemon.stdout.read()} {daemon.stderr.read()}")
            if status_path.exists():
                try:
                    st = json.loads(status_path.read_text())
                    if st.get("tc_bpf", {}).get("attached") == 2:
                        break
                except Exception:
                    pass
            time.sleep(0.2)
        else:
            raise RuntimeError("Timed out waiting for namespace fped to attach 2/2")

        st = json.loads(status_path.read_text())
        assert st["native_runtime"]["marking_mode"] == "stock", st
        assert st["tc_bpf"]["early_rules"] == 2, st

        # 6 wire checks: IPv4/IPv6 LAN upload (AF31 / tin 3), WAN reply (CS1 / tin 1), negative control (CS1 / tin 1).
        check_packet("stock-v4-lan-up", edge, cli, srv, "wan0", "192.0.2.2", "198.18.0.2", 49001, 49002, "eth0", 26, 3)
        check_packet("stock-v4-wan-rep", edge, srv, cli, "lan0", "198.18.0.2", "192.0.2.2", 49002, 49001, "eth0", 8, 1)
        check_packet("stock-v4-neg", edge, cli, srv, "wan0", "192.0.2.2", "198.18.0.2", 49011, 49002, "eth0", 8, 1)
        check_packet("stock-v6-lan-up", edge, cli, srv, "wan0", "2001:db8:1::2", "2001:db8:2::2", 49001, 49002, "eth0", 26, 3)
        check_packet("stock-v6-wan-rep", edge, srv, cli, "lan0", "2001:db8:2::2", "2001:db8:1::2", 49002, 49001, "eth0", 8, 1)
        check_packet("stock-v6-neg", edge, cli, srv, "wan0", "2001:db8:1::2", "2001:db8:2::2", 49011, 49002, "eth0", 8, 1)

        # Enable netfilter conntrack now (after the untracked Packet #1 reply checks) so userspace
        # nf_conntrack_netlink lookup sees the real DNS flow and installs bidirectional TC decisions.
        nft_res = subprocess.run(
            ns_cmd(edge, "nft", "-f", "-"),
            input="table inet fpe_ct {\n  chain forwarding {\n    type filter hook forward priority 0; policy accept;\n    ct state new,established,related accept\n  }\n}\n",
            check=False, capture_output=True, text=True,
        )
        if nft_res.returncode != 0:
            raise RuntimeError(f"nft failed (rc={nft_res.returncode}): stdout={nft_res.stdout!r} stderr={nft_res.stderr!r}")

        # Real userspace-DPI flow proof via nf_conntrack_netlink + libnDPI DNS classification -> TC decisions marking.
        daemon.send_signal(signal.SIGUSR1)
        time.sleep(0.3)
        st_before = json.loads(status_path.read_text())
        before_installs = st_before.get("installs", 0)
        dns_query = (
            struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + b"\x07example\x03com\x00"
            + struct.pack("!HH", 1, 1)
        )
        dns_reply = (
            struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
            + b"\x07example\x03com\x00"
            + struct.pack("!HH", 1, 1)
            + b"\xc0\x0c"
            + struct.pack("!HHIH", 1, 1, 60, 4)
            + socket.inet_aton("93.184.216.34")
        )
        dns_exchange = r"""
import socket, sys
src, dst, sport, dport, qhex, rhex = sys.argv[1:]
mode = "cli" if sport == "49053" else "srv"
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(4)
    if mode == "srv":
        s.bind((src, int(sport)))
        print("ready", flush=True)
        data, peer = s.recvfrom(512)
        s.sendto(bytes.fromhex(rhex), peer)
    else:
        s.bind((src, int(sport)))
        s.sendto(bytes.fromhex(qhex), (dst, int(dport)))
        data, _ = s.recvfrom(512)
        assert data[:2] == b"\x12\x34", data.hex()
print("dns_ok")
"""
        with subprocess.Popen(
            ns_cmd(srv, sys.executable, "-c", dns_exchange, "198.18.0.2", "192.0.2.2", "53", "49053", dns_query.hex(), dns_reply.hex()),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        ) as ds:
            ready = ds.stdout.readline().strip()
            if ready != "ready":
                raise RuntimeError(f"dpi-dns server failed to start: {ds.stderr.read()}")
            run(*ns_cmd(cli, sys.executable, "-c", dns_exchange, "192.0.2.2", "198.18.0.2", "49053", "53", dns_query.hex(), dns_reply.hex()))
            out, err = ds.communicate(timeout=6)
            if ds.returncode != 0:
                raise RuntimeError(f"dpi-dns server failed ({ds.returncode}): {out} {err}")

        dpi_deadline = time.monotonic() + 8
        st_dpi = st_before
        while time.monotonic() < dpi_deadline:
            daemon.send_signal(signal.SIGUSR1)
            time.sleep(0.3)
            st_dpi = json.loads(status_path.read_text())
            if st_dpi.get("installs", 0) > before_installs:
                break
        if st_dpi.get("conntrack_errors", 0) != 0:
            raise AssertionError(f"dpi-dns: nonzero conntrack_errors: {st_dpi}")
        if st_dpi.get("installs", 0) <= before_installs:
            raise AssertionError(f"dpi-dns: expected installs > {before_installs}, got {st_dpi}")
        print(f"CT_OK installs={st_dpi['installs']} (before={before_installs}) conntrack_errors=0 active={st_dpi.get('active')}")

        # DSCP 32 (CS4) maps to CAKE diffserv8 tin 6 (Minimum Latency / T6).
        check_packet("dpi-dns-up", edge, cli, srv, "wan0", "192.0.2.2", "198.18.0.2", 49053, 53, "eth0", 32, 6)
        check_packet("dpi-dns-down", edge, srv, cli, "lan0", "198.18.0.2", "192.0.2.2", 53, 49053, "eth0", 32, 6)
    finally:
        if daemon is not None and daemon.poll() is None:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait(timeout=5)
        for n in (edge, cli, srv):
            run("ip", "netns", "del", n, check=False)
        for p in scratch.glob("*"):
            p.unlink(missing_ok=True)
        scratch.rmdir()

if __name__ == "__main__":
    main()
'''


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def ensure_image(image_arg: str | None, cache_dir: Path) -> Path:
    if image_arg:
        path = Path(image_arg).expanduser().resolve()
        if not path.is_file():
            raise SystemExit(f"ERROR: Image file not found: {path}")
        digest = sha256_file(path)
        if digest != IMAGE_SHA256:
            raise SystemExit(
                f"ERROR: Image SHA-256 mismatch for {path}: got {digest}, expected {IMAGE_SHA256}"
            )
        return path

    cache_dir.mkdir(parents=True, exist_ok=True)
    cached = cache_dir / IMAGE_NAME
    if cached.is_file():
        digest = sha256_file(cached)
        if digest == IMAGE_SHA256:
            print(f"[image] Using cached verified image: {cached}", flush=True)
            return cached
        print(f"[image] Cached image checksum mismatch ({digest}); re-downloading...", flush=True)
        cached.unlink()

    print(f"[image] Downloading {IMAGE_URL} ...", flush=True)
    tmp = cached.with_suffix(".part")
    try:
        urllib.request.urlretrieve(IMAGE_URL, tmp)
        digest = sha256_file(tmp)
        if digest != IMAGE_SHA256:
            raise RuntimeError(
                f"Downloaded image SHA-256 mismatch: got {digest}, expected {IMAGE_SHA256}"
            )
        tmp.replace(cached)
    finally:
        if tmp.exists():
            tmp.unlink()
    print(f"[image] Verified and cached: {cached}", flush=True)
    return cached


def select_accel_args() -> tuple[list[str], str]:
    machine = platform.machine().lower()
    if sys.platform == "darwin" and machine in ("arm64", "aarch64"):
        return ["-accel", "hvf", "-cpu", "host"], "hvf"
    if (
        sys.platform.startswith("linux")
        and machine in ("arm64", "aarch64")
        and os.access("/dev/kvm", os.R_OK | os.W_OK)
    ):
        return ["-accel", "kvm", "-cpu", "host"], "kvm"
    return ["-cpu", "cortex-a53"], "tcg"


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass


class QemuGuest:
    def __init__(self, cmd: list[str], timeout: int):
        self.default_timeout = timeout
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        self._queue: queue.Queue[str | None] = queue.Queue()
        self._buf = ""
        self._cmd_id = 0
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            while True:
                data = self.proc.stdout.read(4096)
                if not data:
                    break
                self._queue.put(data.decode("utf-8", errors="replace"))
        finally:
            self._queue.put(None)

    def _drain_into_buf(self, timeout: float) -> bool:
        try:
            chunk = self._queue.get(timeout=timeout)
        except queue.Empty:
            return False
        if chunk is None:
            rc = self.proc.poll()
            tail = self._buf[-2000:].strip()
            raise RuntimeError(
                f"QEMU serial console closed unexpectedly (rc={rc}). Output:\n{tail}"
            )
        self._buf += chunk
        return True

    def send_raw(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(text.encode("utf-8"))
        self.proc.stdin.flush()

    def wait_for(self, pattern: str, timeout: float | None = None) -> str:
        deadline = time.monotonic() + (timeout or self.default_timeout)
        rx = re.compile(pattern)
        while time.monotonic() < deadline:
            m = rx.search(self._buf)
            if m:
                out = self._buf[: m.end()]
                self._buf = self._buf[m.end() :]
                return out
            remaining = max(0.05, min(0.5, deadline - time.monotonic()))
            self._drain_into_buf(remaining)
        tail = self._buf[-1000:]
        raise TimeoutError(f"Timed out waiting for pattern {pattern!r}. Tail:\n{tail}")

    def run(self, command: str, timeout: float | None = None, check: bool = True) -> tuple[int, str]:
        self._cmd_id += 1
        marker = f"__FPE_DONE_{self._cmd_id}__"
        # Clear stale buffered output before sending the next command.
        while True:
            try:
                chunk = self._queue.get_nowait()
                if chunk is None:
                    rc = self.proc.poll()
                    tail = self._buf[-2000:].strip()
                    raise RuntimeError(
                        f"QEMU serial console closed unexpectedly (rc={rc}). Output:\n{tail}"
                    )
            except queue.Empty:
                break
        self._buf = ""
        payload = f"{command}\nprintf '\\n{marker}:%d\\n' $?\n"
        self.send_raw(payload)
        raw = self.wait_for(rf"{re.escape(marker)}:(\d+)\r?\n", timeout=timeout)
        m = re.search(rf"{re.escape(marker)}:(\d+)", raw)
        assert m is not None
        rc = int(m.group(1))
        body = raw[: m.start()].replace("\r\n", "\n").replace("\r", "")
        # Strip echoed command lines and leading shell prompt if present.
        lines = body.splitlines()
        cleaned = []
        skipped_cmd = False
        for line in lines:
            if not skipped_cmd and (marker in line or command.splitlines()[0][:40] in line):
                if marker in line:
                    skipped_cmd = True
                continue
            if marker in line:
                continue
            cleaned.append(line)
        output = "\n".join(cleaned).strip()
        if check and rc != 0:
            raise RuntimeError(f"Guest command failed (rc={rc}): {command}\nOutput:\n{output}")
        return rc, output

    def close(self) -> None:
        if self.proc.poll() is not None:
            return
        try:
            self.send_raw("poweroff -f\n")
            self.proc.wait(timeout=5)
            return
        except Exception:
            pass
        self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait(timeout=5)


def wait_for_status(guest: QemuGuest, predicate_desc: str, check_fn, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    last_raw = ""
    while time.monotonic() < deadline:
        rc, out = guest.run("cat /var/run/fpe-native/enforcement.json 2>/dev/null || true", check=False)
        last_raw = out
        if rc == 0 and out.startswith("{"):
            try:
                data = json.loads(out)
                if check_fn(data):
                    return data
            except json.JSONDecodeError:
                pass
        time.sleep(0.5)
    raise AssertionError(
        f"Timed out waiting for status ({predicate_desc}). Last status:\n{last_raw}"
    )


def assert_capability_fields(obj: dict, label: str) -> None:
    expected = {
        "btf_vmlinux": False,
        "btf_nf_conntrack": False,
        "kallsyms_available": False,
        "conntrack_timestamp_state": "unavailable",
    }
    for key, val in expected.items():
        actual = obj.get(key)
        if actual != val:
            raise AssertionError(f"{label}: expected {key}={val!r}, got {actual!r} (obj={obj})")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run stock OpenWrt 25.12.6 armsr/armv8 QEMU Layer 3 verification (#179, #240)."
    )
    parser.add_argument("--fpe-apk", required=True, help="Path to fpe APK package")
    parser.add_argument("--luci-apk", required=True, help="Path to luci-app-fpe APK package")
    parser.add_argument(
        "--image",
        help=f"Optional path to {IMAGE_NAME} (otherwise cached/downloaded in --cache-dir)",
    )
    parser.add_argument(
        "--cache-dir",
        default=str(Path(os.environ.get("TMPDIR") or "/tmp") / "fpe-qemu-cache"),
        help="Directory for caching the official OpenWrt 25.12.6 image",
    )
    parser.add_argument("--qemu-bin", default="qemu-system-aarch64", help="QEMU binary path")
    parser.add_argument("--cpus", type=int, default=4, help="Guest vCPU count (default: 4)")
    parser.add_argument("--memory", type=int, default=1024, help="Guest memory in MiB (default: 1024)")
    parser.add_argument("--timeout", type=int, default=180, help="Boot/command timeout in seconds")
    parser.add_argument("--keep-scratch", action="store_true", help="Retain per-run scratch directory")
    args = parser.parse_args()

    fpe_apk = Path(args.fpe_apk).expanduser().resolve()
    luci_apk = Path(args.luci_apk).expanduser().resolve()
    if not fpe_apk.is_file():
        raise SystemExit(f"ERROR: --fpe-apk not found: {fpe_apk}")
    if not luci_apk.is_file():
        raise SystemExit(f"ERROR: --luci-apk not found: {luci_apk}")
    if shutil.which(args.qemu_bin) is None and not Path(args.qemu_bin).is_file():
        raise SystemExit(f"ERROR: QEMU binary not found: {args.qemu_bin}")

    image_path = ensure_image(args.image, Path(args.cache_dir).expanduser().resolve())
    accel_args, accel_name = select_accel_args()
    print(f"[qemu] Using acceleration: {accel_name} ({' '.join(accel_args)})", flush=True)

    scratch = Path(tempfile.mkdtemp(prefix="fpe-layer3-"))
    httpd = None
    guest = None
    try:
        shutil.copy2(fpe_apk, scratch / "fpe.apk")
        shutil.copy2(luci_apk, scratch / "luci-app-fpe.apk")
        (scratch / "dpi-policy.json").write_text(json.dumps(DPI_ONLY_POLICY, indent=2) + "\n")
        (scratch / "early-policy.json").write_text(json.dumps(STATIC_EARLY_POLICY, indent=2) + "\n")
        (scratch / "wire_check.py").write_text(GUEST_WIRE_CHECK)

        handler = functools.partial(QuietHandler, directory=str(scratch))
        httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        port = httpd.server_address[1]
        server_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        server_thread.start()

        qemu_cmd = [
            args.qemu_bin,
            "-M", "virt,highmem=off",
            *accel_args,
            "-smp", str(args.cpus),
            "-m", str(args.memory),
            "-kernel", str(image_path),
            "-nographic",
            "-serial", "stdio",
            "-monitor", "none",
            "-netdev", "user,id=lan0,restrict=on,net=192.168.100.0/24",
            "-device", "virtio-net-pci,netdev=lan0,romfile=",
            "-netdev", "user,id=wan0,net=10.0.2.0/24",
            "-device", "virtio-net-pci,netdev=wan0,romfile=",
        ]
        print(f"[qemu] Booting {image_path.name} ...", flush=True)
        guest = QemuGuest(qemu_cmd, timeout=args.timeout)
        guest.wait_for(r"Please press Enter to activate this console\.", timeout=args.timeout)
        deadline = time.monotonic() + 30
        activated = False
        while time.monotonic() < deadline:
            guest.send_raw("\n")
            try:
                guest.wait_for(r"root@OpenWrt[:/][^\n]*#\s?", timeout=3)
                activated = True
                break
            except TimeoutError:
                pass
        if not activated:
            raise TimeoutError("Timed out activating OpenWrt serial console")
        # Wait briefly for network/procd boot scripts to settle.
        guest.run("sleep 3")

        # Verify stock non-BTF kernel assertions.
        _, kernel_info = guest.run(
            "uname -a; cat /etc/openwrt_release; "
            "echo ---CHECK---; "
            "for p in /sys/kernel/btf/vmlinux /sys/kernel/btf/nf_conntrack "
            "/proc/kallsyms /proc/sys/net/netfilter/nf_conntrack_timestamp; do "
            "if [ -e \"$p\" ]; then echo \"PRESENT:$p\"; else echo \"ABSENT:$p\"; fi; done; "
            "if [ -r /proc/sys/net/netfilter/nf_conntrack_acct ]; then "
            "echo \"ACCT:$(cat /proc/sys/net/netfilter/nf_conntrack_acct)\"; else echo \"ACCT:unavailable\"; fi"
        )
        for required_absent in (
            "ABSENT:/sys/kernel/btf/vmlinux",
            "ABSENT:/sys/kernel/btf/nf_conntrack",
            "ABSENT:/proc/kallsyms",
            "ABSENT:/proc/sys/net/netfilter/nf_conntrack_timestamp",
        ):
            if required_absent not in kernel_info:
                raise AssertionError(f"Stock kernel check failed ({required_absent}):\n{kernel_info}")
        print("[kernel] Verified stock non-BTF OpenWrt 25.12.6 kernel (btf/kallsyms/timestamp absent)", flush=True)

        # Wait for netifd to finish configuring WAN (eth1) + DNS so it does not bounce eth1 mid-fetch.
        guest.run(
            "for i in $(seq 1 30); do "
            "  ip route show default 2>/dev/null | grep -q eth1 && "
            "  grep -q '^nameserver ' /tmp/resolv.conf.d/resolv.conf.auto 2>/dev/null && break; "
            "  sleep 1; "
            "done; "
            "ip route show default | grep -q eth1 || "
            "  (ip link set eth1 up && (ifup wan 2>/dev/null || true) && "
            "   (ip route show default | grep -q eth1 || udhcpc -i eth1 -n -q -t 10 -s /usr/share/udhcpc/default.script))",
            timeout=60,
        )
        # Wait briefly for eth1 default route and host loopback reachability.
        guest.run(
            "for i in $(seq 1 10); do ip route get 10.0.2.2 >/dev/null 2>&1 && break; sleep 1; done",
            timeout=20,
        )
        base_url = f"http://10.0.2.2:{port}"
        guest.run(
            "mkdir -p /tmp/fpe-in /etc/fpe && "
            "fetch() { for n in $(seq 1 10); do wget -qO \"$1\" \"$2\" && return 0; sleep 1; done; return 1; } && "
            f"fetch /tmp/fpe-in/fpe.apk {base_url}/fpe.apk && "
            f"fetch /tmp/fpe-in/luci-app-fpe.apk {base_url}/luci-app-fpe.apk && "
            f"fetch /tmp/fpe-in/dpi-policy.json {base_url}/dpi-policy.json && "
            f"fetch /tmp/fpe-in/early-policy.json {base_url}/early-policy.json && "
            f"fetch /tmp/fpe-in/wire_check.py {base_url}/wire_check.py",
            timeout=60,
        )

        # Install runtime deps + supplied APKs (use online OpenWrt 25.12.6 feeds for deps).
        print("[guest] Installing dependencies and supplied APKs ...", flush=True)
        guest.run(
            "ok=0; for n in 1 2 3; do if apk update; then ok=1; break; fi; sleep 3; done; test \"$ok\" -eq 1",
            timeout=150,
        )
        guest.run(
            "apk add --allow-untrusted --force-non-repository "
            "/tmp/fpe-in/fpe.apk /tmp/fpe-in/luci-app-fpe.apk "
            "python3-light kmod-sched-cake kmod-veth ip-full tc-full",
            timeout=120,
        )
        guest.run("apk info -e kmod-nf-conntrack-netlink")
        print("[guest] Verified kmod-nf-conntrack-netlink installed automatically via fpe APK dependency", flush=True)

        # Base UCI configuration for stock standard mode on eth0 (LAN) / eth1 (WAN).
        for cmd in (
            "cp /tmp/fpe-in/dpi-policy.json /etc/fpe/policy.json",
            "uci set fpe.main.enabled='1'",
            "uci set fpe.main.dpi_source='native'",
            "uci set fpe.main.backend='tc-bpf'",
            "uci set fpe.main.native_capture='eth0'",
            "uci set fpe.main.native_capture_side='lan'",
            "uci set fpe.main.native_conntrack_mode='standard'",
            "uci set fpe.main.early_marking='0'",
            "uci set fpe.main.policy='/etc/fpe/policy.json'",
            "uci set fpe.main.wan='eth1'",
            "uci set fpe.main.tc_upload='eth0'",
            "uci set fpe.main.tc_wan='eth1'",
            "uci -q delete fpe.main.tc_download || true",
            "uci set fpe.main.native_workers='1'",
            "uci set fpe.main.native_flow_query='0'",
            "uci set fpe.main.native_evidence='0'",
            "uci set fpe.main.conntrack_zone='0'",
            "uci commit fpe",
        ):
            guest.run(cmd)

        # Case 1: Stock default early_marking='0', DPI-only policy.
        print("[case 1] Starting fpe with early_marking='0' and DPI-only policy ...", flush=True)
        guest.run("/etc/init.d/fpe start", timeout=30)
        st1 = wait_for_status(
            guest,
            "case 1 running 2/2 early_rules=0",
            lambda d: d.get("tc_bpf", {}).get("attached") == 2
            and d.get("tc_bpf", {}).get("early_rules") == 0,
        )
        pid = int(st1["pid"])
        guest.run(f'test "$(id -u fpe)" -gt 0 && '
                  f'test "$(ls -ln /var/run/fpe-native/enforcement.json | awk \'{{print $3}}\')" = "$(id -u fpe)" && '
                  f'grep -Eq "^Uid:[[:space:]]+$(id -u fpe)[[:space:]]" /proc/{pid}/status && '
                  f'grep -Eq "^NoNewPrivs:[[:space:]]+1$" /proc/{pid}/status && '
                  f'grep -Eq "^CapEff:[[:space:]]+0*8000001000$" /proc/{pid}/status')
        rt1, tc1 = st1.get("native_runtime", {}), st1.get("tc_bpf", {})
        assert rt1.get("marking_mode") == "stock" and tc1.get("marking_mode") == "stock", st1
        assert tc1.get("early_reason") == "disabled", st1
        assert tc1.get("early_rules") == 0, st1
        assert rt1.get("conntrack_effective_mode") == "standard", st1
        assert_capability_fields(rt1, "case 1")
        guest.run("lsmod | grep -q '^nf_conntrack_netlink '")
        print("[case 1] PASS (stock, early_reason=disabled, early_rules=0, attached=2/2, nf_conntrack_netlink loaded)", flush=True)

        # Case 2: Stock fpe-mark.bpf.o with eligible static/header IPv4 + IPv6 Mark rules + wire proof.
        print("[case 2] Reloading with static IPv4+IPv6 Mark rules ...", flush=True)
        guest.run("cp /tmp/fpe-in/early-policy.json /etc/fpe/policy.json && /etc/init.d/fpe reload", timeout=30)
        st2 = wait_for_status(
            guest,
            "case 2 running 2/2 early_rules=2",
            lambda d: d.get("tc_bpf", {}).get("attached") == 2
            and d.get("tc_bpf", {}).get("early_rules") == 2,
        )
        rt2, tc2 = st2.get("native_runtime", {}), st2.get("tc_bpf", {})
        assert rt2.get("marking_mode") == "stock" and tc2.get("marking_mode") == "stock", st2
        assert tc2.get("early_reason") == "disabled", st2
        assert tc2.get("early_rules") == 2, st2
        print("[case 2] Service loaded fpe-mark.bpf.o on non-BTF kernel (early_rules=2, attached=2/2)", flush=True)

        print("[case 2] Running disposable-namespace Packet #1 + real userspace-DPI DNS wire proof (8 checks) ...", flush=True)
        _, wire_out = guest.run("python3 /tmp/fpe-in/wire_check.py", timeout=90)
        wire_lines = [line for line in wire_out.splitlines() if line.startswith("WIRE_OK ")]
        ct_lines = [line for line in wire_out.splitlines() if line.startswith("CT_OK ")]
        if len(wire_lines) != 8 or len(ct_lines) != 1:
            raise AssertionError(f"Expected 8 WIRE_OK and 1 CT_OK line, got {len(wire_lines)}/{len(ct_lines)}:\n{wire_out}")
        for line in ct_lines + wire_lines:
            print(f"  {line}", flush=True)
        print("[case 2] PASS (6/6 Packet #1 static-early + 2/2 real userspace-DPI DNS wire checks passed)", flush=True)

        # Case 3: Opt-in early_marking='1' on stock non-BTF kernel.
        print("[case 3] Enabling early_marking='1' and reloading ...", flush=True)
        guest.run("uci set fpe.main.early_marking='1' && uci commit fpe && /etc/init.d/fpe reload", timeout=30)
        st3 = wait_for_status(
            guest,
            "case 3 early_reason=missing_capability",
            lambda d: d.get("tc_bpf", {}).get("attached") == 2
            and d.get("tc_bpf", {}).get("early_reason") == "missing_capability",
        )
        rt3, tc3 = st3.get("native_runtime", {}), st3.get("tc_bpf", {})
        assert rt3.get("marking_mode") == "stock" and tc3.get("marking_mode") == "stock", st3
        assert tc3.get("early_rules") == 2, st3
        _, log_out = guest.run("logread | grep 'missing_capability' | tail -n 5", check=False)
        if "missing_capability" not in log_out:
            raise AssertionError(f"case 3: missing_capability not found in logread:\n{log_out}")
        print("[case 3] PASS (stock fallback, early_reason=missing_capability, early_rules=2, attached=2/2)", flush=True)

        # Case 4: fpe-rpc.uc readback.
        print("[case 4] Verifying fpe-rpc.uc settings and metrics readback ...", flush=True)
        guest.run("echo '{}' | /usr/bin/ucode /usr/libexec/fpe-rpc.uc call settings > /tmp/rpc-settings.json")
        guest.run("echo '{}' | /usr/bin/ucode /usr/libexec/fpe-rpc.uc call metrics > /tmp/rpc-metrics.json")

        def read_rpc_json(path: str, label: str) -> dict:
            _, raw = guest.run(
                f"printf '\\n__FPE_JSON_START__\\n'; cat {path}; printf '\\n__FPE_JSON_END__\\n'"
            )
            m = re.search(r"__FPE_JSON_START__\s*(\{.*\})\s*__FPE_JSON_END__", raw, re.DOTALL)
            payload = m.group(1) if m else raw
            try:
                result = json.loads(payload)
            except json.JSONDecodeError as exc:
                raise AssertionError(f"{label} invalid JSON ({exc}): {raw!r}") from exc
            if not isinstance(result, dict) or "error" in result:
                raise AssertionError(f"{label} unexpected RPC response: {result!r}")
            return result

        rpc_settings = read_rpc_json("/tmp/rpc-settings.json", "case 4 settings")
        rpc_metrics = read_rpc_json("/tmp/rpc-metrics.json", "case 4 metrics")

        s_rt = rpc_settings.get("state", {}).get("fpe", {}).get("runtime", {})
        if s_rt.get("timestamp_supported") is not False:
            raise AssertionError(f"case 4 settings: expected timestamp_supported=False, got {s_rt}")
        if s_rt.get("conntrack_timestamp_state") != "unavailable":
            raise AssertionError(f"case 4 settings: expected conntrack_timestamp_state='unavailable', got {s_rt}")
        s_eff = s_rt.get("effective", {})
        assert_capability_fields(s_eff, "case 4 settings.effective")
        if s_eff.get("conntrack_effective_mode") != "standard":
            raise AssertionError(f"case 4 settings: expected conntrack_effective_mode='standard', got {s_eff}")
        s_mark = s_rt.get("marking", {})
        if (
            s_mark.get("mode") != "stock"
            or s_mark.get("early_reason") != "missing_capability"
            or s_mark.get("early_rules") != 2
        ):
            raise AssertionError(f"case 4 settings marking mismatch: {s_mark}")

        if rpc_metrics.get("available") is not True:
            raise AssertionError(f"case 4 metrics: expected available=True, got {rpc_metrics}")
        m_status = rpc_metrics.get("status", {})
        m_rt = m_status.get("native_runtime", {})
        m_tc = m_status.get("tc_bpf", {})
        assert_capability_fields(m_rt, "case 4 metrics.status.native_runtime")
        if m_rt.get("conntrack_effective_mode") != "standard" or m_rt.get("marking_mode") != "stock":
            raise AssertionError(f"case 4 metrics runtime mismatch: {m_rt}")
        if (
            m_tc.get("marking_mode") != "stock"
            or m_tc.get("early_reason") != "missing_capability"
            or m_tc.get("early_rules") != 2
        ):
            raise AssertionError(f"case 4 metrics tc_bpf mismatch: {m_tc}")
        # Verify rpcd/luci.fpe FD-flock contention returns valid JSON with exit 0.
        _, flock_out = guest.run(
            "mkdir -p /var/lock; "
            "(flock -n 9 || exit 1; sleep 2) 9>>/var/lock/fpe-luci.lock & "
            "hp=$!; sleep 0.3; "
            "out=$(printf '{}' | /usr/libexec/rpcd/luci.fpe call save_settings); rc=$?; "
            "wait $hp || true; "
            "echo \"RC:$rc\"; echo \"OUT:$out\""
        )
        if "RC:0" not in flock_out or "Another FPE operation is in progress" not in flock_out:
            raise AssertionError(f"case 4 rpcd flock contention failed:\n{flock_out}")
        print("[case 4] PASS (fpe-rpc.uc settings/metrics and rpcd FD-flock contention JSON verified)", flush=True)

        print("\nSUMMARY: ALL PASSED (kernel assertions, kmod-nf-conntrack-netlink auto-dep, Cases 1-4, 6/6 static-early + 2/2 DPI DNS wire checks)")
        return 0
    finally:
        if guest is not None:
            guest.close()
        if httpd is not None:
            httpd.shutdown()
            httpd.server_close()
        if args.keep_scratch:
            print(f"[cleanup] Kept scratch directory: {scratch}", flush=True)
        else:
            shutil.rmtree(scratch, ignore_errors=True)
            print(f"[cleanup] Removed scratch directory: {scratch}", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
