"""Use the #82 topology and independent wire checksum/CAKE oracle."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "experimental/tc-ct-return"))
# The proof also imports tc-static/check.py, so use a distinct module name.
proof = runpy.run_path(str(Path(sys.path[0]) / "check.py"))
rule, compare, run = (proof[name] for name in ("rule", "compare", "run"))


# Explicit transport checksums avoid veth partial-checksum offload. Check the
# complete received IP packet independently, including translated IPv4 fields.
SEGMENT = r"""
import socket, struct, sys

def checksum(data):
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535

mode, source, target, sport, dport, direction, dscp = sys.argv[1:]
v6, udp = ":" in source, direction == "udp"
af = socket.AF_INET6 if v6 else socket.AF_INET
proto = socket.IPPROTO_UDP if udp else socket.IPPROTO_TCP
src, dst = (socket.inet_pton(af, ip) for ip in (source, target))
if udp:
    segment = struct.pack("!HHHH", int(sport), int(dport), 20, 0) + b"fpe-test-udp"
    offset, ecn = 6, 3
else:
    seq, ack, flags, ecn = (1000, 0, 2, 2) if direction == "syn" else (2000, 1001, 18, 1)
    segment = struct.pack("!HHIIBBHHH", int(sport), int(dport), seq, ack, 0x50, flags, 8192, 0, 0)
    offset = 16
pseudo = src + dst + (struct.pack("!I3xB", 20, proto) if v6 else struct.pack("!BBH", 0, proto, 20))
if mode == "send":
    value = checksum(pseudo + segment) or 65535
    segment = segment[:offset] + struct.pack("!H", value) + segment[offset+2:]
    with socket.socket(af, socket.SOCK_RAW, proto) as sock:
        sock.bind((source, 0))
        level, option = (socket.IPPROTO_IPV6, socket.IPV6_TCLASS) if v6 else (socket.IPPROTO_IP, socket.IP_TOS)
        sock.setsockopt(level, option, (8 << 2) | ecn)
        sock.sendto(segment, (target, 0))
else:
    if udp:
        sink = socket.socket(af, socket.SOCK_DGRAM)
        sink.bind((target, int(dport)))
    ether = 0x86dd if v6 else 0x0800
    with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ether)) as sock:
        sock.bind(("eth0", ether))
        sock.settimeout(3)
        print("ready", flush=True)
        while True:
            packet, link = sock.recvfrom(65535)
            if link[2] != socket.PACKET_OUTGOING and packet[6 if v6 else 9] == proto:
                break
    if v6:
        assert len(packet) == 60 and packet[0] >> 4 == 6 and packet[8:40] == src + dst, packet.hex()
        tc = (int.from_bytes(packet[:2], "big") >> 4) & 255
    else:
        assert len(packet) == 40 and packet[0] == 0x45 and packet[12:20] == src + dst, packet.hex()
        assert checksum(packet[:20]) == 0
        tc = packet[1]
    received = packet[-20:]
    assert tc == (int(dscp) << 2) | ecn and received[:offset] == segment[:offset], packet.hex()
    assert received[offset+2:] == segment[offset+2:] and checksum(pseudo + received) == 0
    if udp:
        sink.settimeout(2)
        assert sink.recv(32) == segment[8:]
"""


def segment(ns, tins, direction, sender, receiver, device, sent, received, expected=26):
    before = tins(device)
    with subprocess.Popen(ns(receiver, sys.executable, "-c", SEGMENT, "receive", *received, direction, str(expected)),
                          stdout=subprocess.PIPE, text=True) as listener:
        proof["read_line"](listener, "ready")
        run(*ns(sender, sys.executable, "-c", SEGMENT, "send", *sent, direction, str(expected)))
        assert listener.wait(timeout=5) == 0, direction
    delta = [new - old for new, old in zip(tins(device), before)]
    tin = {26: 3, 8: 1}[expected]
    assert delta == [int(index == tin) for index in range(8)], (direction, delta)
    print(direction, device, "DSCP", expected, "ECN and checksums valid, CAKE tin", tin, "+1")


def ipv6(ns, edge, client, server, tins, write, swap):
    local, peer = "2001:db8:1::2", "2001:db8:2::2"
    for endpoint, dev, prefix in ((client, "lan0", "2001:db8:1::"), (server, "wan0", "2001:db8:2::")):
        run("ip", "-n", edge, "addr", "replace", prefix + "1/64", "dev", dev, "nodad")
        run("ip", "-n", endpoint, "addr", "replace", prefix + "2/64", "dev", "eth0", "nodad")
        run("ip", "-n", endpoint, "-6", "route", "replace", "default", "via", prefix + "1")
    run(*ns(edge, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"))
    # The shared IPv4 fixture ends its inet source chain with masquerade.
    run(*ns(edge, "nft", "insert", "rule", "inet", "fpe_fixture_nat", "source",
            "meta", "nfproto", "ipv6", "return"))
    proof["install_neighbors"](edge, client, server, local, peer, True)
    up = (local, peer, "49001", "49002")
    down = (peer, local, "49002", "49001")

    def upload(kind, expected=26):
        segment(ns, tins, kind, client, server, "wan0", up, up, expected)

    def download(kind, expected=26):
        segment(ns, tins, kind, server, client, "ifb0", down, down, expected)

    def exact(protocol):
        return rule(str(protocol), protocol, 26, compare("local_ip", local), compare("other_ip", peer),
                    compare("ip_family", 6), compare("ip_protocol", protocol),
                    compare("local_port", 49001), compare("other_port", 49002))

    # Keep an IPv4 generation active while proving that this family is gated.
    upload("udp", 8)
    download("udp", 8)
    delete = ("conntrack", "-D", "-f", "ipv6", "-p", "udp", "-s")
    run(*ns(edge, *delete, local, "--sport", "49001", "--dport", "49002"))
    write(rule("Unresolved", 1, 32, compare("ip_family", 6), compare("app", "HTTP")), exact(17))
    swap(0)
    write(exact(17), exact(6))
    swap(2)
    download("udp", 8)  # unsolicited, exact reverse of the eligible tuple
    run(*ns(edge, "conntrack", "-G", "-p", "udp", "-s", peer, "-d", local,
            "--sport", "49002", "--dport", "49001"))
    download("udp", 8)  # confirmed but original direction
    run(*ns(edge, *delete, peer, "--sport", "49002", "--dport", "49001"))
    upload("udp")
    download("udp")
    run(*ns(edge, *delete, local, "--sport", "49001", "--dport", "49002"))
    download("udp", 8)  # identical wire tuple after deletion
    upload("syn")
    download("syn-ack")


def tcp_handshake(ns, edge, client, server, local, peer, wan, tins):
    run(*ns(edge, "nft", "insert", "rule", "inet", "fpe_fixture_nat", "source",
            "oifname", "wan0", "tcp", "sport", "49001", "snat", "ip", "to", f"{wan}:49003"))
    # There are no listening TCP sockets. Keep automatic resets out of the fixture.
    for endpoint in (client, server, edge):
        run(*ns(endpoint, "nft", "-f", "-"), input="""
table inet test_tcp {
    chain output {
        type filter hook output priority filter; policy accept;
        tcp flags & rst == rst drop
        meta l4proto ipv6-icmp drop
    }
}
""")
    for direction, sender, receiver, device, sent, received in (
        ("syn", client, server, "wan0", (local, peer, "49001", "49002"), (wan, peer, "49003", "49002")),
        ("syn-ack", server, client, "ifb0", (peer, wan, "49002", "49003"), (peer, local, "49002", "49001")),
    ):
        segment(ns, tins, direction, sender, receiver, device, sent, received)


def stage(obj, ns, edge, policy, local, mac, packet, client, server, peer, wan, tins):
    build = obj.resolve().parent
    stock = build / "fpe-mark.bpf.o"

    def write(*rules):
        policy.write_text(json.dumps({"version": 2, "rules": rules}))

    def mark(port, dscp=26):
        return rule(str(port), port, dscp, compare("local_ip", local), compare("ip_protocol", 17),
                    compare("local_port", port), compare("other_port", 49002))

    write(rule("Unknown", 1, 32, compare("local_port", 49011), compare("app", "HTTP")),
          mark(49001), mark(49011), mark(49170, None))
    status = policy.with_name("status")
    empty = policy.with_name("empty")
    empty.touch()
    for candidate, mask, reason in ((None, None, "disabled"),
                                    (obj, None, None), (os.environ["EARLY_REJECT"], None, "load_failed"),
                                    (obj, "/proc/kallsyms", "missing_capability"),
                                    (obj, "/sys/kernel/btf/nf_conntrack", "missing_capability"),
                                    (obj, "/sys/kernel/btf/vmlinux", "missing_capability")):
        argv = ns(edge, str(build / "fped"), "--native-capture", "lan0", "--native-capture-side", "lan",
                  "--native-conntrack-mode", "standard", "--conntrack-zone", "0", "--wan-interface", "wan0",
                  "--policy", str(policy), "--tc-bpf-object", str(stock),
                  *(("--tc-early-object", str(candidate)) if candidate else ()),
                  "--tc-upload-interface", "lan0", "--tc-wan-interface", "wan0")
        strict = reason in (None, "disabled")
        if strict:
            argv += ("--tc-strict-wash",)
        if candidate and not mask and not reason:
            saved = policy.read_text()
            write(*(mark(port) for port in range(49010, 49027)))
            check = subprocess.run((*argv, "--check-native"), capture_output=True, text=True)
            assert check.returncode and "limit 16 rules" in check.stderr, check.stderr
            policy.write_text(saved)
        if mask:
            argv = ("unshare", "--mount", "sh", "-ec",
                    'mount --make-rprivate /; mount --bind "$1" "$2"; shift 2; exec "$@"',
                    "sh", str(empty), mask, *argv)
        with subprocess.Popen(argv, env=dict(os.environ, FPE_STATUS_FILE=str(status))) as daemon:
            try:
                for _ in range(100):
                    assert daemon.poll() is None
                    if status.exists():
                        break
                    time.sleep(.05)
                data = json.loads(status.read_text())
                tc = data["tc_bpf"]
                assert tc["attached"] == 2 and tc.get("early_reason") == reason, tc
                assert tc["marking_mode"] == data["native_runtime"]["marking_mode"] == (
                    "stock" if reason else "early")
                assert tc["strict_wash"] is strict
                assert tc["early_rules"] == (2 if strict else 1), tc
                if strict:
                    packet(True, 49170, 8)  # Explicit Observe
                    packet(True, 49171, 0)  # Unregistered CS1 -> CS0 before CAKE
                    packet(False, 49171, 0)
            finally:
                if daemon.poll() is None:
                    daemon.terminate()
                    assert daemon.wait(timeout=5) == 0
        status.unlink(missing_ok=True)

    # Stock fpe-mark.bpf.o (no --tc-early-object): IPv4 + IPv6 eligible LAN uploads mark on
    # packet #1 before CAKE, while WAN replies remain CS1 until userspace populates decisions.
    local6, peer6 = "2001:db8:1::2", "2001:db8:2::2"
    for endpoint, dev, prefix in ((client, "lan0", "2001:db8:1::"), (server, "wan0", "2001:db8:2::")):
        run("ip", "-n", edge, "addr", "replace", prefix + "1/64", "dev", dev, "nodad")
        run("ip", "-n", endpoint, "addr", "replace", prefix + "2/64", "dev", "eth0", "nodad")
        run("ip", "-n", endpoint, "-6", "route", "replace", "default", "via", prefix + "1")
    run(*ns(edge, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1"))
    run(*ns(edge, "nft", "insert", "rule", "inet", "fpe_fixture_nat", "source",
            "meta", "nfproto", "ipv6", "return"))
    proof["install_neighbors"](edge, client, server, local6, peer6, True)
    # Let unsolicited IPv6 multicast reports settle before measuring exact tin deltas.
    time.sleep(1.1)
    write(
        rule("v4-range", 1, 26, compare("local_ip", local), compare("ip_protocol", 17),
             {"path": "/local_port", "op": "ge", "value": 49100},
             {"path": "/local_port", "op": "le", "value": 49110},
             {"path": "/other_port", "op": "gt", "value": 49001},
             {"path": "/other_port", "op": "lt", "value": 49005}),
        rule("v6-range", 2, 26, compare("local_ip", local6), compare("ip_protocol", 17),
             {"path": "/local_port", "op": "ge", "value": 49100},
             {"path": "/local_port", "op": "le", "value": 49110},
             {"path": "/other_port", "op": "ge", "value": 49002},
             {"path": "/other_port", "op": "le", "value": 49004}),
        rule("Unknown", 10, 32, compare("local_port", 49011), compare("app", "HTTP")),
        mark(49001),
        mark(49011),
        rule("v6-udp", 49002, 26, compare("local_ip", local6), compare("ip_protocol", 17),
             compare("local_port", 49001), compare("other_port", 49002)),
        rule("v4-cidr", 49003, 26,
             {"path": "/local_ip", "op": "cidr", "value": "192.0.2.0/24"},
             {"path": "/other_ip", "op": "cidr", "value": "198.18.0.0/24"},
             compare("ip_family", 4), compare("ip_protocol", 17), compare("local_port", 49120)),
        rule("v6-cidr", 49004, 26,
             {"path": "/local_ip", "op": "cidr", "value": "2001:db8:1::/64"},
             {"path": "/other_ip", "op": "cidr", "value": "2001:db8:2::/64"},
             compare("ip_family", 6), compare("ip_protocol", 17), compare("local_port", 49120)),
    )
    with subprocess.Popen(ns(edge, os.environ["EARLY_FIXTURE"], str(stock), "", str(policy)),
                          text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as marker:
        try:
            stock_metrics = json.loads(marker.stdout.readline())
            assert stock_metrics["marking_mode"] == "stock", stock_metrics
            assert stock_metrics["early_reason"] == "disabled", stock_metrics
            assert stock_metrics["early_rules"] == 6, stock_metrics
            # IPv4: LAN upload hits AF31 (26); WAN SNAT reply stays CS1 (8) on packet #1.
            packet(True, 49001, 26)
            packet(False, 49001, 8)
            # IPv4 port range: in-range upload hits AF31 (26); out-of-range and WAN reply stay CS1 (8).
            packet(True, 49105, 26)
            packet(False, 49105, 8)
            packet(True, 49111, 8)
            # IPv4 CIDR: in-subnet LAN upload hits AF31 (26); WAN reply stays CS1 (8).
            packet(True, 49120, 26)
            packet(False, 49120, 8)
            # Negative control (shadowed by DPI rule) stays CS1 (8).
            packet(True, 49011, 8)
            # Userspace decision entry overrides both directions to CS0 (0); clearing restores
            # stock LAN-upload early marking (26) while WAN reply remains CS1 (8).
            marker.stdin.write("+")
            marker.stdin.flush()
            assert json.loads(marker.stdout.readline())["early_rules"] == 6
            packet(True, 49001, 0)
            packet(False, 49001, 0)
            # Old grace cleanup may remove only the retained upload. The reused
            # WAN key still carries the replacement owner's explicit CS0.
            marker.stdin.write("g")
            marker.stdin.flush()
            assert json.loads(marker.stdout.readline())["early_rules"] == 6
            packet(True, 49001, 26)
            packet(False, 49001, 0)
            marker.stdin.write("r")
            marker.stdin.flush()
            assert json.loads(marker.stdout.readline())["early_rules"] == 6
            packet(True, 49001, 26)
            packet(False, 49001, 8)
            # IPv6: exact, ranged and CIDR LAN uploads hit AF31 (26) / CAKE tin 3; WAN replies & out-of-range stay CS1 (8).
            up6 = (local6, peer6, "49001", "49002")
            down6 = (peer6, local6, "49002", "49001")
            segment(ns, tins, "udp", client, server, "wan0", up6, up6, 26)
            segment(ns, tins, "udp", server, client, "ifb0", down6, down6, 8)
            up6_range = (local6, peer6, "49105", "49002")
            down6_range = (peer6, local6, "49002", "49105")
            segment(ns, tins, "udp", client, server, "wan0", up6_range, up6_range, 26)
            segment(ns, tins, "udp", server, client, "ifb0", down6_range, down6_range, 8)
            up6_cidr = (local6, peer6, "49120", "49002")
            down6_cidr = (peer6, local6, "49002", "49120")
            segment(ns, tins, "udp", client, server, "wan0", up6_cidr, up6_cidr, 26)
            segment(ns, tins, "udp", server, client, "ifb0", down6_cidr, down6_cidr, 8)
            neg6 = (local6, peer6, "49111", "49002")
            segment(ns, tins, "udp", client, server, "wan0", neg6, neg6, 8)
            run(*ns(edge, "conntrack", "-D", "-p", "udp", "-s", local, "--sport", "49001", "--dport", "49002"))
            run(*ns(edge, "conntrack", "-D", "-p", "udp", "-s", local, "--sport", "49105", "--dport", "49002"))
            run(*ns(edge, "conntrack", "-D", "-p", "udp", "-s", local, "--sport", "49120", "--dport", "49002"))
            run(*ns(edge, "conntrack", "-D", "-f", "ipv6", "-p", "udp", "-s", local6, "--sport", "49001", "--dport", "49002"))
            run(*ns(edge, "conntrack", "-D", "-f", "ipv6", "-p", "udp", "-s", local6, "--sport", "49105", "--dport", "49002"))
            run(*ns(edge, "conntrack", "-D", "-f", "ipv6", "-p", "udp", "-s", local6, "--sport", "49120", "--dport", "49002"))
        finally:
            marker.stdin.close()
            assert marker.wait(timeout=5) == 0
    # Restore IPv4-only policy for the enhanced mark_ct.bpf.o stage below.
    write(rule("Unknown", 1, 32, compare("local_port", 49011), compare("app", "HTTP")),
          mark(49001), mark(49011))

    with subprocess.Popen(ns(edge, os.environ["EARLY_FIXTURE"], str(stock), str(obj), str(policy)),
                          text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as marker:
        def swap(count, expected="published"):
            marker.stdin.write("\n")
            marker.stdin.flush()
            assert marker.stdout.readline().strip() == expected
            assert json.loads(marker.stdout.readline())["early_rules"] == count

        try:
            assert json.loads(marker.stdout.readline())["early_rules"] == 1
            packet(True, 49001, 26)
            packet(False, 49001, 26)
            for cmd, expected in (("+", 0), ("-", 26)):
                marker.stdin.write(cmd)
                marker.stdin.flush()
                assert json.loads(marker.stdout.readline())["early_rules"] == 1
                packet(True, 49001, expected)
                packet(False, 49001, expected)
            # #13: stale non-grace decision after conntrack destroy must not leak onto tuple reuse.
            marker.stdin.write("+")
            marker.stdin.flush()
            assert json.loads(marker.stdout.readline())["early_rules"] == 1
            packet(True, 49001, 0)
            run(*ns(edge, "conntrack", "-D", "-p", "udp", "-s", local, "--sport", "49001", "--dport", "49002"))
            packet(True, 49001, 26)
            marker.stdin.write("-")
            marker.stdin.flush()
            assert json.loads(marker.stdout.readline())["early_rules"] == 1
            packet(False, 49901, 8)  # unsolicited
            packet(False, 49901, 8)  # confirmed original direction
            packet(True, 49011, 8)   # unknown higher priority
            packet(False, 49011, 8)
            write(*(mark(port) for port in range(49010, 49027)))
            swap(1, "rejected")
            packet(False, 49001, 26)
            write(mark(49001, 32))
            swap(1)
            packet(False, 49001, 32)
            run(*ns(edge, "conntrack", "-D", "-p", "udp", "-s", local, "--sport", "49001", "--dport", "49002"))
            packet(True, 49001, 8, local="192.0.2.3")
            packet(False, 49001, 8, local="192.0.2.3")
            write(rule("TCP", 1, 26, compare("local_ip", local), compare("ip_protocol", 6),
                       compare("local_port", 49001), compare("other_port", 49002)))
            swap(1)
            tcp_handshake(ns, edge, client, server, local, peer, wan, tins)
            ipv6(ns, edge, client, server, tins, write, swap)
            write(rule("Device", 1, 26, compare("device", mac)))
            swap(2)  # one conclusive MAC row per family
            packet(True, 49021, 26)
            packet(False, 49021, 8)
            write(rule("CS0", 1, 0, compare("local_ip", local), preserve=[8]))
            swap(1)
            packet(True, 49041, 8)
            packet(False, 49041, 0, incoming=32)
            write(rule("DPI", 1, 32, compare("app", "HTTP")))
            swap(0)
            packet(True, 49031, 8)
            # Enhanced bidirectional IPv4 + IPv6 port-range checks and #188 shadowing soundness.
            write(
                rule("v4-range", 1, 26, compare("local_ip", local), compare("ip_protocol", 17),
                     {"path": "/local_port", "op": "ge", "value": 49100},
                     {"path": "/local_port", "op": "le", "value": 49110},
                     {"path": "/other_port", "op": "gt", "value": 49001},
                     {"path": "/other_port", "op": "lt", "value": 49005}),
                rule("v6-range", 2, 26, compare("local_ip", local6), compare("ip_protocol", 17),
                     {"path": "/local_port", "op": "ge", "value": 49100},
                     {"path": "/local_port", "op": "le", "value": 49110},
                     {"path": "/other_port", "op": "ge", "value": 49002},
                     {"path": "/other_port", "op": "le", "value": 49004}),
            )
            swap(2)
            packet(True, 49105, 26)
            packet(False, 49105, 26)
            packet(True, 49111, 8)
            up6_r = (local6, peer6, "49105", "49002")
            down6_r = (peer6, local6, "49002", "49105")
            segment(ns, tins, "udp", client, server, "wan0", up6_r, up6_r, 26)
            segment(ns, tins, "udp", server, client, "ifb0", down6_r, down6_r, 26)
            neg6_r = (local6, peer6, "49111", "49002")
            segment(ns, tins, "udp", client, server, "wan0", neg6_r, neg6_r, 8)
            # Empty/inverted port range must not promote.
            write(rule("empty-range", 1, 26, compare("local_ip", local), compare("ip_protocol", 17),
                       {"path": "/local_port", "op": "ge", "value": 50000},
                       {"path": "/local_port", "op": "le", "value": 49000}))
            swap(0)
            # Preceding DPI rule shadows ranged rule (#188 soundness).
            write(
                rule("DPI-first", 1, 32, compare("app", "HTTP")),
                rule("v4-range-shadowed", 2, 26, compare("local_ip", local), compare("ip_protocol", 17),
                     {"path": "/local_port", "op": "ge", "value": 49100},
                     {"path": "/local_port", "op": "le", "value": 49110}),
            )
            swap(0)
            # Preceding overlapping exact-port rule shadows ranged rule (#188 soundness).
            write(
                rule("exact-overlap", 1, 32, compare("local_ip", local), compare("ip_protocol", 17),
                     compare("other_port", 49003)),
                rule("range-overlap", 2, 26, compare("local_ip", local), compare("ip_protocol", 17),
                     {"path": "/other_port", "op": "ge", "value": 49002},
                     {"path": "/other_port", "op": "le", "value": 49004}),
            )
            swap(1)
            # Issue #241: Enhanced bidirectional IPv4 + IPv6 CIDR early marking, out-of-subnet controls,
            # /0 sole-selector rejection, and #188 shadowing soundness.
            write(
                rule("v4-cidr-bidir", 1, 26,
                     {"path": "/local_ip", "op": "cidr", "value": "192.0.2.0/24"},
                     {"path": "/other_ip", "op": "cidr", "value": "198.18.0.0/24"},
                     compare("ip_family", 4), compare("ip_protocol", 17), compare("local_port", 49120)),
                rule("v6-cidr-bidir", 2, 26,
                     {"path": "/local_ip", "op": "cidr", "value": "2001:db8:1::/64"},
                     {"path": "/other_ip", "op": "cidr", "value": "2001:db8:2::/64"},
                     compare("ip_family", 6), compare("ip_protocol", 17), compare("local_port", 49120)),
                rule("v4-cidr-miss", 3, 32,
                     {"path": "/local_ip", "op": "cidr", "value": "192.0.2.128/25"},
                     compare("ip_family", 4), compare("ip_protocol", 17), compare("local_port", 49121)),
                rule("v6-cidr-miss", 4, 32,
                     {"path": "/local_ip", "op": "cidr", "value": "2001:db8:1:1::/64"},
                     compare("ip_family", 6), compare("ip_protocol", 17), compare("local_port", 49121)),
            )
            swap(4)
            packet(True, 49120, 26)
            packet(False, 49120, 26)
            packet(True, 49121, 8)
            up6_c = (local6, peer6, "49120", "49002")
            down6_c = (peer6, local6, "49002", "49120")
            segment(ns, tins, "udp", client, server, "wan0", up6_c, up6_c, 26)
            segment(ns, tins, "udp", server, client, "ifb0", down6_c, down6_c, 26)
            neg6_c = (local6, peer6, "49121", "49002")
            segment(ns, tins, "udp", client, server, "wan0", neg6_c, neg6_c, 8)
            # /0 CIDR on local_ip rejected as sole selector, allowed when paired with device.
            write(rule("slash0-only", 1, 26, {"path": "/local_ip", "op": "cidr", "value": "0.0.0.0/0"}))
            swap(0)
            write(rule("slash0-device", 1, 26, {"path": "/local_ip", "op": "cidr", "value": "0.0.0.0/0"},
                       compare("device", mac)))
            swap(1)
            # Preceding DPI rule shadows CIDR rule (#188 soundness).
            write(
                rule("DPI-first", 1, 32, compare("app", "HTTP")),
                rule("v4-cidr-shadowed", 2, 26,
                     {"path": "/local_ip", "op": "cidr", "value": "192.0.2.0/24"},
                     compare("ip_protocol", 17)),
            )
            swap(0)
            # Preceding overlapping exact-IP rule shadows CIDR rule (#188 soundness).
            write(
                rule("exact-ip-first", 1, 32, compare("local_ip", local), compare("ip_protocol", 17)),
                rule("cidr-ip-overlap", 2, 26,
                     {"path": "/local_ip", "op": "cidr", "value": "192.0.2.0/24"},
                     compare("ip_protocol", 17)),
            )
            swap(1)
        finally:
            marker.stdin.close()
            assert marker.wait(timeout=5) == 0
    print("Passed first upload and SNAT reply, ECN/checksum, CAKE, controls, priority and generation swaps.")


proof["main"](static_probe=lambda *args: proof["run_probe"](*args, stage=stage))
