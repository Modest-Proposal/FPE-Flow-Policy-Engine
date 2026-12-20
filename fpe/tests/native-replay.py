#!/usr/bin/env python3
"""Run with a built fped. No privileges or external PCAP tools required."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

policy = Path(__file__).resolve().parents[1] / "experimental/libndpi-offline/runtime-policy.json"
# Same single UDP datagram as experimental/libndpi-offline/runtime.md.
frame = bytes.fromhex("0200000000010200000000020800450000230001000040118e18c000027b"
                      "c6336402eb35f223000f00008c030a7e1000ff")


def replay(blob, valid, readers=1):
    path.write_bytes(blob)
    result = subprocess.run([sys.argv[1], "--native-replay", str(path), "--policy", str(policy),
                             "--native-readers", str(readers)], capture_output=True, text=True)
    assert result.returncode == (0 if valid else 1), result
    return result.stdout


with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp) / "test.pcap"
    for order in ("<", ">"):
        for magic, scale in ((0xa1b2c3d4, 1), (0xa1b23c4d, 1000)):
            header = struct.pack(order + "IHHIIII", magic, 2, 4, 0, 0, 262144, 1)
            record = struct.pack(order + "IIII", 1700000000, 123456 * scale + scale - 1,
                                 len(frame), len(frame))
            blob = header + record + frame
            for readers in (1, 4):
                rows = [json.loads(line) for line in replay(blob, True, readers).splitlines()]
                assert rows and all(row["first"] == 1700000000123456 and row["sport"] == 0xeb35
                                    for row in rows), rows
            replay(header + struct.pack(order + "IIII", 1, 1000000 * scale, 0, 0), False)

    replay(header + struct.pack(">IIII", 1, 0, 65568, 65568) + bytes(65568), True)
    replay(header + struct.pack(">IIII", 1, 0, 65569, 65569) + bytes(65569), False)
    for bad in (header[:23], b"junk" + blob[4:], header[:20] + bytes(4),
                header + record[:-1], blob[:-1], blob + b"x",
                header[:16] + struct.pack(">I", 12) + blob[20:],
                header + record[:12] + bytes(4) + frame):
        replay(bad, False)
print("Classic PCAP replay passed for both byte orders, microseconds and nanoseconds, 1/4 readers and malformed inputs.")
