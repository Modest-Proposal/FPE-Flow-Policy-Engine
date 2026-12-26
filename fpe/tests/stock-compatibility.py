#!/usr/bin/env python3
"""Check the production objects, then run native startup with masked kernel files."""
from pathlib import Path
import subprocess
import sys


def check_object(obj):
    def readelf(*args):
        return subprocess.check_output(["readelf", *args, obj], text=True)

    # No external symbols (including kfuncs), or kernel symbol sections.
    for line in readelf("-sW").splitlines():
        fields = line.split()
        assert not (len(fields) >= 8 and fields[6] == "UND"), line
    assert ".ksyms" not in readelf("-SW")
    # Debug line info and local map relocations are fine. Check core_relo_len
    # in btf_ext_header rather than rejecting the whole .BTF.ext section.
    words = [word for line in readelf("-x", ".BTF.ext").splitlines()
             if line.lstrip().startswith("0x") for word in line.split()[1:5]]
    header = bytes.fromhex("".join(words[:8]))
    order = "little" if header[:2] == b"\x9f\xeb" else "big"
    assert len(header) == 32 and int.from_bytes(header[:2], order) == 0xeb9f, obj
    assert header[2] == 1 and int.from_bytes(header[4:8], order) == 32, obj
    assert int.from_bytes(header[28:32], order) == 0, obj
    print(f"{obj.name}: no externs or CO-RE relocations", flush=True)


build = Path(sys.argv[1]).resolve()
check_object(build / "fpe-mark.bpf.o")
if sys.argv[2:] == ["--marker-only"]:
    sys.exit(0)
check_object(build / "fpe-pair.bpf.o")
if sys.argv[2:] != ["--objects-only"]:
    tests = Path(__file__).resolve().parent
    subprocess.run(["unshare", "--mount", "--net", sys.executable, tests / "native-lifecycle.py",
                    build / "fped", build / "fpe-mark.bpf.o",
                    tests / "fixtures/runtime-policy.json", "--stock"], check=True)
