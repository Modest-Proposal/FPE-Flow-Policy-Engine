#!/usr/bin/env python3
"""Static least-privilege audit for LuCI FPE rpcd ACLs, menu gates, and JS RPC callers (#95)."""

import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
ACL_PATH = ROOT / "luci/root/usr/share/rpcd/acl.d/luci-app-fpe.json"
MENU_PATH = ROOT / "luci/root/usr/share/luci/menu.d/luci-app-fpe.json"
JS_ROOT = ROOT / "luci/root/www/luci-static/resources"

REQUIRE_RE = re.compile(r"""['"]require\s+([a-zA-Z0-9._/-]+)(?:\s+as\s+[a-zA-Z0-9_$]+)?['"]""")
RPC_DECLARE_RE = re.compile(
    r"""rpc\.declare\(\s*\{[^}]*?object\s*:\s*['"]([^'"]+)['"][^}]*?method\s*:\s*['"]([^'"]+)['"]""",
    re.DOTALL,
)

WRITE_ONLY_METHODS = {
    "save_layout_default",
    "save_policy",
    "save_settings",
    "service",
    "evidence_control",
    "evidence_chunk",
    "performance_control",
    "performance_report",
}


def main() -> int:
    acl_doc = json.loads(ACL_PATH.read_text(encoding="utf-8"))
    assert list(acl_doc.keys()) == ["luci-app-fpe"], f"Unexpected ACL groups: {list(acl_doc.keys())}"
    acl = acl_doc["luci-app-fpe"]

    # 1. No direct UCI, file, cgi-io, or wildcard grants in luci-app-fpe.json.
    for scope in ("read", "write"):
        section = acl.get(scope, {})
        assert set(section.keys()) == {"ubus"}, (
            f"Unexpected grant types in {scope}: {sorted(section.keys())} "
            "(expected strictly scoped 'ubus' grants, no 'uci'/'file'/'cgi-io')"
        )
        for obj, methods in section["ubus"].items():
            assert "*" not in obj, f"Wildcard ubus object in {scope}: {obj}"
            assert isinstance(methods, list) and methods, f"Empty/invalid methods for {scope}.{obj}"
            assert len(methods) == len(set(methods)), f"Duplicate methods in {scope}.{obj}: {methods}"
            for method in methods:
                assert "*" not in method, f"Wildcard ubus method in {scope}.{obj}: {method}"

    # 2. Collect all JS 'require ...' and rpc.declare(...) calls.
    js_files = sorted(JS_ROOT.rglob("*.js"))
    assert js_files, f"No JS files found under {JS_ROOT}"

    declared_rpcs: set[tuple[str, str]] = set()
    for js_file in js_files:
        text = js_file.read_text(encoding="utf-8")
        rel = js_file.relative_to(ROOT)
        requires = set(REQUIRE_RE.findall(text))
        assert "uci" not in requires, f"{rel} directly requires 'uci' (must use luci.fpe RPC)"
        assert "form" not in requires, f"{rel} directly requires 'form' (triggers upstream uci/get)"
        for obj, method in RPC_DECLARE_RE.findall(text):
            assert obj != "uci", f"{rel} declares direct uci/{method} RPC"
            declared_rpcs.add((obj, method))

    # 3. Exact 1:1 parity between browser rpc.declare calls and ACL grants.
    read_rpcs = {
        (obj, method)
        for obj, methods in acl["read"]["ubus"].items()
        for method in methods
    }
    write_rpcs = {
        (obj, method)
        for obj, methods in acl["write"]["ubus"].items()
        for method in methods
    }
    overlap = read_rpcs & write_rpcs
    assert not overlap, f"Methods granted in both read and write: {sorted(overlap)}"

    granted_rpcs = read_rpcs | write_rpcs
    missing = declared_rpcs - granted_rpcs
    unused = granted_rpcs - declared_rpcs
    assert not missing, f"Browser RPC calls missing from luci-app-fpe.json: {sorted(missing)}"
    assert not unused, f"Unused RPC grants in luci-app-fpe.json: {sorted(unused)}"

    # 4. Mutating and sensitive-export methods stay strictly in write.
    read_fpe_methods = set(acl["read"]["ubus"].get("luci.fpe", []))
    write_fpe_methods = set(acl["write"]["ubus"].get("luci.fpe", []))
    assert not (read_fpe_methods & WRITE_ONLY_METHODS), (
        f"Write-only methods found in read ACL: {sorted(read_fpe_methods & WRITE_ONLY_METHODS)}"
    )
    assert write_fpe_methods == WRITE_ONLY_METHODS, (
        f"Unexpected write luci.fpe methods: {sorted(write_fpe_methods)}"
    )

    # 5. Every menu route is gated by luci-app-fpe ACL.
    menu = json.loads(MENU_PATH.read_text(encoding="utf-8"))
    assert menu, "menu.d/luci-app-fpe.json is empty"
    for route, entry in menu.items():
        acls = entry.get("depends", {}).get("acl", [])
        assert "luci-app-fpe" in acls, f"Menu route {route!r} missing depends.acl ['luci-app-fpe']"

    print(
        f"OK: {len(js_files)} JS files audited; {len(read_rpcs)} read + {len(write_rpcs)} write "
        f"scoped ubus grants match browser callers 1:1; 0 uci grants; {len(menu)} menu routes gated."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
