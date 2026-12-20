# FPE — Flow Policy Engine

**Native DPI and eBPF/TCX flow-policy engine for OpenWrt — real-time DSCP marking for CAKE/SQM with stock-kernel compatibility and a modern LuCI interface.**

FPE classifies live network traffic using embedded `libnDPI` and Linux conntrack identity, evaluates user-defined ordered policies, and enforces DSCP markings directly in the kernel via TC BPF/TCX so CAKE/SQM can prioritize traffic accurately without brittle IP- and port-only QoS rules.

## Key Features

- **Stock OpenWrt 25.12.6 compatible out of the box:** Zero enhanced-only kernel or package dependencies (`libbpf1`, `libc`, `libjson-c5`, `libmnl0`). Stock non-BTF kernels run with `fpe-mark.bpf.o`, standard conntrack admission, and Packet #1 early marking on LAN uploads.
- **Enhanced kernel support (optional):** Automatically detects BTF, `kallsyms`, and `nf_conntrack_timestamp` to unlock bidirectional WAN-reply early marking (`mark_ct.bpf.o`) and timestamp-assisted conntrack admission.
- **Zero-copy native capture & minimal footprint:** Uses native `AF_PACKET` `TPACKET_V3` ring capture and direct `libmnl` Netlink conntrack (no `libpcap`, no `libnetfilter-conntrack`, no `ndpid` sidecar).
- **Rich rule engine:** Match by application, DPI category, hostname (`dns_glob`), IPv4/IPv6 CIDR, exact or ranged ports, protocol, and device — with live conflict auditing, early-marking eligibility cues, and follow-up DSCP inheritance.
- **Modern offline LuCI interface (`luci-app-fpe`):**
  - 100% offline Light/Dark UI with `Basic` and `Advanced` modes plus a `Classic` LuCI layout fallback.
  - **Live Flows** with KPI summary strip, bidirectional `↓ / ↑` transfer metrics, CAKE tin filter chips, slide-over Flow Inspector, and all 17 DPI columns / 7 presets.
  - **Rules** with direct drag-and-drop ordering, semantic CAKE/DSCP and early-marking pills, 3-step rule wizard, conflict audit, and JSON policy import/export.
  - **Queues** with visual per-interface CAKE tin cards and full 13-column kernel statistics.
  - **Settings** with engine status hero card, runtime tuning, `libnDPI` profile controls, and demand-driven diagnostics.

## Repository Layout

- `fpe/src/` — `fped` daemon, compiled policy engine, `TPACKET_V3` capture, `libmnl` conntrack, and TCX/BPF loader
- `fpe/bpf/` — TC BPF/TCX programs (`fpe-mark.bpf.o`, `mark_ct.bpf.o`, `fpe-pair.bpf.o`)
- `fpe/luci/` — `luci-app-fpe` web interface and `ucode` `rpcd` backend (`Apache-2.0`)
- `fpe/openwrt/` — OpenWrt package Makefiles, `procd` init script, UCI defaults, and SDK staging script (`stage-sdk.sh`)
- `fpe/tests/` — Host unit tests, LuCI ACL/audit checks, OpenWrt adapter tests, stock-BPF compatibility checks, and repeatable stock OpenWrt 25.12.6 QEMU Layer 3 verification (`stock-qemu-layer3.py`)

See [fpe/README.md](fpe/README.md) for detailed build, clean-install, rollback, and test instructions.

## Licensing

- **FPE engine (`fpe/src/`, `fpe/bpf/`, `fpe/openwrt/`):** `GPL-2.0-or-later` (see [LICENSE](LICENSE))
- **Embedded `libnDPI`:** `LGPL-3.0-or-later` (combined `fpe` binary distributed under `GPL-3.0-or-later`; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- **LuCI interface (`fpe/luci/`):** `Apache-2.0` (see [fpe/luci/LICENSE](fpe/luci/LICENSE))
