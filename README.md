# FPE — Flow Policy Engine

**FPE - Traffic marked as it should be.**

FPE is a native DPI and eBPF/TCX flow-policy engine for **modern Linux and OpenWrt**. It classifies live network traffic using embedded `libnDPI` and Linux conntrack identity, evaluates user-defined ordered policies, and applies DSCP markings directly in the kernel via TC BPF/TCX — helping your network behave as though applications responsibly marked their own traffic for CAKE/SQM without brittle IP- and port-only QoS rules.

`fped` runs standalone on modern Linux routers and gateways (no OpenWrt required), with first-class OpenWrt 25.12.6 packaging (`fpe`) and a modern offline LuCI interface (`luci-app-fpe`).

## Why FPE Exists

FPE started for a simple reason: nobody else had built it. Commercial routers and appliances have shipped closed, proprietary DPI-driven traffic classification for years, while open-source Linux and OpenWrt QoS tools remained stuck with a gap between two worlds:

- Modern OpenWrt QoS tools (like `qosify`, `qosmate`, and SQM) are excellent at CAKE/HFSC shaping and DSCP marking, but still rely primarily on ports, IP sets, DNS snooping, or packet-rate heuristics rather than real protocol-level DPI.
- Older open-source DPI approaches relied on out-of-tree kernel modules (`ndpi-netfilter` / legacy `iptables` patches that break across kernel upgrades) or heavy multi-daemon and cloud-coupled stacks.

FPE bridges that gap using modern Linux primitives — embedded `libnDPI`, zero-copy `TPACKET_V3` capture, direct `libmnl` conntrack, and stock-kernel-compatible TC BPF/TCX — so any modern Linux or OpenWrt router can run fast, local, application-aware flow policies alongside CAKE/SQM without kernel patches, legacy `iptables`, or closed ecosystems.

## Key Features

- **Modern Linux & stock OpenWrt 25.12.6 compatible out of the box:** Works on vanilla Linux and stock non-BTF OpenWrt kernels with minimal runtime dependencies (`libbpf1`, `libc`, `libjson-c5`, `libmnl0`), using `fpe-mark.bpf.o`, standard conntrack admission, and Packet #1 early marking on LAN uploads.
- **Enhanced kernel support (optional):** Automatically detects BTF, `kallsyms`, and `nf_conntrack_timestamp` to unlock bidirectional WAN-reply early marking (`mark_ct.bpf.o`) and timestamp-assisted conntrack admission.
- **Zero-copy native capture & minimal footprint:** Uses native `AF_PACKET` `TPACKET_V3` ring capture and direct `libmnl` Netlink conntrack (no `libpcap`, no `libnetfilter-conntrack`, no external DPI daemon).
- **Rich rule engine:** Match by application, DPI category, hostname (`dns_glob`), IPv4/IPv6 CIDR, exact or ranged ports, protocol, and device — with live conflict auditing, early-marking eligibility cues, and follow-up DSCP inheritance.
- **Modern offline LuCI interface (`luci-app-fpe`, optional for OpenWrt):**
  - 100% offline Light/Dark UI with `Basic` and `Advanced` modes plus a `Classic` LuCI layout fallback.
  - **Live Flows** with KPI summary strip, bidirectional `↓ / ↑` transfer metrics, CAKE tin filter chips, slide-over Flow Inspector, and all 17 DPI columns / 7 presets.
  - **Rules** with direct drag-and-drop ordering, semantic CAKE/DSCP and early-marking pills, 3-step rule wizard, conflict audit, and JSON policy import/export.
  - **Queues** with visual per-interface CAKE tin cards and full 13-column kernel statistics.
  - **Settings** with engine status hero card, runtime tuning, `libnDPI` profile controls, and demand-driven diagnostics.

## Stock vs. Enhanced Kernel Capabilities

FPE runs out of the box on stock OpenWrt 25.12.6 (non-BTF, no `kallsyms`, no `nf_conntrack_timestamp`) with `fpe-mark.bpf.o`, standard conntrack admission, and Packet #1 early marking on LAN uploads.

If you run a full-featured Linux kernel — or choose to compile a custom OpenWrt kernel with **BTF (`CONFIG_DEBUG_INFO_BTF`)**, **`kallsyms` (`CONFIG_KALLSYMS`)**, and **`nf_conntrack_timestamp`** enabled — FPE detects those capabilities automatically at startup and unlocks two additional benefits:

- **Bidirectional Packet #1 early marking (`mark_ct.bpf.o`):** Extends packet-1 static/header early marking beyond LAN uploads to confirmed WAN reply packets using in-kernel conntrack lookup, so download/reply flows enter the right CAKE tin immediately instead of waiting for userspace verdict updates.
- **Timestamp-assisted conntrack admission & clean restart handoff:** Uses kernel conntrack birth timestamps to prevent stale verdicts on rapid 5-tuple reuse and cleanly preserve confirmed TC verdicts across `fped` restarts without re-classifying active flows.

## Repository Layout

- `fpe/src/` — `fped` daemon, compiled policy engine, `TPACKET_V3` capture, `libmnl` conntrack, and TCX/BPF loader (standalone Linux + OpenWrt)
- `fpe/bpf/` — TC BPF/TCX programs (`fpe-mark.bpf.o`, `mark_ct.bpf.o`, `fpe-pair.bpf.o`)
- `fpe/luci/` — `luci-app-fpe` OpenWrt web interface and `ucode` `rpcd` backend (`Apache-2.0`)
- `fpe/openwrt/` — OpenWrt package Makefiles, `procd` init script, UCI defaults, and SDK staging script (`stage-sdk.sh`)
- `fpe/tests/` — Host unit tests, LuCI ACL/audit checks, OpenWrt adapter tests, stock-BPF compatibility checks, and repeatable stock OpenWrt 25.12.6 QEMU Layer 3 verification (`stock-qemu-layer3.py`)

See [fpe/README.md](fpe/README.md) for detailed Linux/OpenWrt build, clean-install, rollback, and test instructions.

## Licensing

- **FPE engine (`fpe/src/`, `fpe/bpf/`, `fpe/openwrt/`):** `GPL-2.0-or-later` (see [LICENSE](LICENSE))
- **Embedded `libnDPI`:** `LGPL-3.0-or-later` (combined `fpe` binary distributed under `GPL-3.0-or-later`; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- **LuCI interface (`fpe/luci/`):** `Apache-2.0` (see [fpe/luci/LICENSE](fpe/luci/LICENSE))

## Development Model & Transparency

FPE is actively developed in a private repository using an AI-assisted ("vibe-coded") workflow directed and reviewed by a human maintainer, and synced here as clean, verified releases. Every release is gated by automated static/ACL checks, BPF compatibility verification (`0` externs / `0` CO-RE relocations for stock builds), repeatable wire-level tests against a stock OpenWrt 25.12.6 kernel (non-BTF, no `kallsyms`, no `nf_conntrack_timestamp` in QEMU), and live router validation on a Linux/OpenWrt kernel with optional components enabled (BTF, `kallsyms`, and `nf_conntrack_timestamp`) to ensure compatibility across both tiers.

Constructive bug reports (with logs/repro steps), hardware compatibility reports, and feature requests are welcome in GitHub Issues. Non-constructive criticism or drive-by complaints about development style will be closed without engagement.
