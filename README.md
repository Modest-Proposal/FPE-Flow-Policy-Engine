# FPE — Flow Policy Engine

**FPE — Traffic marked as it should be.**

FPE is a native DPI and eBPF/TCX flow-policy engine for **modern Linux and OpenWrt**. It classifies live traffic with embedded `libnDPI` and Linux conntrack identity, evaluates your ordered policy rules, and writes DSCP markings directly in the kernel via TC BPF/TCX — so CAKE/SQM can shape traffic by application without brittle IP- and port-only rules.

`fped` runs standalone on modern Linux routers and gateways (no OpenWrt required), with first-class OpenWrt 25.12+ packaging (`fpe`) and an offline LuCI interface (`luci-app-fpe`).

<table>
  <tr>
    <td align="center" width="33%">
      <a href="docs/images/luci-live-flows-light.png">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset="docs/images/luci-live-flows-dark.png">
          <source media="(prefers-color-scheme: light)" srcset="docs/images/luci-live-flows-light.png">
          <img alt="Live Flows" src="docs/images/luci-live-flows-light.png">
        </picture>
      </a>
      <br><sub><b>Live Flows</b> (<a href="docs/images/luci-live-flows-light.png">Light</a> · <a href="docs/images/luci-live-flows-dark.png">Dark</a>)</sub>
    </td>
    <td align="center" width="33%">
      <img alt="Rules and Early Marking" src="docs/images/luci-rules.png">
      <br><sub><b>Rules &amp; Early Marking</b></sub>
    </td>
    <td align="center" width="33%">
      <img alt="CAKE Queue Statistics" src="docs/images/luci-queues.png">
      <br><sub><b>CAKE Queue Statistics</b></sub>
    </td>
  </tr>
</table>
<p align="center"><sub><i>Click any preview to view full-size · illustrative <code>luci-app-fpe</code> previews with synthetic data</i></sub></p>

## Quick Start

### OpenWrt 25.12+ (`aarch64_generic` & `x86_64`)

Install from the signed `apk` v3 package feed (no `--allow-untrusted`, preserved across `sysupgrade`):

```sh
uclient-fetch -O - https://modest-proposal.github.io/FPE-Flow-Policy-Engine/setup.sh | sh
```

1. **Disable flow offloading** (**Network → Firewall → Routing/NAT Offloading** off). Offloaded flows bypass Linux TC ingress and `AF_PACKET`, preventing DPI classification and DSCP marking.
2. **Start FPE in LuCI:** Open **Network → Flow Policy Engine** and click **Enable & Start FPE**. Fresh installs automatically pre-load the 6-rule [starter policy](examples/starter-policy.json) mapped to CAKE tins.
3. **Pair with CAKE SQM (or your preferred QoS manager):** FPE marks packets; CAKE queues them. `sqm-scripts` (`layer_cake.qos`) is the simplest drop-in companion — see the [CAKE SQM Setup Guide](docs/cake-sqm-setup.md). Other QoS projects (such as `qosmate`, `qosify`, or custom CAKE setups) can also be used alongside FPE if configured not to interfere (keep CAKE DSCP wash/squash off, disable conflicting DSCP/nftables/`ctinfo` remarking, and avoid flushing FPE's `clsact`/TCX hooks).

To register the feed without installing yet, pass `--feed-only` (`... | sh -s -- --feed-only`). Re-running `setup.sh` (or running `apk update && apk upgrade fpe luci-app-fpe`) upgrades only FPE packages without touching unrelated OpenWrt base packages. Manual `.apk` downloads and checksums are on the [Releases page](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/releases).

### Standalone Linux (`aarch64` & `x86_64`)

Download the `fpe` (and optional `fpe-web`) `.deb` or `.tar.gz` packages from the [Releases page](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/releases) and see the [`fped` CLI Manual](docs/fped-cli.md) for setup and `systemd` usage.

## Why FPE Exists

FPE started for a simple reason: nobody else had built it. Commercial routers have shipped closed, proprietary DPI-driven traffic classification for years, while open-source Linux and OpenWrt QoS tools stayed split between two worlds:

- Modern OpenWrt QoS tools (like `qosify`, `qosmate`, and SQM) are great at CAKE/HFSC shaping and DSCP marking, but still rely primarily on ports, IP sets, DNS snooping, or packet-rate heuristics rather than protocol-level DPI.
- Older open-source DPI approaches depended on out-of-tree kernel modules (`ndpi-netfilter` / legacy `iptables` patches that break across kernel upgrades) or heavy multi-daemon, cloud-coupled stacks.

FPE bridges that gap with modern Linux primitives — embedded `libnDPI`, zero-copy `TPACKET_V3` capture, direct `libmnl` conntrack, and stock-kernel-compatible TC BPF/TCX — so Linux and OpenWrt routers can run local, application-aware flow policies alongside CAKE/SQM without kernel patches, legacy `iptables`, or closed ecosystems.

## How It Works with CAKE

<p align="center">
  <a href="docs/images/fpe-packet-lifecycle-dark.svg?raw=true">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/fpe-packet-lifecycle-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/images/fpe-packet-lifecycle-light.svg">
      <img alt="Flow Policy Engine Linux Network Stack and Packet Lifecycle" src="docs/images/fpe-packet-lifecycle-light.svg" width="100%">
    </picture>
  </a>
</p>
<p align="center"><sub><i>Click diagram to open full-window SVG · packets are marked inline at ingress before CAKE while <code>fped</code> inspects a passive copy asynchronously (<a href="docs/images/fpe-packet-lifecycle-light.svg?raw=true">Light SVG</a> · <a href="docs/images/fpe-packet-lifecycle-dark.svg?raw=true">Dark SVG</a>)</i></sub></p>

CAKE (`diffserv4`) splits traffic into four priority tins: **Bulk**, **Best Effort (`CS0`)**, **Video**, and **Voice**. Because most applications never mark their own packets, almost everything defaults into **Best Effort**.

FPE runs *alongside* CAKE and marks packets right before CAKE queues them:

- **No packet stalls while classifying:** Static rules (by device, IP/CIDR, or port) mark packets starting on **Packet #1** (`fpe-mark.bpf.o`). For DPI rules, the opening handshake simply flows normally through **Best Effort** while `fped` inspects a passive `TPACKET_V3` copy asynchronously.
- **Line-rate in-kernel marking:** Once a flow is classified, `fped` writes the verdict into a kernel BPF map tied to the connection's Linux `conntrack` entry. Every remaining packet is marked in-kernel without re-running DPI, and optional reconnect inheritance (`retain`, default 15 s) bridges brief reconnects on the same endpoint.
- **DSCP Mirror Mode (default on):** When an unmatched flow carries a non-zero external DSCP mark in one direction (such as a console or game server sending `CS4`) and `CS0` in the opposite direction, FPE mirrors that DSCP so CAKE shapes both directions cleanly.

## What's Included

- **Stock OpenWrt 25.12.6 compatible out of the box:** Works on vanilla Linux and stock non-BTF OpenWrt kernels with minimal dependencies (`libbpf1`, `libc`, `libjson-c5`, `libmnl0`), zero out-of-tree kernel modules, and zero legacy `iptables`.
- **Optional enhanced kernel features:** On kernels with BTF (`CONFIG_DEBUG_INFO_BTF`), `kallsyms`, and `nf_conntrack_timestamp`, FPE automatically unlocks bidirectional Packet #1 WAN-reply early marking (`mark_ct.bpf.o`) and timestamp-assisted conntrack admission / seamless restart handoff.
- **Rich rule engine:** Match by application, DPI category, hostname (`dns_glob`), IPv4/IPv6 CIDR, exact/ranged ports, protocol, and device — with static-rule DPI bypass, conflict auditing, and optional strict DSCP wash.
- **Offline LuCI interface (`luci-app-fpe`):** Light/Dark UI with `Basic` and `Advanced` modes, **Live Flows** with CAKE tin filters and slide-over Flow Inspector, **Rules** with drag-and-drop ordering and 3-step wizard, **Queues** with per-tin CAKE statistics, and **Settings**.

## Hardware, Footprint & Honest Limits

- **Requirements:** 64-bit ARM (`aarch64_generic`) or `x86_64` with **256 MiB+ RAM** recommended (plan for ~20–35 MiB RSS). Low-RAM 64–128 MiB routers are not recommended.
- **Tested baseline (FriendlyElec NanoPi R6S, OpenWrt 25.12.6, 27 Mbit/s CAKE link):** `fped` uses **0.10–0.17% of one CPU core** and **~30.3 MiB RAM** with 2 workers, zero drops, and ~220–236 ns/packet in-kernel TC BPF overhead (Cortex-A55 @ 1.8 GHz).
- **What drives CPU:** New connections per second (not raw Mbps) drives `libnDPI` work; already-classified flows and static early-marking rules skip `libnDPI` completely. High-power ARM64 and multi-gigabit `x86_64` tuning is covered in the [Performance Tuning Guide](docs/performance-tuning.md).
- **Untested high-rate envelope:** Sustained 500 Mbps–2.5 Gbps line-rate throughput and loaded latency have **not** yet been formally benchmarked. Reports from faster links or other hardware are welcome via GitHub Issues.

## Documentation

- [CAKE SQM Setup Guide](docs/cake-sqm-setup.md) — OpenWrt UCI script and LuCI walkthrough (`layer_cake.qos` with DSCP wash off)
- [Performance Tuning Guide](docs/performance-tuning.md) — Parallel workers, CPU pinning, ring sizing, and `systemd` tuning for high-power ARM64 & `x86_64`
- [`fped` CLI Manual](docs/fped-cli.md) — Standalone Linux usage, flags, policy format, and query socket reference
- [Build, Packaging & Testing (`fpe/README.md`)](fpe/README.md) — Building from source, OpenWrt SDK staging, clean install, upgrade, and rollback
- [Starter Policy (`examples/starter-policy.json`)](examples/starter-policy.json) — Default 6-rule CAKE `diffserv4`/`diffserv8` policy (pre-installed on fresh OpenWrt installs)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md)

## Licensing

- **FPE engine (`fpe/src/`, `fpe/bpf/`, `fpe/openwrt/`):** `GPL-2.0-or-later` (see [LICENSE](LICENSE))
- **Embedded `libnDPI`:** `LGPL-3.0-or-later` (combined `fpe` binary distributed under `GPL-3.0-or-later`; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- **LuCI interface (`fpe/luci/`):** `Apache-2.0` (see [fpe/luci/LICENSE](fpe/luci/LICENSE))

## About This Project

FPE started as a personal home-network experiment and is maintained as a hobby project — I'm not a professional software developer. It eventually grew to a point where it was working well enough on my own router that I figured others in the Linux/OpenWrt community might find it useful too.

Active development happens in a private repository using an AI-assisted workflow directed and reviewed by the maintainer, and verified releases are published here. Every release is gated by automated static/ACL checks, stock-BPF compatibility verification (`0` externs / `0` CO-RE relocations), wire-level tests on an unmodified stock OpenWrt 25.12.6 QEMU kernel (non-BTF, no `kallsyms`, no conntrack timestamps), and live router testing on a kernel with optional BTF/`kallsyms`/timestamp features enabled.

Constructive bug reports (with logs and reproduction steps), hardware compatibility reports, and feature requests are welcome in GitHub Issues. Non-constructive criticism or drive-by complaints about development style will be closed without engagement.
