# FPE — Flow Policy Engine

**FPE — Traffic marked as it should be.**

FPE recognizes applications on your network locally and marks their packets (DSCP) directly in the Linux kernel, so your router's QoS shaper (like CAKE) can put voice calls, games, video streams, and bulk downloads into the right priority lanes — without brittle IP- and port-only rules.

It runs standalone on modern Linux routers and gateways, and ships with first-class OpenWrt 25.12+ packages (`fpe`) and an offline LuCI web interface (`luci-app-fpe`).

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

## Why FPE Exists

Most applications don't mark their own traffic with DSCP, so QoS shapers like CAKE have to rely on router-side rules to tell a voice call, a game, a video stream, and a background download apart.

Commercial routers often solve this with proprietary Deep Packet Inspection (DPI). In the open-source Linux and OpenWrt ecosystem, existing tools have focused on different pieces of the problem:

- Modern OpenWrt QoS tools (`sqm-scripts`, `qosify`, `qosmate`) are excellent at shaping and DSCP marking, using ports, IP sets, DNS snooping, or traffic heuristics rather than protocol-level DPI.
- Earlier open-source DPI options typically relied on out-of-tree kernel modules (`ndpi-netfilter` / legacy `iptables`) or heavier multi-daemon and cloud-connected stacks.

FPE is built to fill that specific gap: a single local daemon that combines `libnDPI`, Linux `conntrack`, and stock-kernel TC eBPF to classify traffic by application and mark DSCP right in front of your existing shaper — with no kernel patches, no legacy `iptables`, and no cloud dependency.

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
<p align="center"><sub><i>Click diagram to open full-window SVG · packets are marked inline before CAKE while <code>fped</code> inspects a passive copy asynchronously (<a href="docs/images/fpe-packet-lifecycle-light.svg?raw=true">Light SVG</a> · <a href="docs/images/fpe-packet-lifecycle-dark.svg?raw=true">Dark SVG</a>)</i></sub></p>

DiffServ-aware shapers like CAKE (`diffserv3`, `diffserv4`, `diffserv8`) sort packets into separate priority lanes ("tins") based on their DSCP marks. Because most apps leave packets unmarked (`CS0`), almost everything normally piles into the default Best Effort lane.

FPE works *alongside* CAKE — it doesn't replace your shaper, it labels traffic right before CAKE queues it:

- **Keeps default traffic uncongested:** Assigning lower-priority DSCP marks to heavy background transfers (updates, cloud backups, torrents) and higher-priority marks to latency-sensitive traffic (calls, games, video) lets your shaper separate them cleanly — keeping latency low for both prioritized apps and normal web browsing.
- **Never stalls packets while classifying:** Static rules (by device, IP/subnet, or port) mark packets starting on **Packet #1**. For DPI rules, the opening handshake simply flows normally through **Best Effort** while FPE inspects a passive copy asynchronously.
- **Marks at line rate for the whole connection:** Once a flow is identified, the kernel marks every remaining packet without re-running DPI, so a game match, call, or stream keeps its priority until it closes (with optional short reconnect inheritance for brief reconnects).
- **DSCP Mirror Mode (on by default):** If an app or game console already marks one direction of its traffic (such as inbound `CS4`) while leaving the other direction unmarked, FPE automatically mirrors that mark so CAKE shapes both directions cleanly.

## What You Get

- **Works out of the box on stock OpenWrt 25.12+ and Linux:** No custom kernel, no kernel modules, and no legacy `iptables` needed.
- **Flexible policy rules:** Match by application, DPI category, hostname, IPv4/IPv6 address or subnet, exact/ranged ports, protocol, or device — with a 6-rule [starter policy](examples/starter-policy.json) pre-loaded on fresh OpenWrt installs.
- **Offline LuCI web UI (`luci-app-fpe`):** Light/Dark theme with `Basic` and `Advanced` views, **Live Flows** with CAKE tin filters and Flow Inspector, drag-and-drop **Rules** with a guided wizard, **Queues** with per-tin CAKE stats, and **Settings**.

### Stock vs. Custom Kernels

**Stock OpenWrt 25.12 works out of the box** — DPI classification, CAKE marking, LuCI, and Packet #1 upload marking for static rules all run on an unmodified OpenWrt install.

If you run a full Linux kernel — or a custom OpenWrt build with **BTF / `kallsyms`** and **conntrack timestamps** enabled — FPE detects them automatically and unlocks two extras:

- **Packet #1 marking on the first download reply too:** On stock OpenWrt, static rules prioritize outbound upload packets immediately while inbound replies wait briefly for FPE to record the connection. With BTF and `kallsyms`, the kernel can prioritize the very first inbound reply packet as well.
- **Cleaner port reuse & smoother restarts:** Kernel connection timestamps let FPE tell a brand-new connection apart from a recently closed one on the same port, and let active connections keep their priority smoothly across FPE reloads or restarts.

## Quick Start

### OpenWrt 25.12+ (All ARM64 & `x86_64` Targets)

Install from the signed `apk` package feed (no `--allow-untrusted`, auto-detects your router's architecture, preserved across `sysupgrade`):

```sh
uclient-fetch -O - https://modest-proposal.github.io/FPE-Flow-Policy-Engine/setup.sh | sh
```

1. **Disable flow offloading** (**Network → Firewall → Routing/NAT Offloading** off). Offloaded traffic bypasses DPI classification and DSCP marking.
2. **Start FPE in LuCI:** Open **Network → Flow Policy Engine** and click **Enable & Start FPE**. Fresh installs automatically load the 6-rule starter policy mapped to CAKE tins.
3. **Pair with CAKE SQM (or your preferred QoS manager):** `sqm-scripts` (`layer_cake.qos`) is the simplest drop-in companion — see the [CAKE SQM Setup Guide](docs/cake-sqm-setup.md). Other QoS projects (such as `qosmate`, `qosify`, or custom CAKE setups) also work alongside FPE when configured not to interfere (keep CAKE DSCP wash/squash off, disable conflicting DSCP/nftables/`ctinfo` remarking, and avoid flushing FPE's `clsact`/TCX hooks).

To register the feed without installing yet, pass `--feed-only` (`... | sh -s -- --feed-only`). Re-running `setup.sh` (or running `apk update && apk upgrade fpe luci-app-fpe`) upgrades only FPE packages without touching unrelated OpenWrt base packages. Stopping `fpe` immediately detaches all TC BPF hooks with zero permanent changes to firewall, routing, or SQM — see [Clean Uninstall](https://modest-proposal.github.io/FPE-Flow-Policy-Engine/#clean-uninstall) or [fpe/README.md](fpe/README.md) for full removal steps.

#### OpenWrt 25.12 Build Index (Manual Downloads)

`setup.sh` detects your architecture automatically. If downloading `.apk` files manually from the [Releases page](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/releases), run `cat /etc/apk/arch` on your router and pick the matching build — **never pick by CPU core name alone**. Heterogeneous big.LITTLE SoCs like the **NanoPi R6S** (RK3588S: A76+A55) and **NanoPi R4S** (RK3399: A72+A53) use `aarch64_generic`, *not* `aarch64_cortex-a76` or `aarch64_cortex-a72`.

| `/etc/apk/arch` | OpenWrt Targets | Example Hardware | Release Package |
| --- | --- | --- | --- |
| `aarch64_generic` | `rockchip/armv8`, `armsr/armv8`, big.LITTLE & generic ARM64 | NanoPi R4S / R5S / R6S, Orange Pi 5, ARM64 VMs | `fpe-*-openwrt-aarch64_generic.apk` |
| `aarch64_cortex-a53` | `mediatek/filogic`, `qualcommax/ipq807x`, `ipq60xx` | OpenWrt One, GL.iNet Flint 2, Banana Pi R3/R4, E8450 | `fpe-*-openwrt-aarch64_cortex-a53.apk` |
| `aarch64_cortex-a72` | `bcm27xx/bcm2711`, `mvebu/cortexa72` | Raspberry Pi 4 / CM4, Ten64 | `fpe-*-openwrt-aarch64_cortex-a72.apk` |
| `aarch64_cortex-a76` | `bcm27xx/bcm2712` | Raspberry Pi 5 / CM5 (homogeneous A76 only) | `fpe-*-openwrt-aarch64_cortex-a76.apk` |
| `x86_64` | `x86/64` | Intel/AMD mini-PCs (N100, J4125), x86_64 VMs | `fpe-*-openwrt-x86_64.apk` |
| `noarch` (all) | All OpenWrt 25.12+ targets | LuCI web interface (install with matching `fpe`) | `luci-app-fpe-*-openwrt-all.apk` |

### Standalone Linux (`aarch64` & `x86_64`)

Download the `fpe` (and optional `fpe-web`) `.deb` or `.tar.gz` packages from the [Releases page](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/releases) and see the [`fped` CLI Manual](docs/fped-cli.md) for setup and `systemd` usage.

## Hardware, Footprint & Honest Limits

- **Recommended hardware:** 64-bit ARM (`aarch64_generic`, `aarch64_cortex-a53`, `aarch64_cortex-a72`, `aarch64_cortex-a76`) or `x86_64` with **256 MiB+ RAM** (plan for ~20–35 MiB RAM for `fped`). Low-RAM 64–128 MiB routers are not recommended.
- **What actually drives CPU:** New connections per second (not raw Mbps) drives DPI work. Once a flow is classified — or matched by a static rule — DPI stops inspecting it and the kernel handles every remaining packet.
- **Tested baseline:** Live daily use on a FriendlyElec **NanoPi R6S** running OpenWrt 25.12.6 on a 27 Mbit/s CAKE-shaped household link uses **~0.1–0.2% of one CPU core** and **~30 MiB RAM** with zero drops.
- **Untested high-rate envelope:** Sustained 500 Mbps–2.5 Gbps throughput and loaded latency have **not** yet been formally benchmarked. Reports from faster links or other hardware are welcome via GitHub Issues.

## Guides & Reference

- [CAKE SQM Setup Guide](docs/cake-sqm-setup.md) — OpenWrt UCI script and LuCI walkthrough (`layer_cake.qos` with DSCP wash off)
- [Performance Tuning Guide](docs/performance-tuning.md) — Parallel workers, CPU pinning, ring sizing, and `systemd` tuning for high-power ARM64 & `x86_64`
- [`fped` CLI Manual](docs/fped-cli.md) — Standalone Linux usage, flags, policy format, and query socket reference
- [Build, Packaging & Testing (`fpe/README.md`)](fpe/README.md) — Building from source, OpenWrt SDK staging, clean install, upgrade, and rollback
- [Starter Policy (`examples/starter-policy.json`)](examples/starter-policy.json) — Default 6-rule DSCP policy compatible with CAKE DiffServ modes (`diffserv3`/`diffserv4`/`diffserv8`)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security Policy](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md)

## About This Project

FPE started as a personal home-network experiment and is maintained as a hobby project — I'm not a professional software developer. It eventually grew to a point where it was working well enough on my own router that I figured others in the Linux/OpenWrt community might find it useful too.

Active development happens in a private repository using an AI-assisted workflow directed and reviewed by the maintainer, and verified releases are published here. Every release is gated by automated checks, stock-kernel QEMU tests on unmodified OpenWrt 25.12.6, and live router testing on a kernel with optional BTF and conntrack timestamp features enabled.

Constructive bug reports (with logs and reproduction steps), hardware compatibility reports, and feature requests are welcome in GitHub Issues. Non-constructive criticism or drive-by complaints about development style will be closed without engagement.

## Licensing

- **FPE engine (`fpe/src/`, `fpe/bpf/`, `fpe/openwrt/`):** `GPL-2.0-or-later` (see [LICENSE](LICENSE))
- **Embedded `libnDPI`:** `LGPL-3.0-or-later` (combined `fpe` binary distributed under `GPL-3.0-or-later`; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- **LuCI interface (`fpe/luci/`):** `Apache-2.0` (see [fpe/luci/LICENSE](fpe/luci/LICENSE))
