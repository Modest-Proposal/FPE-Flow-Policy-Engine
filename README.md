# FPE — Flow Policy Engine

**FPE - Traffic marked as it should be.**

FPE is a native DPI and eBPF/TCX flow-policy engine for **modern Linux and OpenWrt**. It classifies live network traffic using embedded `libnDPI` and Linux conntrack identity, evaluates user-defined ordered policies, and applies DSCP markings directly in the kernel via TC BPF/TCX — helping your network behave as though applications responsibly marked their own traffic for CAKE/SQM without brittle IP- and port-only QoS rules.

`fped` runs standalone on modern Linux routers and gateways (no OpenWrt required), with first-class OpenWrt 25.12.6 packaging (`fpe`) and a modern offline LuCI interface (`luci-app-fpe`).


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
<p align="center"><sub><i>Click any preview to view full-size · illustrative <code>luci-app-fpe</code> v0.2.0 mockups with synthetic data</i></sub></p>

## Why FPE Exists

FPE started for a simple reason: nobody else had built it. Commercial routers and appliances have shipped closed, proprietary DPI-driven traffic classification for years, while open-source Linux and OpenWrt QoS tools remained stuck with a gap between two worlds:

- Modern OpenWrt QoS tools (like `qosify`, `qosmate`, and SQM) are excellent at CAKE/HFSC shaping and DSCP marking, but still rely primarily on ports, IP sets, DNS snooping, or packet-rate heuristics rather than real protocol-level DPI.
- Older open-source DPI approaches relied on out-of-tree kernel modules (`ndpi-netfilter` / legacy `iptables` patches that break across kernel upgrades) or heavy multi-daemon and cloud-coupled stacks.

FPE bridges that gap using modern Linux primitives — embedded `libnDPI`, zero-copy `TPACKET_V3` capture, direct `libmnl` conntrack, and stock-kernel-compatible TC BPF/TCX — so any modern Linux or OpenWrt router can run fast, local, application-aware flow policies alongside CAKE/SQM without kernel patches, legacy `iptables`, or closed ecosystems.

## How FPE Works with CAKE (In Plain English)

<p align="center">
  <a href="docs/images/fpe-packet-lifecycle-dark.svg?raw=true">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="docs/images/fpe-packet-lifecycle-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="docs/images/fpe-packet-lifecycle-light.svg">
      <img alt="Flow Policy Engine Linux Network Stack and Packet Lifecycle" src="docs/images/fpe-packet-lifecycle-light.svg" width="100%">
    </picture>
  </a>
</p>
<p align="center"><sub><i>Click diagram to open full-window SVG · packets are marked inline at ingress before CAKE while <code>fped</code> copies the LAN bridge asynchronously (<a href="docs/images/fpe-packet-lifecycle-light.svg?raw=true">Light SVG</a> · <a href="docs/images/fpe-packet-lifecycle-dark.svg?raw=true">Dark SVG</a>)</i></sub></p>

CAKE (`diffserv4`) splits your connection into four priority lanes ("tins"): **Bulk** (background downloads/backups), **Best Effort (`CS0`)** (everyday traffic), **Video** (streaming/conferencing), and **Voice** (latency-sensitive calls/gaming). Because most apps never mark their own packets, almost all traffic normally piles into **Best Effort**.

FPE works *alongside* CAKE — it doesn't replace your shaper, it labels traffic right before CAKE queues it:

- **Less congestion in Best Effort:** Moving heavy background transfers (updates, cloud backups, torrents) down to **Bulk** and moving voice, video calls, or games up to **Voice** / **Video** drains saturation out of the Best Effort lane, keeping latency and jitter low for both prioritized apps and normal web browsing.
- **No packet stalls while classifying:** Static rules (by device, IP/CIDR, or port) mark packets starting on **Packet #1**. For DPI-classified rules (where the app isn't known until the opening handshake), those first few packets simply flow normally through CAKE's **Best Effort (`CS0`)** lane — FPE never holds or delays packets while inspecting them.
- **Stable for the entire connection (no mid-match drops):** Once FPE classifies a flow, it writes a confirmed verdict into an in-kernel BPF map tied to that connection's Linux `conntrack` entry. Every remaining packet in that connection is marked at line rate directly in the kernel without re-running DPI — so a game match, voice call, or stream keeps its classification reliably for the full lifetime of the connection until it closes (or you change your policy). Optional follow-up inheritance (`retain`) can also bridge brief reconnects on the same endpoint.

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

For most users, **stock OpenWrt 25.12.6 works out of the box with no custom kernel required** — traffic is automatically classified by DPI, marked into the right CAKE queues, and static rules already get Packet #1 prioritization on LAN uploads (`fpe-mark.bpf.o`).

If you run a full-featured Linux kernel — or choose to compile a custom OpenWrt kernel with **BTF (`CONFIG_DEBUG_INFO_BTF`)**, **`kallsyms` (`CONFIG_KALLSYMS`)**, and **`nf_conntrack_timestamp`** enabled — FPE detects them automatically at startup and unlocks two extra refinements:

- **Bidirectional Packet #1 early marking (`mark_ct.bpf.o` — uses BTF + `kallsyms`):**
  - *What it fixes:* On stock OpenWrt, static/header rules (such as a gaming device or VoIP port range) prioritize outbound upload packets immediately on packet #1, while inbound reply packets wait a brief moment for FPE to record the connection. With BTF and `kallsyms`, the kernel can look up the connection directly and prioritize the very first inbound reply packet too — useful for latency-sensitive gaming and voice/video calls where even the opening packets matter.
- **Timestamp-assisted connection tracking & seamless restarts (uses `nf_conntrack_timestamp`):**
  - *What it fixes:* Busy routers rapidly reuse local port numbers as old connections close and new ones open. Kernel connection birth timestamps let FPE tell a brand-new connection apart from a recently closed one so an old priority label never accidentally sticks to the wrong traffic — and when you reload or restart FPE, active connections keep their priority smoothly instead of waiting to be re-classified.

## Starter Policy

A ready-to-import 6-rule v2 starter policy is included at [examples/starter-policy.json](examples/starter-policy.json). It maps `libnDPI` categories and core protocols cleanly into CAKE `diffserv4` / `diffserv8` tins (**Network Control** `CS6`, **Voice & VoIP** `EF`, **Online Gaming** `CS4` excluding generic `Steam` downloads, **Video Conferencing** `AF41`, **Streaming & Media** `AF31`, and **Bulk & Background** `CS1`) while leaving unmatched traffic in **Best Effort (`CS0`)**.

### Walkthrough: Importing the Starter Policy in LuCI
1. Open [examples/starter-policy.json](examples/starter-policy.json), click **Raw**, and save the file to your computer as `starter-policy.json`.
2. In OpenWrt LuCI, go to **Network → Flow Policy Engine** and click **Rules** in the top navigation bar.
3. In the top-right navigation bar, switch the interface mode from **Basic** to **Advanced** (policy import/export lives in Advanced mode).
4. Scroll down to the **Policy management & status** card. *(Optional: click **Export saved rules** first to back up any existing rules.)*
5. Under **Import and replace policy**, select your downloaded `starter-policy.json` file and confirm the prompt (*"Replace all saved router rules with this policy and apply it?"*).
6. Wait for the status message **Rules saved and applied on the router.** The 6 starter rules will appear in the **Rules saved on the router** list with their CAKE tin badges, and you can switch back to **Basic** mode anytime.
7. Open **Live Flows** and **Queues** to confirm active traffic is being classified and landing in the expected CAKE tins.

*(CLI / standalone Linux alternative: copy `starter-policy.json` to `/etc/fpe/policy.json`, validate it with `fped --check-policy /etc/fpe/policy.json`, and run `/etc/init.d/fpe reload` on OpenWrt or restart `fped`.)*

## Quick CAKE SQM Setup (OpenWrt)

FPE marks DSCP on your flows — **CAKE** does the actual queueing. OpenWrt's built-in `sqm-scripts` (`layer_cake.qos`) has zero resident daemon overhead and works cleanly with FPE once DSCP squashing/washing is disabled.

> **Important:** Make sure DSCP **wash / squash is turned OFF** in CAKE/SQM — washing DSCP inside CAKE strips FPE's markings before or after queueing.

### Option A: Copy-Paste UCI Script (Fastest)
Install `sqm-scripts` (`apk add sqm-scripts luci-app-sqm` on OpenWrt 25.12), edit the four values at the top for your WAN interface and ~85–90% of your measured download/upload speeds (in kbit/s), and paste into an SSH session on your router:

```sh
WAN_IF="eth1"          # Your WAN interface (check with: uci get network.wan.device)
DOWN_KBIT="90000"      # ~85-90% of your download speed in kbit/s (e.g. 90000 = 90 Mbit/s)
UP_KBIT="25000"        # ~85-90% of your upload speed in kbit/s   (e.g. 25000 = 25 Mbit/s)
OVERHEAD="44"          # Typical: 44 (fiber/Ethernet/unknown), 34 (VDSL2/PPPoE), 18 (DOCSIS)

uci -q get sqm.@queue[0] >/dev/null || uci add sqm queue >/dev/null
uci set sqm.@queue[0].enabled='1'
uci set sqm.@queue[0].interface="$WAN_IF"
uci set sqm.@queue[0].download="$DOWN_KBIT"
uci set sqm.@queue[0].upload="$UP_KBIT"
uci set sqm.@queue[0].qdisc='cake'
uci set sqm.@queue[0].script='layer_cake.qos'
uci set sqm.@queue[0].qdisc_advanced='1'
uci set sqm.@queue[0].squash_dscp='0'
uci set sqm.@queue[0].squash_ingress='0'
uci set sqm.@queue[0].ingress_ecn='ECN'
uci set sqm.@queue[0].egress_ecn='NOECN'
uci set sqm.@queue[0].qdisc_really_really_advanced='1'
uci set sqm.@queue[0].iqdisc_opts='nat dual-dsthost ingress diffserv4'
uci set sqm.@queue[0].eqdisc_opts='nat dual-srchost diffserv4'
uci set sqm.@queue[0].linklayer='ethernet'
uci set sqm.@queue[0].linklayer_adaptation_mechanism='cake'
uci set sqm.@queue[0].overhead="$OVERHEAD"
uci commit sqm
/etc/init.d/sqm enable
/etc/init.d/sqm restart
```

*(Want 8 priority tins instead of 4? Replace `diffserv4` with `diffserv8` in both `iqdisc_opts` and `eqdisc_opts` — the included starter policy works cleanly with both.)*

### Option B: LuCI Walkthrough (`luci-app-sqm`)
1. Install SQM (`apk add sqm-scripts luci-app-sqm`) and open **Network → SQM QoS** in LuCI.
2. **Basic Settings tab:**
   - Check **Enable this SQM instance**.
   - Select your **Interface name** (your WAN device, e.g., `eth1` or `pppoe-wan`).
   - Set **Download speed** and **Upload speed** (in kbit/s) to ~85–90% of your real link speeds.
3. **Queue Discipline tab:**
   - **Queuing discipline:** `cake`
   - **Queue setup script:** `layer_cake.qos` *(do not use `piece_of_cake.qos`, which ignores DSCP tins)*.
   - Check **Show and Use Advanced Configuration** and set:
     - **Squash DSCP on inbound packets (ingress):** `DO NOT squash`
     - **Ignore DSCP on ingress:** `Allow`
   - Check **Show and Use Dangerous Configuration** and set:
     - **Advanced option string to pass to the ingress queueing disciplines:** `nat dual-dsthost ingress diffserv4`
     - **Advanced option string to pass to the egress queueing disciplines:** `nat dual-srchost diffserv4`
4. **Link Layer Adaptation tab:**
   - Choose **Ethernet with overhead**, set **Linklayer adaptation mechanism** to `cake`, and enter your per-packet overhead (typically `44` for fiber/Ethernet/unknown, `34` for VDSL2/PPPoE, or `18` for DOCSIS).
5. Click **Save & Apply**, then open **Services → Flow Policy Engine → Queues** to verify your CAKE tins (**Bulk**, **Best Effort**, **Video**, **Voice**) are active and counting traffic.

## Tested Hardware, Performance & Sizing

### Development & Test Environment
- **Primary live router:** FriendlyElec **NanoPi R6S** (Rockchip RK3588S — 4× Cortex-A55 @ 1.8 GHz + 4× Cortex-A76 @ 2.4 GHz, `aarch64_generic`) running **OpenWrt 25.12.6** (`Linux 6.12.112`) on a **27 Mbit/s** CAKE-shaped household WAN link.
- **Stock-kernel verification:** Automated Layer 3 acceptance tests run on an unmodified official **stock OpenWrt 25.12.6 `armsr/armv8`** image in QEMU (non-BTF, no `kallsyms`, no conntrack timestamps).

### Measured Baseline (NanoPi R6S)
- **Live passive usage (27 Mbit/s CAKE-shaped household link, ~1.5–5.6 Mbps observed WAN rx):** `fped` uses **0.10–0.17% of one CPU core** and **~30.3 MiB RAM (RSS)** with 2 capture workers, zero packet drops, and zero rewrite errors.
- **In-kernel TC BPF marking overhead (Cortex-A55 @ 1.8 GHz micro-benchmark):** **~220 ns (IPv4) / ~236 ns (IPv6)** per packet in stock mode.
- **Untested high-rate envelope:** Sustained 500 Mbps–2.5 Gbps line-rate throughput and loaded latency have **not** yet been formally benchmarked. Reports from faster links or other OpenWrt hardware (e.g., Filogic 820/830, x86_64, IPQ, older ARM/MIPS) are welcome via GitHub Issues.

### What Actually Drives CPU & RAM Usage
FPE's CPU cost does **not** scale strictly with raw megabits per second:
- **New connections per second (primary DPI driver):** `libnDPI` only inspects the first packets of each new flow until it is classified (or reaches its packet cap), then frees the DPI state for that flow. A single high-bandwidth stream or large download uses almost no DPI CPU once classified, whereas workloads that constantly open new connections (such as BitTorrent swarms or many active devices) drive most of the DPI, conntrack, and map-update work.
- **Static early-marking DPI exclusion (`v0.2.1+`):** Assigning an unshadowed static early-marking rule (for example, targeting a high-connection-rate torrent client or NAS host by IP, CIDR, port range, or device MAC above any DPI rules) removes matching flows from the `libnDPI` inspection loop entirely. Once conntrack confirms the flow, `fped` skips `libnDPI` flow allocation and packet inspection (`0` `libnDPI` calls) while immediately installing the bidirectional TC BPF verdict — preserving stock-kernel download marking as well as Live Flows and Evidence visibility.
- **Pre-DPI flood isolation (`v0.2.1+`):** Unconfirmed or firewall-rejected packets are gated by conntrack admission, per-tuple cooldowns, and a bounded waiting pool before any `libnDPI` state is allocated. See [CHANGELOG.md](CHANGELOG.md) for reproducible `v0.2.0` vs. `v0.2.1` benchmarks.
- **Packet rate (secondary capture & CAKE driver):** Packets still traverse the `AF_PACKET` (`TPACKET_V3`) capture ring for a fast O(1) flow-table lookup (skipping `libnDPI` for already-classified flows), and CAKE shaping itself scales with packet rate and bandwidth. On multi-core routers handling high packet rates, FPE supports parallel capture workers (`native_workers`).
- **Memory:** Plan for roughly **30–40 MiB of free RAM** for `fped` plus headroom for active flow tracking. Very low-RAM routers (e.g., 64–128 MiB total RAM) are not recommended.

## Repository Layout

- `fpe/src/` — `fped` daemon, compiled policy engine, `TPACKET_V3` capture, `libmnl` conntrack, and TCX/BPF loader (standalone Linux + OpenWrt)
- `fpe/bpf/` — TC BPF/TCX programs (`fpe-mark.bpf.o`, `mark_ct.bpf.o`, `fpe-pair.bpf.o`)
- `fpe/luci/` — `luci-app-fpe` OpenWrt web interface and `ucode` `rpcd` backend (`Apache-2.0`)
- `fpe/openwrt/` — OpenWrt package Makefiles, `procd` init script, UCI defaults, and SDK staging script (`stage-sdk.sh`)
- `examples/starter-policy.json` — Ready-to-import 6-rule category-based starter policy aligned with CAKE `diffserv4` / `diffserv8`
- `fpe/tests/` — Host unit tests, LuCI ACL/audit checks, OpenWrt adapter tests, stock-BPF compatibility checks, and repeatable stock OpenWrt 25.12.6 QEMU Layer 3 verification (`stock-qemu-layer3.py`)

See [fpe/README.md](fpe/README.md) for detailed Linux/OpenWrt build, clean-install, rollback, and test instructions. For high-power ARM64 and `x86_64` tuning, see the [Performance Tuning Guide](docs/performance-tuning.md).

## Licensing

- **FPE engine (`fpe/src/`, `fpe/bpf/`, `fpe/openwrt/`):** `GPL-2.0-or-later` (see [LICENSE](LICENSE))
- **Embedded `libnDPI`:** `LGPL-3.0-or-later` (combined `fpe` binary distributed under `GPL-3.0-or-later`; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md))
- **LuCI interface (`fpe/luci/`):** `Apache-2.0` (see [fpe/luci/LICENSE](fpe/luci/LICENSE))

## Development Model & Transparency

FPE is actively developed in a private repository using an AI-assisted ("vibe-coded") workflow directed and reviewed by a human maintainer, and synced here as clean, verified releases. Every release is gated by automated static/ACL checks, BPF compatibility verification (`0` externs / `0` CO-RE relocations for stock builds), repeatable wire-level tests against a stock OpenWrt 25.12.6 kernel (non-BTF, no `kallsyms`, no `nf_conntrack_timestamp` in QEMU), and live router validation on a Linux/OpenWrt kernel with optional components enabled (BTF, `kallsyms`, and `nf_conntrack_timestamp`) to ensure compatibility across both tiers.

Constructive bug reports (with logs/repro steps), hardware compatibility reports, and feature requests are welcome in GitHub Issues. Non-constructive criticism or drive-by complaints about development style will be closed without engagement.

### Install on OpenWrt 25.12+ (`aarch64_generic` & `x86_64`)

Install from the signed `apk` v3 package feed (no `--allow-untrusted`, preserved across `sysupgrade`):

```sh
uclient-fetch -O - https://modest-proposal.github.io/FPE-Flow-Policy-Engine/setup.sh | sh
```

To register the feed without installing yet, pass `--feed-only` (`... | sh -s -- --feed-only`). Manual `.apk` downloads and checksums are on the [Releases page](https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine/releases).

