# Changelog

All notable changes to Flow Policy Engine (`fpe` and `luci-app-fpe`) are documented in this file.

## [0.2.6] — 2026-12-26

- Restored the OpenWrt Settings response when reading the nDPI profile. The web interface can display packet inspection options and kernel capabilities again.
- The stock OpenWrt test now reports a failed Settings or metrics request directly, before checking individual fields.
- The optional Linux interface package and downloads are now named `fpe-web-ui`. Install it alongside the `fpe` engine. Existing commands and systemd overrides still use `fpe-web`.

## [0.2.5] — 2026-12-25

### OpenWrt Architecture Coverage & Package Feed
- **100% OpenWrt 25.12 ARM64 + `x86_64` APK matrix:** Added official signed SDK builds for `aarch64_cortex-a53` (MediaTek Filogic / Qualcomm IPQ807x: OpenWrt One, Flint 2, BPI-R3/R4, E8450), `aarch64_cortex-a72` (Raspberry Pi 4), and `aarch64_cortex-a76` (Raspberry Pi 5) alongside `aarch64_generic` and `x86_64`.
- **Upgraded OpenWrt feed landing page & Build Index:** Replaced the minimal feed stub with a light/dark-adaptive landing page featuring copy-to-clipboard Quick Setup / Manual Setup / Clean Uninstall commands and an **OpenWrt 25.12 Build Index** (`cat /etc/apk/arch` guidance with explicit big.LITTLE SoC notes so NanoPi R6S/R4S users pick `aarch64_generic`).
- **Release checksum integrity:** Hardened `SHA256SUMS.txt` release uploads with an optimistic merge and post-upload verification loop across parallel release workflows.

### Engine, RPC & Reliability
- **`fped --version` (`-V`):** Added version/revision/libnDPI provenance output to the daemon CLI and updated the CLI manual.
- **Bridge-recreation recovery:** Reset the multi-upload `lan_domain` bridge latch in `tc_backend` when zero LAN upload hooks remain attached so recreating `br-lan` at runtime reattaches cleanly without an `EXDEV` lockout while preserving cross-bridge isolation.
- **Bounded string handling:** Replaced all remaining `strcpy()` calls in `fpe/src/` with length-checked `snprintf()`.
- **System Readiness preflight checks:** Surfaced Firewall flow-offloading detection, per-queue CAKE DSCP `wash` detection, and CAKE presence inside `settings` and `queue_stats` (both OpenWrt `fpe-rpc.uc` and standalone `fpe-web`) with zero new RPC methods or ACL grants.

### LuCI & Web Interface
- **System Readiness banners & CAKE `diffserv3`/`4`/`8` parity:** Settings and Live Flows now alert immediately when Firewall flow offloading or CAKE DSCP wash is active; Queue Statistics displays a `DSCP wash active` pill and supports `diffserv3`, `diffserv4`, and `diffserv8` tin tables.
- **Rules & Live Flows UX polish:** Added 4 one-click Quick Rule Templates in the New Rule wizard, removed redundant blocking `confirm()` dialogs on routine Step 3 rule apply and staged priority apply, improved Flow Inspector focus restoration across 3-second polling redraws, and fixed standalone `fpe-web` displaying `Web interface` instead of `LuCI interface Unavailable`.
- **Clean CSS architecture:** Migrated the 80-line inline `<style>` block from `liveflows.js` into `fpe.css` using light/dark semantic CSS tokens (`0` hardcoded hex colors left in JS) and unified all stylesheet cache-busters (`?v=39`).
- **Community & security docs:** Added `SECURITY.md`, `CODE_OF_CONDUCT.md`, structured GitHub Issue templates, and scrubbed stale private references from `ndpi-profile.uc`.

## [0.2.4] — 2026-12-23

### Features & Improvements
- **DSCP Mirror Mode (default ON, early-mark capable):** When an unmatched or guessed flow carries a non-zero external DSCP mark in one direction (such as PlayStation/game-server inbound `CS4`) and `CS0` in the opposite direction, FPE mirrors that DSCP onto the `CS0` direction so CAKE shapes both directions cleanly. Works on both stock TCX (userspace-triggered on the first marked packet) and early-mark `mark_ct.bpf.o` (in-kernel per-flow LRU latch). Explicit rules and `observe` rules always take precedence, and `strict_wash` overrides `dscp_mirror`.
- **OpenWrt 25.12 `x86_64` APK builds:** Enabled the `x86_64` OpenWrt 25.12 SDK build matrix and signed `gh-pages` APK feed publishing alongside `aarch64_generic` and `luci-app-fpe`.
- **Linux packaging cleanup:** Separated standalone `fpe-web` into its own `fpe-web-<ver>-linux-<arch>.tar.gz` and `.deb` packages, stripped non-OpenWrt user-space binaries (`fped`, `fpe-performance`), unified Debian package naming (`<pkg>-<ver>-linux-<arch>.deb`), and merged `SHA256SUMS.txt` cleanly across Linux and OpenWrt release assets.

### Bug Fixes
- **Live Flows LAN-capture DSCP clarity:** On LAN-side capture (`br-lan`), upload packets are observed before WAN egress TC-BPF marking; Live Flows now prefers non-zero observed DSCP for tin calculation, shows active marking cues (`Marking <DSCP>` / `Mirroring <DSCP>` with `· ↑ WAN egress` tooltip instead of internal `Applied` writer status), and omits redundant `unchanged` suffixes on unmatched/observe rows.
- **One-shot FPE-only upgrades in `setup.sh`:** Re-running the signed-feed `setup.sh` script now upgrades existing `fpe` and `luci-app-fpe` installations (`apk upgrade fpe luci-app-fpe`) without touching unrelated OpenWrt base packages.
- **Clean LuCI version display:** Stripped the `-r1` APK release suffix from LuCI's installed version header (keeping `-r2+` for packaging revisions) so public releases display `0.2.4` instead of `0.2.4-r1`.

## [0.2.3] — 2026-12-22

### OpenWrt Packaging & Resilience
- **`sysupgrade` policy preservation:** Ship `/lib/upgrade/keep.d/fpe` (`/etc/fpe/`) in the `fpe` APK so `/etc/fpe/policy.json` and any custom `/etc/fpe/` profiles survive OpenWrt `sysupgrade` automatically alongside `/etc/config/fpe`.
- **Dynamic WAN / PPPoE reconnect self-healing:** Register `procd_add_interface_trigger "interface.*.up"` in `/etc/init.d/fpe` for watched WAN/PPPoE logical interfaces (skipping `wan6`/DHCPv6 alias churn and deduplicating per netdev) so TC BPF hooks reattach automatically after PPPoE redials or interface bounces.
- **Community build documentation:** Documented flow-offloading requirement, recommended `sqm-scripts` (`nowash`) shaper pairing vs. conflicting QoS tools, 256 MiB+ RAM target, PPPoE reload triggers, and `sysupgrade` preservation in `fpe/README.md`.

## [0.2.2] — 2026-12-22

### Features & Improvements
- **Recent Flows enabled by default (`256` flows, `300s` TTL):** Recent Flows now ships enabled out of the box with a low-memory startup guard and runtime OOM fallback. If disabled or degraded due to memory pressure, LuCI displays an amber status banner and `fpe-web` exposes matching `recent_fallback` metadata (with `POST`-only `/api/rpc`).
- **Configurable global follow-up DSCP inheritance window (`retention_seconds`):** Exposed `option retention_seconds` (1–3,600 s) in `/etc/config/fpe`, `FPE_RETENTION_SECONDS` in `fped`, and the LuCI Settings UI, lowering the default reconnect inheritance window from `30s` to `15s` while keeping per-rule overrides intact.
- **Parallel build & test acceleration:** Auto-scale `NDPI_BUILD_JOBS` via `nproc` in `fpe/openwrt/Makefile` and default `stock-qemu-layer3.py` to 4 vCPUs / 1024 MiB RAM.

### Bug Fixes
- **LuCI Settings hero card & service restart:** Fixed the Settings hero card reading `runtime.effective` and `runtime.marking` (with `runtime.tc_bpf` fallback) instead of a nonexistent `runtime.running` field, omitted disabled `retention_seconds` inputs on save, and added `restart` to the `luci.fpe service` allowlist in `fpe-rpc.uc`.
- **Clean public build version formatting:** Format `FPE_BUILD_VERSION` as `$(PKG_VERSION)` when `PKG_RELEASE=1` (e.g., `0.2.2` instead of `0.2.2-r1`), keeping `fpe` and `luci-app-fpe` aligned at `0.2.2`.

## [0.2.1] — 2026-12-21

### Security & Hardening
- **Pre-DPI conntrack admission & flood isolation:** Gate flow creation on conntrack confirmation before allocating `libnDPI` state (`ndpi_flow_malloc()` / `ndpi_detection_process_packet()`), backed by a bounded waiting pool, per-tuple cooldowns, and a rotating-miss budget. Fixes a `v0.2.0` `SIGSEGV` crash under concurrent legitimate traffic + high-rate rotating-tuple floods.
- **Unprivileged runtime & least-privilege boundaries:** Package `fpe` with `USERID:=fpe:fpe`, drop `fped` to `fpe:fpe` retaining only `CAP_NET_ADMIN` + `CAP_BPF` with `NoNewPrivs=1`, move runtime status output into private `/var/run/fpe-native/enforcement.json`, and enforce `SO_PEERCRED` peer checks plus `O_NOFOLLOW`/ownership symlink guards on runtime files and sockets.
- **Standalone CMake binary hardening:** Add `FPE_HARDENING` (default `ON`) enabling `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2` (optimized builds), PIE, and Full RELRO (`-Wl,-z,relro,-z,now`) for `fped` and `fpe-performance` without conflicting with OpenWrt SDK or BPF clang flags.
- **Defense-in-depth fixes:** Replace shell-interpolated `tc` execution in `queue-stats.uc` with argv-based execution, enforce strict allowlist validation on `native_worker_cpus` / `native_writer_cpus` at both RPC and init boundaries, cap `parse_packet()` VLAN tag traversal at 2 tags (matching TC BPF), and raise `existing_status()` read preflight to 32 KiB for 8-worker status JSON.

### Performance
- **Static early-marking DPI bypass:** Reuse `early_compile()`'s precedence-sound unshadowed rule table in `native_dpi` (single-worker and parallel paths). Confirmed flows matching a static early-marking rule (IPv4/IPv6 exact or CIDR, port ranges, TCP/UDP, or confirmed LAN `device` MAC) bypass `ndpi_flow_malloc()` and `ndpi_detection_process_packet()` completely while immediately installing bidirectional TC BPF `decisions` entries (preserving stock-kernel WAN download DSCP marking) and reporting cleanly in Live Flows and Evidence. Shadowed rules continue running full `libnDPI`.

### Benchmarks (`v0.2.0` -> `v0.2.1`)

All measurements were collected in a reproducible isolated Linux network-namespace fixture (Release build, `FPE_HARDENING=ON`, `FPE_BUILD_BPF=ON`, `FPE_BUILD_MARK_CT=ON`, `FPE_NATIVE_PARALLEL=ON`, 3 repeats per scenario; values are **median (min–max)**).

#### 1. Security Hardening & Flood Isolation (`v0.2.0` vs. `v0.2.1` pre-bypass integration)

| Scenario | Build | CPU (ms) | Peak RSS (MiB) | Netlink Sends (`mnl_sendto`) | Classified | Skips | Drops |
|---|---|---:|---:|---:|---:|---:|---:|
| Accepted DNS/53 (128 flows, 1w) | `v0.2.0` | 22.8 (22.7–23.5) | 18.1 (18.1–18.1) | 128 | 128 | 0 | 0 |
| Accepted DNS/53 (128 flows, 1w) | `v0.2.1` | 22.9 (22.7–22.9) | 18.4 (18.4–18.4) | 128 | 128 | 0 | 0 |
| Accepted DNS/53 (128 flows, 2w) | `v0.2.0` | 34.8 (34.6–35.9) | 28.9 (28.9–28.9) | 256 | 128 | 0 | 0 |
| Accepted DNS/53 (128 flows, 2w) | `v0.2.1` | 35.6 (35.5–35.7) | 29.2 (29.1–29.2) | 256 | 128 | 0 | 0 |
| Rejected 1-tuple flood (20k frames, 1w) | `v0.2.0` | 49.5 (49.3–52.2) | 17.7 (17.6–17.7) | 10,000 | 0 | 0 | 0 |
| Rejected 1-tuple flood (20k frames, 1w) | `v0.2.1` | **23.0** (22.3–23.3) | 18.0 (17.9–18.0) | **6** (-99.94%) | 0 | 0 | 0 |
| Rejected 4,096-tuple flood (20k frames, 1w) | `v0.2.0` | 47.8 (46.2–48.8) | 29.4 (29.4–29.4) | 8,192 | 0 | 0 | 0 |
| Rejected 4,096-tuple flood (20k frames, 1w) | `v0.2.1` | **25.6** (23.4–27.0) | **18.1** (-11.3 MiB) | **1,004** (-87.7%) | 0 | 0 | 0 |
| Flood coexistence (64 DNS/53 + 20k 4,096-tuple flood, 1w) | `v0.2.0` | *`SIGSEGV` crash* | *crash* | *crash* | *crash* | *crash* | *crash* |
| Flood coexistence (64 DNS/53 + 20k 4,096-tuple flood, 1w) | `v0.2.1` | **25.1** (24.4–26.3) | **18.4** (18.4–18.4) | 1,092 | **56 / 64** (43–57) | 0 | 0 |

#### 2. Static Early-Marking DPI Bypass (High-Churn Static-Marked Host)

Simulated static-marked NAS/torrent host (`192.0.2.0/24`, UDP Bulk CS1 `dscp=8`, **1,024 flows × 16 packets** = 16,384 opaque UDP packets):

| Mode | Build | CPU (ms) | Peak RSS (MiB) | `ndpi_flow_malloc` | `ndpi_detection_process_packet` | Verdicts Installed | Drops |
|---|---|---:|---:|---:|---:|---:|---:|
| 1-worker | pre-bypass (`main`) | 39.5 (35.7–51.7) | 20.0 (20.0–20.0) | 1,024 | 12,288 | 1,024 | 0 |
| 1-worker | `v0.2.1` (bypass) | **31.2** (30.5–31.3) | 20.0 (19.9–20.0) | **0** (-100%) | **0** (-100%) | 1,024 | 0 |
| 2-worker | pre-bypass (`main`) | 52.7 (52.6–53.2) | 30.7 (30.7–30.8) | 1,024 | 12,288 | 1,024 | 0 |
| 2-worker | `v0.2.1` (bypass) | **43.4** (42.7–44.3) | 30.8 (30.8–30.8) | **0** (-100%) | **0** (-100%) | 1,024 | 0 |

*(With 1,024 static-marked flows concurrently active in a 4-packet/flow burst, Peak RSS also drops by **-0.5 MiB** on both 1-worker `20.5 → 20.0 MiB` and 2-worker `31.3 → 30.8 MiB`, eliminating the ~2.5 KiB `ndpi_flow_struct` allocation per flow. Live stock-kernel `fpe-mark.bpf.o` verification confirmed 16/16 LAN upload + 16/16 WAN download replies marked DSCP 8 with 0 `libnDPI` allocations or inspections.)*

## [0.2.0] — Initial Public Release

- Direct embedded pinned `libnDPI` (`c8443f9747efa204fe8673f1fae99f462267d1f5`) with native TC BPF/TCX DSCP enforcement (`fpe-mark.bpf.o` stock default + optional enhanced `mark_ct.bpf.o` bidirectional early marking).
- Stock OpenWrt 25.12.6 out-of-the-box support with zero enhanced-only dependencies (`libbpf1`, `libc`, `libjson-c5`, `libmnl0`), `libmnl` conntrack integration, and pure Linux `TPACKET_V3` capture (zero `libpcap` dependency).
- Policy v2 with IPv4/IPv6 exact and CIDR matching, port ranges, precedence-sound early-marking compilation, and BPF linear fast path.
- Modern offline `luci-app-fpe` UI (`Apache-2.0`): Live Flows (17 DPI columns, directional DSCP, Inspector, Recent Flows), Rules (drag-and-drop minimal-diff priority reordering, early-marking eligibility cues), CAKE Queues, Settings, demand-driven diagnostics, on-demand native DPI evidence capture (Start/Stop/Resume/Download/Delete), and timed performance reports.
- Complete first-party licensing (`GPL-2.0-or-later` / `GPL-3.0-or-later` effective binary with static `libnDPI`, `Apache-2.0` for `luci-app-fpe`) and `THIRD-PARTY-NOTICES.md`.
