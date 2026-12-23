# Flow Policy Engine

`fped` embeds pinned upstream `libnDPI` directly (`c8443f9747efa204fe8673f1fae99f462267d1f5`) and enforces DSCP policy on modern Linux, including OpenWrt, using Linux conntrack identity and TC BPF/TCX (`bpf/mark.bpf.c`, `bpf/pair.bpf.c`). Legacy `nDPId` distributor ingestion, `fpe-live` collector snapshots, and FPE nftables enforcement have been retired (#171–#174, #179).

## Build and test

The [native Linux lifecycle](experimental/tc/native-lifecycle.md) covers the standalone CMake build, preflight, foreground operation, and native OpenWrt packaging.

Use a C compiler, CMake, pkg-config, clang (with the BPF target), a pinned static `libnDPI` install prefix (`FPE_NDPI_ROOT`), and the `json-c`, `libmnl`, and `libbpf` development headers. Build on a workstation or in an ARM64 Linux container for the R6S.

```sh
cmake -S fpe -B build -DCMAKE_BUILD_TYPE=Release \
  -DFPE_NDPI_ROOT=/path/to/ndpi-install \
  -DFPE_BPF_CLANG=/usr/bin/clang
cmake --build build
```

CMake builds `fped`, `fpe-performance`, `fpe-mark.bpf.o`, `fpe-pair.bpf.o`, and (when `-DFPE_BUILD_MARK_CT=ON`) `mark_ct.bpf.o` from `bpf/mark.bpf.c`, `bpf/mark_ct.bpf.c`, `bpf/pair.bpf.c`, `bpf/mark.h`, `bpf/early.h`, and `bpf/ct_lookup.h`. Active native tests live under `fpe/tests/` and `fpe/experimental/tc/`; retired distributor/collector/nftables fixtures are preserved under `archive/tests/`.

## Native CLI and validation

`fped` captures Ethernet frames with Linux `AF_PACKET` and `TPACKET_V3`, classifies them with `libnDPI` and writes DSCP verdicts into the TC BPF decision map (`bpf/mark.bpf.c`). Only parallel capture uses eBPF fanout.

Offline `--native-replay` accepts classic Ethernet PCAP 2.4 in either byte order with microsecond or nanosecond timestamps. Each captured record can contain up to 65,568 bytes. Convert PCAPNG files to classic PCAP before replay.

```sh
# Validate a JSON policy or native libnDPI profile without touching running enforcement
fped --check-policy /etc/fpe/policy.json
fped --check-native-profile /etc/fpe/native-profile.json

# Foreground native enforcement (example; see experimental/tc/native-lifecycle.md for full options)
fped --policy /etc/fpe/policy.json --wan-interface eth1 \
  --native-capture br-lan --native-capture-side lan --native-conntrack-mode standard \
  --native-workers 2 --native-fanout-object /usr/lib/bpf/fpe-pair.bpf.o \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o --conntrack-zone 0
```

See [native-lifecycle.md](experimental/tc/native-lifecycle.md), [native-workers/enforcement.md](experimental/native-workers/enforcement.md), and [native-flow-query.md](experimental/tc/native-flow-query.md) for detailed runtime flags, CPU placement, conntrack admission modes (`standard` vs `timestamp`), and native query socket options (`--native-flow-socket`, `--native-recent-flows`, `--native-recent-ttl`).

### Policy format and follow-up inheritance

`fped` compiles FlowDSCP v2 JSON policies (`/etc/fpe/policy.json`, up to 64 rules and 512 condition nodes) with numeric priorities, optional `tags` metadata, nested `all`/`any`/`not` logic, IPv4/IPv6 `cidr` subnet matching, and `preserve` protection (`"nonzero"` or explicit DSCP codepoints checked against packet DSCP in TC BPF). Lower priority numbers match first; rules with `null` DSCP observe without marking.

Follow-up DSCP inheritance (`retain` / `retain_seconds`, 1–3,600 s; configurable global default `retention_seconds`, default 15 s) keeps eligible exact wire keys provisional across conntrack DESTROY until confirmed, replaced, or expired. For SNAT, only the original LAN ingress key is retained (and withdrawn if the flow is superseded). Clean TC BPF restart handoff for confirmed decisions ([#135](https://github.com/Modest-Proposal/FPE-nDPI/issues/135)) restores eligible decisions after a clean native restart when conntrack supplies a matching birth timestamp. See the [restart handoff notes](experimental/tc/native-lifecycle.md#controlled-restart-handoff-135).

## Stock OpenWrt default vs. optional enhanced capabilities

`fpe` and `luci-app-fpe` carry **zero enhanced-only APK dependencies** and zero dependencies on `ndpid`, `ndpid-service`, `fpe-live`, `Netify`, or `nftables-json`.

- **Stock OpenWrt 25.12.6 default (`early_marking='0'`, `native_conntrack_mode='standard'`):** Works on unmodified stock OpenWrt kernels (`CONFIG_DEBUG_INFO_BTF=n`, `CONFIG_KALLSYMS=n`, no `nf_conntrack_timestamp`). `fpe-mark.bpf.o` and `fpe-pair.bpf.o` have zero externs and zero CO-RE relocations, and stock `fpe-mark.bpf.o` already performs Packet #1 LAN-upload early marking for eligible flat static/header IPv4/IPv6 rules (exact MAC, exact/CIDR IPs, exact/ranged ports).
- **Optional enhanced kernel capabilities (`early_marking='1'`, `native_conntrack_mode='timestamp'`):** On kernels with readable `/sys/kernel/btf/vmlinux`, `/sys/kernel/btf/nf_conntrack`, and `/proc/kallsyms`, enabling `early_marking='1'` loads `mark_ct.bpf.o` to add Packet #1 marking on confirmed IPv4 SNAT and routed IPv6 WAN replies (falling back cleanly to stock `fpe-mark.bpf.o` with `early_reason="missing_capability"` on stock kernels). On kernels with `net.netfilter.nf_conntrack_timestamp=1` and `nf_conntrack_acct=1`, `native_conntrack_mode='timestamp'` enables birth-timestamp conntrack admission and restart handoff.

### Strict DSCP wash (off by default)

Enable **Wash unregistered DSCP marks** in LuCI Settings, set `option strict_wash '1'` on OpenWrt, or pass `--tc-strict-wash` on Linux. On both upload and download, FPE clears non-zero DSCP to CS0 on supported IPv4 and IPv6 TCP/UDP packets with a missing or expired decision. ECN is preserved. Active Observe decisions exempt traffic, and Mark rules still honor their preserve masks. DPI-dependent exclusions take effect only once registered, so initial packets can be washed.

Leave SQM/CAKE wash off to keep FPE's marks. Later shaper rules can still override them. Changing strict mode invalidates the previous restart handoff. Live Flows shows observed external DSCP. The **Washed to CS0** counter reports successful rewrites across flows and overlaps with misses and expirations.

## OpenWrt service

The `fpe` APK provides the ARM64 `fped` and `fpe-performance` binaries, compiled BPF objects (`/usr/lib/bpf/fpe-mark.bpf.o`, `/usr/lib/bpf/fpe-pair.bpf.o`, `/usr/lib/bpf/mark_ct.bpf.o`), native profile catalog (`/usr/share/ucode/fpe/ndpi-profile.uc`), upstream `libnDPI` provenance (`/usr/share/fpe/COPYING-nDPI`, `/usr/share/fpe/ndpi-provenance.txt`), and its OpenWrt `procd` service.

| Source | Router path |
| --- | --- |
| `openwrt/fpe` | `/etc/init.d/fpe` |
| `openwrt/fpe.config` | `/etc/config/fpe` |
| `openwrt/fpe.keep` | `/lib/upgrade/keep.d/fpe` |
| `openwrt/ndpi-profile.uc` | `/usr/share/ucode/fpe/ndpi-profile.uc` |

The supplied UCI profile is disabled by default and defaults to `dpi_source='native'`, `backend='tc-bpf'`, `native_conntrack_mode='standard'`, and `early_marking='0'`. Legacy UCI keys (`dpi_source != native`, `backend != tc-bpf`, or non-empty `wan_owner`) fail preflight with actionable errors rather than being silently ignored. After editing policy or runtime settings, `/etc/init.d/fpe reload` validates the candidate before restarting. Set `fpe.main.enabled=1` to permit `/etc/init.d/fpe start` and use `/etc/init.d/fpe enable` for boot startup.

### Requirements, Compatibility & `sysupgrade`

- **Flow offloading must be disabled:** Set `flow_offloading=0` and `flow_offloading_hw=0` in `/etc/config/firewall`. Offloaded flows bypass Linux TC ingress and `AF_PACKET`, preventing both DPI classification and DSCP marking.
- **Shaper companions:** `sqm-scripts` (`layer_cake.qos` with `nowash` in `eqdisc_opts`/`iqdisc_opts`) is the simplest drop-in companion. FPE can also work alongside QoS managers such as `qosmate` or `qosify` when they are configured not to interfere with FPE's marking (keep CAKE wash off, disable conflicting DSCP/nftables/`ctinfo` remarking rules, and avoid configurations that flush or replace FPE's `clsact`/TCX hooks).
- **Hardware & RAM target:** Recommended for 64-bit ARM (`aarch64`) or `x86_64` routers with **256 MiB+ RAM** (~18–31 MiB RSS for 1–2 workers; Recent Flows automatically caps or disables itself under low-memory conditions).
- **Dynamic WAN / PPPoE reconnects:** `service_triggers` registers `interface.*.up` procd reload triggers for watched WAN/PPPoE interfaces so TC BPF hooks automatically reattach after PPPoE redials or interface bounces.
- **`sysupgrade` survival:** `/etc/config/fpe` (`conffiles`) and `/etc/fpe/` (`/lib/upgrade/keep.d/fpe`, preserving `policy.json` and any custom profiles) are automatically backed up across OpenWrt `sysupgrade`.

## LuCI (`luci-app-fpe`)

Install `luci-app-fpe` alongside `fpe` and open **Network → Flow Policy Engine** (and **Status → Queue Statistics**). For non-OpenWrt Linux hosts without LuCI, see the [`fped` CLI manual](../docs/fped-cli.md).

- **Live Flows**: queries `fped`'s native flow socket directly using demand-driven compact projection (`native_projection`), global filtering and ranking before pagination, stale-data navigation on transient query errors, per-flow Inspector (`nativeDetail`), active transport payload transfer rates, observed directional packet DSCP, opt-in bounded Recent Flows, and native on-demand **DPI evidence recording** (Start, Stop, Resume, Download, Delete; independent of Live Flows queries).
- **Rules**: edits `/etc/fpe/policy.json`, validates candidates with `fped --check-policy`, and reloads running enforcement on apply. Supports numeric priorities (10-step defaults, minimal-diff direct moves), rule tags, nested logic, IPv4/IPv6 CIDR matching, read-only early-marking eligibility/shadowing cues, and flow-based rule drafting.
- **Settings**: provides `fpe` service/boot controls, native DPI runtime settings (capture interface, capture side, conntrack admission mode, optional enhanced bidirectional early marking, worker count, ring budget, capture ring retirement timeout `2–20 ms`, CPU affinity, native query socket, on-demand evidence toggle, Recent Flows capacity/TTL), FPE-managed native `libnDPI` JSON profile (`/etc/fpe/native-profile.json`, validated with `fped --check-native-profile`), TC BPF LAN/WAN marking interface selection, native timed performance captures (`fpe-performance`), and demand-driven protocol-2 diagnostics (`SIGUSR1` on expand only).

## Active packages vs. retired historical directories

- **Active native packages:** `fpe/` (`fpe` APK) and `fpe/luci/` (`luci-app-fpe` APK).
- **Retired historical / archival directories (not built or required):** `ndpid/` (retired `nDPId` distributor packaging), `archive/` (retired distributor/collector/nftables fixtures and historical records), and `luci/identifier-lookup/` (historical AppFlow/Netify LuCI overlay referenced only by `archive/appflow/`).
- Historical records are preserved separately in [ndpid/README.md](../ndpid/README.md), [archive/README.md](../archive/README.md), [experimental/tc/README.md](experimental/tc/README.md), and the [audit index](../analysis/fpe-backend/tracker/README.md). Public release packaging and licensing remain tracked separately ([#60](https://github.com/Modest-Proposal/FPE-nDPI/issues/60), [#57](https://github.com/Modest-Proposal/FPE-nDPI/issues/57), [#175](https://github.com/Modest-Proposal/FPE-nDPI/issues/175)).
- See [BUILD-LOG.md](BUILD-LOG.md) and [roadmap](design/next-build.md#milestone-tracker).

## Build the OpenWrt APKs

Use the OpenWrt 25.12.6 `rockchip/armv8` SDK for the R6S. The staging script deterministically replaces only the owned package files and supports `fpe` and `luci-app-fpe` (`ndpid` and `ndpid-service` are retired).

```sh
sh fpe/openwrt/stage-sdk.sh /path/to/sdk fpe
sh fpe/openwrt/stage-sdk.sh /path/to/sdk luci-app-fpe
cd /path/to/sdk
./scripts/feeds update base
./scripts/feeds install libjson-c libmnl libbpf flock ucode  # flock/ucode are required only for luci-app-fpe
printf 'CONFIG_PACKAGE_fpe=m\nCONFIG_PACKAGE_luci-app-fpe=m\n' >> .config
make defconfig
make package/fpe/compile package/luci-app-fpe/compile
```

`fpe/openwrt/Makefile` downloads and verifies the pinned upstream `ntop/nDPI` archive (`c8443f9747efa204fe8673f1fae99f462267d1f5`, SHA-256 `866b0bca45051de17dea2c7ab097033ed3499ab2f59ad99cd85bdef45ac89b76`), builds static `libndpi.a` (`--with-only-libndpi`), and installs `/usr/share/fpe/LICENSE`, `/usr/share/fpe/THIRD-PARTY-NOTICES.md`, `/usr/share/fpe/COPYING-nDPI`, and `/usr/share/fpe/ndpi-provenance.txt`. To reuse a prebuilt pinned `libnDPI` prefix in the SDK or CI, pass `FPE_NATIVE_DPI_PREFIX=/path/to/ndpi-install` containing matching `share/fpe/COPYING-nDPI` and `share/fpe/ndpi-provenance.txt` (metadata checks confirm declared source identity, not cryptographic re-verification of prebuilt library contents).

### Clean install, upgrade, rollback, and stock QEMU verification

- **Signed OpenWrt 25.12 `apk` feed (recommended):**
  ```sh
  uclient-fetch -O - https://modest-proposal.github.io/FPE-Flow-Policy-Engine/setup.sh | sh
  ```
  Installs the ECDSA P-256 public key (`/etc/apk/keys/fpe-feed.pem`), registers `/etc/apk/repositories.d/fpe.list` for your architecture (`/etc/apk/arch`), adds both to `/etc/sysupgrade.conf`, runs `apk update`, and installs `fpe` and `luci-app-fpe` without `--allow-untrusted`. Future upgrades use standard `apk update && apk upgrade`.
- **Manual local APK install on OpenWrt 25.12:**
  ```sh
  apk update
  apk add --allow-untrusted --force-non-repository /tmp/fpe-0.2.3-openwrt-aarch64.apk /tmp/luci-app-fpe-0.2.3-openwrt-all.apk
  ```
  Configure `fpe.main` (or use **LuCI → Network → Flow Policy Engine → Settings**), validate with `/etc/init.d/fpe check_runtime`, then run `/etc/init.d/fpe enable && /etc/init.d/fpe start`.
- **Repeatable Layer 3 stock OpenWrt 25.12.6 QEMU HVF clean-install test ([#179](https://github.com/Modest-Proposal/FPE-nDPI/issues/179), [#240](https://github.com/Modest-Proposal/FPE-nDPI/issues/240)):**
  ```sh
  python3 fpe/tests/stock-qemu-layer3.py \
    --fpe-apk /path/to/fpe-0.1.0-r<N>.apk \
    --luci-apk /path/to/luci-app-fpe-0.1.0-r<M>.apk
  ```
  Boots an official unmodified stock OpenWrt 25.12.6 `armsr/armv8` initramfs image in QEMU (`hvf`/`kvm`/TCG), verifies stock non-BTF kernel properties, installs the supplied APKs, and executes Cases 1–4 plus 6/6 Packet #1 LAN-upload wire marking checks.
- **Upgrade:** Preserve the prior known-good `fpe` and `luci-app-fpe` APKs (e.g. under `/root/fpe-rollback-*/`) and record SHA-256 hashes of active configs (`/etc/config/fpe`, `/etc/fpe/policy.json`, `/etc/fpe/native-*-profile.json`, `/etc/config/network`, `/etc/config/firewall`, `/etc/config/qosmate`) before upgrading. Install local APKs in one transaction (`apk add --allow-untrusted --force-non-repository ...`), then run `/etc/init.d/fpe restart` to activate the upgraded `fped` binary (`post-upgrade` runs `--check-native` without restarting the running daemon) and re-check config hashes and TCX attachment (`2/2`). When upgrading from legacy (`r45`/`r65` or `r47`/`r66`), stop and disable `fpe-live` first; `luci-app-fpe` `postinst` cleans dangling `fpe-live` symlinks while preserving `/var/run/fpe-live/evidence`.
- **Rollback:** Install the preserved prior `luci-app-fpe` and `fpe` APKs together with `apk add --allow-untrusted --force-non-repository` (or downgrade `luci-app-fpe` before `fpe`, since `luci-app-fpe` r67+ requires `fpe >= 0.1.0-r48`), then run `/etc/init.d/fpe restart` and verify service health and config hashes.
