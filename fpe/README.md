# Flow Policy Engine

`fped` embeds pinned upstream `libnDPI` directly (`c8443f9747efa204fe8673f1fae99f462267d1f5`) and enforces DSCP policy on modern Linux, including OpenWrt, using Linux conntrack identity and TC BPF/TCX (`bpf/mark.bpf.c`, `bpf/pair.bpf.c`). Legacy `nDPId` distributor ingestion, `fpe-live` collector snapshots, and FPE nftables enforcement have been retired.

## Build and test

Use a C compiler, CMake, pkg-config, clang (with the BPF target), a pinned static `libnDPI` install prefix (`FPE_NDPI_ROOT`), and the `json-c`, `libmnl`, and `libbpf` development headers. Build on a workstation or in an ARM64 Linux container for the R6S.

```sh
cmake -S fpe -B build -DCMAKE_BUILD_TYPE=Release \
  -DFPE_NDPI_ROOT=/path/to/ndpi-install \
  -DFPE_BPF_CLANG=/usr/bin/clang
cmake --build build
ctest --test-dir build --output-on-failure
```

CMake builds `fped`, `fpe-performance`, `fpe-mark.bpf.o`, `fpe-pair.bpf.o`, and (when `-DFPE_BUILD_MARK_CT=ON`) `mark_ct.bpf.o` from `bpf/mark.bpf.c`, `bpf/mark_ct.bpf.c`, `bpf/pair.bpf.c`, `bpf/mark.h`, `bpf/early.h`, and `bpf/ct_lookup.h`. Active native tests live under `fpe/tests/`, and `ctest --test-dir build --output-on-failure` runs the unprivileged host test suite (policy validation, compiled matcher parity, IPv6/L3 parsing, retention, PCAP replay, and stock BPF object checks).

## Native CLI and validation

`fped` captures Ethernet frames with Linux `AF_PACKET` and `TPACKET_V3`, classifies them with `libnDPI` and writes DSCP verdicts into the TC BPF decision map (`bpf/mark.bpf.c`). Only parallel capture uses eBPF fanout.

Offline `--native-replay` accepts classic Ethernet PCAP 2.4 in either byte order with microsecond or nanosecond timestamps. Each captured record can contain up to 65,568 bytes. Convert PCAPNG files to classic PCAP before replay.

```sh
# Validate a JSON policy or native libnDPI profile without touching running enforcement
fped --check-policy /etc/fpe/policy.json
fped --check-native-profile /etc/fpe/native-profile.json

# Foreground native enforcement (example; run `fped --help` for full options)
fped --policy /etc/fpe/policy.json --wan-interface eth1 \
  --native-capture br-lan --native-capture-side lan --native-conntrack-mode standard \
  --native-workers 2 --native-fanout-object /usr/lib/bpf/fpe-pair.bpf.o \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o --conntrack-zone 0
```

See [docs/fped-cli.md](../docs/fped-cli.md) and `fped --help` for detailed runtime flags, CPU placement, conntrack admission modes (`standard` vs `timestamp`), and native query socket options (`--native-flow-socket`, `--native-recent-flows`, `--native-recent-ttl`).

### Policy format and follow-up inheritance

`fped` compiles FlowDSCP v2 JSON policies (`/etc/fpe/policy.json`, up to 64 rules and 512 condition nodes) with numeric priorities, optional `tags` metadata, nested `all`/`any`/`not` logic, IPv4/IPv6 `cidr` subnet matching, and `preserve` protection (`"nonzero"` or explicit DSCP codepoints checked against packet DSCP in TC BPF). Lower priority numbers match first; rules with `null` DSCP observe without marking.

Follow-up DSCP inheritance (`retain` / `retain_seconds`, 1–3,600 s; configurable global default `retention_seconds`, default 15 s) keeps eligible exact wire keys provisional across conntrack DESTROY until confirmed, replaced, or expired. For SNAT, only the original LAN ingress key is retained (and withdrawn if the flow is superseded). Clean TC BPF restart handoff restores eligible confirmed decisions after a clean native restart when conntrack supplies a matching birth timestamp.

## Stock OpenWrt default vs. optional enhanced capabilities

`fpe` and `luci-app-fpe` carry **zero enhanced-only APK dependencies** and zero dependencies on `ndpid`, `ndpid-service`, `fpe-live`, `Netify`, or `nftables-json`.

- **Stock OpenWrt 25.12.6 default (`early_marking='0'`, `native_conntrack_mode='standard'`):** Works on unmodified stock OpenWrt kernels (`CONFIG_DEBUG_INFO_BTF=n`, `CONFIG_KALLSYMS=n`, no `nf_conntrack_timestamp`). `fpe-mark.bpf.o` and `fpe-pair.bpf.o` have zero externs and zero CO-RE relocations, and stock `fpe-mark.bpf.o` already performs Packet #1 LAN-upload early marking for eligible flat static/header IPv4/IPv6 rules (exact MAC, exact/CIDR IPs, exact/ranged ports).
- **Optional enhanced kernel capabilities (`early_marking='1'`, `native_conntrack_mode='timestamp'`):** On kernels with readable `/sys/kernel/btf/vmlinux`, `/sys/kernel/btf/nf_conntrack`, and `/proc/kallsyms`, enabling `early_marking='1'` loads `mark_ct.bpf.o` to add Packet #1 marking on confirmed IPv4 SNAT and routed IPv6 WAN replies (falling back cleanly to stock `fpe-mark.bpf.o` with `early_reason="missing_capability"` on stock kernels). On kernels with `net.netfilter.nf_conntrack_timestamp=1` and `nf_conntrack_acct=1`, `native_conntrack_mode='timestamp'` enables birth-timestamp conntrack admission and restart handoff.

### Strict DSCP wash (off by default)

Enable **Wash unregistered DSCP marks** in LuCI Settings, set `option strict_wash '1'` on OpenWrt, or pass `--tc-strict-wash` on Linux. On both upload and download, FPE clears non-zero DSCP to CS0 on supported IPv4 and IPv6 TCP/UDP packets with a missing or expired decision. ECN is preserved. Active Observe decisions exempt traffic, and Mark rules still honor their preserve masks. DPI-dependent exclusions take effect only once registered, so initial packets can be washed.

Leave SQM/CAKE wash off to keep FPE's marks. Later shaper rules can still override them. Changing strict mode invalidates the previous restart handoff. Live Flows shows observed external DSCP. The **Washed to CS0** counter reports successful rewrites across flows and overlaps with misses and expirations.

## OpenWrt service

The `fpe` APK (`aarch64_generic` and `x86_64`) provides the `fped` and `fpe-performance` binaries, compiled BPF objects (`/usr/lib/bpf/fpe-mark.bpf.o`, `/usr/lib/bpf/fpe-pair.bpf.o`, `/usr/lib/bpf/mark_ct.bpf.o`), native profile catalog (`/usr/share/ucode/fpe/ndpi-profile.uc`), upstream `libnDPI` provenance (`/usr/share/fpe/COPYING-nDPI`, `/usr/share/fpe/ndpi-provenance.txt`), and its OpenWrt `procd` service.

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
- **Hardware & RAM target:** Recommended for 64-bit ARM (`aarch64_generic`, `aarch64_cortex-a53` / MediaTek Filogic & IPQ807x, `aarch64_cortex-a72` / Raspberry Pi 4, `aarch64_cortex-a76` / Raspberry Pi 5) or `x86_64` routers with **256 MiB+ RAM** (~18–31 MiB RSS for 1–2 workers; Recent Flows automatically caps or disables itself under low-memory conditions).
- **Dynamic WAN / PPPoE reconnects:** `service_triggers` registers `interface.*.up` procd reload triggers for watched WAN/PPPoE interfaces so TC BPF hooks automatically reattach after PPPoE redials or interface bounces.
- **`sysupgrade` survival:** `/etc/config/fpe` (`conffiles`) and `/etc/fpe/` (`/lib/upgrade/keep.d/fpe`, preserving `policy.json` and any custom profiles) are automatically backed up across OpenWrt `sysupgrade`.

## LuCI (`luci-app-fpe`)

Install `luci-app-fpe` alongside `fpe` and open **Network → Flow Policy Engine** (and **Status → Queue Statistics**). For non-OpenWrt Linux hosts without LuCI, see the [`fped` CLI manual](../docs/fped-cli.md).

- **Live Flows**: queries `fped`'s native flow socket directly using demand-driven compact projection (`native_projection`), global filtering and ranking before pagination, stale-data navigation on transient query errors, per-flow Inspector (`nativeDetail`), active transport payload transfer rates, observed directional packet DSCP, opt-in bounded Recent Flows, and native on-demand **DPI evidence recording** (Start, Stop, Resume, Download, Delete; independent of Live Flows queries).
- **Rules**: edits `/etc/fpe/policy.json`, validates candidates with `fped --check-policy`, and reloads running enforcement on apply. Supports numeric priorities (10-step defaults, minimal-diff direct moves), rule tags, nested logic, IPv4/IPv6 CIDR matching, read-only early-marking eligibility/shadowing cues, and flow-based rule drafting.
- **Settings**: provides `fpe` service/boot controls, native DPI runtime settings (capture interface, capture side, conntrack admission mode, optional enhanced bidirectional early marking, worker count, ring budget, capture ring retirement timeout `2–20 ms`, CPU affinity, native query socket, on-demand evidence toggle, Recent Flows capacity/TTL), FPE-managed native `libnDPI` JSON profile (`/etc/fpe/native-profile.json`, validated with `fped --check-native-profile`), TC BPF LAN/WAN marking interface selection, native timed performance captures (`fpe-performance`), and demand-driven protocol-2 diagnostics (`SIGUSR1` on expand only).

## Build the OpenWrt APKs

Use an OpenWrt 25.12 SDK for your target architecture (e.g., `armsr/armv8` or `rockchip/armv8` for `aarch64_generic`, or `x86/64` for `x86_64`). The staging script deterministically replaces only the owned package files for `fpe` and `luci-app-fpe`.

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

### OpenWrt 25.12 Build Index (Choosing the Right APK)

The signed feed (`setup.sh`) detects your router's architecture automatically via `/etc/apk/arch`. For manual APK downloads, run `cat /etc/apk/arch` on the router and match it directly — **do not pick by CPU core marketing name**. Heterogeneous big.LITTLE SoCs such as the NanoPi R6S (RK3588S: A76+A55) and NanoPi R4S (RK3399: A72+A53) use `aarch64_generic`, *not* `aarch64_cortex-a76` or `aarch64_cortex-a72`.

| `/etc/apk/arch` | OpenWrt Targets | Example Hardware | Release Package |
| --- | --- | --- | --- |
| `aarch64_generic` | `rockchip/armv8`, `armsr/armv8`, big.LITTLE & generic ARM64 | NanoPi R4S / R5S / R6S, Orange Pi 5, ARM64 VMs | `fpe-*-openwrt-aarch64_generic.apk` |
| `aarch64_cortex-a53` | `mediatek/filogic`, `qualcommax/ipq807x`, `ipq60xx` | OpenWrt One, GL.iNet Flint 2, Banana Pi R3/R4, E8450 | `fpe-*-openwrt-aarch64_cortex-a53.apk` |
| `aarch64_cortex-a72` | `bcm27xx/bcm2711`, `mvebu/cortexa72` | Raspberry Pi 4 / CM4, Ten64 | `fpe-*-openwrt-aarch64_cortex-a72.apk` |
| `aarch64_cortex-a76` | `bcm27xx/bcm2712` | Raspberry Pi 5 / CM5 (homogeneous A76 only) | `fpe-*-openwrt-aarch64_cortex-a76.apk` |
| `x86_64` | `x86/64` | Intel/AMD mini-PCs (N100, J4125), x86_64 VMs | `fpe-*-openwrt-x86_64.apk` |
| `noarch` (all) | All OpenWrt 25.12+ targets | LuCI web interface (install with matching `fpe`) | `luci-app-fpe-*-openwrt-all.apk` |

### Clean install, upgrade, rollback, and stock QEMU verification

- **Signed OpenWrt 25.12 `apk` feed (recommended):**
  ```sh
  uclient-fetch -O - https://modest-proposal.github.io/FPE-Flow-Policy-Engine/setup.sh | sh
  ```
  Installs the ECDSA P-256 public key (`/etc/apk/keys/fpe-feed.pem`), registers `/etc/apk/repositories.d/fpe.list` for your architecture (`/etc/apk/arch`), adds both to `/etc/sysupgrade.conf`, runs `apk update`, and installs or upgrades `fpe` and `luci-app-fpe` without `--allow-untrusted`.
- **Upgrading FPE only:** Re-run `setup.sh` or run:
  ```sh
  apk update && apk upgrade fpe luci-app-fpe
  /etc/init.d/fpe restart
  ```
  This upgrades only FPE packages (and any dependency explicitly required by FPE) without touching unrelated OpenWrt base packages. `/etc/config/fpe` and `/etc/fpe/policy.json` are preserved across upgrades.
- **Manual local APK install on OpenWrt 25.12:**
  ```sh
  apk update
  apk add --allow-untrusted --force-non-repository /tmp/fpe-<version>-openwrt-<arch>.apk /tmp/luci-app-fpe-<version>-openwrt-all.apk
  ```
  Then open **LuCI → Network → Flow Policy Engine** and click **Enable & Start FPE** (or configure `fpe.main`, run `/etc/init.d/fpe check_runtime`, and run `/etc/init.d/fpe enable && /etc/init.d/fpe start`).
- **Rollback:** Pin the previous version from the signed feed (e.g., `apk add fpe=<old-ver> luci-app-fpe=<old-ver>`) or install preserved local APKs in one transaction, then run `/etc/init.d/fpe restart`.
- **Safe to try & clean uninstall:** FPE makes zero permanent changes to your firewall, routing tables, or SQM/CAKE configuration; stopping `fpe` immediately detaches all TC BPF hooks. To remove FPE completely (including the signed feed):
  ```sh
  /etc/init.d/fpe stop
  /etc/init.d/fpe disable
  apk del luci-app-fpe fpe
  rm -f /etc/apk/repositories.d/fpe.list /etc/apk/keys/fpe-feed.pem
  sed -i '\|/etc/apk/keys/fpe-feed\.pem|d; \|/etc/apk/repositories\.d/fpe\.list|d' /etc/sysupgrade.conf
  rm -rf /etc/fpe /etc/config/fpe   # optional: delete saved rules and UCI config
  ```
- **Repeatable Layer 3 stock OpenWrt 25.12.6 QEMU verification:**
  ```sh
  python3 fpe/tests/stock-qemu-layer3.py \
    --fpe-apk /path/to/fpe-<version>-openwrt-aarch64_generic.apk \
    --luci-apk /path/to/luci-app-fpe-<version>-openwrt-all.apk
  ```
  Boots an unmodified stock OpenWrt 25.12.6 `armsr/armv8` initramfs image in QEMU (`hvf`/`kvm`/TCG), verifies stock non-BTF kernel properties, installs the supplied APKs, and executes Cases 1–4 plus 6/6 Packet #1 LAN-upload wire marking checks.
