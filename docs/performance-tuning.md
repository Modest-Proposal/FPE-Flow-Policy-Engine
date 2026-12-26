# Performance Tuning Guide (High-Power Routers & x86_64)

Flow Policy Engine ships with conservative defaults (`native_workers '1'`, `flow_limit '8192'`, `early_marking '0'`) so it runs reliably on 256 MiB–512 MiB ARM routers out of the box. On higher-power ARM64 appliances (such as RK3588 / NanoPi R6S) and `x86_64` routers (N100, N305, Xeon, multi-gigabit hosts), the profiles below provide **starting points** for tuning worker count, CPU pinning, ring sizing, and early marking. High-rate throughput (500 Mbps–10 Gbps) and loaded-latency figures have **not** yet been formally benchmarked; measure on your own hardware and link before keeping aggressive overrides.

---

## Quick-Reference Starting-Point Profiles

All three profiles are available as policy-neutral presets under **LuCI → Flow Policy Engine → Settings → Hardware Performance Profile** (automatically adapting `early_marking` and `native_conntrack_mode` to your kernel's detected capabilities while preserving your policy options, interfaces, and rules). Treat these as **starting points** — actual capacity depends on connection rate, rule complexity, CPU scheduling, and shaper load.

| Profile | Typical Hardware | `native_workers` | `flow_limit` | `native_ring_blocks` | `native_ring_retire_ms` | `early_marking` |
| --- | --- | --- | --- | --- | --- | --- |
| **Compact Router** | 2–4 cores, 256–512 MiB RAM (OpenWrt One, Flint 2, RPi 4) | `1` | `8192` | — *(1 worker)* | — *(1 worker)* | `0` |
| **Performance Router** | 4–8 cores, 2–8 GiB RAM (NanoPi R6S, Orange Pi 5, RPi 5) | `2` | `16384` | `32` | `6` | `1` *(if BTF available)* |
| **Multi-Gig Appliance** | 4–8+ cores, 4–16 GiB RAM (N100, N305, mini-PCs) | `4` | `32768` | `64` | `4` | `1` *(if BTF available)* |

> **Parallel defaults:** `native_ring_blocks` (default `16`) and `native_ring_retire_ms` (default `20` ms) apply when `native_workers` is `2`–`8`.
>
> **Rule of thumb:** Measure actual interrupt and scheduler load (`/proc/interrupts`, `/proc/softirqs`, `mpstat -P ALL 1` or `top`) before pinning CPUs so FPE workers do not compete with the busiest NIC IRQ or CAKE shaping core.

---

## Key Tuning Knobs

### 1. Parallel DPI Workers (`native_workers`)
- **UCI:** `option native_workers '2'` (range `1`–`8`)
- **CLI (`fped`):** `--native-workers 4 --native-fanout-object /usr/lib/bpf/fpe-pair.bpf.o`
- When `native_workers > 1`, FPE attaches an eBPF symmetric-pair fanout program (`fpe-pair.bpf.o`) so both directions of a flow always land on the same worker ring with zero lock contention.
- **Sizing:** Start with `2` workers for 1–2.5 Gbps and `4` workers for 2.5–10 Gbps. Only move to `6`–`8` workers on 8+ core `x86_64` systems with heavy concurrent flow churn (e.g., thousands of active BitTorrent/QUIC flows).

### 2. CPU Pinning (`native_worker_cpus` & `native_writer_cpus`)
- **UCI:**
  - `option native_worker_cpus '4;5;6;7'` (semicolon-separated CPU lists, one per worker; use `inherit` to leave a worker unpinned)
  - `option native_writer_cpus '2,3'` (CPU list for the main writer/conntrack/query loop)
- **CLI (`fped`):** `--native-worker-cpus '4;5;6;7' --native-writer-cpus '2,3'`
- **Big.LITTLE ARM64 (e.g. RK3588 — cores 0–3 A55, cores 4–7 A76):**
  - Pin NIC IRQs / CAKE on dedicated cores (check `/proc/interrupts`).
  - Pin FPE DPI workers on fast A76 cores (`4;5` or `4;5;6;7` if unused by SQM).
  - Pin the FPE writer on an A55 core (`2` or `3`) that isn't handling WAN/LAN interrupts.
- **x86_64 (homogeneous cores):**
  - Reserve cores `0`–`1` for NIC IRQs and CAKE, put FPE workers on separate physical cores (e.g., `2;3;4;5`), and keep `native_writer_cpus` on a spare core (`6` or `7`). Avoid sharing hyperthread siblings between a heavy DPI worker and a CAKE/IRQ core.

### 3. Capture Ring Depth & Retire Timeout (`native_ring_blocks`, `native_ring_retire_ms`)
- **UCI:**
  - `option native_ring_blocks '64'` (total `TPACKET_V3` blocks across workers; must be `>= native_workers`)
  - `option native_ring_retire_ms '6'` (range `2`–`20` ms)
- **CLI (`fped`):** `--native-ring-blocks 64 --native-ring-retire-ms 6`
- **When to tune:**
  - Increase `native_ring_blocks` if `ring_drops` or `ring_freezes` increments under traffic bursts.
  - Lower `native_ring_retire_ms` (`4`–`6` ms) for faster first-packet classification and tighter DSCP marking latency on fast CPUs; raise slightly (`10`–`15` ms) if you want fewer wakeups on busy low-power cores.

### 4. Flow Table Capacity (`flow_limit`)
- **UCI:** `option flow_limit '16384'` (range `1`–`65536`; default `8192`)
- **CLI (`fped`):** `--flow-limit 16384`
- Increase to `16384` on high-power routers or `32768`–`65536` on `x86_64` gateways serving many LAN hosts or P2P/heavy-fanout workloads. Watch `capacity_skips` in diagnostics—any non-zero value means `flow_limit` is too low for your peak concurrency.

### 5. Early Marking & Static DPI Bypass (`early_marking`)
- **UCI:** `option early_marking '1'`
- **CLI (`fped`):** `--tc-early-object /usr/lib/bpf/mark_ct.bpf.o`
- Requires kernel BTF (`CONFIG_DEBUG_INFO_BTF=y`), `nf_conntrack` BTF, and `tc_upload` + `tc_wan` ingress hooks (standard LAN-capture single/multi-WAN topology).
- **Why it helps:**
  - Header-only rules (ports, IPs/CIDRs, devices) mark packets **directly in TC-BPF on packet 1**—before userspace DPI even wakes up—and bypass `libnDPI` allocation entirely for unshadowed static rules.
  - With `dscp_mirror '1'` (default ON), `mark_ct.bpf.o` also mirrors external DSCP marks in-kernel via a per-flow LRU map so both directions are marked immediately.
- If your kernel lacks BTF, FPE automatically falls back to stock TCX (`fpe-mark.bpf.o`) and logs the reason in `tc_bpf.early_reason`.

### 6. Conntrack Admission Mode (`native_conntrack_mode`)
- **UCI:** `option native_conntrack_mode 'timestamp'` (options: `standard` or `timestamp`)
- **CLI (`fped`):** `--native-conntrack-mode timestamp`
- `standard` works on all stock kernels without sysctl changes.
- On kernels with conntrack timestamping and accounting enabled:
  ```sh
  sysctl -w net.netfilter.nf_conntrack_timestamp=1
  sysctl -w net.netfilter.nf_conntrack_acct=1
  ```
  switching to `timestamp` mode enables birth-timestamp verification on pending admission slots, tightening flow-reuse protection under high connection churn.

### 7. DSCP Mirror Mode & Retention (`dscp_mirror`, `retention_seconds`)
- `option dscp_mirror '1'` (default ON): Mirrors external non-zero DSCP marks (e.g., console/game-server inbound `CS4`) onto `CS0` packets in the opposite direction when no explicit rule matches. Disabled automatically if `strict_wash '1'` is enabled.
- `option retention_seconds '15'` (range `1`–`3600`): Short reconnect inheritance window so rapid tuple reuse (e.g., gaming/VoIP reconnects) inherits its prior DSCP until DPI confirms or withdraws it.

---

## Example OpenWrt Configurations (`/etc/config/fpe`)

### High-Power ARM64 (e.g., NanoPi R6S / RK3588, 1–2.5 Gbps)
```uci
config fpe 'main'
    option enabled '1'
    option backend 'tc-bpf'
    option dpi_source 'native'
    option native_capture 'br-lan'
    option native_capture_side 'lan'
    option native_conntrack_mode 'standard'
    option early_marking '1'
    option strict_wash '0'
    option dscp_mirror '1'
    option native_workers '2'
    option native_ring_blocks '32'
    option native_ring_retire_ms '6'
    option native_worker_cpus '4;5'
    option native_writer_cpus '3'
    option flow_limit '16384'
    option mark_ttl '300'
    option retention '1'
    option retention_seconds '15'
    option native_flow_query '1'
    option native_recent_flows '256'
    option native_recent_ttl '300'
```

### Multi-Gigabit x86_64 Router (4–8+ Cores, 2.5–10 Gbps)
```uci
config fpe 'main'
    option enabled '1'
    option backend 'tc-bpf'
    option dpi_source 'native'
    option native_capture 'br-lan'
    option native_capture_side 'lan'
    option native_conntrack_mode 'timestamp'
    option early_marking '1'
    option strict_wash '0'
    option dscp_mirror '1'
    option native_workers '4'
    option native_ring_blocks '64'
    option native_ring_retire_ms '4'
    option native_worker_cpus '2;3;4;5'
    option native_writer_cpus '6'
    option flow_limit '32768'
    option mark_ttl '300'
    option retention '1'
    option retention_seconds '15'
    option native_flow_query '1'
    option native_recent_flows '512'
    option native_recent_ttl '300'
```

After editing `/etc/config/fpe`, validate and restart:
```sh
/etc/init.d/fpe check_runtime
/etc/init.d/fpe restart
```

---

## Standalone Linux (`systemd`) Tuning

On Debian/Ubuntu or custom Linux routers running `fped.service`, apply equivalent flags via a systemd drop-in (`systemctl edit fped.service`) or `/etc/default/fpe`:

```ini
[Service]
ExecStart=
ExecStart=/usr/sbin/fped \
  --user fpe \
  --policy /etc/fpe/policy.json \
  --native-capture br-lan \
  --native-capture-side lan \
  --native-conntrack-mode timestamp \
  --wan-interface eth0 \
  --conntrack-zone 0 \
  --tc-dscp-mirror \
  --tc-early-object /usr/lib/bpf/mark_ct.bpf.o \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o \
  --native-workers 4 \
  --native-fanout-object /usr/lib/bpf/fpe-pair.bpf.o \
  --native-ring-blocks 64 \
  --native-ring-retire-ms 4 \
  --native-worker-cpus '2;3;4;5' \
  --native-writer-cpus '6' \
  --flow-limit 32768 \
  --native-flow-socket /run/fpe/flows.sock \
  --native-recent-flows 512
```

---

## Verifying Your Tuning

Trigger a detailed status snapshot (or open **LuCI → Flow Policy Engine → Settings → Enforcement diagnostics**):

```sh
kill -USR1 "$(pidof fped)"
cat /var/run/fpe-native/enforcement.json
```

Check these counters under representative load:
- **Busiest single core:** Check per-core utilization (`mpstat -P ALL 1` or `htop`/`top`) during peak load — sustained saturation on the NIC IRQ, CAKE, or a worker core will drive latency spikes before total CPU looks high.
- **Loaded latency / CAKE tin delay:** Compare `tc -s qdisc` average/peak tin delay and an interactive latency test (e.g. `flent` or ping under load) before and after tuning.
- **`ring_drops` / `ring_freezes`:** Prefer keeping at `0`. If rising, add a worker (`native_workers`), increase `native_ring_blocks`, or move workers off busy IRQ/CAKE cores.
- **`capacity_skips`:** Prefer keeping at `0`. If rising, increase `flow_limit`.
- **`destroy_overflows` / `recovery_discards`:** Prefer keeping at `0`. If rising, check `native_writer_cpus` contention.
- **`tc_bpf.marking_mode` & `tc_bpf.early_reason`:** Confirm `"early"` when `early_marking '1'` is enabled; if `"stock"`, inspect `tc_bpf.early_reason` (note explicit `--tc-upload-interface` + `--tc-wan-interface` ingress hooks are required).
- **`tc_bpf.packets.rewrite_failures`:** Should stay `0`.

### Rollback
If tuning increases CPU, drops, or latency, switch back to **Compact Router** in LuCI Settings (or restore your saved `/etc/config/fpe` / `/etc/default/fped` backup) and restart FPE:
```sh
/etc/init.d/fpe restart          # OpenWrt
systemctl restart fped.service   # Standalone Linux
```

Remember to keep **hardware/software flow offloading disabled** (`option flow_offloading '0'`) and configure SQM/CAKE with `nowash` (e.g., `diffserv4` + `nowash` on ingress/egress) so kernel offloading never bypasses TC-BPF marking and CAKE never strips FPE's DSCP marks.
