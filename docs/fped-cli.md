# `fped` CLI Manual (Linux / Non-OpenWrt)

`fped` is the Flow Policy Engine daemon. It captures Ethernet frames asynchronously from a Linux network interface via `AF_PACKET` (`TPACKET_V3`), classifies flows with embedded `libnDPI`, reconciles them against Linux netfilter conntrack, and installs per-flow DSCP verdicts into an in-kernel TC BPF/TCX map (`fpe-mark.bpf.o` or `mark_ct.bpf.o`).

This manual covers running, configuring, validating, and operating `fped` directly on any modern Linux router or gateway without OpenWrt, UCI, `procd`, or LuCI.

---

## 1. Prerequisites

- **Linux kernel:** Modern kernel with `tcx` / TC BPF ingress hooks, `nf_conntrack`, and `AF_PACKET` `TPACKET_V3` support.
- **Stock vs. enhanced kernel features:**
  - **Stock kernel mode (`--native-conntrack-mode standard`):** Works out of the box without kernel BTF, `kallsyms`, or conntrack timestamps. `fpe-mark.bpf.o` and `fpe-pair.bpf.o` have zero CO-RE relocations, and `fpe-mark.bpf.o` supports Packet #1 LAN-upload early marking for eligible static/header rules.
  - **Enhanced kernel mode (`--native-conntrack-mode timestamp`, the default):** Requires `net.netfilter.nf_conntrack_timestamp=1` and `net.netfilter.nf_conntrack_acct=1` in the active network namespace. Adding `--tc-early-object /usr/lib/bpf/mark_ct.bpf.o` on kernels with readable `/sys/kernel/btf/vmlinux`, `/sys/kernel/btf/nf_conntrack`, and `/proc/kallsyms` also enables Packet #1 early marking on confirmed IPv4 SNAT and routed IPv6 WAN replies (falling back cleanly to stock marking if unavailable).
- **Capabilities / privileges:** Start `fped` as `root` (or with `CAP_NET_ADMIN`, `CAP_BPF`, `CAP_NET_RAW`, and `CAP_SYS_RESOURCE`) so it can open `AF_PACKET`, attach TC BPF hooks, and subscribe to conntrack netlink. Pass `--user <name>` to drop to an unprivileged account with `NoNewPrivs` after initialization.
- **Build artifacts:** `fped`, `fpe-mark.bpf.o`, `fpe-pair.bpf.o` (required only for `--native-workers 2..8`), and optionally `mark_ct.bpf.o`. See [`fpe/README.md`](../fpe/README.md#build-and-test) for CMake build instructions.

---

## 2. Quick Start

### Step 1: Validate your policy and runtime command (dry run)

```sh
# Validate the v2 JSON policy file
fped --check-policy /etc/fpe/policy.json

# Optional: validate a custom libnDPI profile override file
fped --check-native-profile /etc/fpe/native-profile.json

# Preflight the full command without attaching TC hooks or writing runtime files
fped --check-native \
  --policy /etc/fpe/policy.json \
  --native-capture br-lan \
  --native-capture-side lan \
  --native-conntrack-mode standard \
  --wan-interface eth0 \
  --conntrack-zone 0 \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o
```

### Step 2: Run in the foreground

Single-worker example (works on stock kernels):

```sh
FPE_STATUS_FILE=/run/fpe-native/enforcement.json \
FPE_RESTART_STATE=/run/fpe-native/restart.state \
fped \
  --user fpe \
  --policy /etc/fpe/policy.json \
  --native-capture br-lan \
  --native-capture-side lan \
  --native-conntrack-mode standard \
  --wan-interface eth0 \
  --conntrack-zone 0 \
  --tc-dscp-mirror \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o \
  --native-flow-socket /run/fpe-native/flows.sock \
  --native-recent-flows 256 \
  --native-recent-ttl 300
```

> **Note on `--user fpe` runtime directory:** On fresh startup with `--user`, `fped` requires a private (`0700`) runtime directory named `fpe-native` (for example `/run/fpe-native`) so it can safely transfer directory ownership from `root` to the unprivileged `fpe` account.

Multi-worker parallel capture example (2–8 workers with eBPF fanout and CPU pinning):

```sh
FPE_STATUS_FILE=/run/fpe-native/enforcement.json \
FPE_RESTART_STATE=/run/fpe-native/restart.state \
fped \
  --user fpe \
  --policy /etc/fpe/policy.json \
  --native-capture br-lan \
  --native-capture-side lan \
  --native-conntrack-mode timestamp \
  --wan-interface eth0 \
  --tc-upload-interface br-lan \
  --tc-wan-interface eth0 \
  --conntrack-zone 0 \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o \
  --tc-early-object /usr/lib/bpf/mark_ct.bpf.o \
  --native-workers 2 \
  --native-fanout-object /usr/lib/bpf/fpe-pair.bpf.o \
  --native-ring-blocks 32 \
  --native-ring-retire-ms 8 \
  --native-worker-cpus '2;3' \
  --native-writer-cpus '1' \
  --native-flow-socket /run/fpe-native/flows.sock
```

> **Note on enhanced reply marking:** `--tc-early-object` requires an explicit `--tc-upload-interface` and `--tc-wan-interface` ingress pair (in addition to kernel BTF and `kallsyms` and at least one eligible unshadowed static/header rule). Verify the effective mode and any fallback reason with:
> ```sh
> kill -USR1 "$(pidof fped)" && sleep 0.3 && jq '.tc_bpf | {marking_mode, early_rules, early_reason}' /run/fpe-native/enforcement.json
> ```

---

## 3. Command-Line Reference

### Modes & Validation Subcommands

| Invocation | Description |
| --- | --- |
| `fped --help` (`-h`) | Print usage summary and exit `0`. |
| `fped --version` (`-V`) | Print `fped` build version, source revision, and linked `libnDPI` revision and exit `0`. |
| `fped --check-policy FILE` (`-C FILE`) | Parse and validate a policy JSON file without starting enforcement. Prints `Valid policy (N rules)` on success (`0`), non-zero on error. Cannot be combined with runtime flags. |
| `fped --check-native-profile [FILE]` | Validate a native `libnDPI` profile JSON file (or built-in defaults if `FILE` is omitted). Exits `0` if valid, `1` if `libnDPI` rejects a parameter, `2` on usage/JSON error. |
| `fped ... --check-native` | Run full preflight validation (policy, native selectors, profile, interfaces, CPU affinity, BPF object, conntrack access) without attaching kernel hooks or modifying runtime files. |
| `fped --native-replay PCAP --policy FILE [--native-readers 1\|4] [--native-profile FILE]` | Offline deterministic replay of a classic Ethernet PCAP 2.4 file (up to 65,536 records, 65,568 B/frame; convert PCAPNG first). Emits one JSON trace object per evaluated flow event to `stdout`. Never touches conntrack or TC hooks. |

### Required Runtime Options

| Option | Short | Description |
| --- | --- | --- |
| `--policy FILE` | `-p` | Path to a Flow Policy Engine **v2** JSON policy file (max 64 KiB, up to 64 rules). |
| `--native-capture DEVICE` | — | Ethernet interface or bridge to capture packets from (typically your LAN bridge, e.g. `br-lan`). |
| `--native-capture-side lan\|wan` | — | Declares whether `--native-capture` faces the LAN or WAN side so conntrack tuples and device MACs are oriented correctly. |
| `--wan-interface NAME` | `-w` | Primary WAN interface name (used for TC BPF ingress hook and NAT orientation). |
| `--conntrack-zone 0-65535` | `-z` | Netfilter conntrack zone (`0` for the default zone). |
| `--tc-bpf-object PATH` | `-B` | Path to the compiled TC BPF marking object (`fpe-mark.bpf.o`). |

### TC BPF Marking & Hook Options

| Option | Short | Description |
| --- | --- | --- |
| `--tc-upload-interface NAME` | `-U` | Attach upload-side TC BPF ingress hook on `NAME`. May be repeated for multi-LAN setups (cannot be combined with `--tc-download-interface` when using explicit multi-hook mode). When omitted, `fped` uses legacy single-hook mode attaching upload on `--wan-interface` **egress** (and download on `--wan-interface` ingress, or `--tc-download-interface` egress if set). |
| `--tc-wan-interface NAME` | `-J` | Attach download-side TC BPF ingress hook on `NAME` (supports Ethernet, `ARPHRD_PPP` / PPPoE, and `ARPHRD_NONE` / WireGuard/TUN L3 devices). May be repeated for multi-WAN setups; requires at least one `--tc-upload-interface` and cannot be combined with `--tc-download-interface`. Missing secondary WAN interfaces hot-attach automatically when they appear. |
| `--tc-download-interface NAME` | `-I` | Alternate single download-side TC BPF interface (cannot equal `--wan-interface` or `--tc-upload-interface`). |
| `--tc-strict-wash` | — | Clear non-zero DSCP to `CS0` (preserving ECN bits) on supported IPv4/IPv6 TCP/UDP packets that have no active or unexpired FPE decision. Active `Observe` rules exempt traffic, and `Mark` rules still honor their `preserve` mask. Off by default. Overrides `--tc-dscp-mirror`. Leave SQM/CAKE wash off when using FPE marks. |
| `--tc-dscp-mirror` | — | Mirror non-zero external DSCP marks (e.g. inbound game/voice traffic) onto the `CS0` opposite direction for unmatched or guessed flows so CAKE shapes both directions cleanly. Explicit `Mark` and `Observe` rules always take precedence, and `--tc-strict-wash` overrides mirror mode. Enabled by default in OpenWrt (`option dscp_mirror '1'`). |
| `--tc-early-object PATH` | — | Optional enhanced TC BPF object (`mark_ct.bpf.o`) for Packet #1 IPv4 SNAT and routed IPv6 WAN-reply early marking. Falls back cleanly to `--tc-bpf-object` if kernel BTF/`kallsyms` capabilities are absent. |
| `--flow-limit 1-65536` | `-L` | Maximum concurrent flows tracked in the mark cache and DPI table. Must be `>= --native-workers`. |
| `--mark-ttl 1-3600` | `-T` | Default decision TTL in seconds before an inactive entry expires from the TC BPF map. |

### Capture, Conntrack, Workers & Runtime Options

| Option | Description |
| --- | --- |
| `--user NAME` | Drop privileges to `NAME` (with `NoNewPrivs`) after opening sockets, conntrack, and TC BPF hooks. |
| `--native-conntrack-mode timestamp\|standard` | Conntrack admission strategy. Default is `timestamp` (requires `nf_conntrack_timestamp=1` and `nf_conntrack_acct=1`). Use `standard` on stock kernels without conntrack timestamps. |
| `--native-profile FILE` | Path to a JSON file of `libnDPI` configuration overrides (see Section 6). |
| `--native-flow-socket PATH` | Create a `0600` Unix `SOCK_SEQPACKET` socket for live flow inspection queries (see Section 7). Parent directory must be private (`0700`, owned by `root` or `--user`). |
| `--native-recent-flows 0-512` | Retain up to `N` recently retired flows for query inspection. Requires `--native-flow-socket`. Default `0` (disabled). |
| `--native-recent-ttl 0-3600` | Retention TTL in seconds for retired flows in the recent buffer. Default `300`. |
| `--native-evidence-dir DIR` | Directory for on-demand native DPI evidence recording sessions. |
| `--native-workers 1-8` | Number of capture/DPI worker threads (default `1`). Values `2..8` require a parallel-enabled build and `--native-fanout-object`. |
| `--native-fanout-object FILE` | Path to `fpe-pair.bpf.o` for eBPF symmetric flow fanout across `--native-workers 2..8`. |
| `--native-ring-blocks TOTAL` | Total `TPACKET_V3` ring blocks divided across parallel workers (must be `>= --native-workers`; default `16`). |
| `--native-ring-retire-ms 2-20` | `TPACKET_V3` block retirement timeout in milliseconds for parallel workers. |
| `--native-writer-cpus CPU-LIST` | Pin the writer/coordinator thread to a Linux CPU list (e.g. `1` or `0,2`). |
| `--native-worker-cpus 'LIST;LIST;...'` | Semicolon-separated CPU lists, one per worker (parallel mode only). Use `inherit` for any unpinned worker (e.g. `2;3` or `2;inherit`). |

---

## 4. Environment Variables & Signals

### Environment Variables

| Variable | Description |
| --- | --- |
| `FPE_STATUS_FILE` | Path where `fped` atomically writes JSON runtime status (e.g. `/run/fpe-native/enforcement.json`). Written once on startup (`detailed: false`) and refreshed with full worker/TC/query telemetry (`detailed: true`) on `SIGUSR1`. Removed on clean exit. |
| `FPE_RESTART_STATE` | Path in a private directory (`0700`) used to save and restore eligible confirmed TC BPF decisions across a clean `SIGTERM`/`SIGINT` restart (requires `timestamp` conntrack mode and matching config signature). |
| `FPE_RETENTION` | Set to `0` to disable global default follow-up DSCP inheritance (default enabled unless overridden per rule). |
| `FPE_RETENTION_SECONDS` | Global default follow-up DSCP inheritance window in seconds (`1..3600`, default `15`) when `FPE_RETENTION` is enabled. |

> **Note:** `FPE_LEARNING_DIR` is a retired legacy variable and must remain unset; `fped` refuses to start if it is set.

### Signals

| Signal | Behavior |
| --- | --- |
| `SIGUSR1` | Trigger an on-demand detailed status refresh to `FPE_STATUS_FILE` (`detailed: true`, rate-limited to at most once per 250 ms). |
| `SIGTERM` / `SIGINT` | Graceful shutdown: saves eligible restart state (if `FPE_RESTART_STATE` is set), detaches TC BPF hooks cleanly, removes the owned status file and flow socket, and exits `0`. |

---

## 5. Policy File Format (`policy.json`, Version 2)

`fped` requires a **version 2** JSON policy (up to 64 KiB, up to 64 rules, up to 32 condition/group nodes per rule, max nesting depth 15). Lower `priority` numbers are evaluated first; the first matching rule wins.

### Example Policy

```json
{
  "version": 2,
  "rules": [
    {
      "name": "Voice & VoIP",
      "priority": 10,
      "dscp": 46,
      "match": "any",
      "when": [
        { "path": "/category", "op": "ieq", "value": "VoIP" }
      ]
    },
    {
      "name": "Gaming (non-Steam)",
      "priority": 20,
      "dscp": 32,
      "match": "all",
      "preserve": "nonzero",
      "retain": true,
      "retain_seconds": 60,
      "tags": ["gaming"],
      "when": [
        { "path": "/category", "op": "ieq", "value": "Game" },
        { "path": "/app_name", "op": "ieq", "value": "Steam", "negate": true }
      ]
    },
    {
      "name": "Backup Host Bulk",
      "priority": 30,
      "dscp": 8,
      "match": "all",
      "when": [
        { "path": "/local_ip", "op": "cidr", "value": "192.0.2.64/28" }
      ]
    },
    {
      "name": "Observe Local DNS",
      "priority": 40,
      "dscp": null,
      "match": "all",
      "when": [
        { "path": "/other_port", "op": "eq", "value": 53 }
      ]
    }
  ]
}
```

### Rule Fields

| Field | Required | Description |
| --- | --- | --- |
| `name` | Yes | Unique rule name (1–128 bytes). |
| `priority` | Optional* | Unique integer `1..999999` (if used, every rule must have one; lower runs first). |
| `dscp` | Yes | Integer `0..63` to mark packets, or `null` to **Observe only** (stops further rule evaluation without marking, and exempts the flow from `--tc-strict-wash`). |
| `match` | Yes | `"all"` (AND) or `"any"` (OR) default combiner for `when` entries. |
| `when` | Yes | Array of 1–32 condition objects or nested `{ "group": [...], "join": "and"\|"or"\|"not"\|"or_not" }` groups. |
| `preserve` | No | `"nonzero"` or an array of DSCP integers (`0..63`) that TC BPF will not overwrite if already present on the packet. |
| `retain` | No | Boolean overriding global follow-up DSCP inheritance (`FPE_RETENTION`) for this rule. |
| `retain_seconds` | No | Integer `1..3600` (requires `"retain": true`). |
| `tags` | No | Array of up to 8 lowercase metadata tags (`[a-z0-9_-]`, 1–32 chars). |

### Supported Condition Operators

| `op` | Value Type | Description |
| --- | --- | --- |
| `eq` | Any JSON | Strict typed equality. |
| `ieq` | String | Case-insensitive string equality. |
| `contains` | String | Case-insensitive literal substring match (1–1024 bytes). |
| `glob` | String or array | Case-insensitive wildcard (`*`) match (1–32 patterns, max 255 bytes each). |
| `dns_glob` | String or array | Per-label DNS hostname wildcard (`*` does not cross `.`). |
| `cidr` | String | IPv4 or IPv6 CIDR subnet match (e.g. `192.0.2.0/24`, `2001:db8::/32`). |
| `ge`, `gt`, `le`, `lt` | Number | Numeric comparisons (`>=`, `>`, `<=`, `<`). |
| `exists` | *(omit `value`)* | True when the field is present. |

Each condition may also set `"negate": true` or `"join": "and" | "or" | "not" | "or_not"`.

### Supported Native Policy Selectors (`path`)

- **DPI classification:** `/app_name` (alias `/app`), `/category`, `/detected_protocol_name`, `/host`, `/classification`, `/dpi_complete`, `/detection_guessed`, `/detection_updated`
- **Network headers & identity (early-marking eligible when unshadowed):** `/local_ip`, `/other_ip`, `/local_port`, `/other_port`, `/ip_family` (`4` or `6`), `/ip_protocol` (`6` TCP, `17` UDP), `/device` (LAN client MAC, LAN capture only), `/interface`
- **Raw nDPI metadata:** `/ndpi/proto`, `/ndpi/category`, `/ndpi/hostname`, `/ndpi/proto_id`, `/ndpi/category_id`, `/ndpi/stream_content`, `/ndpi/confidence`, `/ndpi/confidence/<id>` (also accepted with `/event` prefix)

---

## 6. Native `libnDPI` Profile (`--native-profile`)

An optional JSON file (max 64 KiB) to override `libnDPI` tuning parameters without recompiling:

```json
{
  "options": [
    { "name": "packets_limit_per_flow", "value": "32" },
    { "protocol": "tls", "name": "certificate_expiration_threshold", "value": "30" }
  ]
}
```

Each entry in `options` requires string `name` and `value`, with an optional string `protocol` scope. Always test changes with `fped --check-native-profile /etc/fpe/native-profile.json`.

---

## 7. Querying Live Flows & Status from the CLI

### On-Demand Runtime Status (`SIGUSR1`)

```sh
kill -USR1 "$(pidof fped)"
sleep 0.3
jq . /run/fpe-native/enforcement.json
```

Key fields include `active`, `peak`, `limit`, `installs`, `conntrack_misses`, `write_errors`, `native_runtime` (conntrack mode, marking mode, applied policy/profile IDs), `native_health` (ring received/drops, query stats), and `tc_bpf` (attached hooks, per-direction hits, early marks, washed-to-CS0 counts).

### Native Flow Socket (`--native-flow-socket`)

The socket is `AF_UNIX` `SOCK_SEQPACKET` (`0600`, peer UID must be `0` or the `fped` user). Supported single-packet text requests:

- `list` / `project` — start paging active flows (object rows or compact projection v1).
- `list_recent` / `project_recent` — start paging recently retired flows (when `--native-recent-flows > 0`).
- `next <cursor>` — fetch the next page using the `cursor` token returned by the previous response (valid for 5 s).
- `get <instance> <id> <src> <dst> <sport> <dport> <proto> <vlan|->` — fetch full inspector metadata for a single active flow (`get_recent ...` for a retired flow).

Quick one-liner with Python 3:

```sh
python3 - << 'EOF'
import socket
s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
s.connect("/run/fpe-native/flows.sock")
s.send(b"list")
print(s.recv(65536).decode())
EOF
```

---

## 8. Shipped `systemd` Service Unit

Create a dedicated unprivileged user (`useradd --system --no-create-home --shell /usr/sbin/nologin fpe`). Linux packages install `/etc/systemd/system/fped.service` (or `/usr/lib/systemd/system/fped.service`) and optional environment overrides in `/etc/default/fped`:

```ini
[Unit]
Description=Flow Policy Engine (fped)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
RuntimeDirectory=fpe-native
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=restart
Environment=FPE_STATUS_FILE=/run/fpe-native/enforcement.json
Environment=FPE_RESTART_STATE=/run/fpe-native/restart.state
Environment=FPE_CAPTURE_IFACE=br-lan
Environment=FPE_CAPTURE_SIDE=lan
Environment=FPE_CONNTRACK_MODE=standard
Environment=FPE_WAN_IFACE=eth0
Environment=FPE_CONNTRACK_ZONE=0
EnvironmentFile=-/etc/default/fped
ExecStartPre=/usr/sbin/fped --check-native \
  --user fpe \
  --policy /etc/fpe/policy.json \
  --native-capture ${FPE_CAPTURE_IFACE} \
  --native-capture-side ${FPE_CAPTURE_SIDE} \
  --native-conntrack-mode ${FPE_CONNTRACK_MODE} \
  --wan-interface ${FPE_WAN_IFACE} \
  --conntrack-zone ${FPE_CONNTRACK_ZONE} \
  --tc-dscp-mirror \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o \
  --native-flow-socket /run/fpe-native/flows.sock
ExecStart=/usr/sbin/fped \
  --user fpe \
  --policy /etc/fpe/policy.json \
  --native-capture ${FPE_CAPTURE_IFACE} \
  --native-capture-side ${FPE_CAPTURE_SIDE} \
  --native-conntrack-mode ${FPE_CONNTRACK_MODE} \
  --wan-interface ${FPE_WAN_IFACE} \
  --conntrack-zone ${FPE_CONNTRACK_ZONE} \
  --tc-dscp-mirror \
  --tc-bpf-object /usr/lib/bpf/fpe-mark.bpf.o \
  --native-flow-socket /run/fpe-native/flows.sock \
  --native-recent-flows 256
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

> **Hook note:** Because the default unit omits `--tc-upload-interface`, `fped` attaches upload on `${FPE_WAN_IFACE}` egress and download on `${FPE_WAN_IFACE}` ingress. Add `--tc-upload-interface` and `--tc-wan-interface` via `systemctl edit fped` if you want LAN/WAN ingress hooks and `--tc-early-object` enhanced early marking.

Enable and start:

```sh
systemctl daemon-reload
systemctl enable --now fped
systemctl status fped
```

### Verifying Hooks & CAKE Queue Hits

```sh
# Check attached TC BPF / TCX programs
bpftool net show

# Inspect live CAKE per-tin counters
tc -s qdisc show
```

---

## 9. Optional Linux web interface (`fpe-web-ui`)

Install the `fpe` engine first. The separate `fpe-web-ui` package serves Live Flows, Rules, Queue Statistics and Settings without LuCI. Only the engine processes packets.

Starting with 0.2.6, the package is called `fpe-web-ui`. The command, service, account and systemd overrides keep the name `fpe-web`. On Debian, install the new packages directly over the previous version. Removing the old web package first can disable the service.

If an older installation placed a full unit at `/etc/systemd/system/fpe-web.service`, check `systemctl cat fpe-web` before restarting. That file overrides the packaged unit. Preserve local changes in a drop-in and verify the active unit uses `User=fpe-web`.

Run these commands from a directory containing just the two matching Debian downloads.

```sh
sudo apt install ./fpe-[0-9]*-linux-*.deb ./fpe-web-ui-*-linux-*.deb
sudo systemctl try-restart fpe-web.service
```

The second command refreshes an already running interface. To enable it for the first time, run `sudo systemctl enable --now fpe-web.service`.

### Running `fpe-web`

```sh
# Loopback only (default — no auth required for localhost / SSH port-forwarding)
fpe-web \
  --listen 127.0.0.1:8080 \
  --flow-socket /run/fpe-native/flows.sock \
  --status-file /run/fpe-native/enforcement.json \
  --policy /etc/fpe/policy.json \
  --reload-cmd "systemctl restart fped.service"
```

To expose `fpe-web` on a LAN interface, authentication is mandatory (either `--auth-file` with `username=`/`password=` or `token=`, or `FPE_WEB_AUTH_USER`/`FPE_WEB_AUTH_PASS` / `FPE_WEB_TOKEN` environment variables), and TLS (`--tls-cert` / `--tls-key`) is recommended:

```sh
FPE_WEB_AUTH_USER=admin FPE_WEB_AUTH_PASS=change-me \
fpe-web \
  --listen 0.0.0.0:8443 \
  --tls-cert /etc/fpe/web.crt \
  --tls-key /etc/fpe/web.key \
  --policy /etc/fpe/policy.json
```

The packaged `fpe-web.service` runs as the separate `fpe-web` account with `NoNewPrivileges=yes`. Use `systemctl edit fpe-web` to customize it. The supplied polkit rule lets that account restart or reload-or-restart `fped.service`. If authorization fails after a policy save, the response reports `saved: true`, `activated: false` and `activation_error`.
