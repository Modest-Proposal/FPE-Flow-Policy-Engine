#!/bin/sh
# Exercise the real rc.common adapter functions with disposable procd and UCI stubs.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export trace="$work/trace"
export reject=0
touch "$work/mark.o" "$work/fpe-pair.bpf.o" "$work/mark_ct.bpf.o"
cat > "$work/fped" <<'STUB'
#!/bin/sh
if [ "${1:-}" = --help ]; then
    [ "${build:-stock}" = stock ] || echo 'Use --check-native to validate'
    [ "${build:-stock}" != parallel ] || echo 'Use --native-fanout-object FILE'
    exit 0
fi
printf 'fped %s\n' "$*" >> "$trace"
for arg in "$@"; do
    case "$arg" in *unavailable*|*999*) exit 1;; esac
done
[ "$reject" = 0 ]
STUB
chmod +x "$work/fped"
sed -e "s|/usr/sbin/fped|$work/fped|g" \
    -e "s|/usr/lib/bpf/fpe-mark.bpf.o|$work/mark.o|g" \
    -e "s|/usr/lib/bpf/fpe-pair.bpf.o|$work/fpe-pair.bpf.o|g" \
    -e "s|/usr/lib/bpf/mark_ct.bpf.o|$work/mark_ct.bpf.o|g" "$root/openwrt/fpe" > "$work/fpe"
. "$work/fpe"

cfg_enabled=1
cfg_wan=eth7
cfg_policy=/etc/fpe/test-policy.json
config_load() { :; }
config_get() {
    # Only the fixture's variable and config-key names reach eval.
    eval "$1=\${cfg_$3-\${4-}}"
}
config_get_bool() { config_get "$@"; }
logger() { printf 'logger %s\n' "$*" >> "$trace"; }
procd_open_instance() { printf 'open\n' >> "$trace"; }
procd_close_instance() { :; }
procd_set_param() { printf '%s\n' "$*" >> "$trace"; }
stop() { printf 'stop\n' >> "$trace"; }
start() { start_service; }

# Missing native_capture fails cleanly without opening a procd instance or launching fped.
if start_service; then exit 1; fi
! grep -Eq '^open$|^command |^fped ' "$trace"

: > "$trace"
cfg_dpi_source=native
cfg_backend=tc-bpf
cfg_native_capture=eth8
cfg_native_capture_side=lan
cfg_native_profile=/etc/fpe/dpi.json
cfg_native_flow_query=1
cfg_tc_upload=eth8
cfg_tc_wan=eth7
reload_service
grep -q '^fped --native-capture eth8 --native-capture-side lan .* --native-flow-socket /var/run/fpe-native/flows.sock --native-recent-flows 256 --native-recent-ttl 300 --native-profile /etc/fpe/dpi.json --tc-dscp-mirror --native-conntrack-mode standard --check-native$' "$trace"
sed -n '/^fped /{p;q;}' "$trace" | grep -q -- '--check-native$'
grep -q "^command $work/fped --native-capture eth8 .*--native-recent-flows 256 --native-recent-ttl 300 --native-profile /etc/fpe/dpi.json --tc-dscp-mirror --native-conntrack-mode standard$" "$trace"
grep -q '^no_new_privs 1$' "$trace"
grep -q '^command .* --user fpe ' "$trace"
grep -q 'FPE_STATUS_FILE=/var/run/fpe-native/enforcement.json' "$trace"
grep -q 'FPE_RESTART_STATE=/var/run/fpe-native/restart.state' "$trace"
! grep -Eq 'fpe-supervise|FPE_(LEARNING_DIR|PROFILE_DIR)=|--tc-early-object' "$trace"
test "$(sed -n '2p' "$trace")" = stop

! grep -q -- '--native-workers' "$trace"

# Native conntrack mode and opt-in early_marking toggle on reload_service.
: > "$trace"
cfg_native_conntrack_mode=standard
cfg_early_marking=0
reload_service
grep -q -- '--native-conntrack-mode standard --check-native$' "$trace"
grep -q "^command $work/fped .*--native-conntrack-mode standard$" "$trace"
! grep -q -- '--tc-early-object' "$trace"

: > "$trace"
cfg_early_marking=1
reload_service
grep -q -- "--tc-early-object $work/mark_ct.bpf.o --native-conntrack-mode standard --check-native$" "$trace"
grep -q "^command $work/fped .*--tc-early-object $work/mark_ct.bpf.o --native-conntrack-mode standard$" "$trace"
cfg_early_marking=0
cfg_native_conntrack_mode=

: > "$trace"
cfg_native_workers=4
cfg_native_ring_blocks=11
cfg_native_ring_retire_ms=10
cfg_native_worker_cpus='1;2-3;inherit;0,2'
cfg_native_writer_cpus=0
reload_service
flags="--native-workers 4 --native-fanout-object $work/fpe-pair.bpf.o --native-ring-blocks 11 --native-ring-retire-ms 10 --native-worker-cpus 1;2-3;inherit;0,2 --native-writer-cpus 0"
grep -q "^fped .*--native-flow-socket /var/run/fpe-native/flows.sock .* $flags --check-native$" "$trace"
grep -q "^command $work/fped .* $flags$" "$trace"
test "$(sed -n '2p' "$trace")" = stop
! grep -Eq 'fpe-supervise|fpe-live|ndpid-service' "$trace"

: > "$trace"
cfg_native_worker_cpus='1;999;inherit;0,2'
if reload_service; then exit 1; fi
grep -q -- '--check-native$' "$trace"
! grep -Eq '^stop$|^command ' "$trace"
cfg_native_worker_cpus='1;2-3;inherit;0,2'

: > "$trace"
cfg_native_workers=9
if reload_service; then exit 1; fi
! grep -Eq '^stop$|^command |^fped ' "$trace"
cfg_native_workers=4

: > "$trace"
cfg_native_flow_query=0
reload_service
grep -q -- '--native-workers 4' "$trace"
! grep -q -- '--native-flow-socket' "$trace"

export build=stock
if native_single_supported || native_parallel_supported; then exit 1; fi
build=single
native_single_supported
if native_parallel_supported; then exit 1; fi
build=parallel
native_parallel_supported
mv "$work/fpe-pair.bpf.o" "$work/fanout-uninstalled"
if native_parallel_supported; then exit 1; fi
mv "$work/fanout-uninstalled" "$work/fpe-pair.bpf.o"

: > "$trace"
check_runtime native_workers=1
! grep -Eq '^stop$|^command |--native-workers|--native-ring-blocks|--native-ring-retire-ms|--native-worker-cpus' "$trace"
grep -q -- '--native-writer-cpus 0 --check-native$' "$trace"
test "$cfg_native_workers" = 4
test "$cfg_native_ring_blocks" = 11
test "$cfg_native_ring_retire_ms" = 10
test "$cfg_native_worker_cpus" = '1;2-3;inherit;0,2'
check_runtime native_workers=8 'native_worker_cpus=1;inherit;2-3;inherit;inherit;inherit;inherit;inherit'
grep -q -- '--native-workers 8 .*--native-worker-cpus 1;inherit;2-3;inherit;inherit;inherit;inherit;inherit ' "$trace"

: > "$trace"
if check_runtime 'native_worker_cpus=1;unavailable;inherit;0,2'; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"

: > "$trace"
if check_runtime dpi_source=distributor; then exit 1; fi
if check_runtime backend=nftables; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"

: > "$trace"
check_runtime native_conntrack_mode=standard
grep -q -- '--native-conntrack-mode standard .*--check-native$' "$trace"
if check_runtime native_conntrack_mode=unknown; then exit 1; fi
! grep -Eq '^stop$|^command ' "$trace"

: > "$trace"
check_runtime strict_wash=0
! grep -q -- '--tc-strict-wash' "$trace"
grep -q -- '--tc-dscp-mirror' "$trace"
: > "$trace"
check_runtime strict_wash=1
grep -q -- '--tc-strict-wash .*--check-native$' "$trace"
! grep -q -- '--tc-dscp-mirror' "$trace"
: > "$trace"
if check_runtime strict_wash=2; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
: > "$trace"
check_runtime dscp_mirror=0
! grep -q -- '--tc-dscp-mirror' "$trace"
: > "$trace"
if check_runtime dscp_mirror=2; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
cfg_strict_wash=1
reload_service
grep -q '^command .*--tc-strict-wash' "$trace"
! grep -q '^command .*--tc-dscp-mirror' "$trace"
cfg_strict_wash=0
: > "$trace"
check_runtime early_marking=1
grep -q -- "--tc-early-object $work/mark_ct.bpf.o .*--check-native$" "$trace"
test "$cfg_early_marking" = 0
: > "$trace"
check_runtime early_marking=0
grep -q -- '--check-native$' "$trace"
! grep -q -- '--tc-early-object' "$trace"
: > "$trace"
if check_runtime early_marking=2; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"

: > "$trace"
reject=1
if reload_service; then exit 1; fi
! grep -q '^stop$' "$trace"
grep -q -- '--check-native$' "$trace"
reject=0

# CPU-list allowlist (#274): valid lists pass; shell metacharacters and invalid tokens are rejected before stop/start.
: > "$trace"
check_runtime native_workers=2 native_worker_cpus='inherit;0,2-3; 1' native_writer_cpus='inherit'
grep -q -- '--check-native$' "$trace"
for bad_worker in '0;rm -rf /' '0$(id)' '0|1' '0`id`' '0;foo'; do
    : > "$trace"
    if check_runtime native_workers=2 native_worker_cpus="$bad_worker"; then exit 1; fi
    ! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
done
for bad_writer in '0;1' '0$(id)' '0|1' 'foo'; do
    : > "$trace"
    if check_runtime native_writer_cpus="$bad_writer"; then exit 1; fi
    ! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
done

# Retired distributor source and nftables backend are rejected cleanly without stopping or starting.
: > "$trace"
cfg_dpi_source=distributor
if reload_service; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
cfg_dpi_source=native

: > "$trace"
cfg_backend=nftables
if reload_service; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
cfg_backend=tc-bpf

# Configurable global default retention_seconds (1-3600; default 15).
: > "$trace"
reload_service
grep -q 'FPE_RETENTION_SECONDS=15' "$trace"
: > "$trace"
cfg_retention_seconds=10
reload_service
grep -q 'FPE_RETENTION_SECONDS=10' "$trace"
: > "$trace"
check_runtime retention_seconds=12
grep -q -- '--check-native$' "$trace"
for bad_ret in 0 3601 abc -5 ''; do
    : > "$trace"
    if check_runtime retention_seconds="$bad_ret"; then exit 1; fi
    ! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
done
unset cfg_retention_seconds

# service_triggers registers reload trigger plus interface.*.up triggers for watched WAN/PPPoE devices.
procd_add_reload_trigger() { printf 'reload_trigger %s\n' "$*" >> "$trace"; }
procd_add_interface_trigger() { printf 'iface_trigger %s\n' "$*" >> "$trace"; }

: > "$trace"
cfg_enabled=1
cfg_wan=pppoe-wan
cfg_tc_wan=pppoe-wan
cfg_tc_upload=br-lan
cfg_native_capture=br-lan
service_triggers
grep -q '^reload_trigger fpe$' "$trace"
grep -q '^iface_trigger interface\.\*\.up wan /etc/init\.d/fpe reload$' "$trace"

: > "$trace"
cfg_enabled=0
service_triggers
grep -q '^reload_trigger fpe$' "$trace"
! grep -q '^iface_trigger ' "$trace"

# ubus-backed resolution skips dhcpv6 (wan6) and empty-device entries while matching primary WAN.
ubus() {
    case "$2:$3" in
        network.interface:dump) printf 'wan\nwan6\nguest\n';;
        network.interface.wan:status) printf 'eth1|eth1|dhcp\n';;
        network.interface.wan6:status) printf 'eth1|eth1|dhcpv6\n';;
        network.interface.guest:status) printf '||static\n';;
    esac
}
jsonfilter() {
    case "$2" in
        '@.interface[*].interface') cat;;
        '@.l3_device') cut -d'|' -f1;;
        '@.device') cut -d'|' -f2;;
        '@.proto') cut -d'|' -f3;;
    esac
}
: > "$trace"
cfg_enabled=1
cfg_wan=eth1
cfg_tc_wan=eth1
service_triggers
grep -q '^iface_trigger interface\.\*\.up wan /etc/init\.d/fpe reload$' "$trace"
! grep -q 'wan6' "$trace"
! grep -q 'guest' "$trace"
unset -f ubus jsonfilter

# Batch B (#332): check_runtime tc_download allowlist, missing '=' guard, boolean validation, and aligned load_profile defaults.
: > "$trace"
cfg_tc_upload=
cfg_tc_wan=
check_runtime tc_download=ifb-wan
grep -q -- '--tc-download-interface ifb-wan .*--check-native$' "$trace"
: > "$trace"
if check_runtime 'tc_download=bad;dev'; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
: > "$trace"
if check_runtime wan; then exit 1; fi
! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
for bad_bool in retention=2 native_flow_query=2 native_evidence=2; do
    : > "$trace"
    if check_runtime "$bad_bool"; then exit 1; fi
    ! grep -Eq '^stop$|^open$|^command |^fped ' "$trace"
done
unset cfg_native_capture_side cfg_native_conntrack_mode cfg_native_flow_query
: > "$trace"
check_runtime
grep -q -- '--native-capture-side lan .*--native-flow-socket /var/run/fpe-native/flows.sock .*--native-conntrack-mode standard .*--check-native$' "$trace"
cfg_native_capture_side=lan
cfg_native_conntrack_mode=
cfg_native_flow_query=1
cfg_tc_upload=eth8
cfg_tc_wan=eth7

echo 'Native-only launch, retired-mode rejection, capability gating, candidate preflight, conntrack/early_marking flags, retention_seconds, service_triggers and saved parallel settings passed.'
