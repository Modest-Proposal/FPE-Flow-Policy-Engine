#!/bin/sh
# Usage: sh router_snapshot.sh WAN_DEVICE IFB_DEVICE OUTPUT_DIRECTORY
# Snapshot existing counters over 30 seconds without generating traffic.
set -eu
device=$1
ifb=$2
out=$3
mkdir -p "$out"
capture() {
    name=$1
    tc -j -s qdisc show dev "$device" > "$out/wan-$name.json"
    tc -j -s qdisc show dev "$ifb" > "$out/ifb-$name.json"
    ubus call luci.fpe metrics '{}' > "$out/fpe-$name.json"
}
sample() {
    now=$(cut -d ' ' -f1 /proc/uptime)
    awk -v t="$now" '/^cpu[0-9]+ / { print "cpu",t,$1,$2+$3+$4+$7+$8+$9,$8,$5+$6 }' /proc/stat
    for program in fped nDPId nDPIsrvd ucode; do
        total=0
        for pid in $(pidof "$program" 2>/dev/null || :); do
            if [ "$program" = ucode ]; then
                tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q '/usr/libexec/fpe-live.uc' || continue
            fi
            ticks=$(sed 's/^.*) //' "/proc/$pid/stat" 2>/dev/null | awk '{print $12+$13}')
            total=$((total + ${ticks:-0}))
        done
        printf 'proc %s %s %s\n' "$now" "$program" "$total"
    done
    for direction in rx tx; do
        printf 'net %s %s %s %s\n' "$now" "$direction" "$(cat "/sys/class/net/$device/statistics/${direction}_bytes")" "$(cat "/sys/class/net/$device/statistics/${direction}_packets")"
    done
}
capture start
i=0
while [ "$i" -le 30 ]; do
    sample
    i=$((i+1))
    if [ "$i" -le 30 ]; then sleep 1; fi
done > "$out/samples.txt"
capture end
