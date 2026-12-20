#!/bin/sh
# Run as root on OpenWrt. Supply the compiled fixture, the baseline fped and its BPF object.
set -eu
fixture=$1
work=$(mktemp -d /tmp/fpecost.XXXXXX)
edge=fpec-e-$$ client=fpec-c-$$ server=fpec-s-$$
cleanup() {
    for namespace in "$edge" "$client" "$server"; do
        ip netns del "$namespace" 2>/dev/null || :
    done
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
edge_do() { ip netns exec "$edge" "$@"; }
new_topology() {
    for namespace in "$edge" "$client" "$server"; do
        ip netns add "$namespace"
        ip -n "$namespace" link set lo up
    done
    ip -n "$edge" link add lan0 type veth peer name eth0 netns "$client"
    ip -n "$edge" link add wan0 type veth peer name eth0 netns "$server"
    ip -n "$edge" addr add 192.0.2.1/24 dev lan0
    ip -n "$edge" addr add 198.18.0.1/24 dev wan0
    ip -n "$client" addr add 192.0.2.2/24 dev eth0
    ip -n "$server" addr add 198.18.0.2/24 dev eth0
    ip -n "$edge" link set lan0 up
    ip -n "$edge" link set wan0 up
    ip -n "$client" link set eth0 up
    ip -n "$server" link set eth0 up
    ip -n "$client" route add default via 192.0.2.1
    ip -n "$server" route add default via 198.18.0.1
    edge_do sysctl -qw net.ipv4.ip_forward=1
    edge_do nft -f - <<'NFT'
table inet measurement {
    chain forwarding {
        type filter hook forward priority filter; policy accept;
        ct state new,established counter
    }
}
NFT
    ip -n "$edge" link add ifb0 type ifb
    ip -n "$edge" link set ifb0 up
    edge_do tc qdisc add dev wan0 clsact
    edge_do tc filter add dev wan0 ingress pref 100 matchall action mirred egress redirect dev ifb0
    for device in wan0 ifb0; do
        edge_do tc qdisc add dev "$device" root cake bandwidth 100mbit diffserv8
    done
}
run() {
    label=$1 binary=$2 object=$3 global=$4 expected=$5 override=$6
    if [ "$override" ]; then override=",$override"; fi
    if [ "${FPE_COST_GROUPED:-0}" = 1 ]; then
        printf '{"version":2,"rules":[{"name":"Later mark","priority":200,"dscp":32,"match":"all","when":[{"path":"/app_name","op":"eq","value":"Video"}]},{"name":"Video","priority":100,"dscp":26,"match":"all","when":[{"group":[{"path":"/app_name","op":"eq","value":"Video"},{"path":"/other_port","op":"ge","value":1,"join":"and"}]}]%s}]}\n' "$override" >"$work/policy"
    else
        printf '{"version":2,"rules":[{"name":"Video","dscp":26,"match":"all","when":[{"path":"/app_name","op":"eq","value":"Video"}]%s}]}\n' "$override" >"$work/policy"
    fi
    new_topology
    printf '%s\n' "$label"
    edge_do "$fixture" "$client" "$server" "$work/broker" "$binary" "$object" "$work/policy" "$global" "$expected"
    if [ "${FPE_COST_REPORT_TINS:-0}" = 1 ]; then
        for device in wan0 ifb0; do
            stats=$(edge_do tc -j -s qdisc show dev "$device")
            packets=$(printf '%s\n' "$stats" | jsonfilter -e '@[0].tins[*].sent_packets')
            set -- $packets
            [ "$#" -eq 8 ]
            printf 'cake %s tin_sent_packets=%s\n' "$device" "$*"
        done
    fi
    for namespace in "$edge" "$client" "$server"; do ip netns del "$namespace"; done
    rm -f "$work/broker"
}
candidate_object=/usr/lib/bpf/fpe-mark.bpf.o
if [ "${FPE_COST_SINGLE:-0}" = 1 ]; then
    tags=
    if [ "${FPE_COST_TAGS:-0}" = 1 ]; then tags='"tags":["release-test"]'; fi
    run "${FPE_COST_LABEL:-installed}" "${FPE_COST_BINARY:-/usr/sbin/fped}" \
        "${FPE_COST_OBJECT:-$candidate_object}" 1 1 "$tags"
    exit
fi
if [ "${FPE_COST_COMPARE_GRACE:-0}" = 1 ]; then
    candidate=$2
    run installed-global-on /usr/sbin/fped "$candidate_object" 1 1 ''
    run candidate-global-on "$candidate" "$candidate_object" 1 1 ''
    run candidate-global-on-repeat "$candidate" "$candidate_object" 1 1 ''
    run installed-global-on-repeat /usr/sbin/fped "$candidate_object" 1 1 ''
    run candidate-force-off "$candidate" "$candidate_object" 1 0 '"retain":false'
    exit
fi
baseline=$2
baseline_object=$3
run r19-baseline "$baseline" "$baseline_object" 0 0 ''
run r22-global-off /usr/sbin/fped "$candidate_object" 0 0 ''
run r22-global-on /usr/sbin/fped "$candidate_object" 1 1 ''
run r22-force-off /usr/sbin/fped "$candidate_object" 1 0 '"retain":false'
run r22-force-on /usr/sbin/fped "$candidate_object" 0 1 '"retain":true,"retain_seconds":30'
run r19-baseline-repeat "$baseline" "$baseline_object" 0 0 ''
run r22-global-on-repeat /usr/sbin/fped "$candidate_object" 1 1 ''
