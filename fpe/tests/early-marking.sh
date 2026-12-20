#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cc -O2 -Dpolicy_load=flowdscp_policy_load $(pkg-config --cflags json-c) -c src/flowpolicy/policy.c -o "$work/matcher.o"
cc -O2 -Wall -Wextra -DFPE_NATIVE_DPI -DFPE_TC_BPF -Isrc -ffunction-sections -Wl,--gc-sections \
    $(pkg-config --cflags libbpf json-c libmnl) tests/early-marker.c \
    src/conntrack.c src/tc_backend.c src/early_policy.c src/policy.c "$work/matcher.o" \
    $(pkg-config --libs libbpf json-c libmnl) -o "$work/marker"
# An XDP-only helper is invalid in a classifier. Exercise an actual verifier rejection.
clang -target bpf -O2 -g -I bpf -x c -c -o "$work/reject.o" - <<'PROBE'
#include "mark_ct.bpf.c"
SEC("classifier") int wrong_type(struct __sk_buff *skb)
{
    return bpf_xdp_adjust_head((struct xdp_md *)skb, 0);
}
PROBE
export EARLY_REJECT="$work/reject.o"
export EARLY_FIXTURE="$work/marker"
unshare --mount --net sh -ec '
    mount --make-rprivate /
    mount -t bpf bpf /sys/fs/bpf
    python3 -B tests/early-marking.py "$1/mark_ct.bpf.o" --nat
' sh "$1"
