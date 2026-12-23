#!/bin/sh
set -eu
project=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
sdk=$1
target=$2
[ -f "$sdk/rules.mk" ] || { echo 'Expected an unpacked OpenWrt SDK' >&2; exit 2; }
case "$target" in
    fpe)
        dest=$sdk/package/fpe
        rm -rf "$dest/files" "$dest/source"
        rm -f "$dest/Makefile"
        mkdir -p "$dest/files" "$dest/source/src" "$dest/source/src/flowpolicy" "$dest/source/bpf"
        cp "$project/fpe/openwrt/Makefile" "$dest/"
        cp "$project/fpe/openwrt/fpe" "$project/fpe/openwrt/fpe.config" \
            "$project/fpe/openwrt/fpe.keep" "$project/fpe/openwrt/ndpi-profile.uc" \
            "$project/fpe/policies/default-starter.json" \
            "$project/LICENSE" "$project/THIRD-PARTY-NOTICES.md" "$dest/files/"
        cp "$project/LICENSE" "$dest/source/LICENSE"
        cp "$project/fpe/CMakeLists.txt" "$dest/source/"
        cp "$project/fpe/src/"*.[ch] "$dest/source/src/"
        cp "$project/fpe/src/flowpolicy/"*.[ch] "$dest/source/src/flowpolicy/"
        cp "$project/fpe/bpf/mark.h" "$project/fpe/bpf/mark.bpf.c" \
            "$project/fpe/bpf/mark_ct.bpf.c" "$project/fpe/bpf/ct_lookup.h" "$project/fpe/bpf/early.h" \
            "$project/fpe/bpf/pair.bpf.c" "$dest/source/bpf/"
        ;;
    luci-app-fpe)
        dest=$sdk/package/luci-app-fpe
        rm -rf "$dest/root"
        rm -f "$dest/Makefile" "$dest/LICENSE"
        mkdir -p "$dest"
        cp "$project/fpe/luci/Makefile" "$dest/"
        cp "$project/fpe/luci/LICENSE" "$dest/"
        cp -R "$project/fpe/luci/root" "$dest/"
        ;;
    ndpid|ndpid-service)
        echo "Target '$target' has been retired in the native-only architecture; historical package artifacts remain under ndpid/." >&2
        exit 2
        ;;
    *) echo 'Specify fpe or luci-app-fpe' >&2; exit 2;;
esac
