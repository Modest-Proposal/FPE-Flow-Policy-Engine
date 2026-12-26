#!/bin/sh
# Targeted offline checks for OpenWrt feed scripts and rpcd flock wrapper (#332).
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Syntax check all modified OpenWrt shell entry points.
sh -n "$root/openwrt/fpe"
sh -n "$root/luci/root/usr/libexec/rpcd/luci.fpe"
sh -n "$root/openwrt/feed/setup.sh"
sh -n "$root/openwrt/feed/publish.sh"

# Generate a throwaway ECDSA P-256 keypair matching publish.sh's public key check.
mkdir -p "$work/repo/fpe/openwrt/feed" "$work/bin" "$work/rel"
cp "$root/openwrt/feed/publish.sh" "$root/openwrt/feed/setup.sh" "$root/openwrt/feed/index.html" "$work/repo/fpe/openwrt/feed/"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/feed.key" >/dev/null 2>&1
openssl pkey -in "$work/feed.key" -pubout -out "$work/repo/fpe/openwrt/feed/fpe-feed.pem" 2>/dev/null

# 1. publish.sh rejects unknown CLI options.
if KEY="$work/feed.key" APK=/bin/sh sh "$work/repo/fpe/openwrt/feed/publish.sh" --bogus 2>/dev/null; then
    echo "FAIL: publish.sh accepted unknown flag" >&2
    exit 1
fi
KEY="$work/feed.key" APK=/bin/sh sh "$work/repo/fpe/openwrt/feed/publish.sh" --help >/dev/null

# Build stub apk, gh, and git binaries.
printf 'dummy-fpe\n' > "$work/rel/fpe-0.2.5.apk"
printf 'dummy-luci\n' > "$work/rel/luci-app-fpe-0.2.5.apk"
fpe_sum=$(sha256sum "$work/rel/fpe-0.2.5.apk" | awk '{print $1}')
luci_sum=$(sha256sum "$work/rel/luci-app-fpe-0.2.5.apk" | awk '{print $1}')

cat > "$work/bin/apk" <<'EOF'
#!/bin/sh
case "$1" in
    adbdump)
        case "$2" in
            *fpe-0.2.5.apk)
                if [ "${BAD_META:-0}" = 1 ]; then
                    printf 'name: ../escape\nversion: 0.2.5\narch: aarch64_generic\n'
                else
                    printf 'name: fpe\nversion: 0.2.5\narch: aarch64_generic\n'
                fi
                ;;
            *luci-app-fpe-0.2.5.apk)
                printf 'name: luci-app-fpe\nversion: 0.2.5\narch: noarch\n'
                ;;
        esac
        ;;
    mkndx)
        out=""
        while [ $# -gt 0 ]; do
            if [ "$1" = --output ]; then out="$2"; shift 2; else shift; fi
        done
        printf 'signed-index\n' > "$out"
        ;;
    verify) exit 0 ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/bin/apk"

cat > "$work/bin/gh" <<EOF
#!/bin/sh
if [ "\$1" = release ] && [ "\$2" = list ]; then
    printf 'v0.2.5\n'
elif [ "\$1" = release ] && [ "\$2" = download ]; then
    dest=""
    while [ \$# -gt 0 ]; do
        if [ "\$1" = -D ]; then dest="\$2"; shift 2; else shift; fi
    done
    cp "$work/rel/"*.apk "\$dest/"
    cp "$work/sums.txt" "\$dest/SHA256SUMS.txt"
else
    exit 1
fi
EOF
chmod +x "$work/bin/gh"

cat > "$work/bin/git" <<EOF
#!/bin/sh
if [ "\$1" = -C ]; then exit 1; fi
if [ "\$1" = push ]; then
    printf '%s\n' "\$*" > "$work/git-push-args.txt"
    case "\$*" in *supersecret*) exit 99;; esac
    [ "\${GIT_TERMINAL_PROMPT:-}" = 0 ] || exit 98
    [ -n "\${GIT_ASKPASS:-}" ] && [ -x "\$GIT_ASKPASS" ] || exit 97
    pw=\$("\$GIT_ASKPASS" "Password for 'https://github.com':")
    [ "\$pw" = "supersecret-token-value" ] || exit 96
    exit 0
fi
exit 0
EOF
chmod +x "$work/bin/git"

# 2. Normalized */./ entries in SHA256SUMS.txt pass, and --push uses GIT_ASKPASS without token in argv.
printf '%s *./fpe-0.2.5.apk\n%s  ./luci-app-fpe-0.2.5.apk\n' "$fpe_sum" "$luci_sum" > "$work/sums.txt"
PATH="$work/bin:$PATH" KEY="$work/feed.key" APK="$work/bin/apk" GH_TOKEN="supersecret-token-value" \
    sh "$work/repo/fpe/openwrt/feed/publish.sh" --push >/dev/null
grep -q 'https://github.com/Modest-Proposal/FPE-Flow-Policy-Engine.git' "$work/git-push-args.txt"
! grep -q 'supersecret' "$work/git-push-args.txt"

# 3. Path traversal in SHA256SUMS.txt is rejected.
printf '%s  ../fpe-0.2.5.apk\n%s  luci-app-fpe-0.2.5.apk\n' "$fpe_sum" "$luci_sum" > "$work/sums.txt"
if PATH="$work/bin:$PATH" KEY="$work/feed.key" APK="$work/bin/apk" \
    sh "$work/repo/fpe/openwrt/feed/publish.sh" >/dev/null 2>&1; then
    echo "FAIL: publish.sh accepted path traversal in SHA256SUMS.txt" >&2
    exit 1
fi

# 4. Unsafe APK metadata token is rejected.
printf '%s  fpe-0.2.5.apk\n%s  luci-app-fpe-0.2.5.apk\n' "$fpe_sum" "$luci_sum" > "$work/sums.txt"
if PATH="$work/bin:$PATH" KEY="$work/feed.key" APK="$work/bin/apk" BAD_META=1 \
    sh "$work/repo/fpe/openwrt/feed/publish.sh" >/dev/null 2>&1; then
    echo "FAIL: publish.sh accepted unsafe APK metadata token" >&2
    exit 1
fi

# 5. setup.sh checks signature before touching /etc/apk or /etc/sysupgrade.conf and handles missing trailing newline.
mkdir -p "$work/etc/apk/keys" "$work/etc/apk/repositories.d" "$work/setup-bin"
printf 'existing-entry' > "$work/etc/sysupgrade.conf"
sed \
    -e "s|/etc/apk/keys/fpe-feed.pem|$work/etc/apk/keys/fpe-feed.pem|g" \
    -e "s|/etc/apk/repositories.d/fpe.list|$work/etc/apk/repositories.d/fpe.list|g" \
    -e "s|/etc/sysupgrade.conf|$work/etc/sysupgrade.conf|g" \
    -e "s|mkdir -p /etc/apk/keys /etc/apk/repositories.d|mkdir -p $work/etc/apk/keys $work/etc/apk/repositories.d|g" \
    "$root/openwrt/feed/setup.sh" > "$work/setup-test.sh"
cat > "$work/setup-bin/uclient-fetch" <<EOF
#!/bin/sh
out=""
while [ \$# -gt 0 ]; do
    if [ "\$1" = -qO ]; then out="\$2"; shift 2; else url="\$1"; shift; fi
done
case "\$url" in
    *packages.adb) printf 'index-data\n' > "\$out" ;;
    *fpe-feed.pem) cp "$work/repo/fpe/openwrt/feed/fpe-feed.pem" "\$out" ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/setup-bin/uclient-fetch"
cat > "$work/setup-bin/apk" <<'EOF'
#!/bin/sh
case "$1" in
    verify) [ "${VERIFY_FAIL:-0}" = 0 ] ;;
    update) exit 0 ;;
    *) exit 1 ;;
esac
EOF
chmod +x "$work/setup-bin/apk"

if PATH="$work/setup-bin:$PATH" FPE_OPENWRT_BRANCH=25.12 FPE_OPENWRT_ARCH=aarch64_generic VERIFY_FAIL=1 \
    sh "$work/setup-test.sh" --feed-only >/dev/null 2>&1; then
    echo "FAIL: setup.sh succeeded despite apk verify failure" >&2
    exit 1
fi
test ! -e "$work/etc/apk/keys/fpe-feed.pem"
test ! -e "$work/etc/apk/repositories.d/fpe.list"
test "$(cat "$work/etc/sysupgrade.conf")" = "existing-entry"

PATH="$work/setup-bin:$PATH" FPE_OPENWRT_BRANCH=25.12 FPE_OPENWRT_ARCH=aarch64_generic VERIFY_FAIL=0 \
    sh "$work/setup-test.sh" --feed-only >/dev/null
test -f "$work/etc/apk/keys/fpe-feed.pem"
test -f "$work/etc/apk/repositories.d/fpe.list"
# Confirm missing trailing newline was repaired before appending.
test "$(sed -n '1p' "$work/etc/sysupgrade.conf")" = "existing-entry"
test "$(sed -n '2p' "$work/etc/sysupgrade.conf")" = "$work/etc/apk/keys/fpe-feed.pem"
test "$(sed -n '3p' "$work/etc/sysupgrade.conf")" = "$work/etc/apk/repositories.d/fpe.list"

# 6. rpcd/luci.fpe returns valid JSON error on flock contention if flock is available.
if command -v flock >/dev/null 2>&1; then
    mkdir -p "$work/lock" "$work/bin-rpcd"
    sed -e "s|/var/lock|$work/lock|g" "$root/luci/root/usr/libexec/rpcd/luci.fpe" > "$work/luci.fpe"
    chmod +x "$work/luci.fpe"
    flock "$work/lock/fpe-luci.lock" -c 'sleep 2' &
    holder=$!
    sleep 0.2
    out=$(sh "$work/luci.fpe" call save_settings '{}')
    wait "$holder" || true
    printf '%s\n' "$out" | grep -q '"error":"Another FPE operation is in progress'
fi

echo "OpenWrt feed scripts (publish.sh, setup.sh) and rpcd flock wrapper checks passed."
