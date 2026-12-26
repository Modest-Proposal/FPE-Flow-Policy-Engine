#!/bin/sh
# Configure the signed Flow Policy Engine (FPE) OpenWrt apk feed and install FPE.
#
# Usage:
#   sh setup.sh               Configure feed, update index, and install fpe + luci-app-fpe
#   sh setup.sh --feed-only   Configure feed and update index without installing packages
set -eu

FEED_OWNER="${FPE_FEED_OWNER:-modest-proposal}"
FEED_REPO="${FPE_FEED_REPO:-FPE-Flow-Policy-Engine}"
BASE="${FPE_FEED_BASE:-https://${FEED_OWNER}.github.io/${FEED_REPO}}"
KEY_PATH="/etc/apk/keys/fpe-feed.pem"
REPO_LIST="/etc/apk/repositories.d/fpe.list"
SYSUPGRADE_CONF="/etc/sysupgrade.conf"
FEED_ONLY=0

while [ $# -gt 0 ]; do
	case "$1" in
		--feed-only) FEED_ONLY=1 ;;
		-h|--help)
			echo "Usage: $0 [--feed-only]"
			exit 0
			;;
		*)
			echo "Unknown option: $1" >&2
			exit 1
			;;
	esac
	shift
done

if ! command -v apk >/dev/null 2>&1; then
	echo "Error: apk not found. This feed requires OpenWrt 25.12 or newer (apk package manager)." >&2
	exit 1
fi

fetch() {
	url="$1"
	dest="$2"
	if command -v uclient-fetch >/dev/null 2>&1; then
		uclient-fetch -qO "$dest" "$url"
	elif command -v wget >/dev/null 2>&1; then
		wget -qO "$dest" "$url"
	else
		echo "Error: neither uclient-fetch nor wget is available." >&2
		exit 1
	fi
}

BRANCH="${FPE_OPENWRT_BRANCH:-}"
if [ -z "$BRANCH" ] && [ -r /etc/os-release ]; then
	VERSION_ID=$(sed -n 's/^VERSION_ID=["'\'']*\([^"'\'']*\)["'\'']*$/\1/p' /etc/os-release | head -n 1)
	BRANCH=$(printf '%s\n' "$VERSION_ID" | awk -F. '{ if (NF >= 2) printf "%s.%s\n", $1, $2; else print $1 }')
fi
if [ -z "$BRANCH" ]; then
	echo "Error: could not detect OpenWrt version from /etc/os-release. Set FPE_OPENWRT_BRANCH (e.g. 25.12) to override." >&2
	exit 1
fi

ARCH="${FPE_OPENWRT_ARCH:-}"
if [ -z "$ARCH" ] && [ -r /etc/apk/arch ]; then
	ARCH=$(head -n 1 /etc/apk/arch | tr -d ' \t\r\n')
fi
if [ -z "$ARCH" ] && [ -r /etc/os-release ]; then
	ARCH=$(sed -n 's/^OPENWRT_ARCH=["'\'']*\([^"'\'']*\)["'\'']*$/\1/p' /etc/os-release | head -n 1)
fi
if [ -z "$ARCH" ]; then
	ARCH=$(apk --print-arch)
fi
FEED_URL="${BASE}/openwrt-${BRANCH}/${ARCH}/packages.adb"
KEY_URL="${BASE}/fpe-feed.pem"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

echo "Checking FPE feed for OpenWrt ${BRANCH} (${ARCH})..."
if ! fetch "$FEED_URL" "$TMPDIR/packages.adb" 2>/dev/null || [ ! -s "$TMPDIR/packages.adb" ]; then
	echo "Error: no FPE package feed found for OpenWrt ${BRANCH} (${ARCH})." >&2
	echo "Expected: ${FEED_URL}" >&2
	echo "Check ${BASE}/#build-index for supported OpenWrt targets." >&2
	exit 1
fi

echo "Downloading signing public key..."
mkdir -p "$TMPDIR/keys"
if ! fetch "$KEY_URL" "$TMPDIR/keys/fpe-feed.pem" || ! grep -q 'BEGIN PUBLIC KEY' "$TMPDIR/keys/fpe-feed.pem"; then
	echo "Error: failed to download a valid public key from ${KEY_URL}." >&2
	exit 1
fi

echo "Verifying feed index signature..."
if ! apk verify --keys-dir "$TMPDIR/keys" "$TMPDIR/packages.adb"; then
	echo "Error: feed index signature verification failed; aborting without modifying system configuration." >&2
	exit 1
fi

mkdir -p /etc/apk/keys /etc/apk/repositories.d
mv "$TMPDIR/keys/fpe-feed.pem" "$KEY_PATH"
chmod 644 "$KEY_PATH"

printf '%s\n' "$FEED_URL" > "$REPO_LIST"
chmod 644 "$REPO_LIST"

touch "$SYSUPGRADE_CONF"
if [ -s "$SYSUPGRADE_CONF" ] && [ -n "$(tail -c 1 "$SYSUPGRADE_CONF")" ]; then
	printf '\n' >> "$SYSUPGRADE_CONF"
fi
for entry in "$KEY_PATH" "$REPO_LIST"; do
	if ! grep -qxF "$entry" "$SYSUPGRADE_CONF"; then
		printf '%s\n' "$entry" >> "$SYSUPGRADE_CONF"
	fi
done

echo "Updating apk package index..."
apk update

if [ "$FEED_ONLY" -eq 1 ]; then
	echo "FPE feed configured. Install with: apk add fpe luci-app-fpe"
	exit 0
fi

echo "Installing or upgrading fpe and luci-app-fpe..."
apk add fpe luci-app-fpe
apk upgrade fpe luci-app-fpe
echo "Done. Configure FPE in LuCI (Network -> Flow Policy Engine) or /etc/config/fpe."
