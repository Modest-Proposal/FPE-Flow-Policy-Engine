#!/bin/sh
# Build and optionally publish the signed OpenWrt 25.12 apk feed to gh-pages.
#
# Usage:
#   KEY=/path/to/fpe-feed.key sh fpe/openwrt/feed/publish.sh          # dry run
#   KEY=/path/to/fpe-feed.key sh fpe/openwrt/feed/publish.sh --push   # publish to gh-pages
#
# Only packages attached to published GitHub releases with verified SHA256SUMS.txt
# entries are indexed and signed.
set -eu

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../../.." && pwd)
REPO="${REPO:-Modest-Proposal/FPE-Flow-Policy-Engine}"
OPENWRT_BRANCH="${OPENWRT_BRANCH:-25.12}"
APK="${APK:-$(command -v apk 2>/dev/null || true)}"
KEY="${KEY:?set KEY to the ECDSA P-256 feed signing private key}"
PUB="$SCRIPT_DIR/fpe-feed.pem"
KEEP="${KEEP:-3}"
PUSH=0

while [ $# -gt 0 ]; do
	case "$1" in
		--push) PUSH=1 ;;
		-h|--help)
			echo "Usage: $0 [--push]"
			exit 0
			;;
		*)
			echo "Error: unknown option: $1" >&2
			exit 1
			;;
	esac
	shift
done

if [ -z "$APK" ] || [ ! -x "$APK" ]; then
	echo "Error: apk v3 binary not found. Set APK=/path/to/apk (apk-tools 3.x)." >&2
	exit 1
fi
if [ ! -r "$KEY" ]; then
	echo "Error: signing key not readable: $KEY" >&2
	exit 1
fi
if ! openssl pkey -in "$KEY" -pubout 2>/dev/null | cmp -s - "$PUB"; then
	echo "Error: $PUB does not match private key $KEY" >&2
	exit 1
fi

sha256_check() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum -c "$1"
	else
		shasum -a 256 -c "$1"
	fi
}

extract_field() {
	file="$1"
	field="$2"
	"$APK" adbdump "$file" | awk -v key="$field" '
		$0 ~ "^[[:space:]]*" key ":" {
			sub("^[[:space:]]*" key ":[[:space:]]*", "")
			gsub(/^["'\'']|["'\'']$/, "")
			print
			exit
		}
	'
}

valid_token() {
	case "$1" in
		''|.|..|*[!A-Za-z0-9._+-]*) return 1 ;;
		*) return 0 ;;
	esac
}

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
SITE="$W/site"
NOARCH="$W/noarch"
mkdir -p "$SITE/openwrt-${OPENWRT_BRANCH}" "$NOARCH"

TAGS=$(gh release list -R "$REPO" --exclude-drafts --exclude-pre-releases -L "$KEEP" --json tagName --jq '.[].tagName')
if [ -z "$TAGS" ]; then
	echo "Error: no published releases found in $REPO" >&2
	exit 1
fi

FOUND_ANY=0
for tag in $TAGS; do
	DL="$W/dl-$tag"
	mkdir -p "$DL"
	if ! gh release download "$tag" -R "$REPO" -D "$DL" -p '*.apk' -p 'SHA256SUMS.txt' 2>/dev/null; then
		echo "Skipping $tag (no .apk or SHA256SUMS.txt assets)"
		continue
	fi
	if [ ! -f "$DL/SHA256SUMS.txt" ]; then
		echo "Skipping $tag (missing SHA256SUMS.txt)"
		continue
	fi

	# Filter SHA256SUMS.txt to .apk entries only, normalize */./ prefixes, reject paths, then verify both directions
	awk '
		{
			fn = $2
			sub(/^\*/, "", fn)
			sub(/^\.\//, "", fn)
			if (fn ~ /\.apk$/) {
				if (fn ~ /\// || fn == "" || fn == "." || fn == "..") {
					bad = 1
					exit 1
				}
				print $1 "  " fn
			}
		}
		END { if (bad) exit 1 }
	' "$DL/SHA256SUMS.txt" > "$DL/apk-sums.txt"
	if [ ! -s "$DL/apk-sums.txt" ]; then
		echo "Skipping $tag (no .apk entries in SHA256SUMS.txt)"
		continue
	fi
	(cd "$DL" && sha256_check apk-sums.txt)

	for f in "$DL"/*.apk; do
		[ -f "$f" ] || continue
		base="${f##*/}"
		if ! awk -v fn="$base" '$2 == fn { ok = 1 } END { exit !ok }' "$DL/apk-sums.txt"; then
			echo "Error: $tag: $base is not listed in SHA256SUMS.txt" >&2
			exit 1
		fi

		pkg_name=$(extract_field "$f" "name")
		pkg_ver=$(extract_field "$f" "version")
		pkg_arch=$(extract_field "$f" "arch")
		if ! valid_token "$pkg_name" || ! valid_token "$pkg_ver" || ! valid_token "$pkg_arch"; then
			echo "Error: $tag: invalid or missing apk metadata in $base (name='$pkg_name' version='$pkg_ver' arch='$pkg_arch')" >&2
			exit 1
		fi

		canonical="${pkg_name}-${pkg_ver}.apk"
		if [ "$pkg_arch" = "noarch" ] || [ "$pkg_arch" = "all" ]; then
			if [ ! -f "$NOARCH/$canonical" ]; then
				cp "$f" "$NOARCH/$canonical"
			fi
		else
			arch_dir="$SITE/openwrt-${OPENWRT_BRANCH}/${pkg_arch}"
			mkdir -p "$arch_dir"
			if [ ! -f "$arch_dir/$canonical" ]; then
				cp "$f" "$arch_dir/$canonical"
			fi
		fi
		FOUND_ANY=1
	done
done

if [ "$FOUND_ANY" -eq 0 ]; then
	echo "Error: no verified .apk packages found across recent releases." >&2
	exit 1
fi

KEYS_DIR="$W/.keys"
mkdir -p "$KEYS_DIR"
cp "$PUB" "$KEYS_DIR/"

ARCH_COUNT=0
for arch_dir in "$SITE/openwrt-${OPENWRT_BRANCH}"/*; do
	[ -d "$arch_dir" ] || continue
	ARCH_COUNT=$((ARCH_COUNT + 1))

	for nf in "$NOARCH"/*.apk; do
		[ -f "$nf" ] || continue
		dest="$arch_dir/${nf##*/}"
		[ -e "$dest" ] || cp "$nf" "$dest"
	done

	(cd "$arch_dir" && "$APK" mkndx --allow-untrusted --sign-key "$KEY" --output packages.adb ./*.apk)
	"$APK" verify --keys-dir "$KEYS_DIR" "$arch_dir/packages.adb"
	echo "Verified signed index: ${arch_dir#"$SITE/"}/packages.adb"
	ls -lh "$arch_dir"
done

if [ "$ARCH_COUNT" -eq 0 ]; then
	echo "Error: no architecture directories were populated." >&2
	exit 1
fi

FEED_OWNER=$(printf '%s' "${REPO%%/*}" | tr '[:upper:]' '[:lower:]')
FEED_REPO="${REPO#*/}"
FEED_BASE="https://${FEED_OWNER}.github.io/${FEED_REPO}"

cp "$PUB" "$SCRIPT_DIR/setup.sh" "$SITE/"
sed "s|{{FEED_BASE}}|${FEED_BASE}|g" "$SCRIPT_DIR/index.html" > "$SITE/index.html"
chmod 644 "$SITE/fpe-feed.pem" "$SITE/index.html"
chmod 755 "$SITE/setup.sh"
touch "$SITE/.nojekyll"

if [ "$PUSH" -eq 0 ]; then
	echo "Dry run complete. Run again with --push to publish gh-pages."
	exit 0
fi

cd "$SITE"
git init -q -b gh-pages
GIT_NAME=$(git -C "$REPO_ROOT" log -1 --format=%an 2>/dev/null || echo "FPE Feed Bot")
GIT_EMAIL=$(git -C "$REPO_ROOT" log -1 --format=%ae 2>/dev/null || echo "actions@users.noreply.github.com")
git config user.name "$GIT_NAME"
git config user.email "$GIT_EMAIL"
git add -A
LATEST_TAG=$(printf '%s\n' "$TAGS" | head -n 1)
git commit -q -m "Publish signed OpenWrt ${OPENWRT_BRANCH} apk feed (${LATEST_TAG})"

PUSH_URL="https://github.com/${REPO}.git"
if [ -n "${GH_TOKEN:-}" ]; then
	ASKPASS="$W/git-askpass.sh"
	(
		umask 077
		cat > "$ASKPASS" <<'EOF'
#!/bin/sh
case "$1" in
	*Username*) printf '%s\n' "x-access-token" ;;
	*Password*) printf '%s\n' "${GH_TOKEN:-}" ;;
	*) printf '\n' ;;
esac
EOF
	)
	chmod 700 "$ASKPASS"
	GIT_ASKPASS="$ASKPASS" GIT_TERMINAL_PROMPT=0 git push -q -f "$PUSH_URL" gh-pages
else
	GIT_TERMINAL_PROMPT=0 git push -q -f "$PUSH_URL" gh-pages
fi
echo "Published gh-pages for ${REPO} (${LATEST_TAG})."
