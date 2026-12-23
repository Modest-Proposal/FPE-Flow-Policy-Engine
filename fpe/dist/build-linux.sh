#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Reproducible general-Linux build and packaging script for FPE (x86_64 / aarch64).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NDPI_COMMIT="c8443f9747efa204fe8673f1fae99f462267d1f5"
NDPI_SHA256="866b0bca45051de17dea2c7ab097033ed3499ab2f59ad99cd85bdef45ac89b76"
NDPI_URL="https://github.com/ntop/nDPI/archive/${NDPI_COMMIT}.tar.gz"

DEFAULT_FPE_VERSION="$(awk -F':=' '/^PKG_VERSION:=/{print $2; exit}' "${REPO_ROOT}/fpe/openwrt/Makefile" 2>/dev/null || echo 0.2.2)"
DEFAULT_WEB_VERSION="$(awk -F':=' '/^PKG_VERSION:=/{print $2; exit}' "${REPO_ROOT}/fpe/luci/Makefile" 2>/dev/null || echo "${DEFAULT_FPE_VERSION}")"
VERSION="${FPE_BUILD_VERSION:-${DEFAULT_FPE_VERSION}}"
WEB_VERSION="${FPE_WEB_VERSION:-${DEFAULT_WEB_VERSION}}"
COMPONENTS="${FPE_BUILD_COMPONENTS:-all}"
SOURCE_REV="${FPE_SOURCE_REVISION:-$(git -C "${REPO_ROOT}" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)}"
ARCH="$(uname -m)"
case "${ARCH}" in
  x86_64|amd64) ARCH="x86_64"; DEB_ARCH="amd64" ;;
  aarch64|arm64) ARCH="aarch64"; DEB_ARCH="arm64" ;;
  *) echo "Unsupported architecture: ${ARCH}" >&2; exit 1 ;;
esac

WORK_DIR="${FPE_WORK_DIR:-${REPO_ROOT}/build-linux-${ARCH}}"
NDPI_PREFIX="${FPE_NDPI_ROOT:-${WORK_DIR}/ndpi-install}"
BUILD_DIR="${WORK_DIR}/cmake-build"
STAGE_DIR="${WORK_DIR}/stage"
OUT_DIR="${FPE_OUT_DIR:-${WORK_DIR}/out}"
JOBS="${FPE_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "${WORK_DIR}" "${OUT_DIR}"

# Fast path: standalone fpe-web package only (no libnDPI/C/BPF rebuild)
if [ "${COMPONENTS}" = "web" ]; then
  command -v go >/dev/null 2>&1 || { echo "ERROR: go toolchain is required for FPE_BUILD_COMPONENTS=web" >&2; exit 1; }
  echo "==> Testing and building fpe-web only (${WEB_VERSION}, ${ARCH}, rev ${SOURCE_REV})"
  rm -rf "${STAGE_DIR}"
  install -d "${STAGE_DIR}/usr/sbin" "${STAGE_DIR}/usr/share/fpe/web/resources" "${STAGE_DIR}/etc/systemd/system"
  (
    cd "${REPO_ROOT}/fpe/web"
    CGO_ENABLED=0 go test -v ./...
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${WEB_VERSION}" \
      -o "${STAGE_DIR}/usr/sbin/fpe-web" ./cmd/fpe-web
  )
  "${STAGE_DIR}/usr/sbin/fpe-web" --version
  cp -a "${REPO_ROOT}/fpe/luci/root/www/luci-static/resources/." "${STAGE_DIR}/usr/share/fpe/web/resources/"
  install -m 0644 "${REPO_ROOT}/fpe/dist/fpe-web.service" "${STAGE_DIR}/etc/systemd/system/fpe-web.service"
  WEB_TAR="fpe-web-${WEB_VERSION}-linux-${ARCH}.tar.gz"
  tar -C "${STAGE_DIR}" -czf "${OUT_DIR}/${WEB_TAR}" .
  echo "==> Created ${OUT_DIR}/${WEB_TAR}"
  if command -v dpkg-deb >/dev/null 2>&1; then
    DEB_ROOT="${WORK_DIR}/deb-web-pkg"
    rm -rf "${DEB_ROOT}"
    cp -a "${STAGE_DIR}" "${DEB_ROOT}"
    install -d "${DEB_ROOT}/DEBIAN"
    WEB_DEB_VER="$(printf '%s' "${WEB_VERSION}" | sed 's/^v//')"
    cat > "${DEB_ROOT}/DEBIAN/control" << EOF
Package: fpe-web
Version: ${WEB_DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: fpe (>= 0.2.2)
Maintainer: Modest-Proposal <363843560+Modest-Proposal@users.noreply.github.com>
Description: Flow Policy Engine standalone web interface
 Standalone HTTP UI and RPC backend for Flow Policy Engine (fped).
EOF
    WEB_DEB="fpe-web_${WEB_DEB_VER}_${DEB_ARCH}.deb"
    dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${OUT_DIR}/${WEB_DEB}"
    echo "==> Created ${OUT_DIR}/${WEB_DEB}"
  fi
  (cd "${OUT_DIR}" && sha256sum fpe-web-* > "SHA256SUMS-web-${ARCH}.txt")
  cat "${OUT_DIR}/SHA256SUMS-web-${ARCH}.txt"
  exit 0
fi

# 1. Build or reuse verified pinned static libnDPI
if [ -f "${NDPI_PREFIX}/lib/libndpi.a" ] && \
   [ -f "${NDPI_PREFIX}/share/fpe/COPYING-nDPI" ] && \
   grep -qx "commit=${NDPI_COMMIT}" "${NDPI_PREFIX}/share/fpe/ndpi-provenance.txt" 2>/dev/null && \
   grep -qx "sha256=${NDPI_SHA256}" "${NDPI_PREFIX}/share/fpe/ndpi-provenance.txt" 2>/dev/null; then
  echo "==> Reusing cached libnDPI at ${NDPI_PREFIX}"
else
  echo "==> Downloading and building pinned libnDPI (${NDPI_COMMIT})"
  rm -rf "${WORK_DIR}/libnDPI" "${NDPI_PREFIX}"
  mkdir -p "${WORK_DIR}/libnDPI"
  TARBALL="${WORK_DIR}/${NDPI_COMMIT}.tar.gz"
  if [ ! -f "${TARBALL}" ]; then
    curl -fsSL "${NDPI_URL}" -o "${TARBALL}"
  fi
  echo "${NDPI_SHA256}  ${TARBALL}" | sha256sum -c -
  tar -xzf "${TARBALL}" --strip-components=1 -C "${WORK_DIR}/libnDPI"
  (
    cd "${WORK_DIR}/libnDPI"
    ./autogen.sh
    ./configure \
      --prefix=/ \
      --enable-option-checking=fatal \
      --disable-plugin-support \
      --disable-shared \
      --enable-static \
      --with-only-libndpi
    make -j"${JOBS}" DESTDIR="${NDPI_PREFIX}" install
  )
  install -d "${NDPI_PREFIX}/share/fpe"
  install -m 0644 "${WORK_DIR}/libnDPI/COPYING" "${NDPI_PREFIX}/share/fpe/COPYING-nDPI"
  printf 'source=%s\ncommit=%s\nsha256=%s\n' "${NDPI_URL}" "${NDPI_COMMIT}" "${NDPI_SHA256}" \
    > "${NDPI_PREFIX}/share/fpe/ndpi-provenance.txt"
fi

# 2. Configure and build fped, fpe-performance, and TC BPF objects
echo "==> Building FPE (${VERSION}, ${ARCH}, rev ${SOURCE_REV})"
rm -rf "${BUILD_DIR}" "${STAGE_DIR}"
cmake -S "${REPO_ROOT}/fpe" -B "${BUILD_DIR}" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr \
  -DCMAKE_INSTALL_LIBDIR=lib \
  -DFPE_NDPI_ROOT="${NDPI_PREFIX}" \
  -DFPE_BUILD_BPF=ON \
  -DFPE_BUILD_MARK_CT=ON \
  -DFPE_NATIVE_PARALLEL=ON \
  -DFPE_BUILD_VERSION="${VERSION}" \
  -DFPE_SOURCE_REVISION="${SOURCE_REV}" \
  -DFPE_NDPI_COMMIT="${NDPI_COMMIT}"
cmake --build "${BUILD_DIR}" -j"${JOBS}"
DESTDIR="${STAGE_DIR}" cmake --install "${BUILD_DIR}"

# 3. Smoke tests on compiled binaries
echo "==> Running binary smoke checks"
"${BUILD_DIR}/fped" --check-policy "${REPO_ROOT}/fpe/policies/default-starter.json"
"${BUILD_DIR}/fped" --check-native-profile

# 3b. Build and test standalone fpe-web frontend (stdlib-only Go, CGO_ENABLED=0)
if [ "${COMPONENTS}" = "engine" ]; then
  echo "==> Skipping fpe-web (FPE_BUILD_COMPONENTS=engine)"
elif command -v go >/dev/null 2>&1; then
  echo "==> Testing and building fpe-web (${WEB_VERSION}, ${ARCH})"
  (
    cd "${REPO_ROOT}/fpe/web"
    CGO_ENABLED=0 go test -v ./...
    install -d "${STAGE_DIR}/usr/sbin"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${WEB_VERSION}" \
      -o "${STAGE_DIR}/usr/sbin/fpe-web" ./cmd/fpe-web
  )
  "${STAGE_DIR}/usr/sbin/fpe-web" --version
  install -d "${STAGE_DIR}/usr/share/fpe/web/resources"
  cp -a "${REPO_ROOT}/fpe/luci/root/www/luci-static/resources/." "${STAGE_DIR}/usr/share/fpe/web/resources/"
  install -d "${STAGE_DIR}/etc/systemd/system"
  install -m 0644 "${REPO_ROOT}/fpe/dist/fpe-web.service" "${STAGE_DIR}/etc/systemd/system/fpe-web.service"
elif [ "${FPE_REQUIRE_WEB:-0}" = "1" ]; then
  echo "ERROR: go toolchain is required to build fpe-web (FPE_REQUIRE_WEB=1)" >&2
  exit 1
else
  echo "==> Skipping fpe-web (go not installed)"
fi

# 4. Assemble release staging tree
install -d "${STAGE_DIR}/etc/fpe" "${STAGE_DIR}/etc/systemd/system" "${STAGE_DIR}/usr/share/fpe"
install -m 0644 "${REPO_ROOT}/fpe/policies/default-starter.json" "${STAGE_DIR}/usr/share/fpe/default-starter.json"
install -m 0644 "${REPO_ROOT}/fpe/dist/fped.service" "${STAGE_DIR}/etc/systemd/system/fped.service"
install -m 0644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/usr/share/fpe/LICENSE"
install -m 0644 "${REPO_ROOT}/THIRD-PARTY-NOTICES.md" "${STAGE_DIR}/usr/share/fpe/THIRD-PARTY-NOTICES.md"
install -m 0644 "${NDPI_PREFIX}/share/fpe/COPYING-nDPI" "${STAGE_DIR}/usr/share/fpe/COPYING-nDPI"
install -m 0644 "${NDPI_PREFIX}/share/fpe/ndpi-provenance.txt" "${STAGE_DIR}/usr/share/fpe/ndpi-provenance.txt"

# 5. Create portable release tarball
TAR_NAME="fpe-${VERSION}-linux-${ARCH}.tar.gz"
tar -C "${STAGE_DIR}" -czf "${OUT_DIR}/${TAR_NAME}" .
echo "==> Created ${OUT_DIR}/${TAR_NAME}"

# 6. Create Debian/Ubuntu .deb package if dpkg-deb is available
if command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ROOT="${WORK_DIR}/deb-pkg"
  rm -rf "${DEB_ROOT}"
  cp -a "${STAGE_DIR}" "${DEB_ROOT}"
  install -d "${DEB_ROOT}/DEBIAN"
  DEB_VER="$(printf '%s' "${VERSION}" | sed 's/^v//')"
  cat > "${DEB_ROOT}/DEBIAN/control" << EOF
Package: fpe
Version: ${DEB_VER}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libjson-c5 | libjson-c4, libmnl0, libbpf1 | libbpf0
Maintainer: Modest-Proposal <363843560+Modest-Proposal@users.noreply.github.com>
Description: Flow Policy Engine (native libnDPI + TC BPF DSCP marking)
 Automatically classifies network flows with embedded libnDPI and enforces
 DSCP policy in-kernel via TC BPF/TCX hooks and netfilter conntrack.
EOF
  cat > "${DEB_ROOT}/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if ! id -u fpe >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin fpe || true
fi
if [ ! -e /etc/fpe/policy.json ] && [ -f /usr/share/fpe/default-starter.json ]; then
  install -d /etc/fpe
  install -m 0644 /usr/share/fpe/default-starter.json /etc/fpe/policy.json
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
EOF
  chmod 0755 "${DEB_ROOT}/DEBIAN/postinst"
  DEB_NAME="fpe_${DEB_VER}_${DEB_ARCH}.deb"
  dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${OUT_DIR}/${DEB_NAME}"
  echo "==> Created ${OUT_DIR}/${DEB_NAME}"
fi

# 7. Write SHA-256 checksums
(cd "${OUT_DIR}" && sha256sum fpe-* > "SHA256SUMS-${ARCH}.txt")
echo "==> Done:"
cat "${OUT_DIR}/SHA256SUMS-${ARCH}.txt"
