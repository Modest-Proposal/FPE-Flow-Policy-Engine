#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Reproducible general-Linux build and packaging script for FPE (x86_64 / aarch64).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NDPI_COMMIT="c8443f9747efa204fe8673f1fae99f462267d1f5"
NDPI_SHA256="866b0bca45051de17dea2c7ab097033ed3499ab2f59ad99cd85bdef45ac89b76"
NDPI_URL="https://github.com/ntop/nDPI/archive/${NDPI_COMMIT}.tar.gz"

DEFAULT_FPE_VERSION="$(awk -F':=' '/^PKG_VERSION:=/{print $2; exit}' "${REPO_ROOT}/fpe/openwrt/Makefile" 2>/dev/null || echo 0.2.4)"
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
WEB_STAGE_DIR="${WORK_DIR}/stage-web"
OUT_DIR="${FPE_OUT_DIR:-${WORK_DIR}/out}"
JOBS="${FPE_BUILD_JOBS:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "${WORK_DIR}" "${OUT_DIR}"
packages=()

build_web_packages() {
  echo "==> Testing and building optional fpe-web-ui (${WEB_VERSION}, ${ARCH}, rev ${SOURCE_REV})"
  rm -rf "${WEB_STAGE_DIR}"
  install -d \
    "${WEB_STAGE_DIR}/usr/sbin" \
    "${WEB_STAGE_DIR}/usr/share/fpe/web/resources" \
    "${WEB_STAGE_DIR}/usr/share/fpe-web" \
    "${WEB_STAGE_DIR}/usr/share/polkit-1/rules.d" \
    "${WEB_STAGE_DIR}/lib/systemd/system"
  (
    cd "${REPO_ROOT}/fpe/web"
    CGO_ENABLED=0 go test -v ./...
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${WEB_VERSION}" \
      -o "${WEB_STAGE_DIR}/usr/sbin/fpe-web" ./cmd/fpe-web
  )
  "${WEB_STAGE_DIR}/usr/sbin/fpe-web" --version
  cp -R "${REPO_ROOT}/fpe/luci/root/www/luci-static/resources/." "${WEB_STAGE_DIR}/usr/share/fpe/web/resources/"
  find "${WEB_STAGE_DIR}/usr/share/fpe/web/resources" -type d -exec chmod 0755 {} +
  find "${WEB_STAGE_DIR}/usr/share/fpe/web/resources" -type f -exec chmod 0644 {} +
  chmod 0755 "${WEB_STAGE_DIR}/usr/sbin/fpe-web"
  install -m 0644 "${REPO_ROOT}/fpe/dist/fpe-web.service" "${WEB_STAGE_DIR}/lib/systemd/system/fpe-web.service"
  install -m 0644 "${REPO_ROOT}/fpe/dist/50-fpe-web.rules" "${WEB_STAGE_DIR}/usr/share/polkit-1/rules.d/50-fpe-web.rules"
  install -m 0644 "${REPO_ROOT}/LICENSE" "${WEB_STAGE_DIR}/usr/share/fpe-web/LICENSE"
  install -m 0644 "${REPO_ROOT}/THIRD-PARTY-NOTICES.md" "${WEB_STAGE_DIR}/usr/share/fpe-web/THIRD-PARTY-NOTICES.md"

  # Only the package changes name. Keep the executable, unit and account stable.
  local web_tar="fpe-web-ui-${WEB_VERSION}-linux-${ARCH}.tar.gz"
  tar --owner=0 --group=0 -C "${WEB_STAGE_DIR}" -czf "${OUT_DIR}/${web_tar}" .
  packages+=("${web_tar}")
  echo "==> Created ${OUT_DIR}/${web_tar}"

  if command -v dpkg-deb >/dev/null 2>&1; then
    local deb_root="${WORK_DIR}/deb-web-pkg"
    local web_deb_ver
    web_deb_ver="$(printf '%s' "${WEB_VERSION}" | sed 's/^v//')"
    rm -rf "${deb_root}"
    cp -a "${WEB_STAGE_DIR}" "${deb_root}"
    install -d "${deb_root}/DEBIAN"
    cat > "${deb_root}/DEBIAN/control" << EOF
Package: fpe-web-ui
Version: ${web_deb_ver}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Depends: fpe (>= 0.2.6)
Provides: fpe-web (= ${web_deb_ver})
Replaces: fpe-web
Recommends: polkitd | policykit-1
Maintainer: Modest-Proposal <363843560+Modest-Proposal@users.noreply.github.com>
Description: Optional web interface for Flow Policy Engine
 Provides the browser interface and local HTTP service for managing FPE.
 The separate fpe package supplies the packet processing daemon (fped).
EOF
    cat > "${deb_root}/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if ! id -u fpe-web >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fpe-web
fi
install -d -m 0775 -o root -g fpe-web /etc/fpe
install -d -m 0770 -o root -g fpe-web /etc/fpe/web-defaults
if [ -f /etc/fpe/policy.json ]; then
  chgrp fpe-web /etc/fpe/policy.json
  chmod 0664 /etc/fpe/policy.json
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
EOF
    cat > "${deb_root}/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop fpe-web.service || true
  systemctl disable fpe-web.service || true
fi
EOF
    cat > "${deb_root}/DEBIAN/postrm" << 'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /etc/fpe/web-defaults
  rmdir /etc/fpe 2>/dev/null || true
fi
EOF
    chmod 0755 "${deb_root}/DEBIAN/postinst" "${deb_root}/DEBIAN/prerm" "${deb_root}/DEBIAN/postrm"
    local web_deb="fpe-web-ui-${web_deb_ver}-linux-${ARCH}.deb"
    dpkg-deb --build --root-owner-group "${deb_root}" "${OUT_DIR}/${web_deb}"
    packages+=("${web_deb}")
    echo "==> Created ${OUT_DIR}/${web_deb}"
  fi
}

write_checksums() {
  local sum_file="$1"
  (
    cd "${OUT_DIR}"
    # A reused output directory may still contain the old fpe-web packages.
    sha256sum "${packages[@]}" > "${sum_file}"
  )
  echo "==> Done:"
  cat "${OUT_DIR}/${sum_file}"
}

# Fast path: standalone fpe-web package only (no libnDPI/C/BPF rebuild)
if [ "${COMPONENTS}" = "web" ]; then
  command -v go >/dev/null 2>&1 || { echo "ERROR: go toolchain is required for FPE_BUILD_COMPONENTS=web" >&2; exit 1; }
  build_web_packages
  write_checksums "SHA256SUMS-web-${ARCH}.txt"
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
echo "==> Building FPE engine (${VERSION}, ${ARCH}, rev ${SOURCE_REV})"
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
echo "==> Running CTest host test suite"
ctest --test-dir "${BUILD_DIR}" --output-on-failure
DESTDIR="${STAGE_DIR}" cmake --install "${BUILD_DIR}"

# 2b. Strip native ELF user-space binaries (never touch .bpf.o objects)
echo "==> Stripping user-space binaries"
for bin in "${STAGE_DIR}/usr/sbin/fped" "${STAGE_DIR}/usr/sbin/fpe-performance"; do
  if [ -f "${bin}" ]; then
    strip --strip-all "${bin}"
    ls -lh "${bin}"
  fi
done

# 3. Smoke tests on stripped binaries
echo "==> Running binary smoke checks"
"${STAGE_DIR}/usr/sbin/fped" --check-policy "${REPO_ROOT}/fpe/policies/default-starter.json"
"${STAGE_DIR}/usr/sbin/fped" --check-native-profile

# 4. Assemble engine release staging tree (fpe-web is packaged separately)
install -d "${STAGE_DIR}/etc/fpe" "${STAGE_DIR}/etc/default" "${STAGE_DIR}/lib/systemd/system" "${STAGE_DIR}/usr/share/fpe"
chmod 0755 "${STAGE_DIR}/etc/fpe"
install -m 0644 "${REPO_ROOT}/fpe/policies/default-starter.json" "${STAGE_DIR}/usr/share/fpe/default-starter.json"
install -m 0644 "${REPO_ROOT}/fpe/dist/fped.service" "${STAGE_DIR}/lib/systemd/system/fped.service"
install -m 0644 "${REPO_ROOT}/fpe/dist/fped.default" "${STAGE_DIR}/etc/default/fped"
install -m 0644 "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/usr/share/fpe/LICENSE"
install -m 0644 "${REPO_ROOT}/THIRD-PARTY-NOTICES.md" "${STAGE_DIR}/usr/share/fpe/THIRD-PARTY-NOTICES.md"
install -m 0644 "${NDPI_PREFIX}/share/fpe/COPYING-nDPI" "${STAGE_DIR}/usr/share/fpe/COPYING-nDPI"
install -m 0644 "${NDPI_PREFIX}/share/fpe/ndpi-provenance.txt" "${STAGE_DIR}/usr/share/fpe/ndpi-provenance.txt"

# 5. Create portable engine release tarball
TAR_NAME="fpe-${VERSION}-linux-${ARCH}.tar.gz"
tar --owner=0 --group=0 -C "${STAGE_DIR}" -czf "${OUT_DIR}/${TAR_NAME}" .
packages+=("${TAR_NAME}")
echo "==> Created ${OUT_DIR}/${TAR_NAME}"

# 6. Create Debian/Ubuntu engine .deb package if dpkg-deb is available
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
  printf '/etc/default/fped\n' > "${DEB_ROOT}/DEBIAN/conffiles"
  cat > "${DEB_ROOT}/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
if ! id -u fpe >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fpe
fi
if getent group fpe-web >/dev/null 2>&1; then
  policy_group="fpe-web"
  dir_mode="0775"
  file_mode="0664"
else
  policy_group="root"
  dir_mode="0755"
  file_mode="0644"
fi
if [ ! -e /etc/fpe/policy.json ] && [ -f /usr/share/fpe/default-starter.json ]; then
  install -d -m "${dir_mode}" -o root -g "${policy_group}" /etc/fpe
  install -m "${file_mode}" -o root -g "${policy_group}" /usr/share/fpe/default-starter.json /etc/fpe/policy.json
elif [ -d /etc/fpe ]; then
  dir_group="$(stat -c '%G' /etc/fpe 2>/dev/null || echo '')"
  if [ "${dir_group}" = "fpe" ]; then
    chgrp "${policy_group}" /etc/fpe
    chmod "${dir_mode}" /etc/fpe
  fi
  if [ -f /etc/fpe/policy.json ]; then
    file_group="$(stat -c '%G' /etc/fpe/policy.json 2>/dev/null || echo '')"
    if [ "${file_group}" = "fpe" ]; then
      chgrp "${policy_group}" /etc/fpe/policy.json
      chmod "${file_mode}" /etc/fpe/policy.json
    fi
  fi
fi
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
EOF
  cat > "${DEB_ROOT}/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
  systemctl stop fped.service || true
  systemctl disable fped.service || true
fi
EOF
  cat > "${DEB_ROOT}/DEBIAN/postrm" << 'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
if [ "$1" = "purge" ]; then
  rm -rf /run/fpe-native
  rm -f /etc/fpe/policy.json /etc/fpe/policy.json.pre-priority
  rmdir /etc/fpe 2>/dev/null || true
fi
EOF
  chmod 0755 "${DEB_ROOT}/DEBIAN/postinst" "${DEB_ROOT}/DEBIAN/prerm" "${DEB_ROOT}/DEBIAN/postrm"
  DEB_NAME="fpe-${DEB_VER}-linux-${ARCH}.deb"
  dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${OUT_DIR}/${DEB_NAME}"
  packages+=("${DEB_NAME}")
  echo "==> Created ${OUT_DIR}/${DEB_NAME}"
fi

# 7. Build and package standalone fpe-web separately (stdlib-only Go, CGO_ENABLED=0)
if [ "${COMPONENTS}" = "engine" ]; then
  echo "==> Skipping fpe-web (FPE_BUILD_COMPONENTS=engine)"
elif command -v go >/dev/null 2>&1; then
  build_web_packages
elif [ "${FPE_REQUIRE_WEB:-0}" = "1" ]; then
  echo "ERROR: go toolchain is required to build fpe-web (FPE_REQUIRE_WEB=1)" >&2
  exit 1
else
  echo "==> Skipping fpe-web (go not installed)"
fi

# 8. Write SHA-256 checksums for all generated tarballs and .deb packages
write_checksums "SHA256SUMS-${ARCH}.txt"
