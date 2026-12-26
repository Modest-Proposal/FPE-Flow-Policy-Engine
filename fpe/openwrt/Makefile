include $(TOPDIR)/rules.mk

PKG_NAME:=fpe
PKG_VERSION:=0.2.6
PKG_RELEASE:=
PKG_LICENSE:=GPL-2.0-or-later AND LGPL-3.0-or-later
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_PARALLEL:=1

NDPI_COMMIT:=c8443f9747efa204fe8673f1fae99f462267d1f5
NDPI_HASH:=866b0bca45051de17dea2c7ab097033ed3499ab2f59ad99cd85bdef45ac89b76
NDPI_BUILD_JOBS?=$(shell nproc 2>/dev/null || echo 4)

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk
include $(INCLUDE_DIR)/bpf.mk

ifeq ($(FPE_NATIVE_DPI_PREFIX),)
define Download/fpe_ndpi
  FILE:=$(NDPI_COMMIT).tar.gz
  URL:=https://github.com/ntop/nDPI/archive/
  HASH:=$(NDPI_HASH)
endef
$(eval $(call Download,fpe_ndpi))
FPE_NDPI_INSTALL_DIR:=$(PKG_BUILD_DIR)/ndpi-install
FPE_EFFECTIVE_NDPI_COMMIT:=$(NDPI_COMMIT)
else
FPE_NDPI_INSTALL_DIR:=$(FPE_NATIVE_DPI_PREFIX)
FPE_EFFECTIVE_NDPI_COMMIT:=$(if $(strip $(FPE_NATIVE_DPI_COMMIT)),$(strip $(FPE_NATIVE_DPI_COMMIT)),$(NDPI_COMMIT))
endif

CMAKE_OPTIONS += -DFPE_BUILD_BPF=ON -DFPE_BUILD_MARK_CT=ON -DFPE_NATIVE_PARALLEL=ON \
	-DFPE_BUILD_VERSION="$(if $(PKG_RELEASE),$(PKG_VERSION)-r$(PKG_RELEASE),$(PKG_VERSION))" \
	-DFPE_SOURCE_REVISION="$(strip $(FPE_SOURCE_REVISION))" \
	-DFPE_NDPI_COMMIT="$(FPE_EFFECTIVE_NDPI_COMMIT)" \
	-DFPE_NDPI_ROOT="$(FPE_NDPI_INSTALL_DIR)" \
	-DFPE_BPF_CLANG="$(CLANG)" -DFPE_BPF_TARGET="$(BPF_TARGET)" \
	-DFPE_BPF_INCLUDE_DIRS="$(TOOLCHAIN_DIR)/include;$(STAGING_DIR)/usr/include"

define Package/fpe
  USERID:=fpe:fpe
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Flow Policy Engine
  DEPENDS:=+libjson-c +libmnl +libbpf +kmod-nf-conntrack-netlink $(BPF_DEPENDS)
endef

define Package/fpe/description
 Native libnDPI flow policy and TC BPF/TCX DSCP enforcement engine.
endef

define Package/fpe/conffiles
/etc/config/fpe
endef

ifeq ($(FPE_NATIVE_DPI_PREFIX),)
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./source/. $(PKG_BUILD_DIR)/
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/libnDPI
	tar -xzf $(DL_DIR)/$(NDPI_COMMIT).tar.gz --strip-components=1 -C $(PKG_BUILD_DIR)/libnDPI
endef

define Build/Configure
	(cd $(PKG_BUILD_DIR)/libnDPI; \
		./autogen.sh && \
		$(TARGET_CONFIGURE_OPTS) ./configure \
			--build=$(GNU_HOST_NAME) --host=$(GNU_TARGET_NAME) --prefix=/ \
			--enable-option-checking=fatal --disable-plugin-support \
			--disable-shared --enable-static --with-only-libndpi)
	+$(MAKE) -j$(NDPI_BUILD_JOBS) -C $(PKG_BUILD_DIR)/libnDPI \
		DESTDIR=$(PKG_BUILD_DIR)/ndpi-install install
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/ndpi-install/share/fpe
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/libnDPI/COPYING $(PKG_BUILD_DIR)/ndpi-install/share/fpe/COPYING-nDPI
	printf 'source=https://github.com/ntop/nDPI/archive/%s.tar.gz\ncommit=%s\nsha256=%s\n' \
		"$(NDPI_COMMIT)" "$(NDPI_COMMIT)" "$(NDPI_HASH)" \
		> $(PKG_BUILD_DIR)/ndpi-install/share/fpe/ndpi-provenance.txt
	$(call Build/Configure/Default)
endef
else
define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./source/. $(PKG_BUILD_DIR)/
	test -f "$(FPE_NDPI_INSTALL_DIR)/share/fpe/COPYING-nDPI"
	grep -qx "commit=$(NDPI_COMMIT)" "$(FPE_NDPI_INSTALL_DIR)/share/fpe/ndpi-provenance.txt"
	grep -qx "sha256=$(NDPI_HASH)" "$(FPE_NDPI_INSTALL_DIR)/share/fpe/ndpi-provenance.txt"
endef

define Build/Configure
	$(call Build/Configure/Default)
endef
endif

define Build/Compile
	$(call Build/Compile/Default,fped fpe-performance)
endef

define Package/fpe/install
	$(INSTALL_DIR) $(1)/usr/sbin $(1)/etc/init.d $(1)/etc/config $(1)/lib/upgrade/keep.d $(1)/usr/lib/bpf $(1)/usr/share/ucode/fpe $(1)/usr/share/fpe
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/sbin/fped $(PKG_INSTALL_DIR)/usr/sbin/fpe-performance $(1)/usr/sbin/
	$(INSTALL_DATA) ./files/ndpi-profile.uc $(1)/usr/share/ucode/fpe/
	$(INSTALL_BIN) ./files/fpe $(1)/etc/init.d/
	$(INSTALL_CONF) ./files/fpe.config $(1)/etc/config/fpe
	$(INSTALL_DATA) ./files/fpe.keep $(1)/lib/upgrade/keep.d/fpe
	$(INSTALL_DATA) $(PKG_INSTALL_DIR)/usr/lib/bpf/fpe-mark.bpf.o $(1)/usr/lib/bpf/
	$(INSTALL_DATA) $(PKG_INSTALL_DIR)/usr/lib/bpf/mark_ct.bpf.o $(1)/usr/lib/bpf/
	$(INSTALL_DATA) $(PKG_INSTALL_DIR)/usr/lib/bpf/fpe-pair.bpf.o $(1)/usr/lib/bpf/
	$(INSTALL_DATA) ./files/LICENSE $(1)/usr/share/fpe/LICENSE
	$(INSTALL_DATA) ./files/THIRD-PARTY-NOTICES.md $(1)/usr/share/fpe/THIRD-PARTY-NOTICES.md
	$(INSTALL_DATA) ./files/default-starter.json $(1)/usr/share/fpe/default-starter.json
	$(INSTALL_DATA) $(FPE_NDPI_INSTALL_DIR)/share/fpe/COPYING-nDPI $(1)/usr/share/fpe/COPYING-nDPI
	$(INSTALL_DATA) $(FPE_NDPI_INSTALL_DIR)/share/fpe/ndpi-provenance.txt $(1)/usr/share/fpe/ndpi-provenance.txt
endef

define Package/fpe/postinst
#!/bin/sh
if [ ! -e "$${IPKG_INSTROOT:-}/etc/fpe/policy.json" ] && [ -f "$${IPKG_INSTROOT:-}/usr/share/fpe/default-starter.json" ]; then
	mkdir -p -m 0755 "$${IPKG_INSTROOT:-}/etc/fpe"
	cp "$${IPKG_INSTROOT:-}/usr/share/fpe/default-starter.json" "$${IPKG_INSTROOT:-}/etc/fpe/policy.json"
	chmod 0644 "$${IPKG_INSTROOT:-}/etc/fpe/policy.json"
fi
if [ "$${PKG_UPGRADE:-0}" != 1 ] && [ -z "$${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/fpe disable
fi
exit 0
endef

$(eval $(call BuildPackage,fpe))
