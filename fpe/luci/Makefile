include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-fpe
# Versioned independently from the core fpe engine package.
# Keep PKG_VERSION aligned for public releases; bump PKG_RELEASE independently
# on UI-only builds without rebuilding fpe.
PKG_VERSION:=0.2.5
PKG_RELEASE:=
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-fpe
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=LuCI support for Flow Policy Engine
  DEPENDS:=+luci-base +ucode +ucode-mod-fs +ucode-mod-socket +ucode-mod-uci +flock
  # Minimum compatible fpe engine IPC/schema version (only bump on breaking IPC changes).
  EXTRA_DEPENDS:=fpe (>=0.2.5)
  PKGARCH:=all
endef

define Package/luci-app-fpe/description
 LuCI web interface for Flow Policy Engine (rules, live flows, queues, and runtime settings).
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./LICENSE $(PKG_BUILD_DIR)/LICENSE
endef

define Build/Compile
endef

define Package/luci-app-fpe/install
	$(CP) ./root/. $(1)/
	find $(1) -type d -exec chmod 0755 {} +
	find $(1) -type f -exec chmod 0644 {} +
	chmod 0755 $(1)/usr/libexec/rpcd/luci.fpe
endef

define Package/luci-app-fpe/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/rpcd reload
	rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache
fi
exit 0
endef

define Package/luci-app-fpe/postrm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT:-}" ]; then
	/etc/init.d/rpcd reload 2>/dev/null || true
	rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /tmp/luci-modulecache
fi
exit 0
endef

$(eval $(call BuildPackage,luci-app-fpe))
