include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-fpe
PKG_VERSION:=0.1.0
PKG_RELEASE:=74
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-fpe
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Flow Policy Engine
  DEPENDS:=+luci-base +ucode +ucode-mod-fs +ucode-mod-socket +ucode-mod-uci +flock
  EXTRA_DEPENDS:=fpe (>=0.1.0-r48)
  PKGARCH:=all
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
	if [ -x /etc/init.d/fpe-live ]; then
		/etc/init.d/fpe-live disable 2>/dev/null || true
		/etc/init.d/fpe-live stop 2>/dev/null || true
	else
		rm -f /etc/rc.d/[SK]*fpe-live
		ubus call service delete '{"name":"fpe-live"}' 2>/dev/null || true
	fi
	/etc/init.d/rpcd reload
	rm -f /tmp/luci-indexcache /tmp/luci-indexcache.*
fi
exit 0
endef

$(eval $(call BuildPackage,luci-app-fpe))
