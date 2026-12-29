# OpenWrt package Makefile template for Nexus (supports both .apk on OpenWrt 25+ and .ipk on OpenWrt 24-)
# Place nxd and its matching modules for the device architecture and libc here.
# The glibc Linux release binary cannot run on a musl image.

include $(TOPDIR)/rules.mk

PKG_NAME:=nexus
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_LICENSE:=Apache-2.0
PKG_MAINTAINER:=Nexus Contributors

include $(INCLUDE_DIR)/package.mk

define Package/nexus
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=Web Servers/Proxies
  TITLE:=Nexus C++26 Modular Network Proxy Core
  DEPENDS:=+ca-bundle +kmod-tun +kmod-nft-tproxy +kmod-nft-socket
endef

define Package/nexus/description
  Nexus is a modular C++26 network proxy core supporting SOCKS5, HTTP/2, HTTP/3,
  VLESS/REALITY, Trojan, Shadowsocks 2022, Hysteria2, TUIC, AnyTLS, WireGuard,
  TUN/TPROXY transparent routing, and local/HTTP control APIs.
endef

define Package/nexus/conffiles
/etc/nexus/config.kdl
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) "$(CURDIR)/nxd" "$(CURDIR)/nxd-snell.so" "$(CURDIR)/nxd-ssh.so" "$(CURDIR)/nxd-shadowtls.so" "$(CURDIR)/nxd-openconnect.so" "$(CURDIR)/nxd-openvpn.so" $(PKG_BUILD_DIR)/
endef

define Build/Compile
	test -x $(PKG_BUILD_DIR)/nxd
endef

define Package/nexus/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib/nexus
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/nxd $(1)/usr/bin/nxd
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nxd-snell.so $(1)/usr/lib/nexus/nxd-snell.so
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nxd-ssh.so $(1)/usr/lib/nexus/nxd-ssh.so
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nxd-shadowtls.so $(1)/usr/lib/nexus/nxd-shadowtls.so
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nxd-openconnect.so $(1)/usr/lib/nexus/nxd-openconnect.so
	$(INSTALL_DATA) $(PKG_BUILD_DIR)/nxd-openvpn.so $(1)/usr/lib/nexus/nxd-openvpn.so
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./nxd.init $(1)/etc/init.d/nxd
	$(INSTALL_DIR) $(1)/etc/nexus
endef

$(eval $(call BuildPackage,nexus))
