# OpenWrt package Makefile template for odoh-client.
# Copy this directory into your OpenWrt SDK `package/odoh-client/` or adapt
# PKG_SOURCE_* / Build/Compile to match your build environment.

include $(TOPDIR)/rules.mk

PKG_NAME:=odoh-client
PKG_VERSION:=0.1.5
PKG_RELEASE:=1
PKG_LICENSE:=MIT OR Apache-2.0

include $(INCLUDE_DIR)/package.mk

define Package/odoh-client
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=Rust-based Oblivious DoH (ODoH / RFC 9230) client
  URL:=https://www.rfc-editor.org/rfc/rfc9230
  DEPENDS:=+libgcc +uclient-fetch +ca-bundle
endef

define Package/odoh-client/description
  Lightweight pure-Rust Oblivious DNS over HTTPS (RFC 9230) local UDP/TCP
  DNS forwarder designed to sit behind dnsmasq on OpenWrt routers.
endef

define Package/odoh-client/conffiles
/etc/config/odoh-client
endef

# Expects a pre-built static musl binary placed at ./files/odoh-client
# or override Build/Compile to invoke `cargo build --release --target ...`.
define Build/Compile
	true
endef

define Package/odoh-client/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) ./files/odoh-client $(1)/usr/sbin/odoh-client
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./odoh-client.init $(1)/etc/init.d/odoh-client
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_CONF) ./odoh-client.config $(1)/etc/config/odoh-client
endef

$(eval $(call BuildPackage,odoh-client))
