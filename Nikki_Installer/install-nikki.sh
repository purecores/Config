#!/bin/sh
# ============================================================
#  Nikki one-shot installer for OpenWrt/ImmortalWrt (apk or opkg)
#  Install order: nikki -> mihomo-alpha -> luci-app-nikki -> i18n
#  Usage: [PROXY=http://host:port] sh install-nikki.sh [version]
#    version: default v1.26.1 (must match a GitHub release tag)
#  If PROXY unset and no local tarball, installer downloads directly
#  (GitHub may be unreachable in CN -> set PROXY or upload tarball
#   manually to /tmp/nikki_<arch>.tar.gz first)
# ============================================================
set -u

VER="${1:-v1.26.1}"
PROXY="${PROXY:-}"

CURL="curl -sL -m 300"
[ -n "$PROXY" ] && CURL="$CURL -x $PROXY"

echo "=== [1/7] detect arch & openwrt version ==="
# prefer DISTRIB_ARCH (e.g. aarch64_cortex-a53)
ARCH=$(grep -E "^DISTRIB_ARCH=" /etc/openwrt_release 2>/dev/null | cut -d"'" -f2)
[ -n "$ARCH" ] || ARCH=$(grep -E "^DISTRIB_ARCH=" /etc/os-release 2>/dev/null | cut -d'"' -f2)
[ -n "$ARCH" ] || ARCH=$(uname -m)
echo "DISTRIB_ARCH: $ARCH"

REL=$(grep -E "^DISTRIB_RELEASE=" /etc/openwrt_release 2>/dev/null | cut -d"'" -f2 | cut -d. -f1-2)
[ -n "$REL" ] || REL="SNAPSHOT"
echo "OpenWrt release: $REL"

# map uname arch -> release asset arch if DISTRIB_ARCH missing
case "$ARCH" in
    aarch64_cortex-a53|aarch64_cortex-a72|aarch64_cortex-a76|aarch64_generic) REL_ARCH="$ARCH" ;;
    aarch64) REL_ARCH="aarch64_generic" ;;
    x86_64) REL_ARCH="x86_64" ;;
    *)
        # try raw DISTRIB_ARCH (covers most arm/mips variants)
        REL_ARCH="$ARCH"
        echo "WARN: using raw arch $REL_ARCH (asset may not exist; check release list)"
        ;;
esac

echo "=== [2/7] install dependencies ==="
if command -v apk >/dev/null 2>&1; then
    apk update >/dev/null 2>&1
    apk add curl ca-bundle yq ip-full firewall4 kmod-tun kmod-inet-diag \
             kmod-nft-tproxy kmod-nft-socket kmod-dummy 2>&1 | tail -3
elif command -v opkg >/dev/null 2>&1; then
    opkg update >/dev/null 2>&1
    opkg install curl ca-bundle yq ip-full firewall4 kmod-tun kmod-inet-diag \
             kmod-nft-tproxy kmod-nft-socket kmod-dummy 2>&1 | tail -3
else
    echo "unknown package manager"; exit 1
fi
modprobe nft_tproxy 2>/dev/null; modprobe nft_socket 2>/dev/null; modprobe dummy 2>/dev/null

echo "=== [3/7] obtain release tarball ==="
TARBALL="/tmp/nikki_${REL_ARCH}.tar.gz"
if [ -f "$TARBALL" ] && [ "$(wc -c < "$TARBALL" 2>/dev/null)" -gt 10000000 ]; then
    echo "using existing $TARBALL ($(wc -c < "$TARBALL") bytes)"
else
    URL="https://github.com/nikkinikki-org/OpenWrt-nikki/releases/download/${VER}/nikki_${REL_ARCH}-openwrt-${REL}.tar.gz"
    echo "downloading: $URL"
    $CURL -o "$TARBALL" "$URL"
    SIZE=$(wc -c < "$TARBALL" 2>/dev/null)
    echo "downloaded: $SIZE bytes"
    [ "${SIZE:-0}" -gt 10000000 ] || { echo "download failed (check PROXY / arch / version)"; exit 1; }
fi

echo "=== [4/7] extract apks ==="
EXTRACT=/tmp/nikki_x
rm -rf "$EXTRACT" && mkdir -p "$EXTRACT"
tar xzf "$TARBALL" -C "$EXTRACT"
ls "$EXTRACT"/*.apk

echo "=== [5/7] install in dependency order ==="
# nikki (core) first, then mihomo core, then luci-app, then i18n
for pkg in nikki mihomo-alpha mihomo-meta luci-app-nikki luci-i18n-nikki-zh-cn; do
    APK=$(ls "$EXTRACT"/${pkg}-*.apk 2>/dev/null | head -1)
    if [ -n "$APK" ]; then
        echo "--- install $APK ---"
        if command -v apk >/dev/null 2>&1; then
            apk add --allow-untrusted "$APK" 2>&1 | tail -2
        else
            opkg install "$APK" 2>&1 | tail -2
        fi
    else
        echo "skip $pkg (not in tarball)"
    fi
done

echo "=== [6/7] clean + set subscription (optional) ==="
rm -rf "$EXTRACT" "$TARBALL"
# Uncomment and edit to preset subscription:
# uci set nikki.subscription.url='https://your-sub-url'
# uci set nikki.subscription.user_agent='clash-verge/v1.0.0'
# uci commit nikki

echo "=== [7/7] fix LuCI cache + enable ==="
/etc/init.d/nikki enable 2>/dev/null
rm -rf /tmp/luci-modulecache* /var/luci-modulecache* /tmp/luci-indexcache* /var/luci-indexcache* 2>/dev/null
/etc/init.d/uhttpd restart 2>/dev/null
/etc/init.d/rpcd restart 2>/dev/null
echo "done. Open http://<router>/  ->  Services -> Nikki"
echo "(if menu missing: run fix-luci-menu.sh, then hard-refresh browser)"
