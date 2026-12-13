#!/bin/sh
# ============================================================
#  Fix "LuCI has no Nikki menu" after install
#  Cause: stale LuCI index/module caches generated before the
#         menu was registered. Menu file + rpcd plugin exist,
#         but browser still doesn't show the entry.
#  Usage: sh fix-luci-menu.sh   (then hard-refresh browser)
# ============================================================

echo "=== 1. verify menu file + rpcd plugin ==="
ls -la /usr/share/luci/menu.d/luci-app-nikki.json 2>&1
ls -la /usr/share/rpcd/ucode/luci.nikki 2>&1
echo "--- ubus registration ---"
ubus list 2>/dev/null | grep nikki || echo "WARN: luci.nikki not in ubus (rpcd may need restart)"

echo "=== 2. clear luci caches ==="
rm -rf /tmp/luci-modulecache /tmp/luci-modulecache.* /var/luci-modulecache /var/luci-modulecache.* 2>/dev/null
rm -rf /tmp/luci-indexcache /tmp/luci-indexcache.* /var/luci-indexcache /var/luci-indexcache.* 2>/dev/null
echo "caches cleared"

echo "=== 3. restart uhttpd + rpcd ==="
/etc/init.d/uhttpd restart 2>/dev/null
/etc/init.d/rpcd restart 2>/dev/null
sleep 3

echo "=== 4. verify new index contains Nikki ==="
# trigger index regeneration
curl -s -m 5 -o /dev/null http://127.0.0.1/cgi-bin/luci 2>/dev/null
sleep 2
grep -l "Nikki" /var/luci-indexcache*.json /tmp/luci-indexcache*.json 2>/dev/null && echo "INDEX_OK: Nikki in index" || echo "index not regenerated yet - retry once"

echo "=== 5. done ==="
echo "Now hard-refresh the browser: Ctrl+Shift+R (or private window) on http://<router>/"
echo "Menu path: Services -> Nikki"
