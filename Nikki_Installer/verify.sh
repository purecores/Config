#!/bin/sh
# ============================================================
#  Post-install verification for Nikki
#  Usage: sh verify.sh
# ============================================================
echo "=== 1. packages ==="
apk info 2>/dev/null | grep -E "^nikki|^luci-app-nikki|^luci-i18n-nikki|^mihomo" || opkg list-installed 2>/dev/null | grep -E "nikki|mihomo"

echo "=== 2. service ==="
/etc/init.d/nikki enabled 2>/dev/null && echo "nikki: enabled" || echo "nikki: not enabled"
/etc/init.d/nikki status 2>&1 | head -1

echo "=== 3. mihomo binary ==="
ls -la /usr/bin/mihomo 2>&1 | head -1
/usr/bin/mihomo -v 2>&1 | head -1

echo "=== 4. listeners (7890 mixed / 7891 redir / 7892 tproxy / 9090 api / 1053 dns) ==="
netstat -tlnp 2>/dev/null | grep -E "7890|7891|7892|9090|1053" | awk '{print $4, $7}' | head -6

echo "=== 5. control API ==="
SECRET=$(uci get nikki.mixin.api_secret 2>/dev/null)
echo "secret: $SECRET"
curl -s -m 5 -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/version 2>/dev/null || curl -s -m 5 http://127.0.0.1:9090/version 2>/dev/null
echo ""

echo "=== 6. proxy outbound (auth: nikki:<secret>; transparent LAN users don't need auth) ==="
curl -s -m 20 -x "http://nikki:${SECRET}@127.0.0.1:7890" -o /dev/null -w "google: %{http_code} (%{time_total}s)\n" https://www.google.com 2>/dev/null
curl -s -m 10 -o /dev/null -w "baidu: %{http_code}\n" https://www.baidu.com 2>/dev/null

echo "=== 7. LuCI menu ==="
ls /usr/share/luci/menu.d/luci-app-nikki.json >/dev/null 2>&1 && echo "menu: OK" || echo "menu: MISSING (run fix-luci-menu.sh)"
ubus list 2>/dev/null | grep nikki || echo "rpcd plugin not registered"

echo "=== 8. transparent proxy nft rules ==="
nft list table inet nikki >/dev/null 2>&1 && echo "nft nikki table: OK" || echo "nft nikki table: not loaded (start service)"

echo "=== 9. subscription ==="
ls -la /etc/nikki/subscriptions/*.yaml 2>/dev/null | head -2 || echo "no subscription yet"

echo "=== 10. disk ==="
df -h /overlay | tail -1
