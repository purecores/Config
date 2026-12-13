#!/bin/sh
# ============================================================
#  Update mihomo core to the latest Prerelease-Alpha
#  (Nikki installs core at /usr/libexec/mihomo, symlink /usr/bin/mihomo)
#  Usage: [PROXY=http://host:port] sh update-mihomo.sh [arch]
#    arch: auto (uname -m -> arm64/amd64-v1/386/...)
#  Safety: old core backed up to /tmp/mihomo.old (rollback cmd included)
# ============================================================
set -u

PROXY="${PROXY:-}"
CURL="curl -sL -m 300"
[ -n "$PROXY" ] && CURL="$CURL -x $PROXY"

detect_arch() {
    case "$(uname -m)" in
        aarch64) echo "linux-arm64" ;;
        armv7l|armv6l) echo "linux-armv7" ;;
        x86_64) echo "linux-amd64-v1" ;;
        i386|i486|i586|i686) echo "linux-386" ;;
        mips*) echo "linux-mips-softfloat" ;;
        *) echo "" ;;
    esac
}
ARCH="${1:-$(detect_arch)}"
[ -n "$ARCH" ] || { echo "cannot detect arch, pass as arg 1"; exit 1; }
echo "arch: $ARCH"

echo "=== [1/5] find latest Prerelease-Alpha ==="
REL=$($CURL -H "User-Agent: bitfun" \
    "https://api.github.com/repos/MetaCubeX/mihomo/releases?per_page=5" 2>/dev/null)
TAG=$(echo "$REL" | python3 -c "import json,sys;d=json.load(sys.stdin);print(next(r['tag_name'] for r in d if r.get('prerelease')))" 2>/dev/null)
[ -n "$TAG" ] || TAG="Prerelease-Alpha"
# asset name contains build hash: mihomo-linux-arm64-alpha-8d71008.gz
HASH=$(echo "$REL" | python3 -c "
import json,sys
d=json.load(sys.stdin)
r=next(x for x in d if x.get('prerelease'))
import re
for a in r.get('assets',[]):
    m=re.match(r'mihomo-linux-.*-alpha-([0-9a-f]+)\.gz', a['name'])
    if m: print(m.group(1)); break
" 2>/dev/null)
echo "tag=$TAG hash=${HASH:-unknown}"

URL="https://github.com/MetaCubeX/mihomo/releases/download/${TAG}/mihomo-${ARCH}-alpha-${HASH}.gz"
[ -n "${HASH:-}" ] || URL=$(echo "$REL" | grep -oE "\"browser_download_url\":\"[^\"]*mihomo-${ARCH}-alpha-[0-9a-f]+\.gz\"" | head -1 | sed 's/.*":"//;s/"$//')
echo "URL: $URL"
[ -n "${URL:-}" ] && [ "$URL" != "https://github.com/MetaCubeX/mihomo/releases/download//mihomo--alpha-.gz" ] || { echo "cannot resolve asset url"; exit 1; }

echo "=== [2/5] download & verify ==="
$CURL -o /tmp/mihomo_new.gz "$URL"
SIZE=$(wc -c < /tmp/mihomo_new.gz 2>/dev/null)
echo "downloaded: $SIZE bytes"
[ "${SIZE:-0}" -gt 1000000 ] || { echo "download failed"; exit 1; }
gzip -t /tmp/mihomo_new.gz || { echo "corrupt gz"; exit 1; }
gzip -dc /tmp/mihomo_new.gz > /tmp/mihomo_new
chmod 4755 /tmp/mihomo_new
/tmp/mihomo_new -v || { echo "binary invalid"; exit 1; }

echo "=== [3/5] backup current core ==="
cp -f /usr/libexec/mihomo /tmp/mihomo.old 2>/dev/null || cp -f /usr/bin/mihomo /tmp/mihomo.old 2>/dev/null
echo "backup: /tmp/mihomo.old ($(wc -c < /tmp/mihomo.old 2>/dev/null) bytes)"

echo "=== [4/5] swap core (stop nikki -> replace -> start) ==="
/etc/init.d/nikki stop 2>/dev/null
sleep 2
# free overlay space: old core removed before copying new (new is ~46MB)
BIN=/usr/libexec/mihomo
[ -f "$BIN" ] && rm -f "$BIN"
cp -f /tmp/mihomo_new "$BIN"
chmod 4755 "$BIN"
ln -sf "$BIN" /usr/bin/mihomo
rm -f /tmp/mihomo_new /tmp/mihomo_new.gz
/usr/bin/mihomo -v
/etc/init.d/nikki start 2>/dev/null
sleep 6

echo "=== [5/5] verify ==="
/etc/init.d/nikki status 2>&1 | head -1
/usr/bin/mihomo -v | head -1
SECRET=$(uci get nikki.mixin.api_secret 2>/dev/null)
curl -s -m 5 -H "Authorization: Bearer $SECRET" http://127.0.0.1:9090/version 2>/dev/null || curl -s -m 5 http://127.0.0.1:9090/version 2>/dev/null
echo ""
curl -s -m 20 ${PROXY:+-x $PROXY} -x "http://nikki:${SECRET}@127.0.0.1:7890" -o /dev/null -w "proxy google: %{http_code}\n" https://www.google.com 2>/dev/null
df -h /overlay | tail -1
echo ""
echo "rollback if needed: cp /tmp/mihomo.old /usr/libexec/mihomo && chmod 4755 /usr/libexec/mihomo && /etc/init.d/nikki restart"
