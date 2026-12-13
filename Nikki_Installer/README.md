# Nikki 部署包（ImmortalWrt/OpenWrt）

在 OpenWrt/ImmortalWrt 上安装 **Nikki**（mihomo 透明代理 + LuCI 界面）并升级 mihomo 内核到最新
Prerelease-Alpha 的完整可复用流程。基于 ImmortalWrt 25.12.1 (aarch64_cortex-a53, apk 包管理器) 实测。

## 文件说明

| 文件 | 作用 |
|---|---|
| `install-nikki.sh` | 一键安装：检测架构 → 装依赖 → 下载 release → 按序安装 nikki/mihomo-alpha/luci-app-nikki/i18n → 修复 LuCI 缓存 |
| `fix-luci-menu.sh` | 修复"LuCI 里没有 Nikki 菜单"（清缓存 + 重启 uhttpd/rpcd） |
| `update-mihomo.sh` | 升级 mihomo 到最新 Prerelease-Alpha（备份 → 替换 → 重启验证） |
| `verify.sh` | 安装/更新后完整验证（服务/API/代理/磁盘） |

## 关键经验（本次实测踩坑）

### 1. 依赖安装顺序（apk 报 "no such package" 的根因）
`luci-app-nikki` 依赖核心包 `nikki`，`luci-i18n-nikki-zh-cn` 依赖 `luci-app-nikki`。
**必须先装核心包**，否则：
```
apk add luci-app-nikki → ERROR: nikki (no such package)  required by: luci-app-nikki[nikki]
```
正确顺序：**nikki → mihomo-alpha → luci-app-nikki → luci-i18n-nikki-zh-cn**

### 2. release 只有完整 tar.gz，无单包直链
GitHub Release 页只提供 `nikki_<arch>-openwrt-<ver>.tar.gz` 完整包（内含全部 apk：
`nikki-*.apk` `mihomo-alpha-*.apk` `mihomo-meta-*.apk` `luci-app-nikki-*.apk`
`luci-i18n-nikki-{zh-cn,zh-tw,ru}-*.apk`），没有核心包单独直链。需下载 tar.gz 后解压取包。

### 3. GitHub 直连不通 → 需要代理
路由器/新环境直连 GitHub 往往失败（000/超时）。两种方式：
- 设置 `PROXY=http://127.0.0.1:7890` 环境变量（本机已有可用代理时）
- 或先在本机用代理下载 tar.gz，再 scp/上传到路由器 `/tmp`

### 4. LuCI 界面不显示 Nikki 菜单
安装后菜单文件 `/usr/share/luci/menu.d/luci-app-nikki.json`、RPC 插件
`/usr/share/rpcd/ucode/luci.nikki` 都在、`ubus list` 能看到 `luci.nikki`，但浏览器里没有菜单：
**LuCI 索引缓存**（`/tmp/luci-indexcache*` `/var/luci-indexcache*`）是旧时刻生成的。
修复：清缓存 + 重启 uhttpd（+rpcd）+ 浏览器硬刷新（Ctrl+Shift+R / 无痕窗口）。

### 5. mihomo 更新到最新 Prerelease-Alpha
- 最新 Prerelease-Alpha tag 固定为 `Prerelease-Alpha`（资产名含构建 hash，如 `alpha-8d71008`）
- 下载：`https://github.com/MetaCubeX/mihomo/releases/download/Prerelease-Alpha/mihomo-linux-<arch>-alpha-<hash>.gz`
  （arch 例：`arm64` / `amd64-v1` / `386`）
- **磁盘空间**：新内核解压后 ~46MB。overlay 空闲 <50MB 时必须先备份旧内核到 /tmp（tmpfs）
  再删除旧内核，否则 "No space left on device"
- 替换位置：`/usr/libexec/mihomo`（Nikki 安装的内核路径），软链 `/usr/bin/mihomo`
- 替换后必须 `chmod 4755`，否则 mihomo 无法提权

### 6. 系统被重置后（SSH host key 变化/配置全丢）
- 需用密码重新登录并重新推送公钥（dropbear 存 `/etc/dropbear/authorized_keys`）
- OpenWrt 侧 dropbear 不读 `/root/.ssh/authorized_keys`，要放 `/etc/dropbear/`

## 新路由器部署步骤

### 前置
- ImmortalWrt/OpenWrt ≥ 24.10，apk 或 opkg 包管理器
- root SSH 可登录
- （推荐）能访问 GitHub：设 `PROXY` 或手动传包

### 1. 上传脚本
```sh
# 在路由器上
mkdir -p /tmp/nikki_install
# scp 上传 install-nikki.sh fix-luci-menu.sh update-mihomo.sh verify.sh 到 /tmp/nikki_install/
```

### 2. 一键安装（含 LuCI 缓存修复）
```sh
chmod +x /tmp/nikki_install/*.sh
PROXY=http://127.0.0.1:7890 sh /tmp/nikki_install/install-nikki.sh
# 无代理则：先手动下载 tar.gz 放 /tmp/nikki_a53.tar.gz，脚本自动识别
```

### 3. 验证
```sh
sh /tmp/nikki_install/verify.sh
```

### 4. 升级 mihomo 到最新 Prerelease-Alpha
```sh
PROXY=http://127.0.0.1:7890 sh /tmp/nikki_install/update-mihomo.sh
```

### 5. LuCI 界面不显示时
```sh
sh /tmp/nikki_install/fix-luci-menu.sh   # 然后浏览器硬刷新
```

## 常用维护

```sh
/etc/init.d/nikki status|start|stop|restart
/etc/init.d/nikki update_subscription <section>   # 更新订阅（默认 section=subscription）
/etc/init.d/nikki enable|disable

# 面板/API 认证（Nikki 默认开启）
#   代理端口 7890 认证：nikki:<api_secret>  （uci get nikki.mixin.api_secret）
#   控制 API 9090 secret：同一 api_secret
# 关闭认证：LuCI → Nikki → App Config → 认证/面板
```

## 版本记录

- 2026-08-16 v2：mihomo 更新至稳定版 v1.19.30（实测）\n- 2026-08-08 v1：Nikki 安装 + LuCI 缓存修复 + mihomo 更新至 Prerelease-Alpha alpha-8d71008（实测）
