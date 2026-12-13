# Unified Proxy Rules & Encrypted Client Configs

一站式公开代理规则编译 + 多端 Mihomo / Shadowrocket 配置生成流水线，**节点信息全程 AES-256-GCM 加密存储**，由 Cloudflare Worker 在边缘实时解密注入。

## 架构概览

- **公开部分（仓库可见、可直接复用）**
  - `compilation/` — 自动剪枝聚合后的 Mihomo `.mrs`/`.yaml`、`GeoSite.dat`/`GeoIP.dat`、Shadowrocket `.list`
  - `templates/` — DRY 基础模板（`base.yaml` + Router/Android/Windows/FlClash 轻量覆盖）
  - `dist/config*.yaml` & `shadowrocket.conf` — 无私有节点的公开配置骨架（保留完整分流规则、策略组、ARC DNS、Sniffer）
  - `worker/worker.js` — Cloudflare Worker Web Crypto 边缘解密服务
  - `Nikki_Installer/` — ImmortalWrt / OpenWrt Nikki 安装与内核更新脚本
- **加密部分（仓库中仅存密文）**
  - `dist/nodes.enc` — 仅包含节点与小火箭订阅的 **AES-256-GCM** 密文（`v1:<base64(12B_IV || ciphertext || 16B_Tag)>`），密钥 `NODES_CRYPTO_KEY` 仅保存在 GitHub Actions Secrets 与 Cloudflare Worker Secrets 中。

## 需要的 GitHub Secrets

- `SHANHAI_EMAIL` / `SHANHAI_PASSWORD` — 山海端内账号
- `SUB_URL_SHANHAI`（可选 `SUB_URL_KENDEJI`）— 端外订阅地址
- `NODES_CRYPTO_KEY` — 256-bit 对称加密密钥（需与 Cloudflare Worker Secret 一致）

## Cloudflare Worker Secrets

- `NODES_CRYPTO_KEY` — 与 GitHub Actions Secret 相同的加密密钥
- `ALLOWED_HOST` — 仅允许你的私有自定义域名解密访问（屏蔽 `*.workers.dev` 扫描）
- `SUB_URL_SHANHAI`（可选）— 原订阅链接，用于并发 `HEAD` 实时透传 `Subscription-Userinfo` 流量套餐信息（超时自动回退密文快照）
- `ACCESS_TOKEN`（可选）— 如设置，则需携带 `?token=...` 访问

支持路由：`/mihomo`（路由器 Nikki）、`/mihomo-android`（Android）、`/mihomo-win`（Windows）、`/mihomo-dat`（FlClash）、`/shadowrocket`（小火箭规则配置）、`/shadowrocket-sub`（小火箭加密节点订阅）、`/rules/*`（规则集边缘加速代理，60 秒缓存 + ETag/304 透传，配置下发时自动改写规则 URL）。

## 本地开发与验证

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```
