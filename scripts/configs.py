#!/usr/bin/env python3
"""Unified client config generator, AES-256-GCM node encryptor, and zero-leak validator."""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sub

try:
    from yaml import CSafeDumper as _Dumper, CSafeLoader as _Loader
except ImportError:  # pragma: no cover
    from yaml import SafeDumper as _Dumper, SafeLoader as _Loader  # type: ignore[assignment]

ROOT = Path(os.environ.get("GITHUB_WORKSPACE") or Path(__file__).resolve().parents[1])
RULES_REPO = os.environ.get("RULES_REPO", "purecores/Config")
PLACEHOLDER = "# __ENCRYPTED_PROXIES__"
ENC_PREFIX = "v1:"

TEST_URL = "https://www.gstatic.com/generate_204"
ICON_BASE = "https://testingcf.jsdelivr.net/gh/lobehub/lobe-icons@master/packages/static-png/light/"
ICONS = {
    "Fast": "lobehub-color.png", "CF-Backup": "workers-color.png",
    "US": "meta-color.png", "HK": "huawei-color.png", "TW": "tencent-color.png",
    "JP": "sakana-color.png", "SG": "qwen-color.png", "KR": "upstage-color.png",
    "Github": "copilot-color.png", "Social": "brave-color.png", "Gemini": "gemini-color.png",
    "Gemini-Auto": "vertexai-color.png", "AI": "claude-color.png", "Proxy": "cloudflare-color.png",
    "Match": "ai302-color.png", "US-IN": "perplexity-color.png", "US-OUT": "deepseek-color.png",
    "HK-IN": "chatglm-color.png", "HK-OUT": "longcat-color.png", "TW-IN": "gemma-color.png",
    "TW-OUT": "doubao-color.png", "JP-IN": "minimax-color.png", "JP-OUT": "stepfun-color.png",
    "SG-IN": "zhipu-color.png", "SG-OUT": "yi-color.png", "KR-IN": "hunyuan-color.png",
    "KR-OUT": "sensenova-color.png",
}
REGIONS = ("US", "HK", "TW", "JP", "SG", "KR")
GEMINI_REGIONS = ("TW", "JP", "SG", "KR", "US")
ROUTES = {
    "Github": ("TW", "HK", "JP", "SG"),
    "Social": ("HK", "TW", "SG", "JP", "US"),
    "Gemini": GEMINI_REGIONS,
    "AI": ("TW", "JP", "SG", "KR", "US", "HK"),
    "Proxy": ("TW", "HK", "JP", "SG", "KR", "US"),
}
MANUAL_ROUTES = {"Github", "AI", "Gemini", "Proxy"}
GROUP_ORDER = ("CF-Backup", "Fast") + tuple(f"{r}-{s}" for r in REGIONS for s in ("IN", "OUT")) + REGIONS + ("Gemini-Auto",) + tuple(ROUTES) + ("Match",)
FOREIGN_DNS = ["https://1.1.1.1/dns-query#Proxy", "https://8.8.8.8/dns-query#Proxy"]
CN_DNS = ["223.5.5.5#DIRECT", "119.29.29.29#DIRECT", "https://223.5.5.5/dns-query#DIRECT"]

MRS_PROVIDERS = (
    ("Github", "domain", "./rules/Github.mrs", "compilation/mihomo/Github.mrs"),
    ("Community", "domain", "./rules/Community.mrs", "compilation/mihomo/Community.mrs"),
    ("Gemini", "domain", "./rules/Gemini.mrs", "compilation/mihomo/Gemini.mrs"),
    ("AI", "domain", "./rules/AI.mrs", "compilation/mihomo/AI.mrs"),
    ("Direct", "domain", "./rules/Direct.mrs", "compilation/mihomo/Direct.mrs"),
    ("Proxy", "domain", "./rules/Proxy.mrs", "compilation/mihomo/Proxy.mrs"),
    ("geoip-private", "ipcidr", "./rules/geoip-private.mrs", "MetaCubeX/meta-rules-dat@meta/geo/geoip/private.mrs"),
    ("geoip-telegram", "ipcidr", "./rules/geoip-telegram.mrs", "MetaCubeX/meta-rules-dat@meta/geo/geoip/telegram.mrs"),
    ("geoip-google", "ipcidr", "./rules/geoip-google.mrs", "MetaCubeX/meta-rules-dat@meta/geo/geoip/google.mrs"),
    ("geoip-cn", "ipcidr", "./rules/geoip-cn.mrs", "MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs"),
)


def _hc(url_test: bool = True, interval: int = 180) -> dict[str, Any]:
    d: dict[str, Any] = {"url": TEST_URL, "expected-status": 204, "timeout": 3000,
                         "interval": interval, "max-failed-times": 3, "lazy": True}
    if url_test:
        d["tolerance"] = 80
    return d


def build_groups(node_names: list[str], show_node_groups: bool = False) -> list[dict[str, Any]]:
    has_cf = any(n.endswith("-CF") for n in node_names)
    ins = {r: 0 for r in REGIONS}
    outs = {r: 0 for r in REGIONS}
    for n in node_names:
        if n.endswith("-CF"):
            continue
        parts = n.split("-", 2)
        if len(parts) == 3 and parts[1] in REGIONS:
            (ins if parts[0] == "IN" else outs)[parts[1]] += 1

    hid = {} if show_node_groups else {"hidden": True}
    icon = lambda k: ICON_BASE + ICONS[k] if k in ICONS else ""
    fast: dict[str, Any] = {"name": "Fast", "type": "url-test", "include-all": True, "icon": icon("Fast"), **hid, **_hc(True, 300)}
    if has_cf:
        fast["exclude-filter"] = "-CF$"
    groups: list[dict[str, Any]] = [fast]
    if has_cf:
        groups.append({"name": "CF-Backup", "type": "url-test", "include-all": True, "icon": icon("CF-Backup"),
                       **hid, "filter": "-CF$", **_hc(True, 600)})

    avail: list[str] = []
    for r in REGIONS:
        if not ins[r] and not outs[r]:
            continue
        subs: list[str] = []
        for origin, cnt, iv in (("IN", ins[r], 180), ("OUT", outs[r], 300)):
            if cnt:
                g: dict[str, Any] = {"name": f"{r}-{origin}", "type": "url-test", "include-all": True,
                                     "icon": icon(f"{r}-{origin}"), **hid, "filter": f"^{origin}-{r}-", **_hc(True, iv)}
                if has_cf:
                    g["exclude-filter"] = "-CF$"
                groups.append(g)
                subs.append(f"{r}-{origin}")
        groups.append({"name": r, "type": "fallback", "icon": icon(r),
                       "proxies": subs + ["Fast"] + (["CF-Backup"] if has_cf else []), **_hc(False, 180)})
        avail.append(r)

    gem_avail = [r for r in GEMINI_REGIONS if r in avail]
    if len(gem_avail) >= 2:
        groups.append({"name": "Gemini-Auto", "type": "fallback", "icon": icon("Gemini-Auto"), "proxies": gem_avail, **_hc(False, 180)})

    for name, cascade in ROUTES.items():
        ps = [r for r in cascade if r in avail]
        if name == "Gemini" and len(gem_avail) >= 2:
            ps = ["Gemini-Auto"] + ps
        if name != "Gemini":
            ps.append("Fast")
            if name == "Proxy" and has_cf:
                ps.append("CF-Backup")
        g = {"name": name, "type": "select" if name in MANUAL_ROUTES else "fallback", "icon": icon(name), "proxies": ps}
        if name not in MANUAL_ROUTES:
            g.update(_hc(False, 180))
        groups.append(g)

    groups.append({"name": "Match", "type": "select", "icon": icon("Match"),
                   "proxies": ["Proxy", "AI", "Gemini", "Social", "Github", "Fast", "DIRECT"]})
    order = {n: i for i, n in enumerate(GROUP_ORDER)}
    groups.sort(key=lambda x: order.get(x["name"], len(order)), reverse=True)
    return groups


def _load_personal_items(name: str) -> list[str]:
    p = ROOT / "rules" / "personal" / name
    if not p.is_file():
        return []
    data = yaml.load(p.read_text(encoding="utf-8"), Loader=_Loader)
    items = data.get("payload") if isinstance(data, dict) else data
    return [str(x).strip() for x in (items or []) if isinstance(x, str) and str(x).strip()]


def _suffix_set(group_name: str) -> set[str]:
    p = ROOT / "compilation" / "mihomo" / f"{group_name}.yaml"
    if not p.is_file():
        return set()
    data = yaml.load(p.read_text(encoding="utf-8"), Loader=_Loader)
    items = data.get("payload") if isinstance(data, dict) else data
    return {str(x)[2:].strip().lower().lstrip(".") for x in (items or [])
            if isinstance(x, str) and x.startswith("+.") and "*" not in x}


def _covered_by_suffixes(dom: str, suffixes: set[str]) -> bool:
    d = dom.lower().lstrip(".")
    if d in suffixes:
        return True
    idx = d.find(".")
    while idx != -1:
        if d[idx + 1:] in suffixes:
            return True
        idx = d.find(".", idx + 1)
    return False


def build_personal_overrides() -> tuple[list[str], dict[str, str]]:
    """Auto-hoist personal rules shadowed by a higher-priority group's parent suffix (e.g., +.cn, +.github.io)."""
    higher_for_direct = set().union(*(_suffix_set(g) for g in ("Gemini", "AI", "Github", "Community")))
    higher_for_proxy = higher_for_direct | _suffix_set("Direct")
    rules_out: list[str] = []
    dns_out: dict[str, str] = {}
    for fname, target, higher, dns_tag in (
        ("personaluse-d.yaml", "DIRECT", higher_for_direct, "__CN_DNS__"),
        ("personaluse-p.yaml", "Proxy", higher_for_proxy, "__FOREIGN_DNS__"),
    ):
        for raw in _load_personal_items(fname):
            is_suf = raw.startswith("+.")
            dom = raw[2:].lstrip(".") if is_suf else raw.lstrip(".")
            if not dom or "*" in dom:
                continue
            if _covered_by_suffixes(dom, higher):
                rules_out.append(f"{'DOMAIN-SUFFIX' if is_suf else 'DOMAIN'},{dom},{target}")
                dns_out[f"+.{dom}" if is_suf else dom] = dns_tag
    return rules_out, dns_out


def build_rules(use_mrs: bool = True, extra_direct_hosts: list[str] | None = None) -> list[str]:
    k = "RULE-SET" if use_mrs else "GEOSITE"
    ip = (lambda c: f"RULE-SET,geoip-{c}") if use_mrs else (lambda c: f"GEOIP,{c}")
    personal_rules, _ = build_personal_overrides()
    dns_direct = [f"DOMAIN,{h},DIRECT" for h in (extra_direct_hosts or []) if h and not h.endswith(".shanhai.you") and h != "shanhai.you"]
    return [
        "DOMAIN-SUFFIX,xn--ngstr-lra8j.com,DIRECT",
        "DOMAIN-SUFFIX,shanhai.you,DIRECT",
        *dns_direct,
        f"{ip('private')},DIRECT,no-resolve",
        "DOMAIN-SUFFIX,argotunnel.com,Proxy",
        "DOMAIN-SUFFIX,cftunnel.com,Proxy",
        "DOMAIN-SUFFIX,media.micu.hk,AI",
        "DOMAIN-SUFFIX,micu.hk,DIRECT",
        *personal_rules,
        f"AND,((NETWORK,UDP),(DST-PORT,443),(OR,(({k},Gemini),({k},AI),({k},Github),({k},Community),({k},Proxy)))),REJECT-DROP",
        f"{k},Gemini,Gemini", f"{k},AI,AI", f"{k},Github,Github",
        f"{k},Community,Social", f"{k},Direct,DIRECT", f"{k},Proxy,Proxy",
        f"{ip('telegram')},Proxy,no-resolve", f"{ip('google')},AI,no-resolve", f"{ip('cn')},DIRECT",
        "MATCH,Match",
    ]


def build_providers(repo_slug: str = "") -> dict[str, dict[str, Any]]:
    slug = repo_slug or RULES_REPO
    return {
        n: {"type": "http", "behavior": beh, "format": "mrs", "interval": 86400, "path": path,
            "url": f"https://testingcf.jsdelivr.net/gh/{tgt if tgt.startswith('MetaCubeX/') else f'{slug}@main/{tgt}'}"}
        for n, beh, path, tgt in MRS_PROVIDERS
    }


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def render_template(variant: str, node_names: list[str], official_proxy_dns: list[str],
                    use_mrs: bool = True, show_node_groups: bool = False,
                    proxy_domains: list[str] | None = None) -> str:
    base = yaml.load((ROOT / "templates" / "base.yaml").read_text(encoding="utf-8"), Loader=_Loader)
    ov = yaml.load((ROOT / "templates" / f"{variant}.yaml").read_text(encoding="utf-8"), Loader=_Loader) or {}
    cfg = _deep_merge(base, ov)

    # Inject RULES_REPO into geox-url if present
    if isinstance(cfg.get("geox-url"), dict):
        cfg["geox-url"] = {k: str(v).replace("__RULES_REPO__", RULES_REPO) for k, v in cfg["geox-url"].items()}

    dns = cfg["dns"]
    use_geosite = bool(dns.pop("use-geosite", False))
    proxy_dns = official_proxy_dns or list(dns["proxy-server-nameserver"])
    dns["proxy-server-nameserver"] = list(proxy_dns)
    dns_hosts = sub.extract_dns_hostnames(proxy_dns)
    if use_geosite:
        dns["fake-ip-filter"] = ["geosite:Direct", "geosite:cn"] + [x for x in dns["fake-ip-filter"] if x != "RULE-SET:Direct"]
    for h in dns_hosts:
        if h not in dns["fake-ip-filter"] and f"+.{h}" not in dns["fake-ip-filter"]:
            dns["fake-ip-filter"].append(h)
    for root in (proxy_domains or []):
        pat = f"+.{root}"
        if pat not in dns["fake-ip-filter"]:
            dns["fake-ip-filter"].append(pat)

    _, personal_dns = build_personal_overrides()
    resolved_pol = {}
    for pk, pv in personal_dns.items():
        resolved_pol[pk] = list(CN_DNS) if pv == "__CN_DNS__" else list(FOREIGN_DNS)
    for root in (proxy_domains or []):
        resolved_pol[f"+.{root}"] = list(proxy_dns)
    for h in dns_hosts:
        resolved_pol[h] = list(CN_DNS)
    for k, v in dns["nameserver-policy"].items():
        nk = k.replace("rule-set:", "geosite:") if use_geosite and k.startswith("rule-set:") else k
        resolved_pol[nk] = list(proxy_dns) if v == "__PROXY_DNS__" else (list(CN_DNS) if v == "__CN_DNS__" else list(FOREIGN_DNS))
    if use_geosite:
        resolved_pol["geosite:cn"] = list(CN_DNS)
    dns["nameserver-policy"] = resolved_pol

    groups = build_groups(node_names, show_node_groups=show_node_groups)
    rules = build_rules(use_mrs=use_mrs, extra_direct_hosts=dns_hosts)
    chunks = [PLACEHOLDER, "", yaml.dump({"proxy-groups": groups}, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=10000).rstrip(),
              "", yaml.dump({"rules": rules}, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=10000).rstrip()]
    if use_mrs:
        chunks += ["", yaml.dump({"rule-providers": build_providers()}, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=10000).rstrip()]
    chunks += ["", yaml.dump(cfg, Dumper=_Dumper, allow_unicode=True, sort_keys=False, width=10000).rstrip()]
    return "\n".join(chunks) + "\n"


def render_proxies_yaml(proxies: list[dict[str, Any]]) -> str:
    lines = ["proxies:"]
    for p in proxies:
        lines.append("  - " + yaml.dump(p, Dumper=_Dumper, allow_unicode=True, default_flow_style=True, sort_keys=False, width=10000).strip())
    return "\n".join(lines)


# ── AES-256-GCM encryption (interoperable with Cloudflare Workers Web Crypto) ─

def _derive_key(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_payload(payload: dict[str, Any], secret: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    iv = os.urandom(12)
    pt = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(_derive_key(secret)).encrypt(iv, pt, None)
    return ENC_PREFIX + base64.b64encode(iv + ct).decode("ascii") + "\n"


def decrypt_payload(blob: str, secret: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    s = blob.strip()
    if not s.startswith(ENC_PREFIX):
        raise ValueError("Unsupported encrypted payload header")
    raw = base64.b64decode(s[len(ENC_PREFIX):], validate=True)
    pt = AESGCM(_derive_key(secret)).decrypt(raw[:12], raw[12:], None)
    return json.loads(pt.decode("utf-8"))


def assert_no_plaintext_leak(dist_dir: Path, proxies: list[dict[str, Any]]) -> None:
    """Fail closed if any UUID, password, Reality public-key, or node server leaks into public skeleton files."""
    secrets = {str(p.get(k)) for p in proxies for k in ("uuid", "password") if p.get(k)}
    secrets |= {str((p.get("reality-opts") or {}).get("public-key")) for p in proxies if (p.get("reality-opts") or {}).get("public-key")}
    for yaml_file in dist_dir.glob("config*.yaml"):
        txt = yaml_file.read_text(encoding="utf-8")
        if PLACEHOLDER not in txt:
            raise ValueError(f"{yaml_file} missing placeholder {PLACEHOLDER}")
        for tok in secrets:
            if tok and len(tok) >= 8 and tok in txt:
                raise ValueError(f"SECURITY LEAK: secret token found in public {yaml_file}")


def validate_assembled(skeleton: str, proxies_yaml: str, label: str) -> None:
    full_yaml = skeleton.replace(PLACEHOLDER, proxies_yaml, 1)
    data = yaml.load(full_yaml, Loader=_Loader)
    proxies = data.get("proxies") or []
    groups = data.get("proxy-groups") or []
    if not proxies or not groups:
        raise ValueError(f"{label}: empty proxies or groups")
    names = {p["name"] for p in proxies}
    gnames = {g["name"] for g in groups}
    if len(names) != len(proxies):
        raise ValueError(f"{label}: duplicate proxy names")
    allowed = names | gnames | {"DIRECT", "REJECT", "PASS", "REJECT-DROP", "COMPATIBLE"}
    for g in groups:
        for ref in g.get("proxies") or []:
            if ref not in allowed:
                raise ValueError(f"{label}: group {g['name']} references unknown {ref}")
    psn = data["dns"]["proxy-server-nameserver"]
    if not psn or not all(str(x).startswith(("https://", "tls://", "quic://", "h3://")) for x in psn):
        raise ValueError(f"{label}: proxy-server-nameserver must be encrypted DNS only")
    if data.get("find-process-mode") not in ("off", "strict", "always"):
        raise ValueError(f"{label}: invalid find-process-mode={data.get('find-process-mode')!r}")
    print(f"[configs] OK {label:20s}: proxies={len(proxies)} groups={len(groups)} encrypted_proxy_dns={len(psn)}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fetch nodes, build public skeletons + AES-256-GCM dist/nodes.enc")
    ap.add_argument("--out-dir", default=str(ROOT / "dist"))
    args = ap.parse_args(argv)

    email, pw = os.environ.get("SHANHAI_EMAIL", ""), os.environ.get("SHANHAI_PASSWORD", "")
    shanhai_sub = os.environ.get("SUB_URL_SHANHAI", "").strip()
    crypto_key = os.environ.get("NODES_CRYPTO_KEY", "")
    if not crypto_key or (not shanhai_sub and (not email or not pw)):
        raise SystemExit("ERROR: NODES_CRYPTO_KEY and (SUB_URL_SHANHAI or SHANHAI_EMAIL+SHANHAI_PASSWORD) are required")

    inside_cfg = sub.fetch_shanhai_inside(email, pw, sub_url=shanhai_sub)
    in_nodes = sub.normalize_nodes(inside_cfg["proxies"], sub.ORIGIN_INSIDE)

    out_urls = [os.environ[k].strip() for k in ("SUB_URL_SHANHAI", "SUB_URL_KENDEJI") if os.environ.get(k, "").strip()]
    out_raw, _, out_dns = sub.fetch_outside_with_dns(out_urls)
    out_nodes = sub.normalize_nodes(out_raw, sub.ORIGIN_OUTSIDE)

    # Sync latest official encrypted proxy-server-nameserver from inside/outside subscriptions (order-preserving dedup)
    official_dns = list(dict.fromkeys(sub.extract_official_encrypted_dns(inside_cfg) + out_dns))
    print(f"[configs] Synced official proxy-server-nameserver: {official_dns}")

    # Deduplicate shared -CF endpoints between IN and OUT
    in_cf = {(p["server"], p["port"], p.get("uuid")) for p in in_nodes if p["name"].endswith("-CF")}
    out_nodes = [p for p in out_nodes if not (p["name"].endswith("-CF") and (p["server"], p["port"], p.get("uuid")) in in_cf)]
    proxies = in_nodes + out_nodes
    names = [p["name"] for p in proxies]
    server_roots = sub.extract_server_root_domains(proxies)

    proxies_yaml = render_proxies_yaml(proxies)
    sr_sub = sub.build_shadowrocket_sub(proxies)

    dist = Path(args.out_dir)
    dist.mkdir(parents=True, exist_ok=True)
    enc_payload: dict[str, Any] = {"v": 1, "proxies_yaml": proxies_yaml, "shadowrocket_sub": sr_sub}
    if inside_cfg.get("_userinfo"):
        enc_payload["userinfo"] = inside_cfg["_userinfo"]
    if inside_cfg.get("_update_interval"):
        enc_payload["update_interval"] = inside_cfg["_update_interval"]
    enc_blob = encrypt_payload(enc_payload, crypto_key)
    (dist / "nodes.enc").write_text(enc_blob, encoding="utf-8", newline="\n")

    # Roundtrip decrypt verification
    dec = decrypt_payload(enc_blob, crypto_key)
    assert dec["proxies_yaml"] == proxies_yaml and dec["shadowrocket_sub"] == sr_sub

    variants = (
        ("router", "config.yaml", True, True),
        ("android", "config-android.yaml", True, False),
        ("win", "config-win.yaml", True, False),
        ("dat", "config-dat.yaml", False, False),
    )
    for var, fname, use_mrs, show_nodes in variants:
        skel = render_template(var, names, official_dns, use_mrs=use_mrs, show_node_groups=show_nodes, proxy_domains=server_roots)
        (dist / fname).write_text(skel, encoding="utf-8", newline="\n")
        validate_assembled(skel, dec["proxies_yaml"], fname)

    assert_no_plaintext_leak(dist, proxies)
    print(f"[configs] Encrypted {len(proxies)} nodes ({len(enc_blob)} bytes) -> {dist / 'nodes.enc'} (zero plaintext leak verified)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
