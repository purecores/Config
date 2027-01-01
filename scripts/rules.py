#!/usr/bin/env python3
"""Unified rule-set builder, pruner, protobuf compiler, and validator.

Builds all three formats in one pass from rules/sources/:
  - compilation/mihomo/*.yaml + *.mrs (via `mihomo convert-ruleset`)
  - compilation/GeoSite.dat + compilation/GeoIP.dat (O(N) bytearray protobuf)
  - compilation/shadowrocket/*.list
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterable

import yaml

try:
    from yaml import CSafeLoader as _Loader
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

ROOT = Path(os.environ.get("GITHUB_WORKSPACE") or Path(__file__).resolve().parents[1])
RULES_DIR = ROOT / "rules"
OUT_DIR = ROOT / "compilation"
GROUPS = ("Gemini", "AI", "Github", "Community", "Direct", "Proxy")
DIRECT_EXCLUDE = {"micu.hk", "ms", "in.th", "bilibili.tv"}
RULE_TYPES = {"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6", "URL-REGEX", "USER-AGENT"}
PLAIN, REGEX, DOMAIN, FULL = 0, 1, 2, 3
_BARE_DOMAIN = re.compile(r"^[a-zA-Z0-9*._-]+\.[a-zA-Z]{2,}$")


def fast_load(content: str | bytes):
    return yaml.load(content, Loader=_Loader)


def read_urls(path: Path) -> list[str]:
    return [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")]


def fetch(url: str, retries: int = 3) -> bytes:
    if url.startswith("local://personal/"):
        rel = url.removeprefix("local://personal/")
        p = (RULES_DIR / "personal" / rel).resolve()
        if (RULES_DIR / "personal").resolve() not in p.parents:
            raise ValueError(f"invalid local personal source path: {url}")
        return p.read_bytes()
    req = urllib.request.Request(url, headers={"User-Agent": "proxy-rules-builder/2.0"})
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            if exc.code not in (429, 500, 502, 503, 504) or attempt + 1 == retries:
                raise
            time.sleep(2 ** attempt)
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt + 1 == retries:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError(f"failed to fetch {url}")


def fetch_many(urls: list[str], cache: dict[str, bytes] | None = None) -> list[bytes]:
    if not urls:
        return []
    cache = cache if cache is not None else {}
    missing = list(dict.fromkeys(u for u in urls if u not in cache))
    if missing:
        workers = max(1, min(int(os.environ.get("FETCH_WORKERS", "8")), len(missing)))
        if workers == 1:
            for u in missing:
                cache[u] = fetch(u)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                for u, body in zip(missing, pool.map(fetch, missing)):
                    cache[u] = body
    return [cache[u] for u in urls]


def load_payload(content: str | bytes, url: str = "") -> list[str]:
    try:
        data = fast_load(content)
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML ({url}): {exc}") from exc
    rules = data.get("payload", data.get("rules")) if isinstance(data, dict) else data
    if not isinstance(rules, list) or not rules or any(not isinstance(r, str) for r in rules):
        raise ValueError(f"empty or non-string payload ({url})")
    return rules


def _has_parent(dom: str, suffixes: set[str], include_self: bool = False) -> bool:
    d = dom.lower()
    if include_self and d in suffixes:
        return True
    idx = d.find(".")
    while idx != -1:
        if d[idx + 1:] in suffixes:
            return True
        idx = d.find(".", idx + 1)
    return False


def prune_mihomo_domains(rules: list[str]) -> list[str]:
    suffixes = {r[2:].strip().lower().lstrip(".") for r in rules if r.startswith("+.") and "*" not in r}
    suffixes.discard("")
    if not suffixes:
        return list(rules)
    out, seen = [], set()
    for raw in rules:
        s = raw.strip()
        if not s:
            continue
        if s.startswith("+.") and "*" not in s:
            dom = s[2:].strip().lower().lstrip(".")
            if not dom or _has_parent(dom, suffixes, False):
                continue
            key = "+." + dom
        elif "," not in s and "*" not in s:
            dom = s.lower().lstrip(".")
            if not dom or _has_parent(dom, suffixes, True):
                continue
            key = dom
        else:
            key = s
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


def subtract_mihomo_domains(rules: list[str], exclude_rules: Iterable[str]) -> list[str]:
    ex_suffixes, ex_exact = set(), set()
    for raw in exclude_rules:
        s = raw.strip()
        if s.startswith("+.") and "*" not in s:
            ex_suffixes.add(s[2:].strip().lower().lstrip("."))
        elif s and "," not in s and "*" not in s:
            ex_exact.add(s.lower().lstrip("."))
    ex_suffixes.discard("")
    if not ex_suffixes and not ex_exact:
        return list(rules)
    out = []
    for raw in rules:
        s = raw.strip()
        if s.startswith("+.") and "*" not in s:
            dom = s[2:].strip().lower().lstrip(".")
            if dom in ex_suffixes or _has_parent(dom, ex_suffixes, False):
                continue
        elif s and "," not in s and "*" not in s:
            dom = s.lower().lstrip(".")
            if dom in ex_exact or _has_parent(dom, ex_suffixes, True):
                continue
        out.append(raw)
    return out


def disjoint_mihomo_groups(raw_groups: dict[str, list[str]]) -> dict[str, list[str]]:
    g = {k: prune_mihomo_domains(v) for k, v in raw_groups.items()}
    out: dict[str, list[str]] = {}
    out["Gemini"] = g.get("Gemini", [])
    out["AI"] = subtract_mihomo_domains(g.get("AI", []), out["Gemini"])
    direct = subtract_mihomo_domains(g.get("Direct", []), out["Gemini"] + out["AI"])
    out["Github"] = subtract_mihomo_domains(g.get("Github", []), out["Gemini"] + out["AI"] + direct)
    out["Community"] = subtract_mihomo_domains(g.get("Community", []), out["Gemini"] + out["AI"] + out["Github"] + direct)
    out["Direct"] = direct
    out["Proxy"] = subtract_mihomo_domains(
        g.get("Proxy", []), out["Gemini"] + out["AI"] + out["Github"] + out["Community"] + out["Direct"]
    )
    return out


def prune_dat_domains(domains: list[tuple[int, str]]) -> list[tuple[int, str]]:
    suffixes = {v.lower() for t, v in domains if t == DOMAIN and "*" not in v}
    if not suffixes:
        return list(domains)
    out, seen = [], set()
    for t, v in domains:
        if t == DOMAIN and "*" not in v and _has_parent(v, suffixes, False):
            continue
        if t == FULL and "*" not in v and _has_parent(v, suffixes, True):
            continue
        if (t, v) not in seen:
            seen.add((t, v))
            out.append((t, v))
    return out


def collapse_cidrs(cidrs: Iterable[tuple[bytes, int]]) -> list[tuple[bytes, int]]:
    v4, v6 = [], []
    for ip_b, pref in cidrs:
        net = ipaddress.ip_network((ip_b, pref), strict=False)
        (v4 if net.version == 4 else v6).append(net)
    out = [(n.network_address.packed, n.prefixlen) for n in ipaddress.collapse_addresses(v4)] if v4 else []
    if v6:
        out.extend((n.network_address.packed, n.prefixlen) for n in ipaddress.collapse_addresses(v6))
    return out


# ── Minimal O(N) protobuf encoder for GeoSite.dat / GeoIP.dat ────────────────

def _varint(n: int) -> bytes:
    buf = bytearray()
    while True:
        b, n = n & 0x7F, n >> 7
        buf.append(0x80 | b if n else b)
        if not n:
            return bytes(buf)


def _pb_msg(field: int, data: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def _pb_varint(field: int, v: int) -> bytes:
    return _varint((field << 3) | 0) + _varint(v)


def encode_geosite(entries: list[tuple[str, list[tuple[int, str]]]]) -> bytes:
    out = bytearray()
    for code, domains in entries:
        gs = bytearray(_pb_msg(1, code.upper().encode()))
        for dtype, val in domains:
            gs.extend(_pb_msg(2, _pb_varint(1, dtype) + _pb_msg(2, val.encode())))
        out.extend(_pb_msg(1, bytes(gs)))
    return bytes(out)


def encode_geoip(entries: list[tuple[str, list[tuple[bytes, int]]]]) -> bytes:
    out = bytearray()
    for code, cidrs in entries:
        gi = bytearray(_pb_msg(1, code.upper().encode()))
        for ip_b, pref in cidrs:
            gi.extend(_pb_msg(2, _pb_msg(1, ip_b) + _pb_varint(2, pref)))
        out.extend(_pb_msg(1, bytes(gi)))
    return bytes(out)


# ── Parsers ──────────────────────────────────────────────────────────────────

def parse_domain_rule(rule: str) -> tuple[int, str] | None:
    r = rule.strip()
    u = r.upper()
    if u.startswith("DOMAIN-SUFFIX,"):
        v = r[14:].split(",", 1)[0].strip().lstrip(".").lower()
        return (DOMAIN, v) if v else None
    if u.startswith("DOMAIN,"):
        v = r[7:].split(",", 1)[0].strip().lower()
        return (FULL, v) if v else None
    if u.startswith("DOMAIN-KEYWORD,"):
        v = r[15:].split(",", 1)[0].strip().lower()
        return (PLAIN, v) if v else None
    if u.startswith("DOMAIN-REGEX,"):
        v = r[13:].split(",", 1)[0].strip()
        return (REGEX, v) if v else None
    if r.startswith("+."):
        v = r[2:].strip().lower()
        return (DOMAIN, v) if v else None
    if "," not in r and _BARE_DOMAIN.match(r):
        return (DOMAIN, r.lower())
    return None


def parse_ip_rule(rule: str) -> tuple[bytes, int] | None:
    r = rule.strip()
    u = r.upper()
    cidr = r.split(",")[1].strip() if u.startswith(("IP-CIDR,", "IP-CIDR6,")) else (r if "/" in r and "," not in r else "")
    if not cidr:
        return None
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        return (net.network_address.packed, net.prefixlen)
    except ValueError:
        return None


def normalize_sr_rule(rule: str, default_type: str) -> str | None:
    val = rule.strip()
    if not val or val.startswith("#"):
        return None
    if "," in val:
        kind, body = val.split(",", 1)
        kind, body = kind.strip().upper(), body.strip()
        if kind in RULE_TYPES:
            if kind == "DOMAIN-SUFFIX":
                body = body.removeprefix("+.").lstrip(".")
            elif kind in {"IP-CIDR", "IP-CIDR6"}:
                cidr, *opts = body.split(",")
                net = ipaddress.ip_network(cidr.strip(), strict=False)
                kind = "IP-CIDR6" if net.version == 6 else "IP-CIDR"
                body = str(net) + ("," + ",".join(opts) if opts else "")
            if not body:
                raise ValueError(f"empty {kind} rule: {rule}")
            return f"{kind},{body}"
    val = val.removeprefix("+.")
    if default_type == "IP-CIDR":
        net = ipaddress.ip_network(val, strict=False)
        return f"{'IP-CIDR6' if net.version == 6 else 'IP-CIDR'},{net}"
    if not val:
        raise ValueError(f"empty domain rule: {rule}")
    return f"{default_type},{val}"


def prune_sr_rules(rules: list[str]) -> list[str]:
    suffixes = {r[14:].split(",", 1)[0].strip().lower() for r in rules if r.startswith("DOMAIN-SUFFIX,") and "*" not in r}
    out, seen, v4, v6, ip_opts = [], set(), [], [], []
    for r in rules:
        if r.startswith("DOMAIN-SUFFIX,"):
            dom = r[14:].split(",", 1)[0].strip().lower()
            if "*" not in dom and _has_parent(dom, suffixes, False):
                continue
            k = "DOMAIN-SUFFIX," + dom
        elif r.startswith("DOMAIN,"):
            dom = r[7:].split(",", 1)[0].strip().lower()
            if "*" not in dom and _has_parent(dom, suffixes, True):
                continue
            k = "DOMAIN," + dom
        elif r.startswith(("IP-CIDR,", "IP-CIDR6,")):
            _, body = r.split(",", 1)
            parts = body.split(",", 1)
            if len(parts) == 1:
                net = ipaddress.ip_network(parts[0].strip(), strict=False)
                (v4 if net.version == 4 else v6).append(net)
                continue
            if r not in seen:
                seen.add(r)
                ip_opts.append(r)
            continue
        else:
            k = r
        if k not in seen:
            seen.add(k)
            out.append(r)
    if v4:
        out.extend(f"IP-CIDR,{n}" for n in ipaddress.collapse_addresses(v4))
    if v6:
        out.extend(f"IP-CIDR6,{n}" for n in ipaddress.collapse_addresses(v6))
    return out + ip_opts


def subtract_sr_rules(rules: list[str], exclude_rules: Iterable[str]) -> list[str]:
    ex_suffixes, ex_exact = set(), set()
    for r in exclude_rules:
        if r.startswith("DOMAIN-SUFFIX,") and "*" not in r:
            ex_suffixes.add(r[14:].split(",", 1)[0].strip().lower())
        elif r.startswith("DOMAIN,") and "*" not in r:
            ex_exact.add(r[7:].split(",", 1)[0].strip().lower())
    if not ex_suffixes and not ex_exact:
        return list(rules)
    out = []
    for r in rules:
        if r.startswith("DOMAIN-SUFFIX,") and "*" not in r:
            dom = r[14:].split(",", 1)[0].strip().lower()
            if dom in ex_suffixes or _has_parent(dom, ex_suffixes, False):
                continue
        elif r.startswith("DOMAIN,") and "*" not in r:
            dom = r[7:].split(",", 1)[0].strip().lower()
            if dom in ex_exact or _has_parent(dom, ex_suffixes, True):
                continue
        out.append(r)
    return out


def check_drift(prev: dict, records: list[dict]) -> None:
    """Asymmetric drift guard: strictly block sudden drops (>50%) or extreme spikes (>300%),
    while warning and allowing normal upstream rule expansions so the baseline never deadlocks."""
    old_map = {(x.get("consumer"), x.get("category"), x.get("url")): x.get("source_rules", 0)
               for x in prev.get("sources", [])}
    max_drop = float(os.environ.get("MAX_SOURCE_RULE_DROP", os.environ.get("MAX_SOURCE_RULE_CHANGE", "0.5")))
    max_growth = float(os.environ.get("MAX_SOURCE_RULE_GROWTH", "3.0"))
    warn_growth = float(os.environ.get("WARN_SOURCE_RULE_GROWTH", "0.5"))
    min_delta = int(os.environ.get("MIN_SOURCE_RULE_DELTA", "20"))
    for rec in records:
        if rec["url"].startswith("local://personal/"):
            continue
        old = old_map.get((rec["consumer"], rec["category"], rec["url"]), 0)
        new = rec["source_rules"]
        if not old or abs(new - old) < min_delta:
            continue
        if new < old:
            drop_ratio = (old - new) / old
            if drop_ratio > max_drop:
                raise ValueError(f"source drop exceeded {max_drop:.0%}: {rec['url']} ({old} -> {new})")
        else:
            grow_ratio = (new - old) / old
            if grow_ratio > max_growth:
                raise ValueError(f"source growth exceeded {max_growth:.0%}: {rec['url']} ({old} -> {new})")
            if grow_ratio > warn_growth:
                print(f"[rules] WARN: source expanded +{grow_ratio:.0%}: {rec['url']} ({old} -> {new})")


def _write_yaml_payload(path: Path, items: list[str]) -> None:
    lines = ["payload:"]
    for item in items:
        esc = item.replace("\\", "\\\\").replace('"', '\\"')
        lines.append(f'  - "{esc}"' if item[0] in "+*.!@&%`{}[],?:#|>-'" or any(c in item for c in ": #") else f"  - {item}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    tmp.replace(path)


def build_all(mihomo_bin: str | None = None) -> None:
    cache: dict[str, bytes] = {}
    audit_sources: list[dict] = []
    outputs: dict[str, dict] = {}
    src_m = RULES_DIR / "sources" / "mihomo"
    src_s = RULES_DIR / "sources" / "shadowrocket"
    audit_path = OUT_DIR / "source-audit.json"
    prev_audit = json.loads(audit_path.read_text(encoding="utf-8")) if audit_path.is_file() else {}

    # Pre-warm all unique URLs concurrently in ONE batch
    all_urls: list[str] = []
    for p in list(src_m.glob("*.txt")) + list(src_s.glob("*.txt")):
        all_urls.extend(read_urls(p))
    extra = fast_load((src_m / "extra.yaml").read_text(encoding="utf-8")) if (src_m / "extra.yaml").is_file() else {}
    for sec in ("sites", "ips"):
        for item in extra.get(sec) or []:
            all_urls.extend(item.get("urls") or [])
    fetch_many(all_urls, cache)

    # 1. Mihomo YAML + MRS + GeoSite core entries (with cross-group disjoint pruning)
    raw_mihomo: dict[str, list[str]] = {}
    for name in GROUPS:
        urls = read_urls(src_m / f"{name}.txt")
        raw_rules, seen = [], set()
        for url, body in zip(urls, fetch_many(urls, cache)):
            payload = load_payload(body, url)
            audit_sources.append({"consumer": "mihomo", "category": name, "url": url,
                                  "sha256": hashlib.sha256(body).hexdigest(), "source_rules": len(payload)})
            for r in payload:
                s = r.strip()
                if not s or s.startswith("#") or (name == "Direct" and s.lstrip("+.").lower() in DIRECT_EXCLUDE):
                    continue
                if s not in seen:
                    seen.add(s)
                    raw_rules.append(s)
        raw_mihomo[name] = raw_rules

    disjoint_mihomo = disjoint_mihomo_groups(raw_mihomo)
    site_entries: list[tuple[str, list[tuple[int, str]]]] = []
    mihomo_sets: dict[str, set[str]] = {}
    for name in GROUPS:
        pruned = disjoint_mihomo[name]
        out_yaml = OUT_DIR / "mihomo" / f"{name}.yaml"
        _write_yaml_payload(out_yaml, pruned)
        mihomo_sets[name] = {normalize_sr_rule(r, "DOMAIN-SUFFIX").lower() for r in pruned if normalize_sr_rule(r, "DOMAIN-SUFFIX")}
        if mihomo_bin:
            out_mrs = OUT_DIR / "mihomo" / f"{name}.mrs"
            tmp_mrs = out_mrs.with_suffix(".mrs.tmp")
            subprocess.run([mihomo_bin, "convert-ruleset", "domain", "yaml", str(out_yaml), str(tmp_mrs)], check=True)
            tmp_mrs.replace(out_mrs)
        dat_doms = [p for r in pruned if (p := parse_domain_rule(r)) and not (name == "Direct" and p == (DOMAIN, "micu.hk"))]
        site_entries.append((name.upper(), prune_dat_domains(dat_doms)))
        print(f"[rules] Mihomo {name:10s}: {len(raw_mihomo[name]):,} -> {len(pruned):,}")

    # 2. Extra GeoSite & GeoIP (.dat)
    for item in extra.get("sites") or []:
        code, urls = str(item["name"]).upper(), item["urls"]
        doms, seen = [], set()
        for url, body in zip(urls, fetch_many(urls, cache)):
            for r in load_payload(body, url):
                p = parse_domain_rule(r)
                if p and p not in seen:
                    seen.add(p)
                    doms.append(p)
        site_entries.append((code, prune_dat_domains(doms)))

    ip_entries: list[tuple[str, list[tuple[bytes, int]]]] = []
    for url in read_urls(src_m / "ip.txt"):
        code = Path(url.split("?", 1)[0]).stem.upper().replace("-", "_")
        cidrs = [p for r in load_payload(cache[url], url) if (p := parse_ip_rule(r))]
        ip_entries.append((code, collapse_cidrs(cidrs)))
    for item in extra.get("ips") or []:
        code, urls = str(item["name"]).upper(), item["urls"]
        cidrs = [p for body in fetch_many(urls, cache) for r in load_payload(body) if (p := parse_ip_rule(r))]
        ip_entries.append((code, collapse_cidrs(cidrs)))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for fname, blob in (("GeoSite.dat", encode_geosite(site_entries)), ("GeoIP.dat", encode_geoip(ip_entries))):
        p = OUT_DIR / fname
        p.write_bytes(blob)
        outputs[fname] = {"bytes": len(blob), "sha256": hashlib.sha256(blob).hexdigest()}
        print(f"[rules] {fname:12s}: {len(blob):,} bytes")

    # 3. Shadowrocket .list (with cross-group disjoint pruning) + cross-format parity check
    sr_dir = OUT_DIR / "shadowrocket"
    sr_dir.mkdir(parents=True, exist_ok=True)
    sr_raw: dict[str, list[str]] = {}
    sr_pruned: dict[str, list[str]] = {}
    for txt in sorted(src_s.glob("*.txt")):
        urls = read_urls(txt)
        rules, seen = [], set()
        for url, body in zip(urls, fetch_many(urls, cache)):
            default_t = "IP-CIDR" if "/geoip/" in url else "DOMAIN-SUFFIX"
            payload = load_payload(body, url)
            audit_sources.append({"consumer": "shadowrocket", "category": txt.stem, "url": url,
                                  "sha256": hashlib.sha256(body).hexdigest(), "source_rules": len(payload)})
            for r in payload:
                norm = normalize_sr_rule(r, default_t)
                if not norm or (txt.stem == "Direct" and norm.split(",", 1)[-1].strip().lower() in DIRECT_EXCLUDE):
                    continue
                if norm not in seen:
                    seen.add(norm)
                    rules.append(norm)
        sr_raw[txt.stem] = rules
        sr_pruned[txt.stem] = prune_sr_rules(rules)

    # Apply the exact same cross-group disjoint order to Shadowrocket core groups
    if all(k in sr_pruned for k in GROUPS):
        sr_gem = sr_pruned["Gemini"]
        sr_ai = subtract_sr_rules(sr_pruned["AI"], sr_gem)
        sr_dir_clean = subtract_sr_rules(sr_pruned["Direct"], sr_gem + sr_ai)
        sr_gh = subtract_sr_rules(sr_pruned["Github"], sr_gem + sr_ai + sr_dir_clean)
        sr_com = subtract_sr_rules(sr_pruned["Community"], sr_gem + sr_ai + sr_gh + sr_dir_clean)
        sr_px = subtract_sr_rules(sr_pruned["Proxy"], sr_gem + sr_ai + sr_gh + sr_com + sr_dir_clean)
        sr_pruned.update({"Gemini": sr_gem, "AI": sr_ai, "Github": sr_gh,
                          "Community": sr_com, "Direct": sr_dir_clean, "Proxy": sr_px})

    for stem in sorted(sr_pruned):
        pruned = sr_pruned[stem]
        out_list = sr_dir / f"{stem}.list"
        out_list.write_text("\n".join(pruned) + "\n", encoding="utf-8", newline="\n")
        outputs[out_list.name] = {"rules": len(pruned), "bytes": out_list.stat().st_size,
                                  "sha256": hashlib.sha256(out_list.read_bytes()).hexdigest()}
        if stem in mihomo_sets:
            sr_set = {x.lower() for x in pruned}
            diff = len(mihomo_sets[stem] ^ sr_set)
            tol = max(10, int(max(len(sr_set), len(mihomo_sets[stem])) * 0.01))
            if diff > tol:
                raise ValueError(f"{stem} parity mismatch {diff} > tolerance {tol}")
        print(f"[rules] SR     {stem:10s}: {len(sr_raw[stem]):,} -> {len(pruned):,}")

    if prev_audit and os.environ.get("SKIP_DRIFT_CHECK") != "1":
        check_drift(prev_audit, audit_sources)
    audit_path.write_text(json.dumps({"sources": audit_sources, "outputs": outputs}, ensure_ascii=False, indent=2) + "\n",
                          encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build and validate all Proxy-Rules artifacts")
    ap.add_argument("--mihomo", default="", help="Path to mihomo binary for .mrs compilation")
    args = ap.parse_args(argv)
    build_all(mihomo_bin=args.mihomo or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
