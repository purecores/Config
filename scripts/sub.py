#!/usr/bin/env python3
"""Unified subscription fetcher, SecurityNet decryptor, URI parser, region namer, and Shadowrocket exporter."""
from __future__ import annotations

import base64
import gzip
import hashlib
import ipaddress
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

import yaml

try:
    from yaml import CSafeLoader as _Loader
except ImportError:  # pragma: no cover
    from yaml import SafeLoader as _Loader  # type: ignore[assignment]

OSS_URLS = (
    "https://osnc3.s3.ap-northeast-3.amazonaws.com/opnew/store_oss/2026/06/06/9b42dffe-ec7e-455c-b19a-57ea87884b0f.json",
    "https://osnc4.s3.ap-east-1.amazonaws.com/opnew/store_oss/2026/06/06/9b42dffe-ec7e-455c-b19a-57ea87884b0f.json",
    "https://oss-1350701856.cos.ap-guangzhou.myqcloud.com/opnew/store_oss/2026/06/06/9b42dffe-ec7e-455c-b19a-57ea87884b0f.json",
    "https://raw.giteeusercontent.com/liilo123/4399/raw/master/ConFigOss.json",
)
OSS_KEY, OSS_IV = b"4422a60e08c97f30", b"8c97f304422a60e0"
UA_API = "Mozilla/5.0 (dart:io) SuperAccelerator"
UA_SUB = "securitynet/1.1.3,OpenWrtAPP"
SUB_PASSWORD = "86f2e72ead6e985e"
KNOWN_API_BASES = ("https://sh.sub01.dingzhi01.cfd",)
ORIGIN_INSIDE, ORIGIN_OUTSIDE = "IN", "OUT"
ENCRYPTED_DNS_PREFIXES = ("https://", "tls://", "quic://", "h3://")

_REGION_RULES = (
    ("HK", ("香港", "Hong Kong", "HongKong"), ("HK",)),
    ("TW", ("台湾", "台灣", "台北", "Taiwan"), ("TW",)),
    ("JP", ("日本", "东京", "大阪", "Japan", "Tokyo", "Osaka"), ("JP",)),
    ("SG", ("新加坡", "狮城", "Singapore"), ("SG",)),
    ("US", ("美国", "美國", "洛杉矶", "硅谷", "西雅图", "United States", "America"), ("US", "USA")),
    ("KR", ("韩国", "韓國", "首尔", "Korea", "Seoul"), ("KR",)),
    ("GB", ("英国", "英國", "伦敦", "United Kingdom", "Britain", "London"), ("GB", "UK")),
    ("DE", ("德国", "德國", "法兰克福", "Germany", "Frankfurt"), ("DE",)),
    ("VN", ("越南", "Vietnam"), ("VN",)),
    ("MO", ("澳门", "澳門", "Macau", "Macao"), ("MO",)),
    ("TH", ("泰国", "泰國", "Thailand"), ("TH",)),
    ("PH", ("菲律宾", "菲律賓", "Philippines"), ("PH",)),
    ("MY", ("马来西亚", "馬來西亞", "Malaysia"), ("MY",)),
    ("AU", ("澳大利亚", "澳洲", "悉尼", "墨尔本", "Australia", "Sydney"), ("AU",)),
)
_KNOWN_CODES = {c for c, _, _ in _REGION_RULES}
_EMBEDDED_RE = re.compile(r"^(?:IN|OUT)-([A-Z]{2})-\d+(?:-CF)?$")
_NOISE_RE = re.compile(r"\s*\bvia\s+gomami\b\s*", re.I)


def _http(url: str, data: bytes | None = None, headers: dict[str, str] | None = None, timeout: int = 25,
          with_headers: bool = False, retries: int = 3):
    ctx = ssl._create_unverified_context() if os.environ.get("SHANHAI_INSECURE") == "1" else ssl.create_default_context()
    for attempt in range(max(1, retries)):
        req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                resp_hdrs = {k.lower(): v for k, v in r.headers.items()}
                return (r.status, r.read(), resp_hdrs) if with_headers else (r.status, r.read())
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(2 ** attempt)
                continue
            resp_hdrs = {k.lower(): v for k, v in (e.headers.items() if e.headers else [])}
            return (e.code, e.read(), resp_hdrs) if with_headers else (e.code, e.read())
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt + 1 >= retries:
                raise
            time.sleep(2 ** attempt)
    raise RuntimeError(f"HTTP request failed after {retries} attempts: {url}")


def decrypt_securitynet(body: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    raw = base64.b64decode(body.strip(), validate=False)
    if len(raw) < 28:
        raise RuntimeError("SecurityNet ciphertext too short")
    pt = AESGCM(hashlib.sha256(SUB_PASSWORD.encode()).digest()).decrypt(raw[:12], raw[12:], None)
    return gzip.decompress(pt) if pt[:2] == b"\x1f\x8b" else pt


def _decode_oss(text: str) -> dict:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    ct = base64.b64decode(text.strip(), validate=False)
    d = Cipher(algorithms.AES(OSS_KEY), modes.CBC(OSS_IV)).decryptor()
    pt = d.update(ct) + d.finalize()
    if pt and 1 <= pt[-1] <= 16:
        pt = pt[:-pt[-1]]
    try:
        return json.loads(pt.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return json.loads(base64.b64decode(pt.strip(), validate=False).decode("utf-8"))


def _fetch_inside_from_sub_url(sub_url: str) -> dict:
    st, body, hdrs = _http(sub_url, headers={"User-Agent": UA_SUB}, with_headers=True)
    if st == 200 and body and not body.lstrip().startswith((b"mixed-port", b"proxies:", b"<")):
        plain = decrypt_securitynet(body)
    else:
        st, plain, hdrs = _http(sub_url, headers={"User-Agent": "clash.meta"}, with_headers=True)
        if st != 200 or b"proxies:" not in plain:
            raise RuntimeError(f"Shanhai subscription fetch failed: HTTP {st}")
    data = yaml.load(plain.decode("utf-8", "replace"), Loader=_Loader)
    if not isinstance(data, dict) or not isinstance(data.get("proxies"), list):
        raise RuntimeError("Shanhai inside YAML missing proxies")
    if hdrs.get("subscription-userinfo"):
        data["_userinfo"] = hdrs["subscription-userinfo"].strip()
    if hdrs.get("profile-update-interval"):
        data["_update_interval"] = hdrs["profile-update-interval"].strip()
    return data


def fetch_shanhai_inside(email: str = "", password: str = "", sub_url: str = "") -> dict:
    direct_err: Exception | None = None
    if sub_url:
        try:
            return _fetch_inside_from_sub_url(sub_url)
        except Exception as exc:
            direct_err = exc
            print(f"[sub] direct inside fetch via SUB_URL_SHANHAI failed ({exc}), falling back to panel login")

    if not email or not password:
        raise RuntimeError(f"Shanhai inside fetch failed: {direct_err or 'missing credentials and sub_url'}")

    bases = list(KNOWN_API_BASES)
    for url in OSS_URLS:
        try:
            st, body = _http(url, timeout=12)
            if st == 200 and body:
                for h in _decode_oss(body.decode("utf-8", "replace")).get("hosts") or []:
                    h = h.rstrip("/")
                    if h and h not in bases:
                        bases.append(h)
                if len(bases) > len(KNOWN_API_BASES):
                    break
        except Exception:
            continue

    last_err: Exception | None = direct_err
    resolved_url = ""
    for api in bases:
        try:
            form = urllib.parse.urlencode({"email": email, "password": password}).encode()
            st, resp = _http(api + "/api/v1/passport/auth/login", data=form,
                             headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": UA_API, "Accept": "application/json"})
            if st == 200:
                jwt = json.loads(resp)["data"]["auth_data"]
                sub_st, sub_resp = _http(api + "/api/v1/user/getSubscribe",
                                         headers={"Authorization": jwt, "User-Agent": UA_API, "Accept": "application/json"})
                if sub_st == 200:
                    resolved_url = json.loads(sub_resp)["data"]["subscribe_url"]
                    break
        except Exception as exc:
            last_err = exc
    if not resolved_url:
        raise RuntimeError(f"Shanhai inside login failed: {last_err}")
    return _fetch_inside_from_sub_url(resolved_url)


def clean_name(name: str) -> str:
    return re.sub(r"\s{2,}", " ", _NOISE_RE.sub(" ", name)).strip()


def unquote_all(s: str) -> str:
    for _ in range(3):
        nxt = urllib.parse.unquote(s)
        if nxt == s:
            break
        s = nxt
    return s


def restore_sub_text(raw: bytes) -> str:
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    txt = raw.decode("utf-8", "replace").strip()
    if txt.lstrip().lower().startswith(("<!doctype", "<html")):
        raise ValueError("HTML error page instead of subscription")
    if any(s in txt for s in ("vless://", "anytls://", "hysteria2://", "hy2://")) or "proxies:" in txt:
        return txt
    padded = txt.replace("-", "+").replace("_", "/")
    padded += "=" * (-len(padded) % 4)
    dec = base64.b64decode(padded, validate=False)
    if dec[:2] == b"\x1f\x8b":
        dec = gzip.decompress(dec)
    out = dec.decode("utf-8", "replace").strip()
    if not any(s in out for s in ("vless://", "anytls://", "hysteria2://", "hy2://")) and "proxies:" not in out:
        raise ValueError("Unrecognized subscription content")
    return out


def parse_uri(uri: str) -> dict[str, Any] | None:
    s = unquote_all(uri.strip())
    u = urllib.parse.urlsplit(s)
    scheme = u.scheme.lower()
    if scheme not in ("vless", "anytls", "hysteria2", "hy2") or not u.hostname or not u.port or not u.username:
        return None
    q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
    qf = lambda k, d="": (q.get(k) or [d])[0].strip()
    name = clean_name(unquote_all(u.fragment)) if u.fragment else f"{u.hostname}:{u.port}"
    sni = qf("sni") or qf("peer")
    fp = qf("fp") or qf("client-fingerprint") or "chrome"
    skip = qf("insecure") in ("1", "true") or qf("allowInsecure") in ("1", "true")

    if scheme == "vless":
        p: dict[str, Any] = {
            "name": name, "type": "vless", "server": u.hostname, "port": int(u.port),
            "uuid": u.username, "udp": qf("udp", "1") not in ("0", "false"),
            "encryption": qf("encryption", "none") or "none",
        }
        if qf("flow"):
            p["flow"] = qf("flow")
        sec = qf("security").lower()
        pbk, sid = qf("pbk"), qf("sid")
        if sec in ("tls", "reality") or pbk or sid:
            p.update({"tls": True, "servername": sni or u.hostname, "client-fingerprint": fp})
            if skip:
                p["skip-cert-verify"] = True
            if sec == "reality" or pbk:
                ro: dict[str, Any] = {}
                if pbk: ro["public-key"] = pbk
                if sid: ro["short-id"] = sid
                if ro: p["reality-opts"] = ro
        net = (qf("type", "tcp") or "tcp").lower()
        if net == "ws":
            p["network"] = "ws"
            p["ws-opts"] = {k: v for k, v in (("path", qf("path")), ("headers", {"Host": qf("host")} if qf("host") else None)) if v}
        elif net == "grpc" and (qf("serviceName") or qf("servicename")):
            p["network"] = "grpc"
            p["grpc-opts"] = {"grpc-service-name": qf("serviceName") or qf("servicename")}
        return p

    if scheme == "anytls":
        return {
            "name": name, "type": "anytls", "server": u.hostname, "port": int(u.port),
            "password": u.username, "udp": True, "client-fingerprint": fp,
            "sni": sni, "skip-cert-verify": skip or not sni,
            "alpn": [a for a in qf("alpn", "h2,http/1.1").split(",") if a],
        }

    p = {
        "name": name, "type": "hysteria2", "server": u.hostname, "port": int(u.port),
        "password": u.username, "udp": True, "sni": sni or u.hostname,
        "skip-cert-verify": skip, "alpn": [a for a in qf("alpn", "h3").split(",") if a],
    }
    if qf("obfs"):
        p["obfs"] = qf("obfs")
        p["obfs-password"] = qf("obfs-password") or qf("obfsParam")
    return p


def fetch_outside_with_dns(urls: list[str]) -> tuple[list[dict[str, Any]], list[str], list[str]]:
    proxies: list[dict[str, Any]] = []
    raw_uris: list[str] = []
    dns_servers: list[str] = []
    for url in urls:
        try:
            st, body = _http(url, headers={"User-Agent": "clash.meta"})
            if st != 200 or not body:
                st, body = _http(url, headers={"User-Agent": "mihomo/1.19.35"})
            if st != 200 or not body:
                continue
            txt = restore_sub_text(body)
            if "proxies:" in txt:
                d = yaml.load(txt, Loader=_Loader)
                if isinstance(d, dict):
                    if isinstance(d.get("proxies"), list):
                        proxies.extend(n for n in d["proxies"] if isinstance(n, dict))
                    for srv in extract_official_encrypted_dns(d):
                        if srv not in dns_servers:
                            dns_servers.append(srv)
            else:
                for ln in txt.splitlines():
                    ln = ln.strip()
                    if ln.lower().startswith(("vless://", "anytls://", "hysteria2://", "hy2://")):
                        raw_uris.append(ln)
                        parsed = parse_uri(ln)
                        if parsed:
                            proxies.append(parsed)
        except Exception as exc:
            print(f"[sub] skip outside source: {exc}")
    return proxies, raw_uris, dns_servers


def fetch_outside(urls: list[str]) -> tuple[list[dict[str, Any]], list[str]]:
    proxies, raw_uris, _ = fetch_outside_with_dns(urls)
    return proxies, raw_uris


def detect_region(name: str, server: str = "") -> str:
    m = _EMBEDDED_RE.match(name)
    if m and m.group(1) in _KNOWN_CODES:
        return m.group(1)
    for code, words, shorts in _REGION_RULES:
        if any(w.lower() in name.lower() for w in words):
            return code
        if any(re.search(rf"(?<![A-Za-z0-9]){s}(?![A-Za-z0-9])", name, re.I) for s in shorts):
            return code
    host = server.split(".", 1)[0].upper()
    for code, _, shorts in _REGION_RULES:
        if any(host.startswith(s) and (len(host) == len(s) or host[len(s)].isdigit()) for s in shorts):
            return code
    return "XX"


def normalize_nodes(raw_nodes: list[dict[str, Any]], origin: str) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    seen_cred: set[tuple] = set()
    out: list[dict[str, Any]] = []
    for item in raw_nodes:
        p = dict(item)
        if not p.get("name") or not p.get("server") or not p.get("port"):
            continue
        if p.get("flow") == "":
            p.pop("flow", None)
        if isinstance(p.get("reality-opts"), dict):
            ro = dict(p["reality-opts"])
            ro.pop("support-x25519mlkem768", None)
            p["reality-opts"] = ro
        if p.get("type") == "vless" and "cdn00.top" in str(p.get("servername", "")) and not p.get("ech-opts"):
            p["ech-opts"] = {"enable": True, "query-server-name": "cloudflare-ech.com"}
        if p.get("type") == "anytls" and (str(p.get("server", "")).endswith("sh-cloudflare.sbs") or p.get("sni") == p.get("server")):
            p["sni"], p["skip-cert-verify"] = "", True
        if p.get("tls") and not p.get("client-fingerprint"):
            p["client-fingerprint"] = "chrome"

        cred = (p.get("type"), p.get("server"), int(p.get("port", 0)), p.get("uuid") or p.get("password"),
                (p.get("reality-opts") or {}).get("public-key", ""))
        if cred in seen_cred:
            continue
        seen_cred.add(cred)

        reg = detect_region(clean_name(str(p["name"])), str(p.get("server", "")))
        counts[reg] = counts.get(reg, 0) + 1
        is_cf = ".cf.sh-cloudflare.sbs" in str(p.get("server", "")) or p.get("network") == "ws"
        p["name"] = f"{origin}-{reg}-{counts[reg]:02d}" + ("-CF" if is_cf else "")
        out.append(p)
    return out


def extract_official_encrypted_dns(sub_cfg: dict | None) -> list[str]:
    if not isinstance(sub_cfg, dict) or not isinstance(sub_cfg.get("dns"), dict):
        return []
    raw = sub_cfg["dns"].get("proxy-server-nameserver") or []
    out, seen = [], set()
    for s in raw:
        if isinstance(s, str):
            val = s.strip()
            if val.lower().startswith(ENCRYPTED_DNS_PREFIXES) and val not in seen:
                seen.add(val)
                out.append(val)
    return out


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def extract_dns_hostnames(dns_urls: list[str]) -> list[str]:
    """Extract non-IP domain hostnames from encrypted DNS URLs so they can be bypassed directly."""
    out, seen = [], set()
    for raw in dns_urls:
        try:
            host = (urllib.parse.urlsplit(raw.split("#", 1)[0].strip()).hostname or "").lower().rstrip(".")
        except Exception:
            continue
        if host and "." in host and not _is_ip_literal(host) and host not in seen:
            seen.add(host)
            out.append(host)
    return out


def extract_server_root_domains(proxies: list[dict[str, Any]]) -> list[str]:
    """Extract registrable root domains (e.g. sh-cloudflare.sbs) from proxy server hostnames."""
    out, seen = [], set()
    for p in proxies:
        host = str(p.get("server") or "").strip().lower().rstrip(".")
        if not host or "." not in host or _is_ip_literal(host):
            continue
        parts = host.split(".")
        root = ".".join(parts[-2:]) if len(parts) >= 2 else host
        if root not in seen:
            seen.add(root)
            out.append(root)
    return out


def proxy_to_uri(p: dict[str, Any]) -> str | None:
    if str(p.get("name", "")).endswith("-CF") or ".cf.sh-cloudflare.sbs" in str(p.get("server", "")):
        return None
    ptype, server, port, name = str(p.get("type", "")).lower(), str(p.get("server", "")), p.get("port"), str(p.get("name", ""))
    host = f"[{server}]" if ":" in server and not server.startswith("[") else server
    if ptype == "vless" and p.get("uuid"):
        params = [("encryption", str(p.get("encryption") or "none")), ("type", str(p.get("network") or "tcp"))]
        if p.get("flow"): params.append(("flow", str(p["flow"])))
        ro = p.get("reality-opts")
        if isinstance(ro, dict) and ro.get("public-key"):
            params += [("security", "reality"), ("pbk", str(ro["public-key"]))]
            if ro.get("short-id"): params.append(("sid", str(ro["short-id"])))
        elif p.get("tls"):
            params.append(("security", "tls"))
        if p.get("servername"): params.append(("sni", str(p["servername"])))
        if p.get("client-fingerprint"): params.append(("fp", str(p["client-fingerprint"])))
        return f"vless://{p['uuid']}@{host}:{int(port)}?{urllib.parse.urlencode(params)}#{urllib.parse.quote(name, safe='')}"
    if ptype == "anytls" and p.get("password"):
        params = [("type", "tcp"), ("fp", str(p.get("client-fingerprint") or "chrome"))]
        if p.get("skip-cert-verify"): params.append(("insecure", "1"))
        if p.get("sni"): params.append(("sni", str(p["sni"])))
        return f"anytls://{p['password']}@{host}:{int(port)}/?{urllib.parse.urlencode(params)}#{urllib.parse.quote(name, safe='')}"
    return None


def build_shadowrocket_sub(proxies: list[dict[str, Any]], filter_re: str = r"(?=.*(?:TW|JP|台湾|日本))",
                           priority_csv: str = "IN-.*(?:JP|日本),IN-.*(?:TW|台湾),OUT-.*(?:JP|日本),OUT-.*(?:TW|台湾)") -> str:
    rx = re.compile(filter_re, re.I)
    uris = [u for p in proxies if (u := proxy_to_uri(p)) and rx.search(str(p.get("name", "")))]
    pats = [re.compile(x.strip(), re.I) for x in priority_csv.split(",") if x.strip()]
    buckets: list[list[str]] = [[] for _ in range(len(pats) + 1)]
    for u in dict.fromkeys(uris):
        frag = unquote_all(urllib.parse.urlsplit(u).fragment)
        for i, prx in enumerate(pats):
            if prx.search(frag):
                buckets[i].append(u)
                break
        else:
            buckets[-1].append(u)
    ordered = [u for b in buckets for u in b]
    if not ordered:
        raise RuntimeError("Shadowrocket subscription empty after filter")
    return base64.b64encode(("\n".join(ordered) + "\n").encode("utf-8")).decode("ascii")
