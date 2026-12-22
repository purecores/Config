import base64
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import configs
import sub


class ConfigAndCryptoTests(unittest.TestCase):
    SAMPLE_NODES = [
        {"name": "香港01", "type": "vless", "server": "securitynet.sh.sh-cloudflare.sbs", "port": 11101,
         "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "tls": True,
         "servername": "cdn-dynmedia-1.microsoft.com", "reality-opts": {"public-key": "PK_HK1", "short-id": "11", "support-x25519mlkem768": True}},
        {"name": "台湾01", "type": "vless", "server": "securitynet.sh.sh-cloudflare.sbs", "port": 11102,
         "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "tls": True,
         "servername": "cdn-dynmedia-1.microsoft.com", "reality-opts": {"public-key": "PK_TW1", "short-id": "22"}},
        {"name": "日本01", "type": "vless", "server": "securitynet.sh.sh-cloudflare.sbs", "port": 11103,
         "uuid": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision", "tls": True,
         "servername": "cdn-dynmedia-1.microsoft.com", "reality-opts": {"public-key": "PK_JP1", "short-id": "33"}},
        {"name": "香港CF", "type": "vless", "server": "hk01.cf.sh-cloudflare.sbs", "port": 2053,
         "uuid": "11111111-2222-3333-4444-555555555555", "tls": True, "servername": "hk01.cdn00.top", "network": "ws"},
    ]

    def test_node_normalization_mlkem_strip_and_cf_tagging(self):
        norm = sub.normalize_nodes(self.SAMPLE_NODES, sub.ORIGIN_INSIDE)
        names = [n["name"] for n in norm]
        self.assertEqual(names, ["IN-HK-01", "IN-TW-01", "IN-JP-01", "IN-HK-02-CF"])
        self.assertNotIn("support-x25519mlkem768", norm[0]["reality-opts"])
        self.assertTrue(norm[3]["ech-opts"]["enable"])

    def test_groups_gemini_auto_and_cf_isolation(self):
        norm = sub.normalize_nodes(self.SAMPLE_NODES, sub.ORIGIN_INSIDE)
        gmap = {g["name"]: g for g in configs.build_groups([n["name"] for n in norm])}
        self.assertEqual(gmap["Gemini"]["proxies"], ["Gemini-Auto", "TW", "JP"])
        self.assertNotIn("HK", gmap["Gemini"]["proxies"])
        self.assertNotIn("Fast", gmap["Gemini"]["proxies"])
        self.assertEqual(gmap["CF-Backup"]["filter"], "-CF$")
        self.assertEqual(gmap["Fast"]["exclude-filter"], "-CF$")
        self.assertTrue(gmap["HK-IN"]["lazy"])
        self.assertEqual(gmap["HK-IN"]["interval"], 180)

    def test_official_encrypted_dns_filter_and_template_assembly(self):
        official = sub.extract_official_encrypted_dns({
            "dns": {
                "proxy-server-nameserver": [
                    "223.5.5.5",
                    "https://47.112.222.217:16666/dns-query",
                    "https://[2406:da14::1]:16666/dns-query",
                    "https://dns-new.example.net:16666/dns-query",
                ]
            }
        })
        self.assertEqual(
            official,
            [
                "https://47.112.222.217:16666/dns-query",
                "https://[2406:da14::1]:16666/dns-query",
                "https://dns-new.example.net:16666/dns-query",
            ],
        )
        self.assertEqual(sub.extract_dns_hostnames(official), ["dns-new.example.net"])
        self.assertEqual(sub.detect_region("澳大利亚01", "au01.dw.sh-cloudflare.sbs"), "AU")

        norm = sub.normalize_nodes(self.SAMPLE_NODES, sub.ORIGIN_INSIDE)
        server_roots = sub.extract_server_root_domains(norm)
        self.assertEqual(server_roots, ["sh-cloudflare.sbs"])
        px_yaml = configs.render_proxies_yaml(norm)
        for var, use_mrs in (("router", True), ("android", True), ("win", True), ("dat", False)):
            skel = configs.render_template(
                var, [n["name"] for n in norm], official, use_mrs=use_mrs, proxy_domains=server_roots
            )
            configs.validate_assembled(skel, px_yaml, var)
            self.assertNotIn("11111111-2222-3333-4444-555555555555", skel)
            self.assertIn("https://47.112.222.217:16666/dns-query", skel)
            self.assertIn("https://[2406:da14::1]:16666/dns-query", skel)
            self.assertIn("DOMAIN,dns-new.example.net,DIRECT", skel)
            if var == "router":
                self.assertIn("listen: '[::]:1053'", skel)
                self.assertIn("ipv6: false", skel)
            else:
                self.assertNotIn("1053", skel)
                self.assertIn("ipv6: true", skel)
        mrs_rules = configs.build_rules(use_mrs=True)
        self.assertLess(mrs_rules.index("RULE-SET,Gemini,Gemini"), mrs_rules.index("RULE-SET,AI,AI"))
        self.assertLess(mrs_rules.index("RULE-SET,AI,AI"), mrs_rules.index("RULE-SET,Github,Github"))
        self.assertLess(mrs_rules.index("RULE-SET,Github,Github"), mrs_rules.index("RULE-SET,Community,Social"))
        self.assertLess(mrs_rules.index("RULE-SET,Community,Social"), mrs_rules.index("RULE-SET,Direct,DIRECT"))
        self.assertLess(mrs_rules.index("RULE-SET,Direct,DIRECT"), mrs_rules.index("RULE-SET,Proxy,Proxy"))
        self.assertIn("RULE-SET,geoip-cn,DIRECT", mrs_rules)
        self.assertIn("DOMAIN-SUFFIX,haikuoshijie.cn,Proxy", mrs_rules)
        self.assertIn("DOMAIN-SUFFIX,download-directory.github.io,DIRECT", mrs_rules)
        self.assertLess(mrs_rules.index("DOMAIN-SUFFIX,haikuoshijie.cn,Proxy"), mrs_rules.index("RULE-SET,Direct,DIRECT"))

    def test_aes256_gcm_roundtrip_and_leak_guard(self):
        norm = sub.normalize_nodes(self.SAMPLE_NODES, sub.ORIGIN_INSIDE)
        px_yaml = configs.render_proxies_yaml(norm)
        sr = sub.build_shadowrocket_sub(norm)
        dec_sr = base64.b64decode(sr).decode("utf-8").splitlines()
        self.assertEqual(len(dec_sr), 2)
        self.assertIn("IN-JP-01", dec_sr[0])

        blob = configs.encrypt_payload({"v": 1, "proxies_yaml": px_yaml, "shadowrocket_sub": sr}, "super-secret-key")
        self.assertTrue(blob.startswith("v1:"))
        self.assertNotIn("11111111-2222-3333-4444-555555555555", blob)
        out = configs.decrypt_payload(blob, "super-secret-key")
        self.assertEqual(out["proxies_yaml"], px_yaml)
        with self.assertRaises(Exception):
            configs.decrypt_payload(blob, "wrong-key")

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "config.yaml"
            p.write_text("# __ENCRYPTED_PROXIES__\n11111111-2222-3333-4444-555555555555\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                configs.assert_no_plaintext_leak(Path(td), norm)


if __name__ == "__main__":
    unittest.main()
