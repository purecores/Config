import ipaddress
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import rules


class RulesEngineTests(unittest.TestCase):
    def test_domain_subsumption_and_types(self):
        self.assertEqual(rules.parse_domain_rule("DOMAIN,Example.com"), (rules.FULL, "example.com"))
        self.assertEqual(rules.parse_domain_rule("+.Example.COM"), (rules.DOMAIN, "example.com"))
        pruned = rules.prune_dat_domains([
            (rules.DOMAIN, "example.com"),
            (rules.DOMAIN, "sub.example.com"),
            (rules.FULL, "api.example.com"),
            (rules.FULL, "keep.org"),
        ])
        self.assertEqual(pruned, [(rules.DOMAIN, "example.com"), (rules.FULL, "keep.org")])
        self.assertEqual(rules.prune_mihomo_domains(["+.example.com", "+.a.example.com", "b.example.com", "keep.org"]),
                         ["+.example.com", "keep.org"])

    def test_cross_group_disjoint_pruning(self):
        out = rules.disjoint_mihomo_groups({
            "Gemini": ["+.ai.studio", "+.gemini.google.com"],
            "AI": ["+.ai.studio", "+.grok.com", "+.x.ai", "+.githubcopilot.com", "+.kimi.ai"],
            "Github": ["+.github.com", "+.githubcopilot.com", "+.vscode.download.prss.microsoft.com"],
            "Community": ["+.x.com", "+.grok.com", "+.x.ai"],
            "Direct": ["+.cn", "+.vscode.download.prss.microsoft.com", "+.kimi.ai"],
            "Proxy": ["+.github.com", "+.grok.com", "+.azure.cn", "+.openai-other.org"],
        })
        self.assertNotIn("+.ai.studio", out["AI"])
        self.assertIn("+.grok.com", out["AI"])
        self.assertNotIn("+.grok.com", out["Community"])
        self.assertNotIn("+.githubcopilot.com", out["Github"])
        self.assertNotIn("+.vscode.download.prss.microsoft.com", out["Github"])
        self.assertIn("+.vscode.download.prss.microsoft.com", out["Direct"])
        self.assertNotIn("+.kimi.ai", out["Direct"])
        self.assertEqual(out["Proxy"], ["+.openai-other.org"])

    def test_cidr_collapse_and_protobuf_encoding(self):
        collapsed = rules.collapse_cidrs([
            (ipaddress.ip_address("192.0.2.0").packed, 25),
            (ipaddress.ip_address("192.0.2.128").packed, 25),
        ])
        self.assertEqual(collapsed, [(ipaddress.ip_address("192.0.2.0").packed, 24)])
        self.assertTrue(rules.encode_geosite([("TEST", [(rules.DOMAIN, "example.com")])]).startswith(b"\x0a"))
        self.assertTrue(rules.encode_geoip([("TEST", collapsed)]).startswith(b"\x0a"))

    def test_shadowrocket_normalize_and_prune(self):
        self.assertEqual(rules.normalize_sr_rule("+.example.com", "DOMAIN-SUFFIX"), "DOMAIN-SUFFIX,example.com")
        self.assertEqual(rules.normalize_sr_rule("2001:db8::1/32", "IP-CIDR"), "IP-CIDR6,2001:db8::/32")
        self.assertEqual(
            rules.prune_sr_rules(["DOMAIN-SUFFIX,a.com", "DOMAIN-SUFFIX,x.a.com", "DOMAIN,y.a.com", "IP-CIDR,10.0.0.0/25", "IP-CIDR,10.0.0.128/25"]),
            ["DOMAIN-SUFFIX,a.com", "IP-CIDR,10.0.0.0/24"],
        )

    def test_drift_guard_and_parallel_fetch(self):
        prev = {"sources": [{"consumer": "mihomo", "category": "T", "url": "https://x/a", "source_rules": 100}]}
        # Sudden drop (>50%) must be blocked
        with self.assertRaises(ValueError):
            rules.check_drift(prev, [{"consumer": "mihomo", "category": "T", "url": "https://x/a", "source_rules": 20}])
        # Normal upstream expansion (+60%) should warn and pass without deadlocking
        rules.check_drift(prev, [{"consumer": "mihomo", "category": "T", "url": "https://x/a", "source_rules": 160}])
        # Extreme spike (>300%) must still be blocked
        with self.assertRaises(ValueError):
            rules.check_drift(prev, [{"consumer": "mihomo", "category": "T", "url": "https://x/a", "source_rules": 450}])
        with mock.patch.object(rules, "fetch", side_effect=lambda u: (time.sleep(0.15), u.encode())[1]):
            t0 = time.monotonic()
            res = rules.fetch_many(["https://a", "https://b", "https://c", "https://d"])
            self.assertLess(time.monotonic() - t0, 0.55)
            self.assertEqual(res, [b"https://a", b"https://b", b"https://c", b"https://d"])


if __name__ == "__main__":
    unittest.main()
