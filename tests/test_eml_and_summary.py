import tempfile
import unittest
from pathlib import Path

from eml_analyzer import analyze_eml
from case_summary import build_case_summary, render_markdown
from network_intel import _normal_domain, _provider, _valid_ip


SAMPLE = b"""From: Notice <info@example.test>
To: victim@example.net
Reply-To: collector@other.test
Subject: Test message
Date: Tue, 22 Dec 2026 10:00:00 +0000
Message-ID: <test-1@example.test>
Authentication-Results: mx.example.test; spf=fail; dkim=none; dmarc=fail
Received: from relay.example.test (192.0.2.25) by mx.example.test; Tue, 22 Dec 2026 10:01:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Please visit https://phish.example.test/login
"""


class NetworkIntelTests(unittest.TestCase):
    def test_normalizes_domain_and_ip(self):
        self.assertEqual(_normal_domain("Example.COM."), "example.com")
        self.assertIsNone(_normal_domain("https://example.com/path"))
        self.assertEqual(_valid_ip("95.163.244.138"), "95.163.244.138")
        self.assertIsNone(_valid_ip("999.999.999.999"))

    def test_dns_provider_hint(self):
        self.assertEqual(_provider(["ns1.reg.ru", "ns2.reg.ru"]), "REG.RU")
        self.assertEqual(_provider(["davina.ns.cloudflare.com"]), "Cloudflare")
        self.assertIsNone(_provider([]))

    def test_network_data_in_central_report(self):
        network = {
            "collected_at": "2026-12-22T10:00:00Z",
            "sources": ["Google DNS-over-HTTPS", "RDAP", "RIPEstat"],
            "domains": [{
                "domain": "example.com",
                "dns_provider_hint": "Cloudflare",
                "dns": {"A": {"answers": [{"data": "192.0.2.10"}]}},
                "rdap": {"registrar": "Example Registrar", "registration": "2026-12-20T00:00:00Z",
                         "nameservers": ["ns1.example.net"]},
                "errors": []
            }],
            "ips": [{"ip": "192.0.2.10", "ripe_stat": {"prefix": "192.0.2.0/24", "asns": [64500]},
                     "asn_details": [{"asn": 64500, "holder": "Example Network"}]}],
            "errors": []
        }
        report = build_case_summary("IR-TEST", network=network)
        markdown = render_markdown(report)
        self.assertIn("192.0.2.10", report["iocs"]["ipv4_addresses"])
        self.assertIn("AS64500", markdown)
        self.assertEqual(report["network_intelligence"], network)


class EMLAnalyzerTests(unittest.TestCase):
    def test_extracts_headers_iocs_and_hash(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.eml"
            path.write_bytes(SAMPLE)
            result = analyze_eml(path)
        self.assertEqual(result["message"]["subject"], "Test message")
        self.assertIn("phish.example.test", result["domains"])
        self.assertEqual(result["authentication"]["received_spf"], [])
        self.assertEqual(len(result["source"]["sha256"]), 64)
        self.assertTrue(any(x["title"] == "From / Reply-To mismatch" for x in result["findings"]))

    def test_summary_combines_eml_and_vt(self):
        eml = {"domains": ["a.example"], "urls": [], "ipv4_addresses": [],
               "addresses": {}, "message": {}, "source": {}, "findings": []}
        vt = {"objects": [{"kind": "domains", "value": "b.example", "response": {
            "data": {"attributes": {"last_analysis_stats": {"malicious": 2, "suspicious": 0}}}
        }}]}
        report = build_case_summary("IR-TEST", eml, vt)
        self.assertEqual(report["iocs"]["domains"], ["a.example", "b.example"])
        self.assertIn("IR-TEST", render_markdown(report))


if __name__ == "__main__":
    unittest.main()
