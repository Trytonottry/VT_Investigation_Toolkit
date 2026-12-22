import tempfile
import unittest
from pathlib import Path

from eml_analyzer import analyze_eml
from case_summary import build_case_summary, render_markdown
from network_intel import _normal_domain, _provider, _valid_ip
from case_database import save_case_report, get_case_overview, get_case_graph
import sqlite3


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


class CaseDatabaseTests(unittest.TestCase):
    def test_stores_original_eml_bytes_only_when_hash_matches(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw_path = Path(tmp) / "original.eml"
            raw_path.write_bytes(SAMPLE)
            parsed = analyze_eml(raw_path)
            report = {
                "case_id": "IR-RAW-EML", "generated_at": "2026-12-22T10:00:00Z",
                "iocs": {}, "timeline": [], "findings": [],
                "evidence": {"eml": parsed, "virustotal": {}, "osint_artifacts": []},
                "network_intelligence": {}
            }
            db_path = Path(tmp) / "raw.sqlite3"
            save_case_report(report, db_path, raw_eml_path=raw_path)
            conn = sqlite3.connect(db_path)
            try:
                row = conn.execute("SELECT media_type,sha256,content FROM artifact_blobs").fetchone()
                self.assertEqual(row[0], "message/rfc822")
                self.assertEqual(row[1], parsed["source"]["sha256"])
                self.assertEqual(row[2], SAMPLE)
            finally:
                conn.close()

    def test_persists_report_entities_relations_and_revisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "cases.sqlite3"
            report = {
                "case_id": "IR-DB-TEST",
                "generated_at": "2026-12-22T10:00:00Z",
                "iocs": {"domains": ["phish.example"], "urls": ["https://phish.example/login"],
                         "ipv4_addresses": ["192.0.2.10"], "sha256": [], "email_addresses": []},
                "timeline": [], "findings": [],
                "evidence": {
                    "eml": {"source": {"filename": "sample.eml", "sha256": "a" * 64},
                            "message": {"message_id": "<m1@example>"},
                            "addresses": {}, "received_chain": [], "attachments": [],
                            "urls": ["https://phish.example/login"], "domains": ["phish.example"],
                            "ipv4_addresses": []},
                    "virustotal": {"created_at": "2026-12-22T10:00:00Z",
                                   "objects": [{"kind": "domains", "value": "phish.example",
                                                "response": {"data": {"attributes": {
                                                    "last_analysis_stats": {"malicious": 4}}}}}],
                                   "relations": [{"kind": "domains", "value": "phish.example",
                                                  "relation": "resolutions",
                                                  "response": {"data": [{"type": "ip_address", "id": "192.0.2.10"}]}}]},
                    "osint_artifacts": []
                },
                "network_intelligence": {
                    "collected_at": "2026-12-22T10:00:00Z",
                    "domains": [{"domain": "phish.example", "dns_provider_hint": "Cloudflare",
                                 "dns": {"A": {"answers": [{"data": "192.0.2.10", "ttl": 300}]},
                                         "NS": {"answers": [{"data": "ns1.example.net"}]}},
                                 "rdap": {"registrar": "Example Registrar", "nameservers": ["ns1.example.net"]}}],
                    "ips": [{"ip": "192.0.2.10", "ptr": ["host.example.net"],
                             "ripe_stat": {"prefix": "192.0.2.0/24", "asns": [64500]},
                             "asn_details": [{"asn": 64500, "holder": "Example Network"}]}]
                }
            }
            first = save_case_report(report, db_path)
            duplicate = save_case_report(report, db_path)
            self.assertEqual(first["revision"], 1)
            self.assertFalse(first["already_saved"])
            self.assertTrue(duplicate["already_saved"])
            changed = dict(report)
            changed["generated_at"] = "2026-12-22T11:00:00Z"
            second = save_case_report(changed, db_path)
            self.assertEqual(second["revision"], 2)

            overview = get_case_overview("IR-DB-TEST", db_path)
            self.assertEqual(overview["counts"]["report_snapshots"], 2)
            self.assertGreaterEqual(overview["counts"]["entity_relations"], 5)
            self.assertGreaterEqual(overview["counts"]["observations"], 2)
            conn = sqlite3.connect(db_path)
            try:
                relations = {row[0] for row in conn.execute(
                    "SELECT DISTINCT relation_type FROM entity_relations")}
                self.assertIn("dns_resolves_to", relations)
                self.assertIn("origin_asn", relations)
                self.assertIn("virustotal:resolutions", relations)
                self.assertIn("url_host_domain", relations)
                self.assertIn("uses_dns_provider", relations)
                self.assertGreater(conn.execute("SELECT COUNT(*) FROM artifacts").fetchone()[0], 0)
                self.assertGreater(conn.execute("SELECT COUNT(*) FROM report_snapshots").fetchone()[0], 1)
            finally:
                conn.close()


    def test_case_graph_for_ir_2026_001_patient_fixture(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "patient.sqlite3"
            report = {
                "case_id": "IR-2026-001",
                "generated_at": "2026-12-22T10:00:00Z",
                "iocs": {
                    "domains": ["genproc-epp.ru", "order6825829.rest"],
                    "urls": ["https://order6825829.rest/pay197463620"],
                    "ipv4_addresses": ["95.163.244.138", "2.26.188.72"],
                    "sha256": [], "email_addresses": ["info@genproc-epp.ru"]
                },
                "timeline": [], "findings": [],
                "evidence": {
                    "eml": {
                        "source": {"filename": "patient.eml", "sha256": "b" * 64},
                        "message": {"message_id": "<patient@example>"},
                        "addresses": {"from": [{"address": "info@genproc-epp.ru", "name": "Notice"}]},
                        "received_chain": [], "attachments": [],
                        "urls": ["https://order6825829.rest/pay197463620"],
                        "domains": ["genproc-epp.ru", "order6825829.rest"],
                        "ipv4_addresses": []
                    },
                    "virustotal": {}, "osint_artifacts": []
                },
                "network_intelligence": {
                    "collected_at": "2026-12-22T10:00:00Z",
                    "domains": [
                        {"domain": "genproc-epp.ru", "dns_provider_hint": "REG.RU",
                         "dns": {"A": {"answers": [{"data": "95.163.244.138"}]},
                                 "NS": {"answers": [{"data": "ns1.reg.ru"}, {"data": "ns2.reg.ru"}]},
                                 "MX": {"answers": [{"data": "10 emx.mail.ru"}]}},
                         "rdap": {}},
                        {"domain": "order6825829.rest", "dns_provider_hint": "Cloudflare",
                         "dns": {"A": {"answers": [{"data": "2.26.188.72"}]},
                                 "NS": {"answers": [{"data": "davina.ns.cloudflare.com"},
                                                    {"data": "kaiser.ns.cloudflare.com"}]}},
                         "rdap": {"registrar": "Registrar.eu",
                                  "nameservers": ["davina.ns.cloudflare.com",
                                                  "kaiser.ns.cloudflare.com"]}}
                    ],
                    "ips": [
                        {"ip": "95.163.244.138", "ripe_stat": {"prefix": "95.163.244.0/24"},
                         "asn_details": [{"asn": 197695}]},
                        {"ip": "2.26.188.72", "ripe_stat": {"prefix": "2.26.188.0/24"},
                         "asn_details": [{"asn": 218198}]}
                    ]
                }
            }
            save_case_report(report, db_path)
            graph = get_case_graph("IR-2026-001", db_path)

        self.assertTrue(graph["found"])
        entities = {(node["entity_type"], node["value"]) for node in graph["nodes"]}
        self.assertIn(("domain", "order6825829.rest"), entities)
        self.assertIn(("ip", "2.26.188.72"), entities)
        self.assertIn(("asn", "AS218198"), entities)
        relations = {
            (edge["relation_type"], edge["confidence"])
            for edge in graph["edges"]
        }
        self.assertIn(("url_host_domain", "observed"), relations)
        self.assertIn(("dns_resolves_to", "observed"), relations)
        self.assertIn(("origin_asn", "observed"), relations)
        self.assertIn(("uses_dns_provider", "inferred"), relations)
        self.assertGreaterEqual(len(graph["nodes"]), 12)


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
