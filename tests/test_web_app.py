import tempfile
import unittest
from pathlib import Path

from case_database import (
    get_case_graph, get_case_overview, get_case_report,
    get_cross_case_overlaps, list_cases, save_case_report,
)


def patient_report(case_id="IR-2026-001", extra_domain=None):
    domain = {
        "domain": "order6825829.rest",
        "dns_provider_hint": "Cloudflare",
        "dns": {
            "A": {"answers": [{"data": "2.26.188.72"}]},
            "NS": {"answers": [{"data": "davina.ns.cloudflare.com."},
                               {"data": "kaiser.ns.cloudflare.com."}]},
        },
        "rdap": {
            "registrar": "Registrar.eu",
            "registration": "2026-12-20T09:29:22.052Z",
            "nameservers": ["davina.ns.cloudflare.com", "kaiser.ns.cloudflare.com"],
        },
    }
    domains = [domain]
    if extra_domain:
        domains.append({"domain": extra_domain, "dns": {}, "rdap": {}})
    return {
        "case_id": case_id,
        "title": "QR phishing / government impersonation",
        "generated_at": "2026-12-22T00:00:00Z",
        "assessment": "intermediate",
        "iocs": {
            "domains": ["genproc-epp.ru", "order6825829.rest"],
            "urls": ["https://order6825829.rest/pay197463620"],
            "ipv4_addresses": ["95.163.244.138", "2.26.188.72"],
            "email_addresses": ["info@genproc-epp.ru"],
            "sha256": [],
        },
        "network_intelligence": {
            "collected_at": "2026-12-22T00:00:00Z",
            "domains": domains,
            "ips": [{
                "ip": "2.26.188.72",
                "ripe_stat": {"prefix": "2.26.188.0/24", "asns": [218198]},
                "asn_details": [{"asn": 218198, "holder": "AS218198"}],
                "ptr": [],
            }],
        },
        "findings": [
            {"severity": "high", "title": "QR phishing indicator",
             "detail": "URL reported as phishing by multiple scanners."}
        ],
        "timeline": [],
        "evidence": {},
    }


class WebDatabaseApiTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Path(self.temp.name) / "web-test.sqlite3"

    def tearDown(self):
        self.temp.cleanup()

    def test_patient_graph_report_and_case_overlaps(self):
        saved = save_case_report(patient_report(), path=self.db)
        self.assertEqual(saved["case_id"], "IR-2026-001")

        graph = get_case_graph("IR-2026-001", path=self.db)
        self.assertTrue(graph["found"])
        entities = {(n["entity_type"], n["value"]) for n in graph["nodes"]}
        self.assertIn(("domain", "order6825829.rest"), entities)
        self.assertIn(("ip", "2.26.188.72"), entities)
        self.assertIn(("asn", "AS218198"), entities)
        relations = {e["relation_type"] for e in graph["edges"]}
        self.assertIn("dns_resolves_to", relations)
        self.assertIn("origin_asn", relations)
        self.assertIn("uses_dns_provider", relations)

        report = get_case_report("IR-2026-001", path=self.db)
        self.assertTrue(report["found"])
        self.assertEqual(report["report"]["iocs"]["urls"],
                         ["https://order6825829.rest/pay197463620"])

        save_case_report({
            **patient_report("IR-2026-002", "unrelated.example"),
            "iocs": {"domains": ["unrelated.example"],
                     "ipv4_addresses": ["2.26.188.72"],
                     "urls": [], "email_addresses": [], "sha256": []},
        }, path=self.db)

        cases = list_cases(path=self.db)
        self.assertEqual({c["case_id"] for c in cases},
                         {"IR-2026-001", "IR-2026-002"})
        overlaps = get_cross_case_overlaps(path=self.db)
        shared = {(x["entity_type"], x["value"]): set(x["case_ids"]) for x in overlaps}
        self.assertEqual(shared[("ip", "2.26.188.72")],
                         {"IR-2026-001", "IR-2026-002"})

    def test_unknown_case_returns_not_found(self):
        self.assertFalse(get_case_graph("missing", path=self.db)["found"])
        self.assertFalse(get_case_overview("missing", path=self.db)["found"])
        self.assertFalse(get_case_report("missing", path=self.db)["found"])


if __name__ == "__main__":
    unittest.main()
