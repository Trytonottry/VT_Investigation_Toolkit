import tempfile
import unittest
from pathlib import Path

from case_database import (
    get_case_graph, get_case_overview, get_case_report,
    get_cross_case_overlaps, list_cases, save_case_report,
)
from web_app import _authorized
import base64
import hashlib
import http.client
import json
import os
import sqlite3
import threading
from http.server import ThreadingHTTPServer

from web_app import Handler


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

    def test_idempotent_reimport_attaches_previously_missing_eml_blob(self):
        raw_eml = b"From: delayed@example.test\\r\\n\\r\\nbody"
        report = patient_report("IR-EML-REIMPORT")
        report["evidence"] = {
            "eml": {
                "source": {"filename": "delayed.eml", "sha256": hashlib.sha256(raw_eml).hexdigest()},
                "message": {"message_id": "<delayed@example.test>"},
                "addresses": {}, "received_chain": [], "attachments": [],
                "urls": [], "domains": [], "ipv4_addresses": [],
            },
            "virustotal": {}, "osint_artifacts": [],
        }
        first = save_case_report(report, path=self.db)
        self.assertFalse(first["already_saved"])
        second = save_case_report(report, path=self.db, raw_eml_bytes=raw_eml)
        self.assertTrue(second["already_saved"])
        db = sqlite3.connect(self.db)
        try:
            blob = db.execute("SELECT sha256, content FROM artifact_blobs").fetchone()
        finally:
            db.close()
        self.assertIsNotNone(blob)
        self.assertEqual(blob[0], hashlib.sha256(raw_eml).hexdigest())
        self.assertEqual(blob[1], raw_eml)

    def test_unknown_case_returns_not_found(self):
        self.assertFalse(get_case_graph("missing", path=self.db)["found"])
        self.assertFalse(get_case_overview("missing", path=self.db)["found"])
        self.assertFalse(get_case_report("missing", path=self.db)["found"])

    def test_authenticated_http_import_persists_report_and_original_eml(self):
        raw_eml = b"From: analyst@example.test\\r\\nSubject: server import test\\r\\n\\r\\nbody"
        report = patient_report("IR-API-001")
        report["evidence"] = {
            "eml": {
                "source": {"filename": "patient.eml", "sha256": hashlib.sha256(raw_eml).hexdigest()},
                "message": {"message_id": "<api-import@example.test>"},
                "addresses": {"from": [{"address": "analyst@example.test", "name": "Analyst"}]},
                "received_chain": [], "attachments": [], "urls": [],
                "domains": [], "ipv4_addresses": [],
            },
            "virustotal": {}, "osint_artifacts": [],
        }

        old = {key: os.environ.get(key) for key in
               ("VT_INVESTIGATION_DB", "VT_WEB_USERNAME", "VT_WEB_PASSWORD")}
        os.environ["VT_INVESTIGATION_DB"] = str(self.db)
        os.environ["VT_WEB_USERNAME"] = "api-test"
        os.environ["VT_WEB_PASSWORD"] = "a-long-test-password-value"
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            conn = http.client.HTTPConnection(host, port, timeout=5)
            body = json.dumps({
                "report": report,
                "raw_eml_base64": base64.b64encode(raw_eml).decode("ascii"),
            }).encode()
            auth = "Basic " + base64.b64encode(b"api-test:a-long-test-password-value").decode()
            conn.request("POST", "/api/cases", body=body,
                         headers={"Authorization": auth, "Content-Type": "application/json"})
            response = conn.getresponse()
            result = json.loads(response.read())
            self.assertEqual(response.status, 201)
            self.assertEqual(result["case_id"], "IR-API-001")
            conn.close()

            db = sqlite3.connect(self.db)
            try:
                blob = db.execute(
                    "SELECT sha256, content FROM artifact_blobs"
                ).fetchone()
            finally:
                db.close()
            self.assertIsNotNone(blob)
            self.assertEqual(blob[0], hashlib.sha256(raw_eml).hexdigest())
            self.assertEqual(blob[1], raw_eml)

            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request("POST", "/api/cases", body=body,
                         headers={"Content-Type": "application/json"})
            unauthorized = conn.getresponse()
            unauthorized.read()
            self.assertEqual(unauthorized.status, 401)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            for key, value in old.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    def test_basic_auth_requires_matching_configured_credentials(self):
        old_user = os.environ.get("VT_WEB_USERNAME")
        old_password = os.environ.get("VT_WEB_PASSWORD")
        try:
            os.environ["VT_WEB_USERNAME"] = "analyst"
            os.environ["VT_WEB_PASSWORD"] = "long-secret"
            valid = "Basic " + base64.b64encode(b"analyst:long-secret").decode()
            invalid = "Basic " + base64.b64encode(b"analyst:wrong").decode()
            self.assertTrue(_authorized({"Authorization": valid}))
            self.assertFalse(_authorized({"Authorization": invalid}))
            self.assertFalse(_authorized({}))
            os.environ.pop("VT_WEB_PASSWORD")
            self.assertFalse(_authorized({"Authorization": valid}))
        finally:
            if old_user is None:
                os.environ.pop("VT_WEB_USERNAME", None)
            else:
                os.environ["VT_WEB_USERNAME"] = old_user
            if old_password is None:
                os.environ.pop("VT_WEB_PASSWORD", None)
            else:
                os.environ["VT_WEB_PASSWORD"] = old_password


if __name__ == "__main__":
    unittest.main()
