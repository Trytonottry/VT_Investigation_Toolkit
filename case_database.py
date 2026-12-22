"""Local SQLite evidence store with normalized entities and provenance-aware relations."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

SCHEMA_VERSION = 2

def default_database_path() -> Path:
    override = os.environ.get("VT_INVESTIGATION_DB")
    if override:
        return Path(override).expanduser()
    base = Path(os.environ.get("LOCALAPPDATA", Path.home() / ".local" / "share"))
    return base / "VT Investigation Toolkit" / "investigations.sqlite3"

def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)

def _sha256(value: Any) -> str:
    return hashlib.sha256(_json(value).encode("utf-8")).hexdigest()

def connect_database(path: str | Path | None = None) -> sqlite3.Connection:
    db_path = Path(path) if path else default_database_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(db_path.parent, 0o700)
    except OSError:
        pass
    conn = sqlite3.connect(str(db_path), timeout=30)
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA busy_timeout = 30000")
    initialize_database(conn)
    return conn

def initialize_database(conn: sqlite3.Connection) -> None:
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS cases (
        id INTEGER PRIMARY KEY,
        case_key TEXT NOT NULL UNIQUE,
        title TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS report_snapshots (
        id INTEGER PRIMARY KEY,
        case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        revision INTEGER NOT NULL,
        generated_at TEXT NOT NULL,
        saved_at TEXT NOT NULL,
        report_json TEXT NOT NULL,
        report_sha256 TEXT NOT NULL,
        UNIQUE(case_id, revision),
        UNIQUE(case_id, report_sha256)
    );
    CREATE TABLE IF NOT EXISTS artifacts (
        id INTEGER PRIMARY KEY,
        artifact_type TEXT NOT NULL,
        name TEXT,
        sha256 TEXT NOT NULL,
        collected_at TEXT,
        payload_json TEXT NOT NULL,
        UNIQUE(artifact_type, sha256)
    );
    CREATE TABLE IF NOT EXISTS artifact_blobs (
        artifact_id INTEGER PRIMARY KEY REFERENCES artifacts(id) ON DELETE CASCADE,
        media_type TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        content BLOB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS case_artifacts (
        case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
        artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE RESTRICT,
        first_seen_at TEXT NOT NULL,
        PRIMARY KEY(case_id, artifact_id)
    );
    CREATE TABLE IF NOT EXISTS entities (
        id INTEGER PRIMARY KEY,
        entity_type TEXT NOT NULL,
        value TEXT NOT NULL,
        normalized_value TEXT NOT NULL,
        first_seen_at TEXT NOT NULL,
        UNIQUE(entity_type, normalized_value)
    );
    CREATE TABLE IF NOT EXISTS artifact_entities (
        artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
        entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        role TEXT NOT NULL,
        details_json TEXT NOT NULL DEFAULT '{}',
        PRIMARY KEY(artifact_id, entity_id, role)
    );
    CREATE TABLE IF NOT EXISTS observations (
        id INTEGER PRIMARY KEY,
        artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE CASCADE,
        entity_id INTEGER REFERENCES entities(id) ON DELETE SET NULL,
        observation_type TEXT NOT NULL,
        observed_at TEXT,
        value TEXT,
        details_json TEXT NOT NULL DEFAULT '{}'
    );
    CREATE TABLE IF NOT EXISTS entity_relations (
        id INTEGER PRIMARY KEY,
        source_entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        relation_type TEXT NOT NULL,
        target_entity_id INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
        artifact_id INTEGER REFERENCES artifacts(id) ON DELETE SET NULL,
        confidence TEXT NOT NULL DEFAULT 'observed',
        details_json TEXT NOT NULL DEFAULT '{}',
        UNIQUE(source_entity_id, relation_type, target_entity_id, artifact_id)
    );
    CREATE TABLE IF NOT EXISTS snapshot_artifacts (
        snapshot_id INTEGER NOT NULL REFERENCES report_snapshots(id) ON DELETE CASCADE,
        artifact_id INTEGER NOT NULL REFERENCES artifacts(id) ON DELETE RESTRICT,
        PRIMARY KEY(snapshot_id, artifact_id)
    );
    CREATE INDEX IF NOT EXISTS idx_entities_type_value ON entities(entity_type, normalized_value);
    CREATE INDEX IF NOT EXISTS idx_relations_source ON entity_relations(source_entity_id);
    CREATE INDEX IF NOT EXISTS idx_relations_target ON entity_relations(target_entity_id);
    CREATE INDEX IF NOT EXISTS idx_observations_entity ON observations(entity_id);
    """)
    conn.execute("INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
                 (str(SCHEMA_VERSION),))
    conn.commit()

class _Writer:
    def __init__(self, conn: sqlite3.Connection, case_id: int):
        self.conn, self.case_id = conn, case_id

    def entity(self, kind: str, value: Any) -> int | None:
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        normalized = text.lower() if kind in {"domain", "email", "url", "hostname"} else text
        self.conn.execute(
            "INSERT OR IGNORE INTO entities(entity_type,value,normalized_value,first_seen_at) VALUES(?,?,?,?)",
            (kind, text, normalized, _now()))
        row = self.conn.execute(
            "SELECT id FROM entities WHERE entity_type=? AND normalized_value=?", (kind, normalized)
        ).fetchone()
        return int(row["id"])

    def artifact(self, kind: str, name: str, payload: Any, collected_at: str | None = None) -> int:
        digest = _sha256(payload)
        self.conn.execute(
            """INSERT OR IGNORE INTO artifacts(artifact_type,name,sha256,collected_at,payload_json)
               VALUES(?,?,?,?,?)""", (kind, name, digest, collected_at, _json(payload)))
        row = self.conn.execute(
            "SELECT id FROM artifacts WHERE artifact_type=? AND sha256=?", (kind, digest)
        ).fetchone()
        artifact_id = int(row["id"])
        self.conn.execute(
            "INSERT OR IGNORE INTO case_artifacts(case_id,artifact_id,first_seen_at) VALUES(?,?,?)",
            (self.case_id, artifact_id, _now()))
        return artifact_id

    def link(self, artifact_id: int, entity_id: int | None, role: str, details: Any = None) -> None:
        if entity_id is None:
            return
        self.conn.execute(
            "INSERT OR IGNORE INTO artifact_entities(artifact_id,entity_id,role,details_json) VALUES(?,?,?,?)",
            (artifact_id, entity_id, role, _json(details or {})))

    def observe(self, artifact_id: int, entity_id: int | None, kind: str,
                value: Any = None, details: Any = None, observed_at: str | None = None) -> None:
        self.conn.execute(
            """INSERT INTO observations(artifact_id,entity_id,observation_type,observed_at,value,details_json)
               VALUES(?,?,?,?,?,?)""",
            (artifact_id, entity_id, kind, observed_at, None if value is None else str(value), _json(details or {})))

    def relate(self, source: int | None, relation: str, target: int | None,
               artifact_id: int | None, details: Any = None, confidence: str = "observed") -> None:
        if source is None or target is None or source == target:
            return
        self.conn.execute(
            """INSERT OR IGNORE INTO entity_relations
               (source_entity_id,relation_type,target_entity_id,artifact_id,confidence,details_json)
               VALUES(?,?,?,?,?,?)""",
            (source, relation, target, artifact_id, confidence, _json(details or {})))

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _extract_iocs(writer: _Writer, artifact_id: int, payload: dict) -> dict[str, list[int]]:
    ids: dict[str, list[int]] = {}
    mapping = {
        "domains": "domain", "urls": "url", "ipv4_addresses": "ip",
        "ipv6_addresses": "ip", "sha256": "file_hash", "email_addresses": "email",
    }
    for key, entity_type in mapping.items():
        ids[key] = []
        for value in payload.get(key, []) or []:
            entity_id = writer.entity(entity_type, value)
            if entity_id:
                ids[key].append(entity_id)
                writer.link(artifact_id, entity_id, "mentioned_ioc", {"field": key})
    return ids

def _save_eml(writer: _Writer, eml: dict, raw_eml_path: str | Path | None = None,
              raw_eml_bytes: bytes | None = None) -> list[int]:
    artifact_id = writer.artifact("eml_analysis", eml.get("source", {}).get("filename", "message.eml"),
                                  eml, eml.get("analyzed_at"))
    if raw_eml_bytes is None and raw_eml_path:
        source_path = Path(raw_eml_path)
        if source_path.is_file():
            raw_eml_bytes = source_path.read_bytes()
    if raw_eml_bytes is not None:
        digest = hashlib.sha256(raw_eml_bytes).hexdigest()
        expected = eml.get("source", {}).get("sha256")
        if expected and digest == expected:
            writer.conn.execute(
                "INSERT OR IGNORE INTO artifact_blobs(artifact_id,media_type,sha256,content) VALUES(?,?,?,?)",
                (artifact_id, "message/rfc822", digest, sqlite3.Binary(raw_eml_bytes)))
    ids = _extract_iocs(writer, artifact_id, eml)
    message = eml.get("message", {})
    msg_id = writer.entity("message_id", message.get("message_id"))
    writer.link(artifact_id, msg_id, "message_identifier")
    for label, entries in (eml.get("addresses") or {}).items():
        for entry in entries:
            address = writer.entity("email", entry.get("address"))
            writer.link(artifact_id, address, label, {"display_name": entry.get("name")})
            if msg_id and address:
                writer.relate(msg_id, "has_" + label + "_address", address, artifact_id)
            raw_address = entry.get("address", "")
            if "@" in raw_address and address:
                email_domain = writer.entity("domain", raw_address.rsplit("@", 1)[1].lower())
                writer.relate(address, "email_domain", email_domain, artifact_id)
    for received in eml.get("received_chain", []):
        writer.observe(artifact_id, None, "smtp_received_header", received.get("value"),
                       received, received.get("date"))
    for attachment in eml.get("attachments", []):
        digest = writer.entity("file_hash", attachment.get("sha256"))
        writer.link(artifact_id, digest, "attachment_hash", attachment)
        writer.observe(artifact_id, digest, "email_attachment", attachment.get("filename"), attachment)
    for raw_url in eml.get("urls", []):
        try:
            host = urlsplit(raw_url.replace("hxxp", "http")).hostname
        except ValueError:
            host = None
        if host:
            url_id = writer.entity("url", raw_url)
            host_id = writer.entity("domain", host.lower())
            writer.relate(url_id, "url_host_domain", host_id, artifact_id)
    return [artifact_id]

def _save_vt(writer: _Writer, vt: dict) -> list[int]:
    artifact_ids = []
    object_ids = {}
    for item in vt.get("objects", []) or []:
        payload = item
        artifact_id = writer.artifact("virustotal_object", item.get("value", "VT object"),
                                      payload, vt.get("created_at"))
        artifact_ids.append(artifact_id)
        kind, value = item.get("kind"), item.get("value")
        type_map = {"domains": "domain", "ip_addresses": "ip", "url": "url",
                    "files": "file_hash", "file": "file_hash"}
        entity_id = writer.entity(type_map.get(kind, "vt_object"), value)
        object_ids[(kind, str(value))] = entity_id
        writer.link(artifact_id, entity_id, "queried_indicator")
        attrs = item.get("response", {}).get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        if stats:
            writer.observe(artifact_id, entity_id, "vt_detection_stats", None, stats, vt.get("created_at"))
    for relation in vt.get("relations", []) or []:
        artifact_id = writer.artifact("virustotal_relationship", relation.get("relation", "VT relationship"),
                                      relation, vt.get("created_at"))
        artifact_ids.append(artifact_id)
        source_kind = {"domains": "domain", "ip_addresses": "ip", "url": "url", "files": "file_hash"}.get(relation.get("kind"), relation.get("kind", "vt_object"))
        source = writer.entity(source_kind, relation.get("value", "unknown"))
        writer.link(artifact_id, source, "relationship_source", {"relation": relation.get("relation")})
        response_data = relation.get("response", {}).get("data", [])
        if isinstance(response_data, dict):
            response_data = [response_data]
        for entry in response_data if isinstance(response_data, list) else []:
            value, typ = entry.get("id"), entry.get("type")
            target_type = {"domain": "domain", "ip_address": "ip", "url": "url",
                           "file": "file_hash"}.get(typ, typ or "vt_object")
            target = writer.entity(target_type, value)
            writer.link(artifact_id, target, "related_indicator", {"vt_type": typ})
            writer.relate(source, "virustotal:" + str(relation.get("relation", "related")), target,
                          artifact_id, {"vt_type": typ})
    return artifact_ids

def _save_network(writer: _Writer, network: dict) -> list[int]:
    artifact_ids = []
    for item in network.get("domains", []) or []:
        domain = item.get("domain")
        artifact_id = writer.artifact("network_domain_enrichment", domain or "domain", item,
                                      network.get("collected_at"))
        artifact_ids.append(artifact_id)
        domain_id = writer.entity("domain", domain)
        writer.link(artifact_id, domain_id, "enriched_domain")
        provider_hint = item.get("dns_provider_hint")
        if provider_hint:
            provider_id = writer.entity("dns_provider", provider_hint)
            writer.relate(domain_id, "uses_dns_provider", provider_id, artifact_id,
                          {"basis": "heuristic nameserver suffix match"}, confidence="inferred")
        for record_type, result in (item.get("dns") or {}).items():
            for answer in result.get("answers", []) or []:
                value = answer.get("data")
                if not value:
                    continue
                if record_type in ("A", "AAAA"):
                    target = writer.entity("ip", value)
                    relation = "dns_resolves_to"
                elif record_type == "NS":
                    target = writer.entity("nameserver", value.rstrip("."))
                    relation = "dns_uses_nameserver"
                elif record_type == "MX":
                    target = writer.entity("mail_exchange", value)
                    relation = "dns_mail_exchange"
                else:
                    target = writer.entity("dns_record_value", value)
                    relation = "dns_record_" + record_type.lower()
                writer.link(artifact_id, target, "dns_" + record_type, answer)
                writer.relate(domain_id, relation, target, artifact_id, answer)
                writer.observe(artifact_id, domain_id, "dns_" + record_type, value, answer,
                               network.get("collected_at"))
        rdap = item.get("rdap") or {}
        registrar = writer.entity("registrar", rdap.get("registrar"))
        writer.link(artifact_id, registrar, "rdap_registrar")
        writer.relate(domain_id, "registered_with", registrar, artifact_id, rdap)
        for ns in rdap.get("nameservers", []):
            ns_id = writer.entity("nameserver", ns)
            writer.relate(domain_id, "rdap_nameserver", ns_id, artifact_id)
        if rdap:
            writer.observe(artifact_id, domain_id, "rdap_domain_record", None, rdap,
                           network.get("collected_at"))
    for item in network.get("ips", []) or []:
        ip = item.get("ip")
        artifact_id = writer.artifact("network_ip_enrichment", ip or "IP", item,
                                      network.get("collected_at"))
        artifact_ids.append(artifact_id)
        ip_id = writer.entity("ip", ip)
        writer.link(artifact_id, ip_id, "enriched_ip")
        for ptr in item.get("ptr", []):
            host = writer.entity("hostname", ptr)
            writer.relate(ip_id, "reverse_dns_ptr", host, artifact_id)
        stat = item.get("ripe_stat") or {}
        if stat.get("prefix"):
            prefix = writer.entity("ip_prefix", stat["prefix"])
            writer.relate(ip_id, "announced_within_prefix", prefix, artifact_id)
        for asn_info in item.get("asn_details", []):
            asn = asn_info.get("asn")
            asn_id = writer.entity("asn", "AS" + str(asn) if asn is not None else None)
            writer.relate(ip_id, "origin_asn", asn_id, artifact_id, asn_info)
            holder = writer.entity("network_operator", asn_info.get("holder"))
            writer.relate(asn_id, "announced_by", holder, artifact_id, asn_info)
        if stat.get("holder"):
            holder = writer.entity("network_operator", stat["holder"])
            writer.relate(ip_id, "network_holder", holder, artifact_id, stat)
        writer.observe(artifact_id, ip_id, "ripe_network_info", None, item, network.get("collected_at"))
    return artifact_ids

def save_case_report(report: dict, path: str | Path | None = None,
                     raw_eml_path: str | Path | None = None,
                     raw_eml_bytes: bytes | None = None) -> dict:
    """Persist a report snapshot, raw artifacts, entities, observations and graph relations."""
    if not isinstance(report, dict) or not report.get("case_id"):
        raise ValueError("Отчёт должен быть объектом с case_id.")
    conn = connect_database(path)
    try:
        with conn:
            now = _now()
            case_key = str(report["case_id"])
            conn.execute(
                """INSERT INTO cases(case_key,title,created_at,updated_at) VALUES(?,?,?,?)
                   ON CONFLICT(case_key) DO UPDATE SET updated_at=excluded.updated_at""",
                (case_key, report.get("title", case_key), now, now))
            case_row = conn.execute("SELECT id FROM cases WHERE case_key=?", (case_key,)).fetchone()
            case_db_id = int(case_row["id"])
            digest = _sha256(report)
            existing = conn.execute(
                "SELECT id, revision FROM report_snapshots WHERE case_id=? AND report_sha256=?",
                (case_db_id, digest)).fetchone()
            if existing:
                # An earlier local/imported snapshot may exist without its original EML blob.
                # Attach the original bytes on an idempotent re-import when the source hash matches.
                eml = (report.get("evidence") or {}).get("eml") or {}
                expected_eml_hash = (eml.get("source") or {}).get("sha256")
                if raw_eml_bytes is not None and expected_eml_hash:
                    actual_eml_hash = hashlib.sha256(raw_eml_bytes).hexdigest()
                    if actual_eml_hash == expected_eml_hash:
                        eml_artifact = conn.execute(
                            """SELECT a.id FROM artifacts a
                               JOIN case_artifacts ca ON ca.artifact_id=a.id
                               WHERE ca.case_id=? AND a.artifact_type='eml_analysis'
                               ORDER BY a.id LIMIT 1""", (case_db_id,)
                        ).fetchone()
                        if eml_artifact:
                            conn.execute(
                                """INSERT OR IGNORE INTO artifact_blobs
                                   (artifact_id,media_type,sha256,content) VALUES(?,?,?,?)""",
                                (int(eml_artifact["id"]), "message/rfc822",
                                 actual_eml_hash, sqlite3.Binary(raw_eml_bytes)))
                return {"case_id": case_key, "snapshot_id": int(existing["id"]),
                        "revision": int(existing["revision"]), "already_saved": True,
                        "database": str(Path(path) if path else default_database_path())}
            revision = int(conn.execute(
                "SELECT COALESCE(MAX(revision),0)+1 FROM report_snapshots WHERE case_id=?",
                (case_db_id,)).fetchone()[0])
            cursor = conn.execute(
                """INSERT INTO report_snapshots(case_id,revision,generated_at,saved_at,report_json,report_sha256)
                   VALUES(?,?,?,?,?,?)""",
                (case_db_id, revision, report.get("generated_at", now), now, _json(report), digest))
            snapshot_id = int(cursor.lastrowid)
            writer = _Writer(conn, case_db_id)
            artifact_ids: list[int] = []
            evidence = report.get("evidence", {})
            eml = evidence.get("eml") or {}
            if eml:
                artifact_ids.extend(_save_eml(writer, eml, raw_eml_path, raw_eml_bytes))
            vt = evidence.get("virustotal") or {}
            if vt:
                artifact_ids.extend(_save_vt(writer, vt))
            network = report.get("network_intelligence") or {}
            if network:
                artifact_ids.extend(_save_network(writer, network))
            for artifact in evidence.get("osint_artifacts", []) or []:
                artifact_ids.append(writer.artifact("osint_import", artifact.get("name", "OSINT JSON"),
                                                    artifact, artifact.get("collected_at")))
            summary_artifact = writer.artifact("case_report", case_key, report, report.get("generated_at"))
            artifact_ids.append(summary_artifact)
            for key, values in (report.get("iocs") or {}).items():
                kind = {"domains": "domain", "urls": "url", "ipv4_addresses": "ip",
                        "ipv6_addresses": "ip", "sha256": "file_hash",
                        "email_addresses": "email"}.get(key, key.rstrip("s"))
                for value in values or []:
                    entity_id = writer.entity(kind, value)
                    writer.link(summary_artifact, entity_id, "report_ioc", {"field": key})
            for event in report.get("timeline", []) or []:
                artifact_id = writer.artifact("timeline_event", event.get("event", "Timeline event"), event,
                                              event.get("date"))
                artifact_ids.append(artifact_id)
                writer.observe(artifact_id, None, "timeline_event", event.get("event"), event,
                               event.get("date"))
            for finding in report.get("findings", []) or []:
                artifact_id = writer.artifact("finding", finding.get("title", "Finding"), finding)
                artifact_ids.append(artifact_id)
                writer.observe(artifact_id, None, "finding", finding.get("title"), finding)
            for artifact_id in set(artifact_ids):
                conn.execute("INSERT OR IGNORE INTO snapshot_artifacts(snapshot_id,artifact_id) VALUES(?,?)",
                             (snapshot_id, artifact_id))
            return {"case_id": case_key, "snapshot_id": snapshot_id, "revision": revision,
                    "already_saved": False, "artifact_count": len(set(artifact_ids)),
                    "database": str(Path(path) if path else default_database_path())}
    finally:
        conn.close()


def get_case_graph(case_key: str, path: str | Path | None = None) -> dict:
    """Return case-scoped entities and directed relations with artifact provenance."""
    conn = connect_database(path)
    try:
        case = conn.execute("SELECT id FROM cases WHERE case_key=?", (case_key,)).fetchone()
        if not case:
            return {"case_id": case_key, "found": False, "nodes": [], "edges": []}
        case_id = int(case["id"])
        node_rows = conn.execute(
            """SELECT DISTINCT e.id, e.entity_type, e.value
               FROM entities e
               WHERE EXISTS (
                   SELECT 1 FROM artifact_entities ae
                   JOIN case_artifacts ca ON ca.artifact_id=ae.artifact_id
                   WHERE ae.entity_id=e.id AND ca.case_id=?
               ) OR EXISTS (
                   SELECT 1 FROM entity_relations r
                   JOIN case_artifacts ca ON ca.artifact_id=r.artifact_id
                   WHERE ca.case_id=? AND
                         (r.source_entity_id=e.id OR r.target_entity_id=e.id)
               )
               ORDER BY e.entity_type, e.value""", (case_id, case_id)
        ).fetchall()
        edge_rows = conn.execute(
            """SELECT r.id, r.source_entity_id, r.relation_type, r.target_entity_id,
                      r.confidence, r.details_json, a.artifact_type, a.name AS artifact_name,
                      a.sha256 AS artifact_sha256
               FROM entity_relations r
               JOIN artifacts a ON a.id=r.artifact_id
               JOIN case_artifacts ca ON ca.artifact_id=a.id
               WHERE ca.case_id=?
               ORDER BY r.relation_type, r.id""", (case_id,)
        ).fetchall()
        return {
            "case_id": case_key,
            "found": True,
            "nodes": [dict(row) for row in node_rows],
            "edges": [
                {**dict(row), "details": json.loads(row["details_json"] or "{}")}
                for row in edge_rows
            ],
        }
    finally:
        conn.close()


def get_case_overview(case_key: str, path: str | Path | None = None) -> dict:
    conn = connect_database(path)
    try:
        case = conn.execute("SELECT * FROM cases WHERE case_key=?", (case_key,)).fetchone()
        if not case:
            return {"case_id": case_key, "found": False}
        cid = int(case["id"])
        counts = {}
        for table in ("report_snapshots", "case_artifacts", "entities", "entity_relations", "observations"):
            if table == "entities":
                query = """SELECT COUNT(DISTINCT ae.entity_id) FROM artifact_entities ae
                           JOIN case_artifacts ca ON ca.artifact_id=ae.artifact_id WHERE ca.case_id=?"""
            elif table == "entity_relations":
                query = """SELECT COUNT(*) FROM entity_relations r
                           JOIN case_artifacts ca ON ca.artifact_id=r.artifact_id WHERE ca.case_id=?"""
            elif table == "observations":
                query = """SELECT COUNT(*) FROM observations o
                           JOIN case_artifacts ca ON ca.artifact_id=o.artifact_id WHERE ca.case_id=?"""
            else:
                query = f"SELECT COUNT(*) FROM {table} WHERE case_id=?"
            counts[table] = int(conn.execute(query, (cid,)).fetchone()[0])
        latest = conn.execute(
            "SELECT id,revision,generated_at,saved_at FROM report_snapshots WHERE case_id=? ORDER BY revision DESC LIMIT 1",
            (cid,)).fetchone()
        return {"case_id": case_key, "found": True, "counts": counts,
                "latest_snapshot": dict(latest) if latest else None}
    finally:
        conn.close()



def list_cases(path: str | Path | None = None) -> list[dict]:
    """List investigations with counts scoped to each case."""
    conn = connect_database(path)
    try:
        rows = conn.execute(
            """SELECT c.case_key, c.title, c.created_at, c.updated_at,
                      (SELECT COUNT(*) FROM report_snapshots s WHERE s.case_id=c.id) AS revisions,
                      (SELECT MAX(s.revision) FROM report_snapshots s WHERE s.case_id=c.id) AS latest_revision,
                      (SELECT COUNT(*) FROM case_artifacts ca WHERE ca.case_id=c.id) AS artifacts,
                      (SELECT COUNT(DISTINCT ae.entity_id) FROM artifact_entities ae
                       JOIN case_artifacts ca ON ca.artifact_id=ae.artifact_id WHERE ca.case_id=c.id) AS entities,
                      (SELECT COUNT(*) FROM entity_relations r
                       JOIN case_artifacts ca ON ca.artifact_id=r.artifact_id WHERE ca.case_id=c.id) AS relations
               FROM cases c ORDER BY c.updated_at DESC, c.case_key"""
        ).fetchall()
        return [
            {"case_id": row["case_key"], "title": row["title"],
             "created_at": row["created_at"], "updated_at": row["updated_at"],
             "report_snapshots": int(row["revisions"] or 0),
             "latest_revision": int(row["latest_revision"] or 0),
             "artifacts": int(row["artifacts"] or 0),
             "entities": int(row["entities"] or 0),
             "relations": int(row["relations"] or 0)}
            for row in rows
        ]
    finally:
        conn.close()


def get_case_report(case_key: str, path: str | Path | None = None) -> dict:
    """Return the latest immutable report snapshot for a case."""
    conn = connect_database(path)
    try:
        row = conn.execute(
            """SELECT s.revision, s.generated_at, s.saved_at, s.report_json
               FROM report_snapshots s JOIN cases c ON c.id=s.case_id
               WHERE c.case_key=? ORDER BY s.revision DESC LIMIT 1""",
            (case_key,)
        ).fetchone()
        if not row:
            return {"case_id": case_key, "found": False}
        return {"case_id": case_key, "found": True, "revision": int(row["revision"]),
                "generated_at": row["generated_at"], "saved_at": row["saved_at"],
                "report": json.loads(row["report_json"])}
    finally:
        conn.close()


def get_cross_case_overlaps(path: str | Path | None = None, limit: int = 500) -> list[dict]:
    """Find normalized entities present in two or more distinct investigations."""
    conn = connect_database(path)
    try:
        rows = conn.execute(
            """WITH case_entities AS (
                   SELECT DISTINCT ca.case_id, ae.entity_id
                   FROM case_artifacts ca JOIN artifact_entities ae ON ae.artifact_id=ca.artifact_id
                   UNION
                   SELECT DISTINCT ca.case_id, r.source_entity_id
                   FROM case_artifacts ca JOIN entity_relations r ON r.artifact_id=ca.artifact_id
                   UNION
                   SELECT DISTINCT ca.case_id, r.target_entity_id
                   FROM case_artifacts ca JOIN entity_relations r ON r.artifact_id=ca.artifact_id
               )
               SELECT e.id, e.entity_type, e.value, COUNT(DISTINCT ce.case_id) AS case_count,
                      GROUP_CONCAT(DISTINCT c.case_key) AS case_ids
               FROM case_entities ce
               JOIN entities e ON e.id=ce.entity_id
               JOIN cases c ON c.id=ce.case_id
               GROUP BY e.id, e.entity_type, e.value
               HAVING COUNT(DISTINCT ce.case_id) >= 2
               ORDER BY case_count DESC, e.entity_type, e.value
               LIMIT ?""", (max(1, min(int(limit), 2000)),)
        ).fetchall()
        return [{"entity_id": int(row["id"]), "entity_type": row["entity_type"],
                 "value": row["value"], "case_count": int(row["case_count"]),
                 "case_ids": sorted(row["case_ids"].split(","))}
                for row in rows]
    finally:
        conn.close()
