"""Consolidate intermediate investigation artifacts into JSON and Markdown."""
from __future__ import annotations
import json
from datetime import datetime
from pathlib import Path

IOC_KEYS = ("domains", "urls", "ipv4_addresses", "sha256", "email_addresses")

def build_case_summary(case_id, eml=None, vt=None, osint_artifacts=None, network=None):
    eml, vt, network = eml or {}, vt or {}, network or {}
    osint_artifacts = osint_artifacts or []
    iocs = {key: [] for key in IOC_KEYS}
    findings, timeline, sources = [], [], []

    if eml:
        src, msg = eml.get("source", {}), eml.get("message", {})
        sources.append({"type": "eml", "filename": src.get("filename"), "sha256": src.get("sha256")})
        iocs["domains"].extend(eml.get("domains", []))
        iocs["urls"].extend(eml.get("urls", []))
        iocs["ipv4_addresses"].extend(eml.get("ipv4_addresses", []))
        for group in eml.get("addresses", {}).values():
            iocs["email_addresses"].extend(x.get("address") for x in group)
        if msg.get("date"):
            timeline.append({"date": msg["date"], "event": "Email Date header", "source": "EML"})
        findings.extend(eml.get("findings", []))

    for item in vt.get("objects", []):
        kind, value = item.get("kind"), item.get("value")
        mapping = {"domains": "domains", "ip_addresses": "ipv4_addresses", "url": "urls", "files": "sha256"}
        if kind in mapping and value:
            iocs[mapping[kind]].append(value)
        if item.get("error"):
            findings.append({"severity": "unknown", "title": f"VirusTotal lookup failed: {value}", "detail": item["error"]})
        else:
            attrs = item.get("response", {}).get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            if stats:
                findings.append({"severity": "info", "title": f"VirusTotal: {value}",
                    "detail": f"malicious={stats.get('malicious', 0)}, suspicious={stats.get('suspicious', 0)}, undetected={stats.get('undetected', 0)}"})
    relation_stats = {"successful": 0, "failed": 0}
    for relation in vt.get("relations", []):
        rel_name = relation.get("relation", "unknown")
        if relation.get("error"):
            relation_stats["failed"] += 1
            findings.append({"severity": "unknown", "title": f"VirusTotal relation unavailable: {rel_name}",
                             "detail": relation["error"]})
            continue
        relation_stats["successful"] += 1
        data = relation.get("response", {}).get("data", [])
        if isinstance(data, dict):
            data = [data]
        for entry in data if isinstance(data, list) else []:
            if not isinstance(entry, dict):
                continue
            value = entry.get("id")
            kind = entry.get("type")
            if not value:
                continue
            if kind in ("domain", "domains"):
                iocs["domains"].append(value)
            elif kind in ("ip_address", "ip_addresses"):
                iocs["ipv4_addresses"].append(value)
            elif kind == "url":
                iocs["urls"].append(value)
            elif kind == "file" and len(value) == 64:
                iocs["sha256"].append(value)
    if vt:
        sources.append({"type": "virustotal", "created_at": vt.get("created_at"),
                        "relations": relation_stats})
        if relation_stats["failed"]:
            findings.append({"severity": "unknown", "title": "VirusTotal relationship coverage incomplete",
                             "detail": f"Успешно: {relation_stats['successful']}; ошибок: {relation_stats['failed']}. Ошибки не означают отсутствие связей."})

    if network:
        sources.append({"type": "network_intelligence", "collected_at": network.get("collected_at"),
                        "services": network.get("sources", [])})
        for item in network.get("domains", []):
            domain = item.get("domain")
            if domain:
                iocs["domains"].append(domain)
            for answer in item.get("dns", {}).get("A", {}).get("answers", []):
                value = answer.get("data")
                if value:
                    iocs["ipv4_addresses"].append(value)
            rdap = item.get("rdap") or {}
            if rdap.get("registration"):
                timeline.append({"date": rdap["registration"], "event": f"Domain registered: {domain}",
                                 "source": "RDAP"})
            if rdap.get("last_changed"):
                timeline.append({"date": rdap["last_changed"], "event": f"Domain record changed: {domain}",
                                 "source": "RDAP"})
            if item.get("errors"):
                for error in item["errors"]:
                    findings.append({"severity": "unknown", "title": f"Network lookup failed: {domain}",
                                     "detail": f"{error.get('source', 'source')}: {error.get('error', '')}"})
        for item in network.get("ips", []):
            if item.get("ip"):
                iocs["ipv4_addresses"].append(item["ip"])
        for error in network.get("errors", []):
            findings.append({"severity": "unknown", "title": f"Network lookup failed: {error.get('indicator', '')}",
                             "detail": f"{error.get('source', 'source')}: {error.get('error', '')}"})

    for artifact in osint_artifacts:
        sources.append({"type": artifact.get("type", "osint"), "name": artifact.get("name")})
        for key in IOC_KEYS:
            iocs[key].extend(artifact.get(key, []))
        timeline.extend(artifact.get("timeline", []))
        findings.extend(artifact.get("findings", []))

    for key in iocs:
        iocs[key] = sorted({x for x in iocs[key] if isinstance(x, str) and x.strip()})

    return {
        "schema_version": 1, "case_id": case_id,
        "generated_at": datetime.now().astimezone().isoformat(),
        "assessment": "intermediate",
        "assessment_note": "Автоматическая сводка артефактов. Совпадения IOC не устанавливают общего оператора или причинно-следственную связь.",
        "iocs": iocs, "timeline": sorted(timeline, key=lambda x: str(x.get("date", ""))),
        "findings": findings, "sources": sources, "network_intelligence": network,
        "evidence": {"eml": eml, "virustotal": vt, "osint_artifacts": osint_artifacts},
        "gaps": [
            "Проверить подлинность и полноту оригинального EML.",
            "Отделить подтверждённые наблюдения от гипотез и атрибуции.",
            "Для каждого внешнего результата сохранить URL источника, время получения и исходный ответ.",
        ],
    }

def render_markdown(report):
    labels = {"domains": "Домены", "urls": "URL", "ipv4_addresses": "IPv4", "sha256": "SHA-256", "email_addresses": "Email"}
    lines = [
        f"# Промежуточная сводка: {report.get('case_id', 'CASE')}", "",
        f"- Сформировано: {report.get('generated_at', 'unknown')}",
        f"- Статус оценки: {report.get('assessment', 'intermediate')}", "",
        f"> {report.get('assessment_note', '')}", "", "## IOC",
    ]
    for key, label in labels.items():
        lines.extend([f"### {label}"])
        values = report.get("iocs", {}).get(key, [])
        lines.extend([f"- {value}" for value in values] or ["- Нет данных"])
        lines.append("")
    evidence = report.get("evidence", {})
    eml = evidence.get("eml", {})
    if eml:
        message = eml.get("message", {})
        auth = eml.get("authentication", {})
        lines.extend(["## Анализ EML", "",
                      f"- Subject: {message.get('subject') or 'не указан'}",
                      f"- Date: {message.get('date') or 'не указана'}",
                      f"- Message-ID: {message.get('message_id') or 'не указан'}",
                      f"- From: {'; '.join(message.get('from', [])) or 'не указан'}",
                      f"- Reply-To: {'; '.join(message.get('reply_to', [])) or 'не указан'}",
                      f"- Return-Path: {'; '.join(message.get('return_path', [])) or 'не указан'}",
                      f"- EML SHA-256: {eml.get('source', {}).get('sha256') or 'неизвестен'}", ""])
        for header_name, values in auth.items():
            lines.append(f"### {header_name}")
            lines.extend([f"- {value}" for value in values] or ["- Нет данных"])
        lines.append("### Received chain")
        lines.extend([f"- {item.get('date') or 'дата не распознана'}: {item.get('value')}" for item in eml.get("received_chain", [])] or ["- Нет данных"])
        lines.append("")
    network = report.get("network_intelligence", {})
    if network:
        lines.extend(["## Сетевая инфраструктура", ""])
        for item in network.get("domains", []):
            lines.append(f"### Домен: {item.get('domain', 'unknown')}")
            lines.append(f"- DNS provider hint: {item.get('dns_provider_hint') or 'не определён'}")
            rdap = item.get("rdap") or {}
            if rdap:
                lines.append(f"- Registrar: {rdap.get('registrar') or 'не указан'}")
                lines.append(f"- Registration: {rdap.get('registration') or 'неизвестно'}")
                lines.append(f"- Expiration: {rdap.get('expiration') or 'неизвестно'}")
                lines.append(f"- Nameservers: {', '.join(rdap.get('nameservers', [])) or 'нет данных'}")
            for record_type, record in item.get("dns", {}).items():
                answers = record.get("answers", [])
                lines.append(f"- {record_type}: " + ("; ".join(str(x.get('data')) for x in answers) if answers else "нет ответов"))
            lines.append("")
        for item in network.get("ips", []):
            stat = item.get("ripe_stat") or {}
            lines.append(f"### IP: {item.get('ip')}")
            lines.append(f"- Prefix: {stat.get('prefix') or 'неизвестно'}")
            lines.append(f"- PTR: {', '.join(item.get('ptr', [])) or 'нет записи'}")
            lines.append(f"- ASN: {', '.join(str(x) for x in stat.get('asns', [])) or 'неизвестно'}")
            for asn in item.get("asn_details", []):
                lines.append(f"- AS{asn.get('asn')} holder: {asn.get('holder') or 'не указан'}")
            lines.append("")
        lines.extend(["> DNS provider, registrar and ASN identify service infrastructure, not the threat actor.", ""])
    lines.append("## Временная шкала")
    for event in report.get("timeline", []):
        lines.append(f"- {event.get('date', 'Дата неизвестна')}: {event.get('event', 'Событие')} [{event.get('source', 'источник не указан')}]")
    if not report.get("timeline"):
        lines.append("- Нет данных")
    lines.extend(["", "## Наблюдения"])
    for item in report.get("findings", []):
        lines.append(f"- **{item.get('severity', 'info')} — {item.get('title', 'Наблюдение')}:** {item.get('detail', '')}")
    if not report.get("findings"):
        lines.append("- Нет данных")
    lines.extend(["", "## Источники"])
    lines.extend([f"- {json.dumps(item, ensure_ascii=False)}" for item in report.get("sources", [])] or ["- Нет данных"])
    lines.extend(["", "## Пробелы расследования"])
    lines.extend([f"- {gap}" for gap in report.get("gaps", [])])
    return "\n".join(lines) + "\n"

def load_json_artifact(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("JSON-артефакт должен содержать объект верхнего уровня.")
    return data
