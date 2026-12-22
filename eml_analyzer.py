"""Offline EML parser. No network access or URL fetching."""
from __future__ import annotations
import hashlib
import re
from datetime import datetime
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

URL_RE = re.compile(r"""(?i)\b(?:https?://|hxxps?://)[^\s<>"']+""")
DOMAIN_RE = re.compile(r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
MAX_BODY_BYTES = 20 * 1024 * 1024

def _headers(message, name):
    return [str(value) for value in message.get_all(name, [])]

def _decode_part(part):
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            raw = part.get_payload()
            return raw if isinstance(raw, str) else ""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="replace")
        except LookupError:
            return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""

def _extract_body(message):
    chunks, attachments = [], []
    for part in message.walk():
        if part.is_multipart():
            continue
        payload = part.get_payload(decode=True) or b""
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        content_type = part.get_content_type()
        if filename or disposition == "attachment":
            attachments.append({
                "filename": filename or "(unnamed)",
                "content_type": content_type,
                "disposition": disposition,
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest() if payload else None,
            })
        elif content_type in ("text/plain", "text/html") and len(payload) <= MAX_BODY_BYTES:
            chunks.append(_decode_part(part))
    return "\n".join(chunks), attachments

def _valid_ipv4(value):
    try:
        return len(value.split(".")) == 4 and all(0 <= int(x) <= 255 for x in value.split("."))
    except ValueError:
        return False

def _received_date(value):
    candidate = value.rsplit(";", 1)[-1].strip()
    try:
        parsed = parsedate_to_datetime(candidate)
        return parsed.isoformat() if parsed else None
    except (TypeError, ValueError, OverflowError):
        return None

def analyze_eml(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    raw = source.read_bytes()
    if not raw:
        raise ValueError("EML-файл пуст.")
    if len(raw) > 50 * 1024 * 1024:
        raise ValueError("EML больше 50 MiB; анализ остановлен для защиты памяти.")

    message = BytesParser(policy=policy.default).parsebytes(raw)
    body, attachments = _extract_body(message)
    received = _headers(message, "Received")
    auth_results = _headers(message, "Authentication-Results")
    received_spf = _headers(message, "Received-SPF")
    dkim = _headers(message, "DKIM-Signature")
    from_values = _headers(message, "From")
    reply_to_values = _headers(message, "Reply-To")
    return_path_values = _headers(message, "Return-Path")

    urls = sorted({m.group(0).rstrip(".,;:!?)]}>") for m in URL_RE.finditer(body)})
    domains, ips = set(DOMAIN_RE.findall(body)), set()
    for value in IP_RE.findall(body):
        if _valid_ipv4(value):
            ips.add(value)
    for value in urls:
        try:
            host = urlsplit(value.replace("hxxp", "http")).hostname
            if host:
                domains.add(host.lower())
                if _valid_ipv4(host):
                    ips.add(host)
        except ValueError:
            pass

    addresses = {
        label: [{"name": name, "address": address} for name, address in getaddresses(values) if address]
        for label, values in (
            ("from", from_values), ("reply_to", reply_to_values), ("return_path", return_path_values)
        )
    }
    received_chain = [
        {"position_in_header": i, "value": value, "date": _received_date(value)}
        for i, value in enumerate(received, start=1)
    ]
    parsed_date = None
    if message.get("Date"):
        try:
            parsed_date = parsedate_to_datetime(str(message.get("Date"))).isoformat()
        except (TypeError, ValueError, OverflowError):
            pass

    findings = []
    if not auth_results and not received_spf:
        findings.append({"severity": "info", "title": "Authentication results absent",
            "detail": "В EML нет Authentication-Results и Received-SPF. Это не доказывает провал SPF/DKIM/DMARC."})
    if reply_to_values and from_values:
        from_set = {x["address"].lower() for x in addresses["from"]}
        reply_set = {x["address"].lower() for x in addresses["reply_to"]}
        if from_set.isdisjoint(reply_set):
            findings.append({"severity": "review", "title": "From / Reply-To mismatch",
                "detail": "Reply-To отличается от From. Это требует проверки, но само по себе не доказывает фишинг."})
    if not received:
        findings.append({"severity": "info", "title": "Received chain absent",
            "detail": "В файле нет Received; экспорт может быть неполным или заголовки удалены."})

    return {
        "schema_version": 1,
        "analyzed_at": datetime.now().astimezone().isoformat(),
        "source": {"filename": source.name, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "message": {
            "subject": str(message.get("Subject", "")), "date": parsed_date,
            "message_id": str(message.get("Message-ID", "")),
            "from": from_values, "to": _headers(message, "To"), "cc": _headers(message, "Cc"),
            "reply_to": reply_to_values, "return_path": return_path_values,
        },
        "addresses": addresses,
        "authentication": {"authentication_results": auth_results, "received_spf": received_spf, "dkim_signatures": dkim},
        "received_chain": received_chain, "received_headers": received,
        "urls": urls, "domains": sorted(domains), "ipv4_addresses": sorted(ips),
        "attachments": attachments, "findings": findings,
        "limitations": [
            "Заголовки могут быть изменены промежуточными системами или экспортом.",
            "Порядок Received в файле не гарантирует, что каждый узел доверенный.",
            "URL только извлекаются; модуль не посещает их и не выполняет DNS-запросы.",
            "SPF/DKIM/DMARC не пересчитываются: анализируются сохранённые результаты аутентификации.",
        ],
    }
