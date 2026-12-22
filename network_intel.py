"""Passive DNS, RDAP and ASN enrichment. Never contacts investigated hosts."""
from __future__ import annotations
from datetime import datetime, timezone
import ipaddress
import re
from urllib.parse import quote
import requests

DNS_TYPES = ("A", "AAAA", "NS", "MX", "TXT", "SOA")
PROVIDER_HINTS = {
    "cloudflare.com": "Cloudflare",
    "reg.ru": "REG.RU",
    "nic.ru": "RU-CENTER",
    "yandex.net": "Yandex",
    "yandex.ru": "Yandex",
    "awsdns": "Amazon Route 53",
    "domaincontrol.com": "GoDaddy",
    "googledomains.com": "Google Cloud DNS",
    "dns.google": "Google Cloud DNS",
}

def _session(proxy_url=None):
    session = requests.Session()
    session.headers.update({"User-Agent": "VT-Investigation-Toolkit/1.0", "Accept": "application/json"})
    if proxy_url:
        session.proxies.update({"http": proxy_url, "https": proxy_url})
    return session

def _get_json(session, url, params=None):
    response = session.get(url, params=params, timeout=(12, 25))
    response.raise_for_status()
    return response.json()

def _provider(nameservers):
    lowered = [str(x).rstrip(".").lower() for x in nameservers]
    for needle, name in PROVIDER_HINTS.items():
        if any(needle in ns for ns in lowered):
            return name
    if lowered:
        return "Не определён автоматически; требуется проверка NS"
    return None

def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None

def _normal_domain(value):
    value = str(value).strip().rstrip(".").lower()
    if not value or len(value) > 253 or "/" in value or "@" in value:
        return None
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        return None
    return value

def _dns_lookup(session, domain, record_type):
    payload = _get_json(session, "https://dns.google/resolve",
                        {"name": domain, "type": record_type, "do": "true"})
    answers = payload.get("Answer", [])
    return {
        "status": payload.get("Status"),
        "authenticated_data": payload.get("AD", False),
        "answers": [{"name": a.get("name"), "type": a.get("type"),
                     "ttl": a.get("TTL"), "data": a.get("data")} for a in answers],
    }

def _domain_intel(session, domain):
    result = {"domain": domain, "dns": {}, "rdap": None, "errors": []}
    for record_type in DNS_TYPES:
        try:
            result["dns"][record_type] = _dns_lookup(session, domain, record_type)
        except Exception as exc:
            result["errors"].append({"source": "Google DNS", "query": record_type, "error": str(exc)})
    ns = [a["data"] for a in result["dns"].get("NS", {}).get("answers", [])]
    result["dns_provider_hint"] = _provider(ns)
    try:
        data = _get_json(session, "https://rdap.org/domain/" + quote(domain, safe=""))
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        registrar = None
        for entity in data.get("entities", []):
            if "registrar" in entity.get("roles", []):
                vcard = entity.get("vcardArray", [])
                if len(vcard) > 1:
                    registrar = next((entry[3] for entry in vcard[1]
                                      if len(entry) > 3 and entry[0] == "fn"), None)
                break
        result["rdap"] = {
            "ldh_name": data.get("ldhName"),
            "status": data.get("status", []),
            "registrar": registrar,
            "registration": events.get("registration"),
            "last_changed": events.get("last changed"),
            "expiration": events.get("expiration"),
            "nameservers": [x.get("ldhName") for x in data.get("nameservers", []) if x.get("ldhName")],
        }
    except Exception as exc:
        result["errors"].append({"source": "RDAP", "error": str(exc)})
    return result

def _ip_intel(session, ip):
    result = {"ip": ip, "ptr": [], "ripe_stat": None, "errors": []}
    try:
        reverse_name = ipaddress.ip_address(ip).reverse_pointer
        ptr_data = _get_json(session, "https://dns.google/resolve",
                             {"name": reverse_name, "type": "PTR", "do": "true"})
        result["ptr"] = [answer.get("data", "").rstrip(".")
                         for answer in ptr_data.get("Answer", []) if answer.get("data")]
    except Exception as exc:
        result["errors"].append({"source": "Google DNS PTR", "error": str(exc)})
    try:
        data = _get_json(session, "https://stat.ripe.net/data/network-info/data.json",
                         {"resource": ip}).get("data", {})
        result["ripe_stat"] = {
            "prefix": data.get("prefix"),
            "asns": data.get("asns", []),
            "holder": data.get("holder"),
        }
    except Exception as exc:
        result["errors"].append({"source": "RIPEstat network-info", "error": str(exc)})
    asns = (result.get("ripe_stat") or {}).get("asns", [])
    result["asn_details"] = []
    for asn in asns:
        try:
            data = _get_json(session, "https://stat.ripe.net/data/as-overview/data.json",
                             {"resource": "AS" + str(asn)}).get("data", {})
            result["asn_details"].append({
                "asn": asn, "holder": data.get("holder"),
                "announced": data.get("announced"), "query_starttime": data.get("query_starttime"),
            })
        except Exception as exc:
            result["errors"].append({"source": "RIPEstat as-overview", "asn": asn, "error": str(exc)})
    return result

def collect_network_intelligence(domains=None, ips=None, proxy_url=None):
    """Enrich supplied indicators using passive/public metadata services only."""
    session = _session(proxy_url)
    normalized_domains = sorted({d for value in (domains or []) if (d := _normal_domain(value))})
    normalized_ips = sorted({ip for value in (ips or []) if (ip := _valid_ip(str(value)))})
    report = {
        "schema_version": 1,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "sources": ["Google DNS-over-HTTPS", "RDAP bootstrap (rdap.org)", "RIPEstat"],
        "domains": [], "ips": [], "errors": [],
        "limitations": [
            "Запросы выполняются к публичным DNS/RDAP/RIPEstat API, а не к исследуемым сайтам.",
            "DNS отражает состояние на момент запроса; исторические записи здесь не собираются.",
            "DNS-провайдер определяется эвристически по NS и может быть не установлен.",
            "ASN/holder описывают сетевую инфраструктуру, а не личность оператора ресурса.",
        ],
    }
    for domain in normalized_domains:
        item = _domain_intel(session, domain)
        report["domains"].append(item)
        for record_type in ("A", "AAAA"):
            for answer in item["dns"].get(record_type, {}).get("answers", []):
                ip = _valid_ip(answer.get("data", ""))
                if ip and ip not in normalized_ips:
                    normalized_ips.append(ip)
        for error in item["errors"]:
            report["errors"].append({"indicator": domain, **error})
    for ip in sorted(set(normalized_ips)):
        item = _ip_intel(session, ip)
        report["ips"].append(item)
        for error in item["errors"]:
            report["errors"].append({"indicator": ip, **error})
    return report
