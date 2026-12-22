"""Read-only authenticated web interface for the SQLite investigation store.

Run behind a TLS reverse proxy or expose only through a trusted VPN.
"""
from __future__ import annotations

import base64
import hmac
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from case_database import (
    default_database_path, get_case_graph, get_case_overview,
    get_case_report, get_cross_case_overlaps, list_cases, save_case_report,
)

MAX_REQUEST_BYTES = 28 * 1024 * 1024

LOG = logging.getLogger("vtit.web")

INDEX_HTML = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VT Investigation Toolkit</title>
<style>
:root{color-scheme:dark;--bg:#0b1120;--panel:#111c30;--line:#263650;--muted:#91a4bd;--text:#e5edf7;--accent:#38bdf8}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,sans-serif}
header{padding:18px 24px;border-bottom:1px solid var(--line);display:flex;justify-content:space-between;align-items:center}
h1{font-size:18px;margin:0}main{padding:20px;display:grid;grid-template-columns:280px minmax(0,1fr);gap:18px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;min-width:0}
h2{font-size:15px;margin:0 0 12px}.muted{color:var(--muted)}button,.case{background:#17263d;color:var(--text);border:1px solid var(--line);border-radius:7px;padding:9px 11px;cursor:pointer}
button:hover,.case:hover,.case.active{border-color:var(--accent)}.case{display:block;width:100%;text-align:left;margin:7px 0}
#content{display:grid;gap:18px;min-width:0}.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{background:#0d1728;border:1px solid var(--line);padding:10px 13px;border-radius:8px;min-width:110px}
.stat b{display:block;font-size:20px}.graph-wrap{height:570px;overflow:hidden;background:#0a1424;border-radius:8px;border:1px solid var(--line)}
svg{width:100%;height:100%;touch-action:pan-x pan-y}.edge{stroke:#71839c;stroke-width:1.6}.edge.inferred{stroke:#f59e0b;stroke-dasharray:6 5}.node{stroke:#dbeafe;stroke-width:1.5;cursor:pointer}.node-label{fill:white;font-size:11px;text-anchor:middle;pointer-events:none}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:18px}.scroll{max-height:360px;overflow:auto}pre{white-space:pre-wrap;overflow-wrap:anywhere;color:#cbd5e1}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-bottom:1px solid var(--line);vertical-align:top}code{overflow-wrap:anywhere;color:#bae6fd}
@media(max-width:850px){main{grid-template-columns:1fr}.grid2{grid-template-columns:1fr}.graph-wrap{height:450px}}
</style></head>
<body><header><h1>VT Investigation Toolkit <span class="muted">/ Evidence console</span></h1><span id="db" class="muted"></span></header>
<main><aside class="panel"><h2>Расследования</h2><div id="cases" class="muted">Загрузка…</div><hr style="border-color:var(--line);margin:18px 0">
<h2>Пересечения IOC</h2><p class="muted">Сущности, присутствующие минимум в двух расследованиях. Совпадение не доказывает общую инфраструктуру или оператора.</p>
<div id="overlaps" class="scroll muted">Загрузка…</div></aside>
<section id="content"><div class="panel"><h2>Выберите расследование</h2><p class="muted">Граф строится из сохранённых сущностей и связей. Сплошные линии — observed, пунктирные — inferred.</p></div></section></main>
<script>
const $=id=>document.getElementById(id);
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n}
async function api(path){const r=await fetch(path,{headers:{Accept:'application/json'}});if(!r.ok)throw Error('HTTP '+r.status);return r.json()}
function addStat(parent,label,value){const d=el('div','stat');d.append(el('span','muted',label),el('b','',String(value)));parent.append(d)}
async function load(){
 const data=await api('/api/cases');$('db').textContent='Server-side SQLite';
 const list=$('cases');list.replaceChildren();
 if(!data.cases.length)list.textContent='Пока нет сохранённых расследований.';
 data.cases.forEach(c=>{const b=el('button','case',c.case_id+' · '+(c.title||''));b.append(el('small','muted',c.entities+' сущностей · '+c.relations+' связей · rev '+c.latest_revision));b.onclick=()=>openCase(c.case_id,b);list.append(b)});
 const ov=await api('/api/overlaps');const box=$('overlaps');box.replaceChildren();
 if(!ov.items.length)box.textContent='Общих сущностей пока нет.';
 ov.items.forEach(x=>{const d=el('div','');d.style.padding='8px 0';d.style.borderBottom='1px solid var(--line)';d.append(el('b','',x.value),el('div','muted',x.entity_type+' · '+x.case_ids.join(', ')));box.append(d)});
}
async function openCase(id,button){
 document.querySelectorAll('.case').forEach(x=>x.classList.remove('active'));if(button)button.classList.add('active');
 const [g,o,r]=await Promise.all([api('/api/cases/'+encodeURIComponent(id)+'/graph'),api('/api/cases/'+encodeURIComponent(id)),api('/api/cases/'+encodeURIComponent(id)+'/report')]);
 const root=$('content');root.replaceChildren();
 const summary=el('div','panel');summary.append(el('h2','',id));const stats=el('div','stats');
 addStat(stats,'Сущности',g.nodes.length);addStat(stats,'Связи',g.edges.length);addStat(stats,'Артефакты',o.counts.case_artifacts);addStat(stats,'Ревизии',o.counts.report_snapshots);summary.append(stats);root.append(summary);
 const graphPanel=el('div','panel');graphPanel.append(el('h2','','Граф доказательств'));
 const wrap=el('div','graph-wrap');const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');wrap.append(svg);graphPanel.append(wrap);
 const detail=el('pre','muted','Нажмите на узел графа, чтобы увидеть его связи.');graphPanel.append(detail);root.append(graphPanel);
 draw(svg,g,detail);
 const bottom=el('div','grid2');
 const ioc=el('div','panel');ioc.append(el('h2','','IOC'));const report=r.report||{};ioc.append(el('pre','',JSON.stringify(report.iocs||{},null,2)));
 const findings=el('div','panel');findings.append(el('h2','','Наблюдения'));(report.findings||[]).forEach(f=>{const d=el('p','');d.append(el('b','',String(f.severity||'info')+' · '+(f.title||'')),el('div','muted',f.detail||''));findings.append(d)});bottom.append(ioc,findings);root.append(bottom);
}
function draw(svg,g,detail){
 const ns='http://www.w3.org/2000/svg',w=1000,h=560,cx=w/2,cy=h/2,n=g.nodes.length,rad=Math.min(220,Math.max(90,n*13)),pos=new Map();
 svg.setAttribute('viewBox','0 0 '+w+' '+h);
 g.nodes.forEach((node,i)=>{const a=2*Math.PI*i/Math.max(1,n)-Math.PI/2;pos.set(node.id,{x:cx+rad*Math.cos(a),y:cy+rad*Math.sin(a)})});
 g.edges.forEach(e=>{const a=pos.get(e.source_entity_id),b=pos.get(e.target_entity_id);if(!a||!b)return;const line=document.createElementNS(ns,'line');line.setAttribute('x1',a.x);line.setAttribute('y1',a.y);line.setAttribute('x2',b.x);line.setAttribute('y2',b.y);line.setAttribute('class','edge'+(e.confidence==='inferred'?' inferred':''));svg.append(line)});
 const colors={domain:'#2563eb',url:'#7c3aed',ip:'#0d9488',asn:'#d97706',email:'#db2777',nameserver:'#0891b2',registrar:'#64748b',network_operator:'#ca8a04',ip_prefix:'#c2410c',mail_exchange:'#0f766e',file_hash:'#78716c'};
 g.nodes.forEach(node=>{const p=pos.get(node.id),group=document.createElementNS(ns,'g');const circle=document.createElementNS(ns,'circle');circle.setAttribute('cx',p.x);circle.setAttribute('cy',p.y);circle.setAttribute('r',25);circle.setAttribute('fill',colors[node.entity_type]||'#475569');circle.setAttribute('class','node');group.append(circle);
 const t=document.createElementNS(ns,'text');t.setAttribute('x',p.x);t.setAttribute('y',p.y+4);t.setAttribute('class','node-label');t.textContent=String(node.value).slice(0,18);group.append(t);group.addEventListener('click',()=>{const rel=g.edges.filter(e=>e.source_entity_id===node.id||e.target_entity_id===node.id).map(e=>({direction:e.source_entity_id===node.id?'out':'in',relation:e.relation_type,confidence:e.confidence,artifact:e.artifact_name,details:e.details}));detail.textContent=JSON.stringify({entity:node,relationships:rel},null,2)});svg.append(group)});
}
load().catch(e=>{$('cases').textContent='Ошибка загрузки: '+e.message});
</script></body></html>"""


def _authorized(headers) -> bool:
    username, password = os.environ.get("VT_WEB_USERNAME", ""), os.environ.get("VT_WEB_PASSWORD", "")
    if not username or not password:
        return False
    value = headers.get("Authorization", "")
    if not value.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(value[6:], validate=True).decode("utf-8")
        supplied_user, supplied_password = decoded.split(":", 1)
    except (ValueError, UnicodeDecodeError):
        return False
    return hmac.compare_digest(supplied_user, username) and hmac.compare_digest(supplied_password, password)


class Handler(BaseHTTPRequestHandler):
    server_version = "VTInvestigationWeb/1.0"

    def log_message(self, fmt, *args):
        LOG.info("%s - %s", self.address_string(), fmt % args)

    def _send(self, status: int, body: bytes, content_type: str):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload, status=200):
        self._send(status, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

    def _require_auth(self):
        if _authorized(self.headers):
            return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="VT Investigation Toolkit", charset="UTF-8"')
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        return False

    def do_POST(self):
        path = urlsplit(self.path).path
        if not self._require_auth():
            return
        if path != "/api/cases":
            return self._json({"error": "not found"}, 404)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json({"error": "invalid Content-Length"}, 400)
        if length <= 0 or length > MAX_REQUEST_BYTES:
            return self._json({"error": "request body size is invalid or exceeds 25 MiB"}, 413)
        try:
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            if not isinstance(payload, dict) or not isinstance(payload.get("report"), dict):
                return self._json({"error": "JSON object with report is required"}, 400)
            raw_value = payload.get("raw_eml_base64")
            raw_eml = None
            if raw_value is not None:
                if not isinstance(raw_value, str):
                    return self._json({"error": "raw_eml_base64 must be a string"}, 400)
                raw_eml = base64.b64decode(raw_value, validate=True)
                if len(raw_eml) > 20 * 1024 * 1024:
                    return self._json({"error": "original EML exceeds 20 MiB"}, 413)
            result = save_case_report(payload["report"], raw_eml_bytes=raw_eml)
            result.pop("database", None)
            return self._json(result, 201 if not result.get("already_saved") else 200)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            return self._json({"error": str(exc)}, 400)
        except Exception:
            LOG.exception("Import failed")
            return self._json({"error": "internal server error"}, 500)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/healthz":
            return self._send(200, b"ok", "text/plain; charset=utf-8")
        if not self._require_auth():
            return
        try:
            if path == "/":
                return self._send(200, INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
            if path == "/api/cases":
                return self._json({"database": "server-side SQLite", "cases": list_cases()})
            if path == "/api/overlaps":
                return self._json({"items": get_cross_case_overlaps()})
            parts = [unquote(x) for x in path.split("/") if x]
            if len(parts) == 3 and parts[:2] == ["api", "cases"]:
                return self._json(get_case_overview(parts[2]))
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "graph":
                result = get_case_graph(parts[2])
                return self._json(result, 200 if result.get("found") else 404)
            if len(parts) == 4 and parts[:2] == ["api", "cases"] and parts[3] == "report":
                result = get_case_report(parts[2])
                return self._json(result, 200 if result.get("found") else 404)
            return self._json({"error": "not found"}, 404)
        except Exception:
            LOG.exception("Request failed: %s", path)
            return self._json({"error": "internal server error"}, 500)


def main():
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    username = os.environ.get("VT_WEB_USERNAME", "")
    password = os.environ.get("VT_WEB_PASSWORD", "")
    if not username or not password:
        raise SystemExit("Set VT_WEB_USERNAME and VT_WEB_PASSWORD before starting the web service.")
    if len(password) < 20 or password == "CHANGE_THIS_TO_A_LONG_RANDOM_SECRET":
        raise SystemExit("VT_WEB_PASSWORD must be a unique secret of at least 20 characters.")
    if ":" in username:
        raise SystemExit("VT_WEB_USERNAME must not contain a colon.")
    host, port = os.environ.get("VT_WEB_HOST", "127.0.0.1"), int(os.environ.get("VT_WEB_PORT", "8080"))
    LOG.info("Database: %s", default_database_path())
    server = ThreadingHTTPServer((host, port), Handler)
    try:
        LOG.info("Listening on %s:%s", host, port)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
