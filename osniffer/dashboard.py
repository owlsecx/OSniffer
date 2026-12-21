from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="5">
<title>OSniffer Live Dashboard</title>
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',system-ui,sans-serif;background:#0d0d0d;color:#e2e8f0;padding:2rem}
  h1{font-size:1.8rem;color:#06b6d4;margin-bottom:.5rem}
  .sub{color:#64748b;margin-bottom:2rem;font-size:.9rem}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(130px,1fr));gap:1rem;margin-bottom:2rem}
  .card{background:#1e293b;border-radius:.5rem;padding:1rem;text-align:center;border:1px solid #1e293b}
  .card .v{font-size:1.8rem;font-weight:700}
  .card .l{font-size:.7rem;color:#64748b;text-transform:uppercase;margin-top:.3rem}
  .card.red .v{color:#ef4444} .card.green .v{color:#22c55e} .card.cyan .v{color:#06b6d4}
  .card.yellow .v{color:#eab308} .card.magenta .v{color:#a855f7} .card.orange .v{color:#f97316}
  table{width:100%;border-collapse:collapse;margin-top:.5rem;font-size:.85rem}
  th{background:#1e293b;color:#64748b;padding:.5rem .75rem;text-align:left;font-weight:600;text-transform:uppercase;font-size:.7rem}
  td{padding:.5rem .75rem;border-bottom:1px solid #1e293b}
  tr:hover td{background:#1e293b}
  .badge{padding:.2rem .6rem;border-radius:999px;font-size:.7rem;font-weight:700}
  .dns{background:#0e4f5f;color:#06b6d4} .http{background:#0a3d1a;color:#22c55e}
  .tls{background:#2e1254;color:#a855f7} .ssh{background:#3d3000;color:#eab308}
  .ftp{background:#3d1f00;color:#f97316} .smtp{background:#0d1f4f;color:#60a5fa}
  .arp{background:#0a3d3d;color:#06b6d4} .icmp{background:#0d1f4f;color:#60a5fa}
  .anomaly,.scan,.alert{background:#4f0000;color:#ef4444}
  h2{font-size:1rem;color:#94a3b8;margin:1.5rem 0 .5rem;text-transform:uppercase;letter-spacing:.05em}
  footer{margin-top:3rem;font-size:.75rem;color:#334155;text-align:center}
</style>
</head>
<body>
<h1>🦉 OSniffer Live Dashboard</h1>
<div class="sub" id="ts">Loading...</div>
<div class="grid" id="stats-grid"></div>
<h2>Recent Events</h2>
<table><thead><tr><th>Time</th><th>Proto</th><th>Src</th><th>Dst</th><th>Detail</th></tr></thead>
<tbody id="events-body"></tbody></table>
<footer>OSniffer v1.0 — khaled.s.haddad — owlsec.org</footer>
<script>
async function refresh(){
  try{
    const s=await fetch('/stats').then(r=>r.json());
    const e=await fetch('/events').then(r=>r.json());
    document.getElementById('ts').textContent='Last update: '+s.time+'  |  Uptime: '+s.uptime_s+'s';
    const cards=[
      {k:'packets',    v:s.stats?.packets||0,    cls:'cyan'},
      {k:'dns',        v:s.stats?.dns||0,         cls:'cyan'},
      {k:'http',       v:s.stats?.http||0,        cls:'green'},
      {k:'tls',        v:s.stats?.tls||0,         cls:'magenta'},
      {k:'ssh',        v:s.stats?.ssh||0,          cls:'yellow'},
      {k:'smtp',       v:s.stats?.smtp||0,         cls:''},
      {k:'scan hints', v:s.stats?.scan_hints||0,   cls:'red'},
      {k:'dropped',    v:s.stats?.dropped_queue_full||0, cls:'orange'},
      {k:'sessions',   v:s.active_sessions||0,     cls:'green'},
    ];
    document.getElementById('stats-grid').innerHTML=cards.map(c=>
      `<div class="card ${c.cls}"><div class="v">${c.v}</div><div class="l">${c.k}</div></div>`
    ).join('');
    const evts=e.events.slice(-50).reverse();
    document.getElementById('events-body').innerHTML=evts.map(ev=>{
      const t=ev.type||'';
      const detail=ev.query||ev.host||ev.sni||ev.detail||'';
      return `<tr><td>${(ev.ts||'').substring(11,19)}</td>
        <td><span class="badge ${t}">${t.toUpperCase()}</span></td>
        <td>${ev.src||''}</td><td>${ev.dst||''}</td><td>${detail}</td></tr>`;
    }).join('');
  }catch(e){console.error(e)}
}
refresh();
</script>
</body>
</html>"""

class DashboardHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        app = self.server.app_ref
        if self.path.startswith("/stats"):
            self._send_json(app.get_public_stats())
        elif self.path.startswith("/events"):
            self._send_json(app.get_public_events())
        elif self.path in ("/", "/dashboard"):
            self._send_html(DASHBOARD_HTML)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, fmt, *args):
        pass  # suppress HTTP log noise

    def _send_json(self, payload: dict) -> None:
        data = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(data)

    def _send_html(self, html: str) -> None:
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

def start_dashboard(host: str, port: int, app_ref) -> HTTPServer:
    httpd = HTTPServer((host, port), DashboardHandler)
    httpd.app_ref = app_ref
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    return httpd
