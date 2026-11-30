import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer

ANALYSIS_FILE = os.getenv("ANALYSIS_FILE", "/data/waf_analysis.jsonl")
PORT = int(os.getenv("PORT", "8070"))


def load_rows():
    rows = []
    if not os.path.exists(ANALYSIS_FILE):
        return rows
    with open(ANALYSIS_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def compute():
    rows = load_rows()
    by_risk = {"Tinggi": 0, "Sedang": 0, "Rendah": 0}
    out = []
    for r in rows:
        a = r.get("analysis", {}) or {}
        risk = (a.get("risiko") or "").strip().capitalize()
        if risk in by_risk:
            by_risk[risk] += 1
        rules = ", ".join(str(x.get("ruleId", "")) for x in r.get("rules", []) if x.get("ruleId"))
        out.append({
            "ip": r.get("client_ip", ""),
            "method": r.get("method", ""),
            "uri": r.get("uri", ""),
            "code": r.get("http_code", ""),
            "rules": rules,
            "kategori": a.get("kategori", ""),
            "risiko": risk,
            "ringkasan": a.get("ringkasan", ""),
            "rekomendasi": a.get("rekomendasi", ""),
        })
    out.reverse()
    return {"total": len(rows), "by_risk": by_risk, "rows": out}


SHELL = """<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>WAF LLM Analysis</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
 header{background:#172d45;padding:16px 28px;border-bottom:3px solid #fbb040;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
 header h1{margin:0;font-size:19px}
 .live{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:#fca5a5;font-weight:700}
 .dot{width:10px;height:10px;border-radius:50%;background:#ef4444;animation:pulse 1.1s infinite}
 @keyframes pulse{0%{opacity:1}50%{opacity:.3}100%{opacity:1}}
 header .upd{color:#94a3b8;font-size:12px;margin-left:auto}
 .wrap{padding:22px 28px;max-width:1180px;margin:0 auto}
 .cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:20px}
 .card{background:#1e293b;border-radius:12px;padding:16px 20px;flex:1;min-width:130px}
 .card .num{font-size:30px;font-weight:700}
 .card .lbl{color:#94a3b8;font-size:13px;margin-top:4px}
 .toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:10px 0}
 .toolbar label{color:#94a3b8;font-size:13px}
 .toolbar select,.toolbar input{background:#273449;color:#e2e8f0;border:1px solid #334155;border-radius:7px;padding:5px 11px;font-size:13px}
 table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden}
 th,td{padding:8px 12px;font-size:13px;border-bottom:1px solid #334155;text-align:left;vertical-align:top}
 th{background:#273449;color:#94a3b8;font-weight:600}
 code{color:#fca5a5;font-size:12px;word-break:break-all}
 .pill{color:#fff;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
 footer{color:#64748b;font-size:12px;text-align:center;padding:18px}
</style></head><body>
<header>
 <h1>WAF &mdash; Analisis LLM</h1>
 <span class='live'><span class='dot'></span>LIVE</span>
 <span class='upd' id='upd'>menghubungkan...</span>
</header>
<div class='wrap'>
 <div class='cards'>
  <div class='card'><div class='num' id='c_total'>0</div><div class='lbl'>Total dianalisis</div></div>
  <div class='card'><div class='num' id='c_hi' style='color:#e3342f'>0</div><div class='lbl'>Risiko Tinggi</div></div>
  <div class='card'><div class='num' id='c_md' style='color:#fbb040'>0</div><div class='lbl'>Risiko Sedang</div></div>
  <div class='card'><div class='num' id='c_lo' style='color:#1f9d55'>0</div><div class='lbl'>Risiko Rendah</div></div>
 </div>
 <div class='toolbar'>
  <label>Filter risiko</label>
  <select id='fRisk'><option value=''>Semua</option><option>Tinggi</option><option>Sedang</option><option>Rendah</option></select>
  <label>Cari</label>
  <input id='fText' placeholder='IP / URL / kategori...' size='26'>
  <span class='upd' id='count'></span>
 </div>
 <table><thead><tr>
  <th>IP sumber</th><th>Method</th><th>Sasaran (URL)</th><th>Kode</th>
  <th>Aturan CRS</th><th>Kategori (LLM)</th><th>Risiko</th><th>Ringkasan (LLM)</th><th>Rekomendasi (LLM)</th>
 </tr></thead><tbody id='tb'></tbody></table>
</div>
<footer>Halaman pemantauan &mdash; analisis dihasilkan Local LLM (Ollama).</footer>
<script>
const RC={Tinggi:'#e3342f',Sedang:'#b08900',Rendah:'#1f9d55'};
let allRows=[];
function el(t,x,c){const e=document.createElement(t);if(x!==undefined)e.textContent=x;if(c)e.className=c;return e;}
function render(){
 const rk=document.getElementById('fRisk').value;
 const q=document.getElementById('fText').value.toLowerCase();
 const tb=document.getElementById('tb');tb.innerHTML='';
 const rows=allRows.filter(r=>(!rk||r.risiko===rk)&&(!q||(r.ip+r.uri+r.kategori+r.ringkasan).toLowerCase().includes(q)));
 document.getElementById('count').textContent=rows.length+' baris';
 if(!rows.length){const tr=el('tr');const td=el('td','Belum ada analisis. Jalankan llm-analyzer lalu picu serangan.');td.colSpan=9;td.style.textAlign='center';td.style.color='#888';tr.appendChild(td);tb.appendChild(tr);return;}
 rows.forEach(r=>{const tr=el('tr');
  tr.appendChild(el('td',r.ip));
  tr.appendChild(el('td',r.method));
  const u=el('td');u.appendChild(el('code',r.uri));tr.appendChild(u);
  tr.appendChild(el('td',r.code));
  tr.appendChild(el('td',r.rules));
  tr.appendChild(el('td',r.kategori));
  const rk2=el('td');const p=el('span',r.risiko||'-','pill');p.style.background=RC[r.risiko]||'#6b7280';rk2.appendChild(p);tr.appendChild(rk2);
  tr.appendChild(el('td',r.ringkasan));
  tr.appendChild(el('td',r.rekomendasi));
  tb.appendChild(tr);});
}
async function tick(){try{const d=await (await fetch('/api',{cache:'no-store'})).json();
 document.getElementById('c_total').textContent=d.total;
 document.getElementById('c_hi').textContent=d.by_risk.Tinggi;
 document.getElementById('c_md').textContent=d.by_risk.Sedang;
 document.getElementById('c_lo').textContent=d.by_risk.Rendah;
 allRows=d.rows;render();
 document.getElementById('upd').textContent='diperbarui '+new Date().toLocaleTimeString('id-ID');
}catch(e){document.getElementById('upd').textContent='menunggu data...';}}
document.getElementById('fRisk').addEventListener('change',render);
document.getElementById('fText').addEventListener('input',render);
tick();setInterval(tick,2000);
</script></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def _send(self, body, ctype):
        b = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path.startswith("/api"):
            self._send(json.dumps(compute(), ensure_ascii=False), "application/json; charset=utf-8")
        elif self.path in ("/", "/index.html"):
            self._send(SHELL, "text/html; charset=utf-8")
        else:
            self.send_response(404); self.end_headers()

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    print(f"[llm-dashboard] serving on :{PORT}, reading {ANALYSIS_FILE}", flush=True)
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()