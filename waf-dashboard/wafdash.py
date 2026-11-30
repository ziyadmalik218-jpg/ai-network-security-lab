import os, json, time, threading, html
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

AUDIT_FILE = os.getenv("AUDIT_FILE", "/waf-logs/audit.log")
EVENTS_FILE = os.getenv("WAF_EVENTS_FILE", "/data/waf_events.jsonl")
ANALYSIS_FILE = os.getenv("ANALYSIS_FILE", "/data/waf_analysis.jsonl")
PORT = int(os.getenv("DASH_PORT", "8060"))
TZ_OFFSET_HOURS = int(os.getenv("TZ_OFFSET_HOURS", "7"))
RECENT_N = int(os.getenv("RECENT_N", "500"))

CRS_CAT = {
    "913": "Pemindai (Scanner)", "920": "Pelanggaran protokol", "921": "Serangan protokol HTTP",
    "930": "Path Traversal / LFI", "931": "Remote File Inclusion", "932": "Command Injection (RCE)",
    "933": "PHP Injection", "934": "Node/JS Injection", "941": "Cross-Site Scripting (XSS)",
    "942": "SQL Injection", "943": "Session Fixation", "944": "Java Injection",
}
ATTACK_PREFIXES = set(CRS_CAT.keys())


def to_local(ts):
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S") + timedelta(hours=TZ_OFFSET_HOURS)
        return dt.strftime("%d/%m %H:%M:%S")
    except Exception:
        return ts or ""


# ---------- pembaca log WAF (latar belakang) ----------
def parse_line(line):
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        tx = json.loads(line).get("transaction")
    except json.JSONDecodeError:
        return None
    if not isinstance(tx, dict):
        return None
    req = tx.get("request") or {}
    uri = req.get("uri", "")
    if uri == "/healthz":          # abaikan pemeriksaan kesehatan internal
        return None
    resp = tx.get("response") or {}
    rules = []
    for m in (tx.get("messages") or []):
        rid = str((m.get("details") or {}).get("ruleId") or "")
        msg = m.get("message") or ""
        if rid:
            rules.append({"id": rid, "msg": msg})
    http_code = resp.get("http_code")
    interrupted = bool(tx.get("is_interrupted")) or http_code in (403, 406)
    if not rules and not interrupted:
        return None                 # hanya simpan yang ditandai/diblokir
    return {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "client_ip": tx.get("client_ip"),
        "host_ip": tx.get("host_ip"),
        "method": req.get("method"),
        "uri": uri,
        "http_code": http_code,
        "blocked": interrupted,
        "rules": rules,
    }


def reader():
    """Tail berkas audit ModSecurity, tulis event terparsir ke EVENTS_FILE."""
    offset = None
    print(f"[waf-dash] membaca audit {AUDIT_FILE} ...", flush=True)
    while True:
        try:
            if not os.path.exists(AUDIT_FILE):
                time.sleep(2); continue
            size = os.path.getsize(AUDIT_FILE)
            if offset is None:
                offset = size          # mulai dari akhir: hanya event baru
            if size < offset:
                offset = 0             # file dirotasi / dipangkas
            with open(AUDIT_FILE, "r", encoding="utf-8", errors="replace") as f:
                f.seek(offset)
                while True:
                    start = f.tell()
                    line = f.readline()
                    if not line:
                        break
                    if not line.endswith("\n"):   # baris belum lengkap
                        f.seek(start); break
                    offset = f.tell()
                    ev = parse_line(line)
                    if ev:
                        os.makedirs(os.path.dirname(EVENTS_FILE), exist_ok=True)
                        with open(EVENTS_FILE, "a", encoding="utf-8") as out:
                            out.write(json.dumps(ev, ensure_ascii=False) + "\n")
            time.sleep(1)
        except Exception as e:
            print(f"[waf-dash] error baca audit: {e}; coba lagi", flush=True)
            time.sleep(2)


# ---------- hitung statistik ----------
def load_events():
    rows = []
    if not os.path.exists(EVENTS_FILE):
        return rows
    with open(EVENTS_FILE, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def load_llm():
    rows = []
    if not os.path.exists(ANALYSIS_FILE):
        return rows
    with open(ANALYSIS_FILE, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
            except json.JSONDecodeError:
                continue
            an = a.get("analysis", {}) or {}
            rows.append({
                "ip": a.get("client_ip", ""),
                "method": a.get("method", ""),
                "uri": a.get("uri", ""),
                "code": str(a.get("http_code", "")),
                "kategori": an.get("kategori", ""),
                "risiko": (an.get("risiko") or "").strip().capitalize(),
                "ringkasan": an.get("ringkasan", ""),
                "rekomendasi": an.get("rekomendasi", ""),
            })
    return rows[-RECENT_N:][::-1]


def compute():
    rows = load_events()
    total = len(rows)
    blocked = sum(1 for r in rows if r.get("blocked"))
    cat_count = Counter()
    rule_count = Counter()
    rule_msg = {}
    ip_count = Counter()
    for r in rows:
        if r.get("client_ip"):
            ip_count[r["client_ip"]] += 1
        for rule in r.get("rules", []):
            rid = rule["id"]
            rule_count[rid] += 1
            rule_msg[rid] = rule.get("msg", "")
            pref = rid[:3]
            if pref in ATTACK_PREFIXES:
                cat_count[CRS_CAT[pref]] += 1

    def rows_from(counter, limit=None):
        items = counter.most_common(limit)
        return [{"label": k, "count": v} for k, v in items]

    recent = []
    for r in rows[-RECENT_N:][::-1]:
        top = r.get("rules", [])
        label = top[0]["msg"] if top else ""
        recent.append({
            "time": to_local(str(r.get("timestamp", ""))),
            "client_ip": r.get("client_ip", ""),
            "dest_ip": r.get("host_ip", ""),
            "method": r.get("method", ""),
            "uri": r.get("uri", ""),
            "blocked": bool(r.get("blocked")),
            "code": str(r.get("http_code", "")),
            "rule": (top[0]["id"] if top else ""),
            "msg": label,
        })

    return {
        "total": total, "blocked": blocked,
        "block_rate": round(blocked / total * 100) if total else 0,
        "rules_unique": len(rule_count),
        "by_category": rows_from(cat_count),
        "top_rules": [{"id": k, "msg": rule_msg.get(k, ""), "count": v}
                      for k, v in rule_count.most_common(10)],
        "top_ips": rows_from(ip_count, 8),
        "recent": recent,
        "llm_rows": load_llm(),
    }


SHELL = """<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>WAF Defense Dashboard</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0b1424;color:#e2e8f0}
 header{background:#0f2a1e;padding:16px 28px;border-bottom:3px solid #1f9d55;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
 header h1{margin:0;font-size:19px}
 .live{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:#6ee7b7;font-weight:700}
 .dot{width:10px;height:10px;border-radius:50%;background:#1f9d55;animation:pulse 1.1s infinite}
 @keyframes pulse{0%{opacity:1;transform:scale(1)}50%{opacity:.3;transform:scale(1.5)}100%{opacity:1;transform:scale(1)}}
 header .upd{color:#94a3b8;font-size:12px;margin-left:auto}
 .wrap{padding:22px 28px;max-width:1120px;margin:0 auto}
 .cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:24px}
 .card{background:#13233b;border-radius:12px;padding:18px 22px;flex:1;min-width:150px}
 .card .num{font-size:34px;font-weight:700}
 .card .lbl{color:#94a3b8;font-size:13px;margin-top:4px}
 h2{font-size:15px;color:#cbd5e1;margin:24px 0 10px}
 .sec{color:#6ee7b7;font-size:12px;text-transform:uppercase;letter-spacing:1px;margin-top:30px;border-top:1px solid #22354f;padding-top:16px}
 .sec.llm{color:#c4b5fd}
 table{width:100%;border-collapse:collapse;background:#13233b;border-radius:12px;overflow:hidden}
 th,td{padding:8px 12px;font-size:13px;border-bottom:1px solid #22354f;text-align:left;vertical-align:top}
 th{background:#1b3047;color:#94a3b8;font-weight:600}
 .bar{position:relative;background:#22354f;border-radius:6px;height:18px;min-width:120px}
 .bar .fill{background:#1f9d55;height:100%;border-radius:6px;transition:width .4s}
 .bar span{position:absolute;top:0;left:8px;font-size:11px;line-height:18px}
 .pill{color:#fff;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
 tr.atk td{animation:atkin .6s cubic-bezier(.15,.9,.2,1) both;animation-delay:inherit}
 @keyframes atkin{0%{opacity:0;transform:translateX(-32px);background:var(--sc);box-shadow:inset 0 0 26px -4px var(--sc)}40%{opacity:1;transform:translateX(0);background:var(--sc);box-shadow:inset 0 0 26px -4px var(--sc)}100%{opacity:1;background:transparent;box-shadow:none}}
 tr.atk .pill{animation:pillglow .6s ease-out both}
 @keyframes pillglow{0%,40%{box-shadow:0 0 10px 1px var(--sc)}100%{box-shadow:none}}
 code{color:#fca5a5;font-size:12px;word-break:break-all}
 .r{text-align:right}
 footer{color:#64748b;font-size:12px;text-align:center;padding:18px}
</style></head><body>
<header>
 <h1>&#128737; WAF Defense Dashboard &mdash; ModSecurity + OWASP CRS + LLM</h1>
 <span class='live'><span class='dot'></span>LIVE</span>
 <span class='upd' id='upd'>menghubungkan...</span>
</header>
<div class='wrap'>
 <div class='sec'>Bagian 1 &mdash; Deteksi WAF Standar (OWASP CRS)</div>
 <div class='cards'>
  <div class='card'><div class='num' id='c_total'>0</div><div class='lbl'>Permintaan ditandai WAF</div></div>
  <div class='card'><div class='num' id='c_blocked' style='color:#1f9d55'>0</div><div class='lbl'>Diblokir (403)</div></div>
  <div class='card'><div class='num' id='c_rate' style='color:#6ee7b7'>0%</div><div class='lbl'>Tingkat blokir</div></div>
  <div class='card'><div class='num' id='c_rules' style='color:#fbbf24'>0</div><div class='lbl'>Aturan unik terpicu</div></div>
 </div>
 <h2>Serangan diblokir (terbaru di atas)</h2>
 <table><thead><tr><th>Waktu (WIB)</th><th>IP sumber</th><th>IP tujuan</th><th>Metode</th><th>Sasaran (URI)</th><th>Aturan</th><th>Keterangan WAF</th><th class='r'>Kode</th></tr></thead><tbody id='t_recent'></tbody></table>
 <h2>Per jenis serangan (menurut aturan CRS)</h2>
 <table><thead><tr><th>Jenis serangan</th><th class='r'>Jumlah pelanggaran</th></tr></thead><tbody id='t_cat'></tbody></table>
 <h2>Aturan CRS paling sering terpicu</h2>
 <table><thead><tr><th>ID Aturan</th><th>Keterangan</th><th class='r'>Jumlah</th></tr></thead><tbody id='t_rules'></tbody></table>
 <h2>IP penyerang teratas</h2>
 <table><thead><tr><th>IP sumber</th><th class='r'>Jumlah serangan</th></tr></thead><tbody id='t_ips'></tbody></table>

 <div class='sec llm'>Bagian 2 &mdash; Analisis Local LLM (Ollama)</div>
 <h2>Hasil analisis LLM per serangan</h2>
 <table><thead><tr><th>IP sumber</th><th>Metode</th><th>Sasaran (URI)</th><th class='r'>Kode</th><th>Kategori (LLM)</th><th>Risiko</th><th>Ringkasan</th><th>Rekomendasi</th></tr></thead><tbody id='t_llm'></tbody></table>
</div>
<footer id='foot'>&nbsp;</footer>
<script>
const RISKC={Tinggi:'#e3342f',Sedang:'#b08900',Rendah:'#1f9d55'};
let seen=new Set(), firstLoad=true;
function el(t,x,c){const e=document.createElement(t);if(x!==undefined)e.textContent=x;if(c)e.className=c;return e;}
function setNum(id,v){const e=document.getElementById(id);e.textContent=v;}
function barCell(v,max){const td=el('td');const bar=el('div',undefined,'bar');const f=el('div',undefined,'fill');f.style.width=(max?Math.round(v/max*100):0)+'%';const s=el('span',v);bar.appendChild(f);bar.appendChild(s);td.appendChild(bar);return td;}
function fillCount(id,data){const tb=document.getElementById(id);tb.innerHTML='';const max=data.reduce((m,d)=>Math.max(m,d.count),0);
 if(!data.length){const tr=el('tr');const td=el('td','Belum ada data');td.colSpan=2;td.style.color='#888';td.style.textAlign='center';tr.appendChild(td);tb.appendChild(tr);return;}
 data.forEach(d=>{const tr=el('tr');tr.appendChild(el('td',d.label));tr.appendChild(barCell(d.count,max));tb.appendChild(tr);});}
function fillRules(data){const tb=document.getElementById('t_rules');tb.innerHTML='';
 if(!data.length){const tr=el('tr');const td=el('td','Belum ada data');td.colSpan=3;td.style.color='#888';td.style.textAlign='center';tr.appendChild(td);tb.appendChild(tr);return;}
 data.forEach(d=>{const tr=el('tr');tr.appendChild(el('td',d.id));tr.appendChild(el('td',d.msg));const c=el('td',d.count);c.className='r';tr.appendChild(c);tb.appendChild(tr);});}
function fillRecent(rows){const tb=document.getElementById('t_recent');tb.innerHTML='';
 if(!rows.length){const tr=el('tr');const td=el('td','Belum ada serangan terdeteksi WAF. Jalankan serangan dari attacker.');td.colSpan=8;td.style.color='#888';td.style.textAlign='center';tr.appendChild(td);tb.appendChild(tr);return;}
 let nc=0;
 rows.forEach(r=>{const key=r.time+r.uri+r.rule+r.client_ip;const tr=el('tr');const isNew=!seen.has(key);
  if(isNew&&!firstLoad){tr.className='atk';tr.style.setProperty('--sc',r.blocked?'#1f9d55':'#b08900');tr.style.animationDelay=(Math.min(nc,20)*0.08)+'s';nc++;}
  tr.appendChild(el('td',r.time));tr.appendChild(el('td',r.client_ip));tr.appendChild(el('td',r.dest_ip));tr.appendChild(el('td',r.method));tr.appendChild(el('td',r.uri));
  const rc=el('td');rc.appendChild(el('code',r.rule));tr.appendChild(rc);
  tr.appendChild(el('td',r.msg));
  const code=el('td');const pill=el('span',r.code,'pill');pill.style.background=r.blocked?'#1f9d55':'#b08900';code.appendChild(pill);code.className='r';tr.appendChild(code);
  tb.appendChild(tr);});
 rows.forEach(r=>seen.add(r.time+r.uri+r.rule+r.client_ip));firstLoad=false;}
function fillLLM(rows){const tb=document.getElementById('t_llm');tb.innerHTML='';
 if(!rows.length){const tr=el('tr');const td=el('td','Belum ada analisis LLM. Jalankan llm-analyzer lalu picu serangan.');td.colSpan=8;td.style.color='#888';td.style.textAlign='center';tr.appendChild(td);tb.appendChild(tr);return;}
 rows.forEach(r=>{const tr=el('tr');
  tr.appendChild(el('td',r.ip));tr.appendChild(el('td',r.method));
  const u=el('td');u.appendChild(el('code',r.uri));tr.appendChild(u);
  const c=el('td',r.code);c.className='r';tr.appendChild(c);
  tr.appendChild(el('td',r.kategori));
  const rk=el('td');const p=el('span',r.risiko||'-','pill');p.style.background=RISKC[r.risiko]||'#6b7280';rk.appendChild(p);tr.appendChild(rk);
  tr.appendChild(el('td',r.ringkasan));tr.appendChild(el('td',r.rekomendasi));
  tb.appendChild(tr);});}
async function tick(){try{const d=await (await fetch('/api',{cache:'no-store'})).json();
  setNum('c_total',d.total);setNum('c_blocked',d.blocked);setNum('c_rate',d.block_rate+'%');setNum('c_rules',d.rules_unique);
  fillRecent(d.recent);fillCount('t_cat',d.by_category);fillRules(d.top_rules);fillCount('t_ips',d.top_ips);fillLLM(d.llm_rows||[]);
  document.getElementById('upd').textContent='diperbarui '+new Date().toLocaleTimeString('id-ID');
  document.getElementById('foot').textContent='Bagian 1 = deteksi WAF standar (OWASP CRS) \\u00b7 Bagian 2 = analisis Local LLM';
 }catch(e){document.getElementById('upd').textContent='menunggu data...';}}
tick();setInterval(tick,1500);
</script>
</body></html>"""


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
    threading.Thread(target=reader, daemon=True).start()
    print(f"[waf-dash] serving on :{PORT}", flush=True)
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()