import os, json, html
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer

DATA_FILE = os.getenv("LOG_FILE", "/data/attack_results.jsonl")
PORT = int(os.getenv("DASH_PORT", "8050"))
TZ_OFFSET_HOURS = int(os.getenv("TZ_OFFSET_HOURS", "7"))  # WIB = UTC+7
RECENT_N = int(os.getenv("RECENT_N", "500"))  # jumlah data dikirim ke browser untuk dipaginasi


def load_rows():
    rows = []
    if not os.path.exists(DATA_FILE):
        return rows
    with open(DATA_FILE, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def to_local(ts):
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S") + timedelta(hours=TZ_OFFSET_HOURS)
        return dt.strftime("%d/%m %H:%M:%S")
    except Exception:
        return ts or ""


def target_path(r):
    try:
        return urlparse(r.get("url", "")).path or "/"
    except Exception:
        return "/"


def breakdown(rows, keyfn):
    agg = defaultdict(lambda: Counter())
    for r in rows:
        agg[keyfn(r)][r.get("result", "UNKNOWN")] += 1
    out = []
    for key in sorted(agg, key=lambda k: (k if isinstance(k, tuple) else (k,))):
        c = agg[key]
        tot = sum(c.values())
        b = c.get("BLOCKED", 0)
        lolos = c.get("ALLOWED", 0) + c.get("EXPLOITED", 0)
        out.append({"key": key, "blocked": b, "lolos": lolos, "total": tot,
                    "pct": round(b / tot * 100) if tot else 0})
    return out


def compute():
    rows = load_rows()
    total = len(rows)
    sc = Counter(r.get("result", "UNKNOWN") for r in rows)
    blocked = sc.get("BLOCKED", 0)
    lolos = sc.get("ALLOWED", 0) + sc.get("EXPLOITED", 0)

    def src_of(r):
        return "Agentic" if (r.get("source") == "agentic" or r.get("mutated")) else "Baseline"

    recent = []
    for i, r in enumerate(rows[-RECENT_N:][::-1]):
        recent.append({
            "id": r.get("attack_id") or f"idx-{total - i}",
            "time": to_local(str(r.get("timestamp", ""))),
            "result": r.get("result", "UNKNOWN"),
            "source": src_of(r),
            "category": str(r.get("category", "")),
            "target": target_path(r),
            "param": str(r.get("param", "")),
            "payload": str(r.get("payload", ""))[:120],
            "code": str(r.get("status_code", "")),
            "method": str(r.get("method", "")),
        })

    return {
        "total": total, "blocked": blocked, "lolos": lolos,
        "block_rate": round(blocked / total * 100) if total else 0,
        "app_error": sc.get("APP_ERROR", 0),
        "by_category": [{"label": b["key"], **b} for b in breakdown(rows, lambda r: r.get("category", "-"))],
        "by_source": [{"label": b["key"], **b} for b in breakdown(rows, src_of)],
        "by_target": [{"path": b["key"][0], "param": b["key"][1], **b}
                      for b in breakdown(rows, lambda r: (target_path(r), r.get("param", "-")))],
        "recent": recent,
    }


SHELL = """<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<title>Attacker Dashboard</title>
<style>
 body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}
 header{background:#172d45;padding:16px 28px;border-bottom:3px solid #fbb040;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
 header h1{margin:0;font-size:19px}
 .live{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:#fca5a5;font-weight:700}
 .dot{width:10px;height:10px;border-radius:50%;background:#ef4444;animation:pulse 1.1s infinite}
 @keyframes pulse{0%{opacity:1;transform:scale(1)}50%{opacity:.3;transform:scale(1.5)}100%{opacity:1;transform:scale(1)}}
 header .upd{color:#94a3b8;font-size:12px;margin-left:auto}
 .wrap{padding:22px 28px;max-width:1040px;margin:0 auto}
 .cards{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:26px}
 .card{background:#1e293b;border-radius:12px;padding:18px 22px;flex:1;min-width:150px}
 .card .num{font-size:34px;font-weight:700;transition:color .2s}
 .card .lbl{color:#94a3b8;font-size:13px;margin-top:4px}
 .bump{animation:bump .5s}
 @keyframes bump{0%{transform:scale(1)}30%{transform:scale(1.18);color:#fbb040}100%{transform:scale(1)}}
 h2{font-size:15px;color:#cbd5e1;margin:24px 0 10px}
 .toolbar{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:10px 0}
 .toolbar label{color:#94a3b8;font-size:13px}
 .toolbar select,.toolbar button{background:#273449;color:#e2e8f0;border:1px solid #334155;border-radius:7px;padding:5px 11px;font-size:13px;cursor:pointer}
 .toolbar button:disabled{opacity:.4;cursor:default}
 .toolbar .info{color:#94a3b8;font-size:13px}
 table{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden}
 th,td{padding:8px 12px;font-size:13px;border-bottom:1px solid #334155;text-align:left;vertical-align:top}
 th{background:#273449;color:#94a3b8;font-weight:600}
 .bar{position:relative;background:#334155;border-radius:6px;height:18px;min-width:110px}
 .bar .fill{background:#1f9d55;height:100%;border-radius:6px;transition:width .4s}
 .bar span{position:absolute;top:0;left:8px;font-size:11px;line-height:18px}
 .pill{color:#fff;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600;white-space:nowrap}
 code.pl{color:#fca5a5;font-size:12px;word-break:break-all;white-space:pre-wrap}
 tr.atk td{animation:atkin .6s cubic-bezier(.15,.9,.2,1) both;animation-delay:inherit}
 @keyframes atkin{
  0%{opacity:0;transform:translateX(-32px);background:var(--sc);box-shadow:inset 0 0 26px -4px var(--sc)}
  40%{opacity:1;transform:translateX(0);background:var(--sc);box-shadow:inset 0 0 26px -4px var(--sc)}
  100%{opacity:1;background:transparent;box-shadow:none}
 }
 .pill{position:relative}
 tr.atk .pill{animation:pillglow .6s ease-out both}
 @keyframes pillglow{0%,40%{box-shadow:0 0 10px 1px var(--sc)}100%{box-shadow:none}}
 .r{text-align:right}
 footer{color:#64748b;font-size:12px;text-align:center;padding:18px}
</style></head><body>
<header>
 <h1>Attacker Dashboard &mdash; AI-Enhanced Network Defense</h1>
 <span class='live'><span class='dot'></span>LIVE</span>
 <span class='upd' id='upd'>menghubungkan...</span>
</header>
<div class='wrap'>
 <div class='cards'>
  <div class='card'><div class='num' id='c_total'>0</div><div class='lbl'>Total serangan</div></div>
  <div class='card'><div class='num' id='c_blocked' style='color:#1f9d55'>0</div><div class='lbl'>Diblokir WAF (403)</div></div>
  <div class='card'><div class='num' id='c_lolos' style='color:#e3342f'>0</div><div class='lbl'>Lolos</div></div>
  <div class='card'><div class='num' id='c_rate' style='color:#fbb040'>0%</div><div class='lbl'>Tingkat blokir</div></div>
 </div>

 <h2>Serangan terakhir <span style='color:#64748b;font-size:12px'>(terbaru di atas, menggulung masuk satu per satu)</span></h2>
 <div class='toolbar'>
  <label for='pageSize'>Tampilkan</label>
  <select id='pageSize'><option value='25'>25</option><option value='50'>50</option><option value='100'>100</option></select>
  <label>baris per halaman</label>
  <button id='prev'>&lsaquo; Sebelumnya</button>
  <span class='info' id='pageInfo'>Halaman 1</span>
  <button id='next'>Berikutnya &rsaquo;</button>
 </div>
 <table><thead><tr><th>Waktu (WIB)</th><th>Status</th><th>Sumber</th><th>Jenis</th><th>Sasaran (URL)</th><th>Parameter</th><th>Payload (script serangan)</th><th class='r'>Kode</th></tr></thead><tbody id='t_recent'></tbody></table>

 <h2>Baseline vs Agentic (AI)</h2>
 <table><thead><tr><th>Sumber serangan</th><th class='r'>Diblokir</th><th class='r'>Lolos</th><th class='r'>Total</th><th>Tingkat blokir</th></tr></thead><tbody id='t_src'></tbody></table>
 <h2>Per jenis serangan</h2>
 <table><thead><tr><th>Jenis</th><th class='r'>Diblokir</th><th class='r'>Lolos</th><th class='r'>Total</th><th>Tingkat blokir</th></tr></thead><tbody id='t_cat'></tbody></table>
 <h2>Per sasaran dan parameter</h2>
 <table><thead><tr><th>Sasaran (URL)</th><th>Parameter</th><th class='r'>Diblokir</th><th class='r'>Lolos</th><th class='r'>Total</th><th>Tingkat blokir</th></tr></thead><tbody id='t_tp'></tbody></table>
</div>
<footer id='foot'>&nbsp;</footer>
<script>
const COLORS={BLOCKED:'#1f9d55',ALLOWED:'#e3342f',EXPLOITED:'#b91c1c',APP_ERROR:'#b08900',UNKNOWN:'#6b7280'};
let seen=new Set(), firstLoad=true, allRecent=[], pageSize=25, pageIndex=0;
function el(tag,txt,cls){const e=document.createElement(tag);if(txt!==undefined)e.textContent=txt;if(cls)e.className=cls;return e;}
function setNum(id,val){const e=document.getElementById(id);if(e.textContent!=String(val)){e.textContent=val;e.classList.remove('bump');void e.offsetWidth;e.classList.add('bump');}}
function barCell(pct){const td=el('td');const bar=el('div',undefined,'bar');const fill=el('div',undefined,'fill');fill.style.width=pct+'%';const sp=el('span',pct+'%');bar.appendChild(fill);bar.appendChild(sp);td.appendChild(bar);return td;}
function fillBreak(tbodyId,data,cols){const tb=document.getElementById(tbodyId);tb.innerHTML='';if(!data.length){const tr=el('tr');const td=el('td','Belum ada data');td.colSpan=cols;td.style.textAlign='center';td.style.color='#888';tr.appendChild(td);tb.appendChild(tr);return;}
 data.forEach(d=>{const tr=el('tr');if(cols===6){tr.appendChild(el('td',d.path));tr.appendChild(el('td',d.param));}else{tr.appendChild(el('td',d.label));}
  const b=el('td',d.blocked);b.className='r';const l=el('td',d.lolos);l.className='r';const t=el('td',d.total);t.className='r';
  tr.appendChild(b);tr.appendChild(l);tr.appendChild(t);tr.appendChild(barCell(d.pct));tb.appendChild(tr);});}
function renderRecent(){const tb=document.getElementById('t_recent');tb.innerHTML='';
 const totalPages=Math.max(1,Math.ceil(allRecent.length/pageSize));
 if(pageIndex>totalPages-1)pageIndex=totalPages-1; if(pageIndex<0)pageIndex=0;
 const start=pageIndex*pageSize;const slice=allRecent.slice(start,start+pageSize);
 document.getElementById('pageInfo').textContent='Halaman '+(pageIndex+1)+' / '+totalPages+'  ('+allRecent.length+' serangan)';
 document.getElementById('prev').disabled=(pageIndex<=0);
 document.getElementById('next').disabled=(pageIndex>=totalPages-1);
 if(!slice.length){const tr=el('tr');const td=el('td','Belum ada data serangan. Jalankan attacker_bot.py terlebih dahulu.');td.colSpan=8;td.style.textAlign='center';td.style.color='#888';tr.appendChild(td);tb.appendChild(tr);return;}
 let nc=0;
 slice.forEach(r=>{const tr=el('tr');const isNew=!seen.has(r.id);
  if(isNew&&!firstLoad&&pageIndex===0){tr.className='atk';tr.style.setProperty('--sc',COLORS[r.result]||'#6b7280');tr.style.animationDelay=(Math.min(nc,20)*0.08)+'s';nc++;}
  tr.appendChild(el('td',r.time));
  const st=el('td');const pill=el('span',r.result,'pill');pill.style.background=COLORS[r.result]||'#6b7280';st.appendChild(pill);tr.appendChild(st);
  tr.appendChild(el('td',r.source));tr.appendChild(el('td',r.category));tr.appendChild(el('td',r.target));tr.appendChild(el('td',r.param));
  const pl=el('td');pl.appendChild(el('code',r.payload,'pl'));tr.appendChild(pl);
  const c=el('td',r.code);c.className='r';tr.appendChild(c);tb.appendChild(tr);});
 allRecent.forEach(r=>seen.add(r.id));firstLoad=false;}
async function tick(){try{const res=await fetch('/api',{cache:'no-store'});const d=await res.json();
  setNum('c_total',d.total);setNum('c_blocked',d.blocked);setNum('c_lolos',d.lolos);setNum('c_rate',d.block_rate+'%');
  fillBreak('t_src',d.by_source,5);fillBreak('t_cat',d.by_category,5);fillBreak('t_tp',d.by_target,6);
  allRecent=d.recent;renderRecent();
  document.getElementById('upd').textContent='diperbarui '+new Date().toLocaleTimeString('id-ID');
  document.getElementById('foot').textContent='APP_ERROR (aplikasi error 500): '+d.app_error+'  ·  halaman ini hanya dapat diakses dari laptop ini (127.0.0.1)';
 }catch(e){document.getElementById('upd').textContent='menunggu data...';}}
document.getElementById('pageSize').addEventListener('change',function(){pageSize=parseInt(this.value,10);pageIndex=0;renderRecent();});
document.getElementById('prev').addEventListener('click',function(){if(pageIndex>0){pageIndex--;renderRecent();}});
document.getElementById('next').addEventListener('click',function(){pageIndex++;renderRecent();});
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
    print(f"[dashboard] serving on :{PORT}, reading {DATA_FILE}")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
