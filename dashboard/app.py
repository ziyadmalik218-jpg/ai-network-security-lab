import os, json, html
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from urllib.parse import urlparse
from http.server import BaseHTTPRequestHandler, HTTPServer

DATA_FILE = os.getenv("LOG_FILE", "/data/attack_results.jsonl")
PORT = int(os.getenv("DASH_PORT", "8050"))
TZ_OFFSET_HOURS = int(os.getenv("TZ_OFFSET_HOURS", "7"))  # WIB = UTC+7

STATUS_COLORS = {
    "BLOCKED": "#1f9d55", "ALLOWED": "#e3342f", "EXPLOITED": "#b91c1c",
    "APP_ERROR": "#b08900", "UNKNOWN": "#6b7280",
}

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
    """Timestamp dicatat attacker dalam UTC; tampilkan dalam WIB."""
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S") + timedelta(hours=TZ_OFFSET_HOURS)
        return dt.strftime("%d/%m %H:%M:%S")
    except Exception:
        return ts or ""

def target_path(r):
    try:
        p = urlparse(r.get("url", "")).path
        return p or "/"
    except Exception:
        return "/"

def build_page():
    rows = load_rows()
    total = len(rows)
    status_count = Counter(r.get("result", "UNKNOWN") for r in rows)
    blocked = status_count.get("BLOCKED", 0)
    allowed = status_count.get("ALLOWED", 0)
    exploited = status_count.get("EXPLOITED", 0)
    app_err = status_count.get("APP_ERROR", 0)
    block_rate = (blocked / total * 100) if total else 0

    by_cat = defaultdict(lambda: Counter())
    for r in rows:
        by_cat[r.get("category", "-")][r.get("result", "UNKNOWN")] += 1

    cat_rows = ""
    for cat in sorted(by_cat):
        c = by_cat[cat]
        tot = sum(c.values())
        b = c.get("BLOCKED", 0)
        pct = (b / tot * 100) if tot else 0
        cat_rows += (
            f"<tr><td>{html.escape(cat)}</td>"
            f"<td style='text-align:right'>{b}</td>"
            f"<td style='text-align:right'>{c.get('ALLOWED',0)+c.get('EXPLOITED',0)}</td>"
            f"<td style='text-align:right'>{tot}</td>"
            f"<td><div class='bar'><div class='fill' style='width:{pct:.0f}%'></div>"
            f"<span>{pct:.0f}%</span></div></td></tr>"
        )

    by_src = defaultdict(lambda: Counter())
    for r in rows:
        src = r.get("source") or ("agentic" if r.get("mutated") else "baseline")
        by_src[src][r.get("result", "UNKNOWN")] += 1

    SRC_LABEL = {"baseline": "Baseline (payload dasar)", "agentic": "Agentic (variasi AI)"}
    src_rows = ""
    for src in sorted(by_src):
        c = by_src[src]
        tot = sum(c.values())
        b = c.get("BLOCKED", 0)
        lolos = c.get("ALLOWED", 0) + c.get("EXPLOITED", 0)
        pct = (b / tot * 100) if tot else 0
        src_rows += (
            f"<tr><td>{html.escape(SRC_LABEL.get(src, src))}</td>"
            f"<td style='text-align:right'>{b}</td>"
            f"<td style='text-align:right'>{lolos}</td>"
            f"<td style='text-align:right'>{tot}</td>"
            f"<td><div class='bar'><div class='fill' style='width:{pct:.0f}%'></div>"
            f"<span>{pct:.0f}%</span></div></td></tr>"
        )
    if not src_rows:
        src_rows = "<tr><td colspan='5' style='text-align:center;color:#888'>Belum ada data.</td></tr>"

    by_tp = defaultdict(lambda: Counter())
    for r in rows:
        key = (target_path(r), r.get("param", "-"))
        by_tp[key][r.get("result", "UNKNOWN")] += 1

    tp_rows = ""
    for (path, param) in sorted(by_tp):
        c = by_tp[(path, param)]
        tot = sum(c.values())
        b = c.get("BLOCKED", 0)
        lolos = c.get("ALLOWED", 0) + c.get("EXPLOITED", 0)
        pct = (b / tot * 100) if tot else 0
        tp_rows += (
            f"<tr><td>{html.escape(path)}</td>"
            f"<td>{html.escape(str(param))}</td>"
            f"<td style='text-align:right'>{b}</td>"
            f"<td style='text-align:right'>{lolos}</td>"
            f"<td style='text-align:right'>{tot}</td>"
            f"<td><div class='bar'><div class='fill' style='width:{pct:.0f}%'></div>"
            f"<span>{pct:.0f}%</span></div></td></tr>"
        )
    if not tp_rows:
        tp_rows = "<tr><td colspan='6' style='text-align:center;color:#888'>Belum ada data.</td></tr>"

    recent = rows[-25:][::-1]
    rec_rows = ""
    for r in recent:
        st = r.get("result", "UNKNOWN")
        color = STATUS_COLORS.get(st, "#6b7280")
        src = r.get("source") or ("agentic" if r.get("mutated") else "baseline")
        src_short = "Agentic" if src == "agentic" else "Baseline"
        rec_rows += (
            f"<tr><td>{html.escape(to_local(str(r.get('timestamp',''))))}</td>"
            f"<td><span class='pill' style='background:{color}'>{html.escape(st)}</span></td>"
            f"<td>{html.escape(src_short)}</td>"
            f"<td>{html.escape(str(r.get('category','')))}</td>"
            f"<td>{html.escape(target_path(r))}</td>"
            f"<td>{html.escape(str(r.get('param','')))}</td>"
            f"<td style='text-align:right'>{html.escape(str(r.get('status_code','')))}</td></tr>"
        )
    if not rows:
        rec_rows = "<tr><td colspan='7' style='text-align:center;color:#888'>Belum ada data serangan. Jalankan attacker_bot.py terlebih dahulu.</td></tr>"

    return f"""<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>
<meta name='viewport' content='width=device-width, initial-scale=1'>
<meta http-equiv='refresh' content='5'>
<title>Attacker Dashboard</title>
<style>
 body{{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:0;background:#0f172a;color:#e2e8f0}}
 header{{background:#172d45;padding:18px 28px;border-bottom:3px solid #fbb040}}
 header h1{{margin:0;font-size:20px}} header span{{color:#94a3b8;font-size:13px}}
 .wrap{{padding:24px 28px;max-width:1000px;margin:0 auto}}
 .cards{{display:flex;gap:16px;flex-wrap:wrap;margin-bottom:28px}}
 .card{{background:#1e293b;border-radius:12px;padding:18px 22px;flex:1;min-width:150px}}
 .card .num{{font-size:34px;font-weight:700}} .card .lbl{{color:#94a3b8;font-size:13px;margin-top:4px}}
 h2{{font-size:15px;color:#cbd5e1;margin:26px 0 10px}}
 table{{width:100%;border-collapse:collapse;background:#1e293b;border-radius:12px;overflow:hidden}}
 th,td{{padding:9px 12px;font-size:13px;border-bottom:1px solid #334155;text-align:left}}
 th{{background:#273449;color:#94a3b8;font-weight:600}}
 .bar{{position:relative;background:#334155;border-radius:6px;height:18px;min-width:120px}}
 .bar .fill{{background:#1f9d55;height:100%;border-radius:6px}}
 .bar span{{position:absolute;top:0;left:8px;font-size:11px;line-height:18px}}
 .pill{{color:#fff;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}}
 footer{{color:#64748b;font-size:12px;text-align:center;padding:18px}}
</style></head><body>
<header><h1>Attacker Dashboard &mdash; AI-Enhanced Network Defense</h1>
<span>Menyegarkan otomatis tiap 5 detik &middot; waktu dalam WIB &middot; sumber: hasil serangan attacker</span></header>
<div class='wrap'>
 <div class='cards'>
  <div class='card'><div class='num'>{total}</div><div class='lbl'>Total serangan</div></div>
  <div class='card'><div class='num' style='color:#1f9d55'>{blocked}</div><div class='lbl'>Diblokir WAF (403)</div></div>
  <div class='card'><div class='num' style='color:#e3342f'>{allowed+exploited}</div><div class='lbl'>Lolos</div></div>
  <div class='card'><div class='num' style='color:#fbb040'>{block_rate:.0f}%</div><div class='lbl'>Tingkat blokir</div></div>
 </div>
 <h2>Baseline vs Agentic (AI)</h2>
 <table><tr><th>Sumber serangan</th><th style='text-align:right'>Diblokir</th><th style='text-align:right'>Lolos</th><th style='text-align:right'>Total</th><th>Tingkat blokir</th></tr>{src_rows}</table>
 <h2>Per jenis serangan</h2>
 <table><tr><th>Jenis</th><th style='text-align:right'>Diblokir</th><th style='text-align:right'>Lolos</th><th style='text-align:right'>Total</th><th>Tingkat blokir</th></tr>{cat_rows}</table>
 <h2>Per sasaran dan parameter</h2>
 <table><tr><th>Sasaran (URL)</th><th>Parameter</th><th style='text-align:right'>Diblokir</th><th style='text-align:right'>Lolos</th><th style='text-align:right'>Total</th><th>Tingkat blokir</th></tr>{tp_rows}</table>
 <h2>25 serangan terakhir</h2>
 <table><tr><th>Waktu (WIB)</th><th>Status</th><th>Sumber</th><th>Jenis</th><th>Sasaran (URL)</th><th>Parameter</th><th style='text-align:right'>Kode</th></tr>{rec_rows}</table>
</div>
<footer>APP_ERROR (aplikasi error 500): {app_err} &middot; halaman ini hanya dapat diakses dari laptop ini (127.0.0.1)</footer>
</body></html>"""

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path not in ("/", "/index.html"):
            self.send_response(404); self.end_headers(); return
        body = build_page().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    print(f"[dashboard] serving on :{PORT}, reading {DATA_FILE}")
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
