import os
import json
import time
import hashlib
import requests

AUDIT_FILE    = os.getenv("AUDIT_FILE", "/waf-logs/audit.log")
OLLAMA_URL    = os.getenv("OLLAMA_URL", "http://ollama:11434/api/generate")
OLLAMA_MODEL  = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")
ANALYSIS_FILE = os.getenv("ANALYSIS_FILE", "/data/waf_analysis.jsonl")
POLL_INTERVAL = float(os.getenv("POLL_INTERVAL", "1"))


def make_id(tx, request, messages):
    base = "{}|{}|{}|{}".format(
        tx.get("id", ""), tx.get("time_stamp", ""), request.get("uri", ""),
        ",".join(str(m.get("details", {}).get("ruleId", "")) for m in messages),
    )
    return hashlib.sha1(base.encode("utf-8")).hexdigest()[:16]


def load_seen():
    seen = set()
    if os.path.exists(ANALYSIS_FILE):
        with open(ANALYSIS_FILE, encoding="utf-8") as f:
            for line in f:
                try:
                    seen.add(json.loads(line)["event_id"])
                except Exception:
                    pass
    return seen


def parse_transaction(line):
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    tx       = data.get("transaction", {})
    request  = data.get("request", {}) or tx.get("request", {})
    response = data.get("response", {}) or tx.get("response", {})
    messages = data.get("messages", []) or []

    uri = request.get("uri", "")
    if "/healthz" in uri:
        return None

    http_code = response.get("http_code") or response.get("status")
    if not messages and http_code not in (403, 406):
        return None

    rules = []
    for m in messages[:6]:
        d = m.get("details", {})
        rules.append({
            "ruleId": d.get("ruleId", ""),
            "msg": m.get("message", ""),
            "data": (d.get("data", "") or "")[:160],
        })

    return {
        "event_id": make_id(tx, request, messages),
        "client_ip": tx.get("client_ip", ""),
        "method": request.get("method", ""),
        "uri": uri,
        "http_code": http_code,
        "rules": rules,
    }


def build_prompt(ev):
    rules_txt = "\n".join(
        "- rule {} : {} (match: {})".format(r["ruleId"], r["msg"], r["data"])
        for r in ev["rules"]
    ) or "(tidak ada aturan spesifik, hanya kode blokir)"
    return (
        "Kamu adalah analis keamanan WAF. Analisis satu kejadian serangan web berikut.\n\n"
        "IP sumber : {ip}\nPermintaan: {method} {uri}\nKode HTTP : {code}\n"
        "Aturan OWASP CRS yang terpicu:\n{rules}\n\n"
        "Jawab HANYA dalam JSON dengan kunci berikut:\n"
        '{{"kategori": "<jenis serangan singkat>", "risiko": "<Rendah|Sedang|Tinggi>", '
        '"ringkasan": "<1-2 kalimat>", "rekomendasi": "<1 kalimat mitigasi>"}}'
    ).format(ip=ev["client_ip"], method=ev["method"], uri=ev["uri"],
             code=ev["http_code"], rules=rules_txt)


def ask_llm(ev):
    payload = {"model": OLLAMA_MODEL, "prompt": build_prompt(ev),
               "stream": False, "format": "json", "options": {"temperature": 0.2}}
    raw = ""
    try:
        resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
        raw = resp.json().get("response", "").strip()
        return json.loads(raw)
    except Exception as e:
        return {"kategori": "", "risiko": "", "ringkasan": "",
                "rekomendasi": "", "error": str(e), "raw": raw}


def main():
    os.makedirs(os.path.dirname(ANALYSIS_FILE), exist_ok=True)
    seen = load_seen()
    offset = 0
    print("[llm-waf] mulai; baca {}; {} event sudah dianalisis".format(AUDIT_FILE, len(seen)), flush=True)

    out = open(ANALYSIS_FILE, "a", encoding="utf-8")
    while True:
        try:
            if os.path.exists(AUDIT_FILE):
                size = os.path.getsize(AUDIT_FILE)
                if size < offset:
                    offset = 0
                with open(AUDIT_FILE, "r", encoding="utf-8", errors="ignore") as f:
                    f.seek(offset)
                    while True:
                        start = f.tell()
                        line = f.readline()
                        if not line:
                            break
                        if not line.endswith("\n"):
                            f.seek(start)
                            break
                        offset = f.tell()
                        ev = parse_transaction(line.strip())
                        if ev is None or ev["event_id"] in seen:
                            continue
                        analysis = ask_llm(ev)
                        out.write(json.dumps({**ev, "analysis": analysis}, ensure_ascii=False) + "\n")
                        out.flush()
                        seen.add(ev["event_id"])
                        print("[llm-waf] {} {} -> {} / {}".format(
                            ev["method"], ev["uri"],
                            analysis.get("kategori", "?"), analysis.get("risiko", "?")), flush=True)
            time.sleep(POLL_INTERVAL)
        except Exception as e:
            print("[llm-waf] error: {}".format(e), flush=True)
            time.sleep(3)


if __name__ == "__main__":
    main()