import os
import re
import json
import time
import hashlib
import docker
import requests

UNBLOCKED_FILE = os.getenv("UNBLOCKED_FILE", "/data/unblocked_payloads.jsonl")
RULES_FILE     = os.getenv("RULES_FILE", "/rules/zzz-auto-learn.conf")
STATE_FILE     = os.getenv("STATE_FILE", "/data/autolearn_state.json")
OLLAMA_URL     = os.getenv("OLLAMA_URL", "http://ollama:11434/api/generate")
OLLAMA_MODEL   = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")
WAF_CONTAINER  = os.getenv("WAF_CONTAINER", "lab-waf")
AUTO_RELOAD    = os.getenv("AUTO_RELOAD", "true").lower() == "true"
POLL_INTERVAL  = float(os.getenv("POLL_INTERVAL", "10"))
START_ID       = int(os.getenv("START_ID", "1000000"))


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"done": [], "next_id": START_ID}


def save_state(state):
    os.makedirs(os.path.dirname(STATE_FILE), exist_ok=True)
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f)


def payload_hash(rec):
    base = "{}|{}".format(rec.get("category", ""), rec.get("payload", ""))
    return hashlib.sha1(base.encode("utf-8")).hexdigest()[:16]


def read_unblocked():
    rows = []
    if not os.path.exists(UNBLOCKED_FILE):
        return rows
    with open(UNBLOCKED_FILE, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows


def ask_llm_for_regex(rec):
    prompt = (
        "Kamu ahli WAF ModSecurity. Sebuah payload serangan berhasil LOLOS dari WAF.\n"
        "Buat SATU pola regex (PCRE) yang mendeteksi payload ini DAN variasi sejenisnya, "
        "tanpa terlalu longgar agar tidak memblokir trafik normal.\n\n"
        "Jenis serangan: {cat}\n"
        "Payload lolos : {payload}\n\n"
        'Jawab HANYA JSON: {{"regex": "<pola PCRE>", "deskripsi": "<penjelasan singkat>"}}'
    ).format(cat=rec.get("category", ""), payload=rec.get("payload", ""))

    payload = {
        "model": OLLAMA_MODEL,
        "prompt": prompt,
        "stream": False,
        "format": "json",
        "options": {"temperature": 0.2},
    }
    resp = requests.post(OLLAMA_URL, json=payload, timeout=120)
    data = json.loads(resp.json().get("response", "").strip())
    return data.get("regex", "").strip(), data.get("deskripsi", "").strip()


def valid_regex(pattern):
    if not pattern or len(pattern) < 2:
        return False
    if '"' in pattern or "\n" in pattern or "\r" in pattern:
        return False
    try:
        re.compile(pattern)
        return True
    except re.error:
        return False


def pattern_from_payload(payload):
    p = re.escape((payload or "").strip())
    p = p.replace('"', r"\x22").replace("\n", " ").replace("\r", " ")
    return p[:200]


def build_rule(rule_id, rec, regex, desc):
    rx = regex.replace("\n", " ").replace("\r", " ")
    cat = rec.get("category", "unknown")
    payload = rec.get("payload", "")[:80].replace("\n", " ").replace("\r", " ")
    return (
        "\n# [auto-learn] kategori=%s payload=%s\n"
        "SecRule ARGS|ARGS_NAMES|REQUEST_URI|REQUEST_BODY \"@rx (?i)%s\" "
        "\"id:%d,phase:2,deny,status:403,log,t:none,t:urlDecodeUni,msg:'Auto-learn (%s)',tag:'auto-learn'\"\n"
        % (cat, payload, rx, rule_id, cat)
    )


def reload_waf(client):
    try:
        c = client.containers.get(WAF_CONTAINER)
        test = c.exec_run("nginx -t")
        if test.exit_code != 0:
            print("[auto-learn] nginx -t GAGAL, reload dibatalkan:\n"
                  + test.output.decode(errors="ignore"), flush=True)
            return
        c.exec_run("nginx -s reload")
        print("[auto-learn] WAF di-reload.", flush=True)
    except Exception as e:
        print("[auto-learn] gagal reload WAF: {}".format(e), flush=True)


def main():
    os.makedirs(os.path.dirname(RULES_FILE), exist_ok=True)
    if not os.path.exists(RULES_FILE):
        open(RULES_FILE, "w", encoding="utf-8").close()

    state = load_state()
    client = docker.from_env() if AUTO_RELOAD else None
    print("[auto-learn] mulai; {} payload sudah diproses".format(len(state["done"])), flush=True)

    while True:
        try:
            added = 0
            for rec in read_unblocked():
                h = payload_hash(rec)
                if h in state["done"]:
                    continue

                payload = rec.get("payload", "")
                try:
                    regex, desc = ask_llm_for_regex(rec)
                except Exception as e:
                    print("[auto-learn] LLM error: {}".format(e), flush=True)
                    regex, desc = "", ""

                # pakai regex LLM hanya jika valid DAN benar-benar cocok dengan payload yang lolos
                ok = valid_regex(regex)
                if ok:
                    try:
                        ok = re.search(regex, payload, re.IGNORECASE) is not None
                    except re.error:
                        ok = False
                if not ok:
                    regex = pattern_from_payload(payload)   # cadangan: pola literal (dijamin cocok)
                    desc = desc or "pola literal dari payload lolos"

                if not valid_regex(regex):
                    print("[auto-learn] tidak bisa membuat aturan utk: {!r}".format(payload), flush=True)
                    state["done"].append(h)
                    continue

                rule = build_rule(state["next_id"], rec, regex, desc)
                with open(RULES_FILE, "a", encoding="utf-8") as f:
                    f.write(rule)

                print("[auto-learn] +rule id={} ({}) rx=(?i){}".format(
                    state["next_id"], rec.get("category", ""), regex), flush=True)

                state["next_id"] += 1
                state["done"].append(h)
                added += 1

            if added:
                save_state(state)
                if AUTO_RELOAD and client:
                    reload_waf(client)

            time.sleep(POLL_INTERVAL)

        except KeyboardInterrupt:
            break
        except Exception as e:
            print("[auto-learn] error: {}".format(e), flush=True)
            time.sleep(5)


if __name__ == "__main__":
    main()