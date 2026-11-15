import os
import json
import random
import argparse
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from payloads import BASE_PAYLOADS, VALIDATION_PATTERNS, EVASION_HINTS
from attacker_bot import send_payload, load_targets

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434/api/generate")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen2.5:1.5b")
AGENT_MEMORY_FILE = os.getenv("AGENT_MEMORY_FILE", "/data/agent_memory.jsonl")
MAX_ITERATIONS = int(os.getenv("MAX_ITERATIONS", "5"))
OLLAMA_TIMEOUT = int(os.getenv("OLLAMA_TIMEOUT", "60"))


def load_memory(category, limit=10):
    if not os.path.exists(AGENT_MEMORY_FILE):
        return []
    entries = []
    with open(AGENT_MEMORY_FILE) as f:
        for line in f:
            try:
                e = json.loads(line)
                if e.get("category") == category:
                    entries.append(e)
            except json.JSONDecodeError:
                continue
    return entries[-limit:]


def save_memory(entry):
    os.makedirs(os.path.dirname(AGENT_MEMORY_FILE), exist_ok=True)
    with open(AGENT_MEMORY_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")


def validate_mutation(original, mutated, category):
    mutated = mutated.strip().strip("`").strip()
    if not mutated or len(mutated) < 2 or len(mutated) > 500:
        return original, False
    pattern = VALIDATION_PATTERNS.get(category)
    if pattern and not pattern.search(mutated):
        return original, False
    return mutated, True


def agent_plan(category, base_payload, history):
    history_summary = "\n".join(
        f"- payload: {h['payload']!r} -> result: {h['result']}"
        + (f" | LEAK: {h['leaked_value']}" if h.get("sqli_confirmed") else "")
        for h in history
    ) or "(belum ada percobaan sebelumnya)"

    prompt = f"""Kamu adalah asisten pentest yang membantu menguji ketahanan aplikasi web.
Kategori serangan: {category}
Payload dasar: {base_payload}
Riwayat percobaan sebelumnya:
{history_summary}

Petunjuk teknik evasion: {EVASION_HINTS.get(category, "")}

Buat SATU variasi payload baru yang kemungkinan besar belum dicoba dan punya peluang lebih tinggi untuk berhasil.
Balas HANYA dengan payload-nya saja, tanpa penjelasan.
"""
    try:
        resp = requests.post(
            OLLAMA_URL,
            json={"model": OLLAMA_MODEL, "prompt": prompt, "stream": False,
                  "options": {"temperature": 0.9}},
            timeout=OLLAMA_TIMEOUT,
        )
        resp.raise_for_status()
        raw = resp.json().get("response", "")
    except requests.RequestException as e:
        print(f"[agentic] Ollama error: {e}")
        return base_payload

    lines = [l.strip() for l in raw.splitlines() if l.strip()]
    return max(lines, key=len) if lines else base_payload


def run_agentic_cycle(target, param, category, max_iterations=MAX_ITERATIONS):
    base_payload = random.choice(BASE_PAYLOADS[category])

    entry0 = send_payload(target, param, base_payload, category, mutated=False)
    save_memory({**entry0, "iteration": 0})
    print(f"[iter 0 | baseline] {entry0['result']} -> {base_payload!r}")
    if entry0["result"] == "ALLOWED" or entry0.get("sqli_confirmed"):
        print("[agentic] Baseline langsung berhasil, tidak perlu mutasi LLM.")
        return entry0

    for i in range(1, max_iterations + 1):
        history = load_memory(category)
        raw_mutation = agent_plan(category, base_payload, history)
        payload, is_valid = validate_mutation(base_payload, raw_mutation, category)

        entry = send_payload(target, param, payload, category, mutated=True, is_valid_mutation=is_valid)
        save_memory({**entry, "iteration": i})

        leak = f" | LEAK: {entry['leaked_value']}" if entry.get("sqli_confirmed") else ""
        print(f"[iter {i} | agentic] {entry['result']} -> {payload!r}{leak}")

        if entry["result"] == "ALLOWED" or entry.get("sqli_confirmed"):
            print(f"[agentic] Berhasil pada iterasi {i}.")
            return entry

    print("[agentic] Semua iterasi gagal menembus.")
    return None


def run_full_agentic_sweep(max_iterations=MAX_ITERATIONS):
    targets = load_targets()
    if not targets:
        print("[!] Tidak ada target. Jalankan `python attacker_bot.py --rescan` dulu.")
        return

    categories = list(BASE_PAYLOADS.keys())
    random.shuffle(categories)

    for category in categories:
        target_list = list(targets)
        random.shuffle(target_list)
        for target in target_list:
            params = list(target["params"])
            random.shuffle(params)
            for param in params:
                print(f"\n=== {category} -> {target['method']} {target['url']} (param={param}) ===")
                run_agentic_cycle(target, param, category, max_iterations)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--category", type=str, default=None)
    parser.add_argument("--iterations", type=int, default=MAX_ITERATIONS)
    parser.add_argument("--target-url", type=str, default=None)
    parser.add_argument("--param", type=str, default=None)
    parser.add_argument("--sweep", action="store_true", help="Jalankan ke semua target/kategori hasil scanning")
    args = parser.parse_args()

    if args.sweep or not args.category:
        run_full_agentic_sweep(max_iterations=args.iterations)
    else:
        targets = load_targets()
        target = next((t for t in targets if t["url"] == args.target_url), None) if args.target_url else None
        if not target and targets:
            target = random.choice(targets)
        param = args.param or random.choice(target["params"])
        run_agentic_cycle(target, param, args.category, max_iterations=args.iterations)
