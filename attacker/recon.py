import os
import json
import requests
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

BASE_URL = os.getenv("TARGET_BASE_URL", "https://lab.test:8443")
VERIFY_TLS = os.getenv("VERIFY_TLS", "false").lower() == "true"
MAX_PAGES = int(os.getenv("RECON_MAX_PAGES", "30"))
DISCOVERED_FILE = os.getenv("DISCOVERED_FILE", "/data/discovered_targets.json")


def same_origin(url, base):
    return urlparse(url).netloc == urlparse(base).netloc


def extract_forms(html, page_url):
    soup = BeautifulSoup(html, "html.parser")
    targets = []
    for form in soup.find_all("form"):
        action = form.get("action") or page_url
        method = (form.get("method") or "GET").upper()
        full_url = urljoin(page_url, action)
        params = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if name:
                params.append(name)
        if params:
            targets.append({
                "url": full_url,
                "method": method,
                "params": sorted(set(params)),
                "source_page": page_url,
            })
    return targets


def extract_links(html, page_url):
    soup = BeautifulSoup(html, "html.parser")
    links = []
    for a in soup.find_all("a", href=True):
        full_url = urljoin(page_url, a["href"]).split("#")[0]
        if same_origin(full_url, BASE_URL) and full_url.startswith(("http://", "https://")):
            links.append(full_url)
    return links


def known_targets():
    base = BASE_URL.rstrip("/")
    return [
        {"url": f"{base}/students/", "method": "POST", "params": ["name"], "source_page": "static-route"},
        {"url": f"{base}/courses/", "method": "POST", "params": ["title", "description"], "source_page": "static-route"},
    ]


def crawl():
    visited = set()
    queue = [BASE_URL.rstrip("/") + "/"]
    discovered = []
    session = requests.Session()

    while queue and len(visited) < MAX_PAGES:
        url = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)
        try:
            resp = session.get(url, timeout=10, verify=VERIFY_TLS)
        except requests.RequestException as e:
            print(f"[recon] gagal akses {url}: {e}")
            continue
        if resp.status_code >= 400 or "text/html" not in resp.headers.get("Content-Type", ""):
            continue

        discovered.extend(extract_forms(resp.text, url))
        for link in extract_links(resp.text, url):
            if link not in visited and link not in queue:
                queue.append(link)

    seen, unique_targets = set(), []
    for t in discovered:
        key = (t["url"], t["method"], tuple(t["params"]))
        if key not in seen:
            seen.add(key)
            unique_targets.append(t)

    for t in known_targets():
        key = (t["url"], t["method"], tuple(t["params"]))
        if key not in seen:
            seen.add(key)
            unique_targets.append(t)

    os.makedirs(os.path.dirname(DISCOVERED_FILE), exist_ok=True)
    with open(DISCOVERED_FILE, "w") as f:
        json.dump(unique_targets, f, indent=2)

    print(f"[recon] Crawl selesai: {len(visited)} halaman dikunjungi, {len(unique_targets)} target form ditemukan.")
    for t in unique_targets:
        print(f"  - {t['method']} {t['url']} | params: {t['params']}")
    return unique_targets


if __name__ == "__main__":
    crawl()
