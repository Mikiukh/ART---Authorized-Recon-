# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import requests
from bs4 import BeautifulSoup
from art.core.models import Finding

def scan_fingerprint(url: str, timeout=8):
    findings, fp = [], {}
    try:
        r = requests.get(url, timeout=timeout, allow_redirects=True, headers={"User-Agent":"ART-MOB-Fingerprint/7.0"})
        fp["final_url"] = r.url
        fp["status"] = r.status_code
        fp["server"] = r.headers.get("Server")
        fp["x_powered_by"] = r.headers.get("X-Powered-By")
        fp["cookies"] = [c.name for c in r.cookies]
        soup = BeautifulSoup(r.text, "html.parser")
        gen = soup.find("meta", attrs={"name":"generator"})
        if gen:
            fp["generator"] = gen.get("content")
        text = r.text.lower()[:200000]
        tech = []
        for name, marker in [("WordPress","wp-content"),("React","react"),("Vue","vue"),("Next.js","__next"),("Laravel","laravel"),("Django","csrfmiddlewaretoken"),("Cloudflare","cloudflare")]:
            if marker.lower() in text or marker.lower() in str(r.headers).lower():
                tech.append(name)
        fp["possible_tech"] = sorted(set(tech))
        if fp.get("server"):
            findings.append(Finding("Servidor exposto no fingerprint", "LOW", "Fingerprint", r.url, "O header Server revela tecnologia.", "Reduza banners de versão quando possível.", f"Server: {fp.get('server')}", confidence="high").to_dict())
        if fp.get("x_powered_by"):
            findings.append(Finding("X-Powered-By exposto", "LOW", "Fingerprint", r.url, "X-Powered-By revela stack/framework.", "Remova X-Powered-By.", f"X-Powered-By: {fp.get('x_powered_by')}", confidence="high").to_dict())
    except Exception as exc:
        findings.append(Finding("Falha no fingerprint", "LOW", "Fingerprint", url, "Não foi possível coletar fingerprint.", "Verifique URL/conectividade.", str(exc), confidence="high").to_dict())
    return {"type":"fingerprint","target":url,"fingerprint":fp,"findings":findings,"watermark":"MOB"}
