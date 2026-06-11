# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from urllib.parse import urlparse, urljoin
from typing import List
import requests
from bs4 import BeautifulSoup
from art.core.models import Finding
from art.core.web_utils import finding, make_baselines, classify_path_response, load_default_paths, KIND_MAP

SECURITY_HEADERS = {"Content-Security-Policy": ("MEDIUM", "Ajuda a reduzir impacto de XSS."), "X-Frame-Options": ("LOW", "Ajuda contra clickjacking."), "X-Content-Type-Options": ("LOW", "Evita MIME sniffing."), "Referrer-Policy": ("LOW", "Controla vazamento via Referer."), "Permissions-Policy": ("LOW", "Restringe recursos do navegador.")}

def scan_url(url: str, skip_sensitive_paths=False, skip_headers=False, skip_cookies=False, skip_forms=False, verify_paths_deep=False, timeout=8):
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("A URL precisa começar com http:// ou https://")
    findings: List[Finding] = []
    session = requests.Session()
    session.headers.update({"User-Agent": "ART-MOB-V7/7.0 (authorized security audit)"})
    inventory = []
    try:
        response = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        findings.append(finding("Falha ao acessar URL", "HIGH", "Connectivity", url, "A ART não conseguiu acessar o alvo.", "Verifique URL e conectividade.", str(exc), "high"))
        return {"type": "web", "target": url, "status_code": None, "inventory": inventory, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
    final_url = response.url
    if urlparse(final_url).scheme != "https":
        findings.append(finding("Site não está usando HTTPS", "HIGH", "Transport", final_url, "HTTP pode expor tráfego e credenciais.", "Ative HTTPS e redirecione HTTP para HTTPS.", f"URL final: {final_url}", "high"))
    if not skip_headers:
        for header, (severity, reason) in SECURITY_HEADERS.items():
            if header not in response.headers:
                findings.append(finding(f"Header ausente: {header}", severity, "Headers", final_url, f"O header {header} não foi encontrado. {reason}", f"Configure {header}.", "Header não presente.", "high"))
        for h in ["Server", "X-Powered-By"]:
            if response.headers.get(h):
                findings.append(finding(f"Tecnologia exposta em {h}", "LOW", "Information Disclosure", final_url, f"O header {h} revela tecnologia.", "Remova ou reduza headers que revelam stack.", f"{h}: {response.headers.get(h)}", "high"))
        if response.headers.get("Access-Control-Allow-Origin") == "*":
            findings.append(finding("CORS aberto para qualquer origem", "MEDIUM", "CORS", final_url, "CORS '*' pode ser perigoso.", "Defina origens confiáveis explicitamente.", "Access-Control-Allow-Origin: *", "high"))
    if not skip_cookies:
        for cookie in response.cookies:
            if urlparse(final_url).scheme == "https" and not cookie.secure:
                findings.append(finding(f"Cookie sem Secure: {cookie.name}", "MEDIUM", "Cookies", final_url, "Cookie sem Secure pode trafegar inseguro.", "Configure Secure=True.", f"Cookie: {cookie.name}", "medium"))
            rest = {k.lower(): v for k, v in getattr(cookie, "_rest", {}).items()}
            if "httponly" not in rest:
                findings.append(finding(f"Cookie sem HttpOnly aparente: {cookie.name}", "LOW", "Cookies", final_url, "Cookie pode ser acessado por JS em caso de XSS.", "Configure HttpOnly=True.", f"Cookie: {cookie.name}", "medium"))
    if not skip_forms and "text/html" in response.headers.get("Content-Type", "").lower():
        soup = BeautifulSoup(response.text, "html.parser")
        for i, form in enumerate(soup.find_all("form"), start=1):
            names = " ".join([(inp.get("name") or "") for inp in form.find_all("input")]).lower()
            method = (form.get("method") or "get").lower()
            if method == "post" and "csrf" not in names and "_token" not in names:
                findings.append(finding(f"Formulário POST sem token CSRF aparente #{i}", "MEDIUM", "Forms", final_url, "Form sem token CSRF aparente.", "Adicione proteção CSRF.", f"Form action: {form.get('action')}", "medium"))
    if not skip_sensitive_paths:
        baselines = make_baselines(session, final_url, timeout=timeout, deep=verify_paths_deep)
        for path in load_default_paths():
            kind = KIND_MAP.get(path, "unknown")
            target = urljoin(final_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = session.get(target, timeout=timeout, allow_redirects=False)
                inventory.append({"url": target, "path": path, "status": r.status_code, "kind": kind, "content_type": r.headers.get("Content-Type", "")})
                item = classify_path_response(path, kind, r, baselines, verify_paths_deep)
                if item:
                    findings.append(item)
            except requests.RequestException:
                inventory.append({"url": target, "path": path, "error": "request failed", "kind": kind})
    return {"type": "web", "target": url, "final_url": final_url, "status_code": response.status_code, "inventory": inventory, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
