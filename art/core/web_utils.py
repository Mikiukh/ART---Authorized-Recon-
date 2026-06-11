# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from pathlib import Path
from urllib.parse import urljoin
from typing import List, Optional
from difflib import SequenceMatcher
import random
import string
import requests
from bs4 import BeautifulSoup
from art.core.models import Finding

NOT_FOUND_MARKERS = ["404", "not found", "não encontrado", "nao encontrado", "página não encontrada", "pagina nao encontrada", "page not found", "não funcionando", "nao funcionando", "cannot get", "error 404", "essa página não existe", "this page could not be found", "rota não encontrada", "route not found", "não foi possível encontrar"]
ADMIN_MARKERS = ["admin", "dashboard", "painel", "control panel", "wp-admin", "administrator", "gerenciar"]
LOGIN_MARKERS = ["login", "entrar", "senha", "password", "username", "usuário", "usuario", "sign in", "email"]
SECRET_MARKERS = ["api_key", "apikey", "secret", "token", "password", "passwd", "database_url", "private_key", "access_key", "client_secret", "db_password"]

KIND_MAP = {"/.env":"secret", "/.git/config":"git", "/config":"config", "/config.php":"config", "/backup.zip":"backup", "/db.sql":"database", "/database.sql":"database", "/phpinfo.php":"phpinfo", "/admin":"admin", "/admin/":"admin", "/login":"login", "/dashboard":"admin", "/painel":"admin", "/wp-admin":"admin", "/api":"api", "/api/users":"api", "/robots.txt":"info", "/sitemap.xml":"info", "/security.txt":"info", "/.well-known/security.txt":"info"}

def finding(title, severity, category, target, description, recommendation, evidence=None, confidence="medium"):
    return Finding(title, severity, category, target, description, recommendation, evidence=evidence, confidence=confidence)

def response_text(response):
    try:
        return response.text or ""
    except Exception:
        return ""

def title_of(html):
    try:
        soup = BeautifulSoup(html, "html.parser")
        if soup.title and soup.title.string:
            return soup.title.string.strip()
    except Exception:
        pass
    return ""

def body_sample(html, limit=320):
    try:
        soup = BeautifulSoup(html, "html.parser")
        return " ".join(soup.get_text(" ").split())[:limit]
    except Exception:
        return html[:limit]

def looks_not_found(text, title):
    joined = f"{title} {text[:1600]}".lower()
    return any(marker in joined for marker in NOT_FOUND_MARKERS)

def similar(a, b):
    a = " ".join(a.lower().split())[:5000]
    b = " ".join(b.lower().split())[:5000]
    if not a or not b:
        return 0.0
    return SequenceMatcher(None, a, b).ratio()

def random_missing_path():
    rand = "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(22))
    return f"/art-mob-missing-{rand}"

def has_login_form(html):
    try:
        soup = BeautifulSoup(html, "html.parser")
        for form in soup.find_all("form"):
            form_text = str(form).lower()
            if form.find("input", {"type": "password"}) is not None or any(marker in form_text for marker in LOGIN_MARKERS):
                return True
    except Exception:
        pass
    return False

def is_soft_404(response, baseline_texts, title, html, deep):
    if response.status_code in {404, 410}:
        return True
    if response.status_code in {401, 403}:
        return False
    if looks_not_found(html, title):
        return True
    try:
        if len(response.content or b"") < 25:
            return True
    except Exception:
        pass
    threshold = 0.74 if deep else 0.82
    for baseline in baseline_texts:
        if similar(html, baseline) >= threshold:
            return True
    return False

def make_baselines(session, base_url, timeout=8, deep=False):
    out = []
    for _ in range(4 if deep else 2):
        try:
            missing = session.get(urljoin(base_url.rstrip("/") + "/", random_missing_path().lstrip("/")), timeout=timeout, allow_redirects=False)
            out.append(response_text(missing))
        except requests.RequestException:
            pass
    return out

def classify_path_response(path, kind, response, baseline_texts, deep) -> Optional[Finding]:
    status = response.status_code
    html = response_text(response)
    title = title_of(html)
    lowered = html.lower()
    sample = body_sample(html)
    if status in {401, 403}:
        return finding(f"Caminho protegido detectado: {path}", "INFO", "Exposure", response.url, "A rota existe ou é reconhecida, mas está bloqueada por autenticação/permissão.", "Isso geralmente é positivo. Revise se o bloqueio é esperado e se há logs/rate limit.", f"HTTP {status}; título='{title}'", "high")
    if is_soft_404(response, baseline_texts, title, html, deep):
        return None
    if status >= 500:
        return finding(f"Erro de servidor ao acessar caminho: {path}", "LOW", "Reliability", response.url, "A rota gerou erro 5xx.", "Revise logs do servidor.", f"HTTP {status}; título='{title}'; amostra='{sample[:160]}'", "low")
    if kind in {"admin", "login"}:
        admin_evidence = any(m in f"{title} {sample}".lower() for m in ADMIN_MARKERS + LOGIN_MARKERS)
        login_form = has_login_form(html)
        if status in {200, 206, 301, 302, 307, 308} and (admin_evidence or login_form):
            severity = "MEDIUM" if kind == "admin" else "LOW"
            return finding("Área administrativa/login realmente detectada", severity, "Exposure", response.url, "A rota parece existir de verdade e apresenta sinais de painel ou login.", "Garanta autenticação forte, rate limit, MFA quando possível e logs de acesso.", f"HTTP {status}; título='{title}'; login_form={login_form}; amostra='{sample[:180]}'", "high" if login_form else "medium")
        return None
    if kind == "secret" and status in {200, 206} and any(marker in lowered for marker in SECRET_MARKERS):
        return finding(f"Arquivo sensível realmente acessível: {path}", "CRITICAL", "Exposure", response.url, "A resposta contém sinais de credenciais ou segredos.", "Remova o arquivo da webroot, rotacione credenciais e revise logs.", f"HTTP {status}; sinais de segredo encontrados; amostra='{sample[:180]}'", "high")
    signals = {"git":["[core]", "repositoryformatversion", "refs/heads", "gitdir"], "database":["create table", "insert into", "mysqldump", "postgresql database dump"], "backup":["pk\x03\x04", "backup", "zip", "rar", "7z"], "config":["db_", "database", "username", "password", "config", "<?php"], "phpinfo":["php version", "phpinfo()", "configuration", "loaded configuration file"]}.get(kind, [])
    if kind in {"git", "database", "backup", "config", "phpinfo"} and status in {200, 206} and any(s in lowered for s in signals):
        severity = "HIGH" if kind in {"git", "database", "config", "phpinfo"} else "MEDIUM"
        return finding(f"Caminho sensível confirmado: {path}", severity, "Exposure", response.url, "A rota respondeu com conteúdo realmente sensível.", "Remova ou bloqueie o recurso, restrinja por autenticação/IP e revise acessos.", f"HTTP {status}; tipo={kind}; título='{title}'; amostra='{sample[:180]}'", "high")
    if kind == "api" and status in {200, 206}:
        ct = response.headers.get("Content-Type", "").lower()
        if "json" in ct or response.text.strip().startswith(("{", "[")):
            return finding(f"Endpoint de API público detectado: {path}", "LOW", "API", response.url, "Endpoint JSON público encontrado.", "Verifique se não há dados sensíveis e se endpoints privados exigem autenticação.", f"HTTP {status}; Content-Type={ct}; amostra='{sample[:180]}'", "medium")
    if kind == "info" and status in {200, 206} and len(html.strip()) > 10:
        return finding(f"Arquivo informativo público: {path}", "INFO", "Information", response.url, "Arquivo informativo encontrado.", "Revise se o conteúdo é intencional e não revela informações sensíveis.", f"HTTP {status}; título='{title}'; amostra='{sample[:180]}'", "medium")
    if status in {200, 206}:
        return finding(f"Caminho acessível confirmado: {path}", "LOW", "Paths", response.url, "O caminho respondeu com conteúdo diferente de páginas inexistentes.", "Revise se esse caminho deve ser público.", f"HTTP {status}; título='{title}'; amostra='{sample[:180]}'", "medium")
    return None

def load_default_paths():
    p = Path(__file__).resolve().parent.parent / "data" / "default_paths.txt"
    if not p.exists():
        return ["/", "/admin", "/login", "/api"]
    return [x.strip() for x in p.read_text(encoding="utf-8").splitlines() if x.strip() and not x.startswith("#")]
