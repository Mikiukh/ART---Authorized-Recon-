# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from pathlib import Path
from typing import List, Dict, Any
from urllib.parse import urljoin, urlparse, quote
import json
import requests
from art.core.models import Finding
from art.core.web_utils import make_baselines, classify_path_response, KIND_MAP, title_of, body_sample
from art.core.safety import redact_text, redact_headers, summarize_json_keys

DEFAULT_DEEP_PATHS = [
    "/", "/admin", "/admin/", "/login", "/dashboard", "/painel", "/wp-admin",
    "/api", "/api/admin", "/api/users", "/api/user", "/api/user/details", "/api/user/assets",
    "/docs", "/swagger", "/swagger-ui", "/redoc", "/openapi.json", "/swagger.json", "/api-docs",
    "/robots.txt", "/sitemap.xml", "/security.txt", "/.well-known/security.txt",
    "/.env", "/.git/config", "/config", "/config.php", "/backup.zip", "/backup.sql", "/db.sql", "/database.sql", "/phpinfo.php",
]

# tRPC-like / RPC-like routes based on what we saw in DevTools. Safe GET only, no cookies/auth added.
RPC_NAMES = [
    "user.details", "user.assets", "user.getHasFirstRechargeAd", "bannerQuickEntryList",
    "mainMedia.list", "tenant.footerText", "vip.list", "activity.redPoint", "registerReward.doubleResult",
]
EMPTY_INPUT = quote(json.dumps({"json": {}}, separators=(",", ":")))
ACTIVITY_INPUT = quote(json.dumps({"json": {"activityIds": []}}, separators=(",", ":")))


def _finding(title, severity, category, target, description, recommendation, evidence=None, confidence="medium"):
    return Finding(title, severity, category, target, description, recommendation, evidence=evidence, confidence=confidence)


def _norm_base(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    p = urlparse(target)
    return f"{p.scheme}://{p.netloc}"


def _load_paths(paths: str = "", path_file: str = "") -> List[str]:
    items: List[str] = []
    if path_file:
        p = Path(path_file).expanduser()
        if p.exists():
            items.extend([x.strip() for x in p.read_text(encoding="utf-8", errors="ignore").splitlines() if x.strip() and not x.strip().startswith("#")])
    if paths:
        items.extend([x.strip() for x in paths.split(",") if x.strip()])
    if not items:
        items = DEFAULT_DEEP_PATHS[:]
    out = []
    for item in items:
        if not item.startswith("/"):
            item = "/" + item
        out.append(item)
    return sorted(set(out))


def _make_rpc_paths(rpc_names: str = "") -> List[str]:
    names = [x.strip() for x in rpc_names.split(",") if x.strip()] if rpc_names else RPC_NAMES
    paths = []
    for name in names:
        input_value = ACTIVITY_INPUT if name == "activity.redPoint" else EMPTY_INPUT
        paths.append(f"/{name}?input={input_value}")
    return paths


def _json_summary(response) -> Dict[str, Any]:
    ct = response.headers.get("Content-Type", "").lower()
    txt = response.text or ""
    if "json" not in ct and not txt.strip().startswith(("{", "[")):
        return {}
    try:
        data = response.json()
        return {"json_keys": summarize_json_keys(data, max_depth=4, max_items=60), "json_sample": redact_text(json.dumps(data, ensure_ascii=False), 500)}
    except Exception:
        return {"json_sample": redact_text(txt, 500)}


def _analyze_route_response(url: str, path: str, response, findings: List[Finding], origin: str = ""):
    text = response.text or ""
    lower = text.lower()
    status = response.status_code
    sample = redact_text(body_sample(text, 420), 420)
    if status in {200, 206}:
        high_sensitivity = [m for m in ["password", "passwd", "secret", "private_key", "database_url", "token", "bearer", "jwt", "authorization"] if m in lower]
        business_sensitivity = [m for m in ["balance", "saldo", "orderno", "firstrechargeamount", "firstrechargetime", "withdraw", "saque", "deposit", "cpf", "phone", "email", "useradrecords"] if m in lower]
        if high_sensitivity:
            findings.append(_finding(
                "Rota pública retornou sinais de segredo/autenticação",
                "HIGH",
                "Authorization",
                url,
                "A rota respondeu HTTP 200 sem credenciais adicionadas pela ART e contém termos de segredo/autenticação.",
                "Exija autenticação/autorização no backend, reduza o retorno e rotacione qualquer segredo real.",
                f"Sinais: {', '.join(sorted(set(high_sensitivity)))}; amostra={sample}",
                "medium",
            ))
        elif business_sensitivity:
            findings.append(_finding(
                "Rota pública retornou sinais de dados de usuário/negócio",
                "MEDIUM",
                "Authorization",
                url,
                "A rota respondeu HTTP 200 sem credenciais adicionadas pela ART e contém termos de saldo, pedido, recarga, saque, email ou telefone.",
                "Valide manualmente em janela sem login. Garanta que dados de usuário só retornem com sessão/token válido e autorização correta.",
                f"Sinais: {', '.join(sorted(set(business_sensitivity)))}; amostra={sample}",
                "medium",
            ))
    if status in {401, 403} and any(x in path.lower() for x in ["admin", "user", "asset", "withdraw", "details"]):
        findings.append(_finding(
            f"Rota sensível bloqueada/protegida: {path}",
            "INFO",
            "Authorization",
            url,
            "A rota sensível retornou 401/403, o que geralmente indica proteção por autenticação, autorização ou WAF.",
            "Mantenha logs, rate limit e validação no backend.",
            f"HTTP {status}",
            "high",
        ))


def scan_deep_routes(target: str, paths: str = "", path_file: str = "", rpc_names: str = "", origin: str = "https://evil-test.local", timeout: int = 8):
    base = _norm_base(target)
    session = requests.Session()
    session.headers.update({"User-Agent": "ART-MOB-V7-DeepRoutes/7.0"})
    findings: List[Finding] = []
    inventory: List[Dict[str, Any]] = []
    baselines = make_baselines(session, base, timeout=timeout, deep=True)
    wanted = _load_paths(paths, path_file) + _make_rpc_paths(rpc_names)
    for path in sorted(set(wanted)):
        url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        try:
            r = session.get(url, timeout=timeout, allow_redirects=False, headers={"Origin": origin})
            kind = KIND_MAP.get(path.split("?")[0], "api" if "." in path.split("?")[0] else "unknown")
            item = classify_path_response(path.split("?")[0], kind, r, baselines, True)
            if item:
                findings.append(item)
            _analyze_route_response(url, path, r, findings, origin=origin)
            entry = {
                "url": url,
                "path": path,
                "method": "GET",
                "origin": origin,
                "status": r.status_code,
                "content_type": r.headers.get("Content-Type", ""),
                "content_length": len(r.content or b""),
                "title": title_of(r.text or ""),
                "sample": redact_text(body_sample(r.text or "", 280), 280),
                "headers": redact_headers({k: v for k, v in r.headers.items() if k.lower().startswith("access-control") or k.lower() in {"server", "x-powered-by", "location"}}),
            }
            entry.update(_json_summary(r))
            inventory.append(entry)
        except requests.RequestException as exc:
            inventory.append({"url": url, "path": path, "method": "GET", "error": str(exc)[:200]})
    return {"type": "deep_routes", "target": base, "origin_tested": origin, "routes_checked": len(set(wanted)), "inventory": inventory, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
