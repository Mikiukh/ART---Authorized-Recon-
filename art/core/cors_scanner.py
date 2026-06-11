# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from urllib.parse import urlparse, urljoin
from typing import List
import requests
from art.core.models import Finding
from art.core.safety import redact_headers, redact_text

DEFAULT_CORS_PATHS = ["/", "/api", "/api/admin", "/api/users", "/api/user", "/api/user/details", "/api/user/assets", "/openapi.json", "/swagger.json"]
DEFAULT_ORIGIN = "https://evil-test.local"


def _finding(title, severity, category, target, description, recommendation, evidence=None, confidence="medium"):
    return Finding(title, severity, category, target, description, recommendation, evidence=evidence, confidence=confidence)


def _norm_base(target: str) -> str:
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    p = urlparse(target)
    return f"{p.scheme}://{p.netloc}"


def _parse_paths(paths: str = "") -> List[str]:
    items = []
    if paths:
        items.extend([x.strip() for x in paths.split(",") if x.strip()])
    if not items:
        items = DEFAULT_CORS_PATHS[:]
    out = []
    for p in items:
        if not p.startswith("/"):
            p = "/" + p
        out.append(p)
    return sorted(set(out))


def _cors_headers(headers):
    names = [
        "Access-Control-Allow-Origin",
        "Access-Control-Allow-Credentials",
        "Access-Control-Allow-Headers",
        "Access-Control-Allow-Methods",
        "Access-Control-Expose-Headers",
        "Access-Control-Max-Age",
    ]
    return {name: headers.get(name) for name in names if headers.get(name) is not None}


def _analyze_headers(url, headers, method, fake_origin, findings):
    acao = headers.get("Access-Control-Allow-Origin")
    acac = headers.get("Access-Control-Allow-Credentials", "")
    acah = headers.get("Access-Control-Allow-Headers", "")
    acam = headers.get("Access-Control-Allow-Methods", "")
    expose = headers.get("Access-Control-Expose-Headers", "")
    evidence = "; ".join(f"{k}: {v}" for k, v in _cors_headers(headers).items())
    if acao == "*" and acac.lower() == "true":
        findings.append(_finding(
            "CORS wildcard com credenciais habilitadas",
            "HIGH",
            "CORS",
            url,
            "A API respondeu Access-Control-Allow-Origin '*' junto com Access-Control-Allow-Credentials true. Isso é uma configuração insegura/permissiva e deve ser corrigida mesmo se alguns navegadores bloquearem a combinação.",
            "Permita apenas origens confiáveis, por exemplo https://26a8k.com, e use credentials somente quando necessário.",
            evidence,
            "high",
        ))
    elif acao == "*":
        findings.append(_finding(
            "CORS aberto para qualquer origem",
            "MEDIUM",
            "CORS",
            url,
            "A API permite qualquer origem no CORS.",
            "Restrinja Access-Control-Allow-Origin para os domínios autorizados.",
            evidence,
            "high",
        ))
    elif acao == fake_origin:
        findings.append(_finding(
            "CORS reflete origem não confiável",
            "HIGH" if acac.lower() == "true" else "MEDIUM",
            "CORS",
            url,
            "A API refletiu uma origem de teste não confiável no Access-Control-Allow-Origin.",
            "Implemente allowlist rígida de origens confiáveis.",
            evidence,
            "high",
        ))
    if "*" in acah:
        findings.append(_finding(
            "CORS permite qualquer header",
            "LOW",
            "CORS",
            url,
            "Access-Control-Allow-Headers contém wildcard, o que aumenta a superfície de abuso em navegadores e integrações.",
            "Permita apenas Content-Type, Authorization e outros headers realmente necessários.",
            evidence,
            "medium",
        ))
    risky_methods = [m for m in ["PUT", "DELETE", "PATCH"] if m in acam.upper()]
    if risky_methods:
        findings.append(_finding(
            "CORS permite métodos mutáveis/destrutivos",
            "MEDIUM",
            "CORS",
            url,
            "A política CORS permite métodos como PUT, DELETE ou PATCH.",
            "Remova métodos não usados e deixe apenas GET, POST e OPTIONS quando suficiente.",
            f"Métodos arriscados: {', '.join(risky_methods)}; {evidence}",
            "medium",
        ))
    if any(x in expose.lower() for x in ["token", "auth", "session", "jwt"]):
        findings.append(_finding(
            "CORS expõe headers com aparência sensível",
            "MEDIUM",
            "CORS",
            url,
            "Access-Control-Expose-Headers contém nomes relacionados a token/autenticação.",
            "Não exponha x-token-data, x-auth-tag, Authorization ou headers equivalentes para o frontend salvo necessidade muito bem justificada.",
            evidence,
            "medium",
        ))


def scan_cors(target: str, paths: str = "", origin: str = DEFAULT_ORIGIN, timeout: int = 8):
    base = _norm_base(target)
    session = requests.Session()
    session.headers.update({"User-Agent": "ART-MOB-V7-CORS/7.0"})
    findings = []
    inventory = []
    for path in _parse_paths(paths):
        url = urljoin(base.rstrip("/") + "/", path.lstrip("/"))
        # OPTIONS preflight
        try:
            r = session.options(
                url,
                timeout=timeout,
                allow_redirects=False,
                headers={"Origin": origin, "Access-Control-Request-Method": "GET"},
            )
            ch = _cors_headers(r.headers)
            inventory.append({
                "method": "OPTIONS",
                "url": url,
                "origin": origin,
                "status": r.status_code,
                "cors_headers": redact_headers(ch),
                "content_type": r.headers.get("Content-Type", ""),
                "sample": redact_text(r.text, 220),
            })
            _analyze_headers(url, r.headers, "OPTIONS", origin, findings)
        except requests.RequestException as exc:
            inventory.append({"method": "OPTIONS", "url": url, "origin": origin, "error": str(exc)[:180]})
        # GET with Origin, no cookies/auth added by ART
        try:
            r = session.get(url, timeout=timeout, allow_redirects=False, headers={"Origin": origin})
            ch = _cors_headers(r.headers)
            sample = redact_text(r.text, 300)
            inventory.append({
                "method": "GET",
                "url": url,
                "origin": origin,
                "status": r.status_code,
                "cors_headers": redact_headers(ch),
                "content_type": r.headers.get("Content-Type", ""),
                "content_length": len(r.content or b""),
                "sample": sample,
            })
            _analyze_headers(url, r.headers, "GET", origin, findings)
            if r.status_code in {200, 206}:
                lower = (r.text or "").lower()
                sensitive = [m for m in ["password", "token", "secret", "balance", "saldo", "orderno", "email", "phone", "cpf", "userassets", "withdraw", "saque"] if m in lower]
                if sensitive:
                    findings.append(_finding(
                        "Resposta pública com sinais de dados sensíveis em teste CORS",
                        "HIGH",
                        "Authorization",
                        url,
                        "A rota respondeu HTTP 200 sem cookies/tokens enviados pela ART e contém palavras que parecem dados sensíveis.",
                        "Exija autenticação/autorização no backend e retorne apenas o mínimo necessário.",
                        f"Sinais: {', '.join(sorted(set(sensitive)))}; amostra={sample}",
                        "medium",
                    ))
        except requests.RequestException as exc:
            inventory.append({"method": "GET", "url": url, "origin": origin, "error": str(exc)[:180]})
    return {"type": "cors", "target": base, "origin_tested": origin, "paths_count": len(_parse_paths(paths)), "inventory": inventory, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
