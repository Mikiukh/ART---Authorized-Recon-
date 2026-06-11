# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import base64
import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from art.core.models import Finding
from art.core.safety import redact_text, sensitive_key_hits, summarize_json_keys, is_sensitive_key

APP_CONFIG_RE = re.compile(r"window\.__APP_CONFIG__\s*=\s*(\{.*?\})\s*;", re.S)
GENERIC_CONFIG_RE = re.compile(r"window\.([A-Z0-9_]*CONFIG[A-Z0-9_]*)\s*=\s*(\{.*?\})\s*;", re.S)
SOURCE_MAP_RE = re.compile(r"sourceMappingURL=([^\s*]+)")
JS_SECRET_RE = re.compile(r"(?i)(api[_-]?key|secret|token|bearer|jwt|password|client[_-]?secret|private[_-]?key|x-token-data|x-auth-tag|admin|openapi|swagger|redoc|localhost|127\.0\.0\.1|debug|ycyd123|telegram|captcha)")

DEFAULT_DECODE_KEYS = ["domainInfo", "channelInfo", "tenantInfo", "agencyConfig"]


def _finding(title, severity, category, target, description, recommendation, evidence=None, confidence="medium"):
    return Finding(title, severity, category, target, description, recommendation, evidence=evidence, confidence=confidence)


def _norm_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def _safe_json_loads(text: str):
    try:
        return json.loads(text)
    except Exception:
        return None


def decode_reversed_base64_urlencoded(value: str) -> Tuple[bool, Any, str]:
    """Decode pattern seen in some frontends: reversed string -> base64 -> URL decode -> JSON."""
    if not isinstance(value, str) or len(value) < 8:
        return False, None, "not a candidate"
    try:
        rev = value[::-1]
        padded = rev + "=" * ((4 - len(rev) % 4) % 4)
        raw = base64.b64decode(padded, validate=False)
        text = urllib.parse.unquote(raw.decode("utf-8", errors="replace"))
        parsed = _safe_json_loads(text)
        if parsed is not None:
            return True, parsed, "reversed-base64-url-json"
        return True, text, "reversed-base64-url-text"
    except Exception as exc:
        return False, None, str(exc)


def _extract_app_config(html: str):
    configs = []
    for m in APP_CONFIG_RE.finditer(html):
        obj = _safe_json_loads(m.group(1))
        if isinstance(obj, dict):
            configs.append(("__APP_CONFIG__", obj))
    for m in GENERIC_CONFIG_RE.finditer(html):
        name = m.group(1)
        if name == "__APP_CONFIG__":
            continue
        obj = _safe_json_loads(m.group(2))
        if isinstance(obj, dict):
            configs.append((name, obj))
    return configs


def _extract_js_urls(base_url: str, html: str) -> List[str]:
    soup = BeautifulSoup(html, "html.parser")
    urls = []
    for script in soup.find_all("script"):
        src = script.get("src")
        if src and ".js" in src:
            urls.append(urljoin(base_url, src))
    return sorted(set(urls))


def _summarize_config(name: str, cfg: Dict[str, Any], target: str, findings: List[Finding], inventory: List[Dict[str, Any]]):
    decoded = {}
    decoded_keys = []
    for key, value in cfg.items():
        ok, data, mode = decode_reversed_base64_urlencoded(value)
        if ok:
            decoded[key] = data
            decoded_keys.append(key)
            inv = {"config": name, "encoded_key": key, "decode_mode": mode, "decoded_key_count": len(summarize_json_keys(data)) if isinstance(data, (dict, list)) else 0}
            inventory.append(inv)
    raw_hits = sensitive_key_hits(cfg)
    decoded_hits = []
    for key, data in decoded.items():
        for hit in sensitive_key_hits(data):
            hit = dict(hit)
            hit["path"] = f"decoded.{key}.{hit['path']}"
            decoded_hits.append(hit)
    if decoded_keys:
        findings.append(_finding(
            "Configuração frontend codificada/decodificável exposta",
            "MEDIUM",
            "Frontend Config",
            target,
            "O HTML público contém window config com blocos codificados que podem ser decodificados localmente. Isso não é segredo por si só, mas expõe informações internas de tenant, domínio, login, agência, saque ou API se presentes.",
            "Coloque no frontend apenas dados que possam ser públicos. Mova regras sensíveis para o backend e valide tudo no servidor.",
            f"Config={name}; chaves decodificadas: {', '.join(decoded_keys)}",
            "high",
        ))
    non_empty_sensitive = [h for h in raw_hits + decoded_hits if h.get("non_empty")]
    if non_empty_sensitive:
        evidence = ", ".join(h["path"] for h in non_empty_sensitive[:12])
        findings.append(_finding(
            "Configuração frontend contém nomes sensíveis não vazios",
            "HIGH",
            "Secrets Review",
            target,
            "Foram encontrados campos com nomes sensíveis e valores não vazios dentro de configuração pública do frontend.",
            "Revise se são chaves públicas. Se houver token/segredo real, remova do frontend e rotacione a credencial.",
            f"Campos: {evidence}",
            "medium",
        ))
    # Heuristics for exact business/security toggles we discussed.
    flat_text = json.dumps(decoded, ensure_ascii=False).lower()
    if "withdrawpasswordauthmethod" in flat_text and "none" in flat_text:
        findings.append(_finding(
            "Configuração indica saque/asset sem método extra de senha",
            "MEDIUM",
            "Business Logic",
            target,
            "A configuração decodificada aparenta conter withdrawPasswordAuthMethod configurado como NONE.",
            "Confirme manualmente se operações sensíveis como saque, senha de asset e alteração de dados exigem autenticação forte no backend.",
            "withdrawPasswordAuthMethod: NONE",
            "medium",
        ))
    if any(x in flat_text for x in ["allowchangephone", "allowchangeemail", "allowchangeassetpassword"]):
        findings.append(_finding(
            "Configuração pública revela regras de alteração de conta",
            "LOW",
            "Information Disclosure",
            target,
            "A configuração pública revela regras de login/alteração de dados da conta.",
            "Garanta que essas regras sejam apenas informativas no frontend e sempre validadas no backend.",
            "Campos allowChange* encontrados na config decodificada.",
            "medium",
        ))
    return decoded


def scan_frontend(url: str, download_js: bool = False, timeout: int = 8, max_js: int = 12):
    url = _norm_url(url)
    session = requests.Session()
    session.headers.update({"User-Agent": "ART-MOB-V7-Frontend/7.0"})
    findings: List[Finding] = []
    inventory: List[Dict[str, Any]] = []
    artifacts: Dict[str, Any] = {}
    try:
        r = session.get(url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        findings.append(_finding("Falha ao acessar frontend", "HIGH", "Connectivity", url, "Não foi possível baixar o HTML do alvo.", "Verifique URL, DNS, TLS e conectividade.", str(exc), "high"))
        return {"type": "frontend", "target": url, "inventory": inventory, "artifacts": artifacts, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
    html = r.text or ""
    base = r.url
    configs = _extract_app_config(html)
    inventory.append({"url": base, "status": r.status_code, "content_type": r.headers.get("Content-Type", ""), "html_bytes": len(r.content or b""), "configs_found": [n for n, _ in configs]})
    decoded_all = {}
    for name, cfg in configs:
        inventory.append({"config": name, "top_level_keys": sorted(list(cfg.keys()))[:80]})
        decoded_all[name] = _summarize_config(name, cfg, base, findings, inventory)
    if configs:
        artifacts["decoded_config_summary"] = {name: {"top_level_keys": sorted(list(cfg.keys()))[:80], "decoded_keys": sorted(list(decoded_all.get(name, {}).keys()))} for name, cfg in configs}
    # Inline HTML keyword scan
    html_hits = sorted(set(m.group(1).lower() for m in JS_SECRET_RE.finditer(html)))
    if html_hits:
        findings.append(_finding(
            "HTML contém palavras-chave de segurança/configuração",
            "INFO",
            "Frontend Review",
            base,
            "O HTML contém termos que merecem revisão manual.",
            "Revise se não há segredo real no HTML e se configurações expostas são intencionais.",
            f"Termos: {', '.join(html_hits[:20])}",
            "medium",
        ))
    # JS inventory + sourcemap checks
    js_urls = _extract_js_urls(base, html)
    inventory.append({"javascript_files_count": len(js_urls), "javascript_files_sample": js_urls[:max_js]})
    for js_url in js_urls[:max_js if download_js else min(max_js, 4)]:
        try:
            jr = session.get(js_url, timeout=timeout, allow_redirects=True)
            text = jr.text or ""
            hits = sorted(set(m.group(1).lower() for m in JS_SECRET_RE.finditer(text)))
            maps = SOURCE_MAP_RE.findall(text[-1200:]) + SOURCE_MAP_RE.findall(text)
            inventory.append({"js_url": js_url, "status": jr.status_code, "bytes": len(jr.content or b""), "keyword_hits": hits[:20], "sourcemaps": maps[:5]})
            if hits:
                severity = "LOW" if not any(is_sensitive_key(h) for h in hits) else "MEDIUM"
                findings.append(_finding(
                    "Arquivo JavaScript contém termos sensíveis/configuração",
                    severity,
                    "Frontend JS",
                    js_url,
                    "O bundle JavaScript contém termos como token, admin, swagger, API, captcha ou debug.",
                    "Revise o bundle; segredos reais nunca devem estar no frontend.",
                    f"Termos: {', '.join(hits[:18])}",
                    "medium",
                ))
            for sm in maps[:5]:
                sm_url = urljoin(js_url, sm)
                try:
                    mr = session.head(sm_url, timeout=timeout, allow_redirects=True)
                    status = mr.status_code
                    if status in {200, 206}:
                        findings.append(_finding(
                            "Source map JavaScript público",
                            "MEDIUM",
                            "Frontend Source Maps",
                            sm_url,
                            "Um arquivo .map parece estar publicamente acessível. Source maps podem expor código fonte original, nomes internos e rotas.",
                            "Remova source maps de produção ou proteja o acesso.",
                            f"HTTP {status}",
                            "medium",
                        ))
                    inventory.append({"sourcemap_url": sm_url, "status": status})
                except requests.RequestException:
                    inventory.append({"sourcemap_url": sm_url, "error": "request failed"})
        except requests.RequestException as exc:
            inventory.append({"js_url": js_url, "error": str(exc)[:160]})
    return {"type": "frontend", "target": url, "final_url": base, "inventory": inventory, "artifacts": artifacts, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
