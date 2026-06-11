# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import json
from pathlib import Path
from urllib.parse import urlparse, urljoin
import requests
from art.core.models import Finding

DOC_PATHS = ["/openapi.json", "/swagger.json", "/api-docs", "/docs", "/swagger-ui", "/redoc"]
API_PATHS = ["/api", "/api/health", "/health", "/status", "/version"]

def _finding(title,severity,category,target,description,recommendation,evidence=None,confidence="medium"):
    return Finding(title,severity,category,target,description,recommendation,evidence=evidence,confidence=confidence)

def _analyze_openapi_dict(data, target):
    findings=[]
    paths = data.get("paths", {}) if isinstance(data, dict) else {}
    if paths:
        findings.append(_finding("Documento OpenAPI/Swagger encontrado","INFO","API",target,"Um documento de API foi encontrado.","Garanta que endpoints privados não sejam publicados.",f"Endpoints documentados: {len(paths)}","high"))
    for path, methods in paths.items():
        if isinstance(methods, dict):
            for method, spec in methods.items():
                if isinstance(spec, dict) and method.lower() in {"post","put","patch","delete"} and not spec.get("security"):
                    findings.append(_finding(f"Endpoint mutável sem security documentado: {method.upper()} {path}","MEDIUM","API",target,"O documento da API não mostra autenticação para endpoint que altera dados.","Revise se o backend real exige autenticação/autorização.",f"{method.upper()} {path}","medium"))
    return findings

def scan_api(target, timeout=8):
    findings=[]; checked=[]
    p=Path(target).expanduser()
    if p.exists() and p.is_file():
        try: findings.extend(_analyze_openapi_dict(json.loads(p.read_text(encoding="utf-8",errors="ignore")), str(p)))
        except Exception as exc: findings.append(_finding("Falha ao ler arquivo OpenAPI/Swagger","LOW","API",str(p),"Arquivo não pôde ser lido como JSON.","Verifique se o arquivo está correto.",str(exc),"high"))
        return {"type":"api","target":str(p),"findings":[f.to_dict() for f in findings],"watermark":"MOB"}
    if urlparse(target).scheme not in {"http","https"}:
        raise ValueError("Target API precisa ser arquivo JSON ou URL http/https")
    session=requests.Session(); session.headers.update({"User-Agent":"ART-MOB-API-Audit/7.0"})
    for doc_path in DOC_PATHS:
        url=urljoin(target.rstrip("/")+"/", doc_path.lstrip("/"))
        try:
            r=session.get(url,timeout=timeout,allow_redirects=False); checked.append({"url":url,"status":r.status_code})
            if r.status_code in {200,206}:
                ct=r.headers.get("Content-Type","").lower()
                if "json" in ct or r.text.strip().startswith("{"):
                    try: findings.extend(_analyze_openapi_dict(r.json(), url))
                    except Exception: findings.append(_finding(f"Possível documentação API pública: {doc_path}","LOW","API",url,"Rota respondeu como JSON, mas não foi possível analisar como OpenAPI.","Revise se essa documentação deve estar pública.",f"HTTP {r.status_code}; Content-Type={ct}","medium"))
                elif doc_path in {"/docs","/swagger-ui","/redoc"}:
                    findings.append(_finding(f"Interface de documentação API pública: {doc_path}","LOW","API",url,"Interface de documentação de API acessível.","Revise se documentação não revela endpoints privados.",f"HTTP {r.status_code}; Content-Type={ct}","medium"))
        except requests.RequestException: pass
    for api_path in API_PATHS:
        url=urljoin(target.rstrip("/")+"/", api_path.lstrip("/"))
        try:
            r=session.get(url,timeout=timeout,allow_redirects=False); checked.append({"url":url,"status":r.status_code})
            ct=r.headers.get("Content-Type","").lower()
            if r.status_code in {200,206} and ("json" in ct or r.text.strip().startswith(("{","["))):
                findings.append(_finding(f"Endpoint API público detectado: {api_path}","LOW","API",url,"Endpoint JSON público encontrado.","Verifique se não há dados sensíveis e se endpoints privados exigem autenticação.",f"HTTP {r.status_code}; amostra={r.text[:160]}","medium"))
        except requests.RequestException: pass
    return {"type":"api","target":target,"checked":checked,"findings":[f.to_dict() for f in findings],"watermark":"MOB"}
