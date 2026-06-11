# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import requests
from art.core.models import Finding

def _finding(title,severity,category,target,description,recommendation,evidence=None,confidence="medium"):
    return Finding(title,severity,category,target,description,recommendation,evidence=evidence,confidence=confidence)

def scan_webhook(url, timeout=8, safe_post_probe=False):
    s=requests.Session(); s.headers.update({"User-Agent":"ART-MOB-Webhook-Audit/7.0","X-ART-Audit":"MOB"})
    findings=[]; checks=[]
    try:
        r=s.options(url,timeout=timeout,allow_redirects=False); checks.append({"method":"OPTIONS","status":r.status_code})
        allow=r.headers.get("Allow") or r.headers.get("Access-Control-Allow-Methods")
        if allow: findings.append(_finding("Métodos permitidos expostos no webhook","INFO","Webhook",url,"Endpoint revelou métodos permitidos.","Garanta que apenas métodos necessários estejam ativos.",f"Allow={allow}","medium").to_dict())
        if r.headers.get("Access-Control-Allow-Origin")=="*": findings.append(_finding("CORS aberto no webhook","MEDIUM","Webhook",url,"Webhook com CORS '*' pode indicar config aberta.","Restrinja CORS quando aplicável.","Access-Control-Allow-Origin: *","high").to_dict())
    except requests.RequestException: pass
    try:
        r=s.get(url,timeout=timeout,allow_redirects=False); checks.append({"method":"GET","status":r.status_code})
        if r.status_code in {200,206}: findings.append(_finding("Webhook responde a GET","LOW","Webhook",url,"Webhooks normalmente deveriam aceitar apenas POST.","Se GET não for necessário, retorne 405.",f"HTTP {r.status_code}; amostra={r.text[:160]}","medium").to_dict())
    except requests.RequestException: pass
    if safe_post_probe:
        try:
            r=s.post(url,json={"art_probe":True,"watermark":"MOB","message":"authorized webhook safety probe"},headers={"X-ART-Probe":"true","X-ART-Watermark":"MOB"},timeout=timeout,allow_redirects=False)
            checks.append({"method":"POST","status":r.status_code})
            if r.status_code in {200,201,202,204}: findings.append(_finding("Webhook aceitou POST de teste","MEDIUM","Webhook",url,"Webhook aceitou POST de teste sem assinatura aparente.","Valide assinatura/HMAC/segredo antes de processar eventos.",f"HTTP {r.status_code}; amostra={r.text[:160]}","medium").to_dict())
            elif r.status_code in {401,403}: findings.append(_finding("Webhook bloqueou POST não autenticado","INFO","Webhook",url,"Webhook rejeitou requisição de teste sem credenciais/assinatura.","Bom sinal; confirme validação nos logs.",f"HTTP {r.status_code}","high").to_dict())
        except requests.RequestException as exc: checks.append({"method":"POST","error":str(exc)})
    return {"type":"webhook","target":url,"checks":checks,"findings":findings,"watermark":"MOB"}
