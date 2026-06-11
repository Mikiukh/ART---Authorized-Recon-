# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import ssl, socket
from datetime import datetime
from urllib.parse import urlparse
from art.core.models import Finding

def _host_from_target(target):
    p = urlparse(target if "://" in target else "https://" + target)
    return p.hostname, p.port or 443

def scan_tls(target: str, timeout=8):
    host, port = _host_from_target(target)
    findings, cert_info = [], {}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cert_info["subject"] = cert.get("subject")
                cert_info["issuer"] = cert.get("issuer")
                cert_info["notBefore"] = cert.get("notBefore")
                cert_info["notAfter"] = cert.get("notAfter")
                cert_info["version"] = ssock.version()
                not_after = cert.get("notAfter")
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days = (exp - datetime.utcnow()).days
                    cert_info["days_until_expiration"] = days
                    if days < 0:
                        findings.append(Finding("Certificado TLS expirado", "HIGH", "TLS", host, "O certificado está expirado.", "Renove o certificado.", f"Expirou há {-days} dias", confidence="high").to_dict())
                    elif days < 30:
                        findings.append(Finding("Certificado TLS perto de expirar", "MEDIUM", "TLS", host, "O certificado expira em menos de 30 dias.", "Renove o certificado antes da expiração.", f"Expira em {days} dias", confidence="high").to_dict())
    except Exception as exc:
        findings.append(Finding("Falha na verificação TLS", "HIGH", "TLS", target, "Não foi possível estabelecer/verificar TLS.", "Verifique certificado, domínio e HTTPS.", str(exc), confidence="high").to_dict())
    return {"type":"tls","target":target,"cert":cert_info,"findings":findings,"watermark":"MOB"}
