# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import socket, subprocess, platform
from art.core.models import Finding

def _cmd(args):
    try:
        return subprocess.check_output(args, text=True, errors="ignore", timeout=10)
    except Exception as exc:
        return f"ERROR: {exc}"

def scan_dns(domain: str):
    findings, records = [], {}
    try:
        infos = socket.getaddrinfo(domain, None)
        ips = sorted({x[4][0] for x in infos})
        records["A_AAAA"] = ips
        if not ips:
            findings.append(Finding("DNS sem A/AAAA resolvido", "MEDIUM", "DNS", domain, "Domínio não resolveu para IP.", "Verifique registros DNS.", confidence="high").to_dict())
    except Exception as exc:
        findings.append(Finding("Falha ao resolver DNS", "MEDIUM", "DNS", domain, "Não foi possível resolver o domínio.", "Verifique domínio e DNS.", str(exc), confidence="high").to_dict())
    system = platform.system().lower()
    if system == "windows":
        records["MX"] = _cmd(["nslookup", "-type=mx", domain])
        records["TXT"] = _cmd(["nslookup", "-type=txt", domain])
    else:
        records["MX"] = _cmd(["sh", "-c", f"dig +short MX {domain} 2>/dev/null || nslookup -type=mx {domain}"])
        records["TXT"] = _cmd(["sh", "-c", f"dig +short TXT {domain} 2>/dev/null || nslookup -type=txt {domain}"])
    txt = str(records.get("TXT","")).lower()
    if "v=spf1" not in txt:
        findings.append(Finding("SPF não encontrado em TXT", "LOW", "Email Security", domain, "Não encontrei SPF nos registros TXT retornados.", "Configure SPF para reduzir spoofing de email.", evidence="TXT sem v=spf1", confidence="low").to_dict())
    if "dmarc" not in txt and "_dmarc" not in txt:
        findings.append(Finding("DMARC não confirmado", "LOW", "Email Security", domain, "Não consegui confirmar DMARC nos registros retornados.", "Configure DMARC para proteger domínio de email.", evidence="TXT sem DMARC visível", confidence="low").to_dict())
    return {"type":"dns","target":domain,"records":records,"findings":findings,"watermark":"MOB"}
