# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import socket
from typing import List
from art.core.models import Finding

COMMON_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5000, 5432, 6379, 8000, 8080, 8443, 9200, 27017]
SERVICE_HINTS = {21:("FTP","HIGH","FTP público pode expor credenciais."),22:("SSH","LOW","SSH aberto pode ser normal, mas precisa proteção."),25:("SMTP","MEDIUM","SMTP aberto deve ser revisado."),53:("DNS","LOW","DNS aberto pode ser normal, revise recursão."),80:("HTTP","LOW","HTTP deve redirecionar para HTTPS quando possível."),443:("HTTPS","INFO","HTTPS aberto geralmente é esperado."),445:("SMB","HIGH","SMB exposto é perigoso."),3306:("MySQL","HIGH","Banco exposto deve ser restrito."),3389:("RDP","HIGH","RDP exposto deve ser protegido."),5000:("Dev Server","MEDIUM","Porta comum de dev; revise produção."),5432:("PostgreSQL","HIGH","Banco exposto deve ser restrito."),6379:("Redis","CRITICAL","Redis exposto pode ser crítico."),8000:("Dev HTTP","MEDIUM","Porta comum de dev."),8080:("Alt HTTP","MEDIUM","Pode expor painel/app interno."),8443:("Alt HTTPS","LOW","Porta HTTPS alternativa."),9200:("Elasticsearch","HIGH","Pode vazar dados."),27017:("MongoDB","HIGH","MongoDB exposto deve ser restrito.")}

def parse_ports(spec: str) -> List[int]:
    if not spec or spec == "common":
        return COMMON_PORTS
    if spec == "full":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a,b = part.split("-",1)
            a,b = int(a), int(b)
            if a < 1 or b > 65535 or a > b:
                raise ValueError("Range de portas inválido.")
            ports.update(range(a,b+1))
        else:
            p = int(part)
            if p < 1 or p > 65535:
                raise ValueError("Porta inválida.")
            ports.add(p)
    return sorted(ports)

def is_port_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except Exception:
        return False

def _try_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if port in {80, 8080, 8000}:
                sock.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port in {443, 8443}:
                return "TLS/HTTPS provável"
            try:
                return sock.recv(160).decode("utf-8", errors="ignore").strip()
            except Exception:
                return ""
    except Exception:
        return ""

def scan_ports(host: str, ports_spec="common", timeout=1.0, grab_banner=True):
    ports = parse_ports(ports_spec)
    findings = []
    inventory = []
    open_ports = []
    for port in ports:
        open_ = is_port_open(host, port, timeout)
        inventory.append({"port": port, "open": open_})
        if not open_:
            continue
        open_ports.append(port)
        service, severity, reason = SERVICE_HINTS.get(port, ("Unknown", "LOW", "Porta aberta deve ser revisada."))
        banner = _try_banner(host, port, timeout) if grab_banner else ""
        findings.append(Finding(f"Porta aberta confirmada: {port}/{service}", severity, "Ports", f"{host}:{port}", f"A porta {port} está aceitando conexão TCP. {reason}", "Confirme se o serviço precisa estar exposto. Se não precisar, bloqueie por firewall/VPN ou remova.", f"TCP connect OK" + (f"; banner='{banner[:120]}'" if banner else ""), confidence="high").to_dict())
    return {"type":"ports","target":host,"ports_checked_count":len(ports),"ports_spec":ports_spec,"open_ports":open_ports,"inventory":inventory,"findings":findings,"watermark":"MOB"}
