# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from pathlib import Path
from urllib.parse import urljoin
import requests
from art.core.port_scanner import parse_ports, is_port_open
from art.core.web_utils import finding, make_baselines, classify_path_response, KIND_MAP, load_default_paths, title_of, body_sample

def parse_paths(paths="", path_file=""):
    items = []
    if path_file:
        p = Path(path_file).expanduser()
        items += [x.strip() for x in p.read_text(encoding="utf-8", errors="ignore").splitlines() if x.strip() and not x.startswith("#")]
    if paths:
        items += [x.strip() for x in paths.split(",") if x.strip()]
    if not items:
        items = load_default_paths()
    out = []
    for item in items:
        if not item.startswith("/"):
            item = "/" + item
        out.append((item, KIND_MAP.get(item, "unknown")))
    return out

def schemes_for_port(port, scheme_mode="auto"):
    if scheme_mode == "http": return ["http"]
    if scheme_mode == "https": return ["https"]
    if port in {443, 8443}: return ["https", "http"]
    if port in {80, 8080, 8000, 5000}: return ["http", "https"]
    return ["http", "https"]

def _probe_base(host, port, scheme, timeout):
    base = f"{scheme}://{host}:{port}"
    try:
        r = requests.get(base + "/", timeout=timeout, allow_redirects=True, headers={"User-Agent": "ART-MOB-V7-PortPath/7.0"})
        return base, r
    except requests.RequestException:
        return base, None

def scan_port_paths(host, ports_spec, paths="", path_file="", scheme_mode="auto", timeout=8, verify_deep=True):
    ports = parse_ports(ports_spec)
    wanted_paths = parse_paths(paths, path_file)
    findings, inventory, open_ports, http_services = [], [], [], []
    for port in ports:
        if not is_port_open(host, port, timeout=min(float(timeout), 2.0)):
            inventory.append({"port": port, "open": False, "stage": "tcp"})
            continue
        open_ports.append(port)
        inventory.append({"port": port, "open": True, "stage": "tcp"})
        working = None
        for scheme in schemes_for_port(port, scheme_mode):
            base, response = _probe_base(host, port, scheme, timeout)
            if response is not None:
                ct = response.headers.get("Content-Type", "")
                start = (response.text or "")[:80].lower()
                looks_web = ("html" in ct.lower()) or ("json" in ct.lower()) or ("<html" in start) or response.status_code in {200, 301, 302, 401, 403, 404}
                if looks_web:
                    working = (base, response)
                    break
        if not working:
            findings.append(finding(f"Porta aberta sem HTTP/HTTPS confirmado: {port}", "INFO", "PortPaths", f"{host}:{port}", "A porta está aberta, mas não parece responder como serviço web HTTP/HTTPS.", "Revise o serviço dessa porta com a equipe responsável.", "TCP aberto; HTTP/HTTPS não confirmado", "medium").to_dict())
            inventory.append({"port": port, "open": True, "web_confirmed": False})
            continue
        base_url, base_response = working
        http_services.append(base_url)
        findings.append(finding(f"Serviço web confirmado na porta {port}", "INFO", "PortPaths", base_url, "A ART confirmou serviço HTTP/HTTPS nessa porta.", "Revise headers, caminhos públicos e necessidade de exposição.", f"Base respondeu HTTP {base_response.status_code}", "high").to_dict())
        session = requests.Session()
        session.headers.update({"User-Agent": "ART-MOB-V7-PortPath/7.0"})
        baselines = make_baselines(session, base_url, timeout=timeout, deep=verify_deep)
        for path, kind in wanted_paths:
            target = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            try:
                r = session.get(target, timeout=timeout, allow_redirects=False)
                html = r.text or ""
                item = classify_path_response(path, kind, r, baselines, verify_deep)
                entry = {"port": port, "url": target, "path": path, "status": r.status_code, "kind": kind, "title": title_of(html), "sample": body_sample(html, 120), "finding": bool(item)}
                inventory.append(entry)
                if item:
                    findings.append(item.to_dict())
            except requests.RequestException:
                inventory.append({"port": port, "url": target, "path": path, "error": "request failed", "kind": kind})
    return {"type":"portpaths","target":host,"ports_spec":ports_spec,"paths_count":len(wanted_paths),"ports_checked_count":len(ports),"open_ports":open_ports,"http_services":http_services,"inventory":inventory,"findings":findings,"watermark":"MOB"}
