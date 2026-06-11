# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from typing import Optional
from urllib.parse import urlparse
import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.prompt import Prompt
from rich.table import Table

from art.config import VERSION, BUILD_NAME
from art.utils.banner import print_banner, print_section
from art.utils.system import environment_info
from art.terms import require_terms, accept_terms_interactive, confirm_authorization, confirm_full_port_scan, confirm_safe_post_probe
from art.core.local_scanner import scan_local_project
from art.core.web_scanner import scan_url
from art.core.port_scanner import scan_ports
from art.core.port_path_scanner import scan_port_paths
from art.core.api_scanner import scan_api
from art.core.webhook_scanner import scan_webhook
from art.core.dns_scanner import scan_dns
from art.core.tls_scanner import scan_tls
from art.core.fingerprint_scanner import scan_fingerprint
from art.core.cors_scanner import scan_cors
from art.core.frontend_scanner import scan_frontend
from art.core.deep_route_scanner import scan_deep_routes
from art.core.reporter import build_report, print_report, save_report, load_last_report, print_summary, open_last_html, open_last_text, client_report, fix_suggestions

console = Console()
app = typer.Typer(name="art", help=f"{BUILD_NAME} - Authorized Recon Tool. MOB build.")
scan_app = typer.Typer(help="Comandos de scan autorizado.")
report_app = typer.Typer(help="Comandos de relatório.")
fix_app = typer.Typer(help="Sugestões de correção.")
app.add_typer(scan_app, name="scan")
app.add_typer(report_app, name="report")
app.add_typer(fix_app, name="fix")


def _host_from_target(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return urlparse(target).netloc.split(":")[0]
    return target.replace("/", "").split(":")[0]


def _https_url(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return target
    return "https://" + target


@app.command()
def init():
    print_banner()
    accept_terms_interactive()


@app.command()
def version():
    print_banner()
    require_terms()
    console.print(f"[bold cyan]{BUILD_NAME} version:[/bold cyan] {VERSION}\n[dim]Watermark: MOB[/dim]")


@app.command()
def doctor():
    print_banner()
    require_terms()
    info = environment_info()
    t = Table(title=f"{BUILD_NAME} Doctor")
    t.add_column("Item")
    t.add_column("Valor")
    for k, v in info.items():
        t.add_row(k, str(v))
    t.add_row("New V7 modules", "cors, frontend, deep_routes, audit")
    t.add_row("Watermark", "MOB")
    console.print(t)


@app.command("self-test")
def self_test():
    print_banner()
    require_terms()
    mods = [
        scan_local_project, scan_url, scan_ports, scan_port_paths, scan_api, scan_webhook,
        scan_dns, scan_tls, scan_fingerprint, scan_cors, scan_frontend, scan_deep_routes,
    ]
    for m in mods:
        console.print(f"[green]OK[/green] {m.__name__}")
    console.print("[bold green]Self-test finalizado com sucesso.[/bold green]")


@app.command()
def menu():
    print_banner()
    require_terms()
    while True:
        print_section(f"Menu {BUILD_NAME}")
        opts = [
            "Audit completo site + API",
            "Scan business",
            "CORS",
            "Frontend decode/config",
            "Rotas profundas",
            "Portas+caminhos",
            "Scan URL",
            "Projeto local",
            "Ver resumo",
            "Sair",
        ]
        for i, o in enumerate(opts, 1):
            console.print(f"[{i}] {o}")
        c = Prompt.ask("Escolha", default="10")
        if c == "10":
            break
        if c == "1":
            _run_audit(Prompt.ask("URL/site", default="https://26a8k.com"), Prompt.ask("API", default=""), yes=True)
        elif c == "2":
            _run_business(Prompt.ask("Domínio"), yes=True)
        elif c == "3":
            _run_cors(Prompt.ask("Target API/site"), "", "https://evil-test.local", 8, True)
        elif c == "4":
            _run_frontend(Prompt.ask("URL", default="https://26a8k.com"), True, 8, 12, True)
        elif c == "5":
            _run_deep(Prompt.ask("Target API/site"), "", "", "", "https://evil-test.local", 8, True)
        elif c == "6":
            _run_portpaths(Prompt.ask("Host"), Prompt.ask("Portas", default="80,443,8080,8443"), Prompt.ask("Caminhos", default="/admin,/login,/api,/docs,/swagger,/redoc,/openapi.json,/.env,/.git/config,/backup.zip"), "", "auto", 8, True, True)
        elif c == "7":
            _run_url(Prompt.ask("URL"), True, False, False, False, False, 8, True)
        elif c == "8":
            _run_path(Prompt.ask("Pasta", default="."), False, False, False, True)
        elif c == "9":
            r = load_last_report()
            print_summary(r) if r else console.print("[yellow]Nenhum relatório.[/yellow]")


def _progress(label, func):
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), TimeElapsedColumn(), console=console) as progress:
        task = progress.add_task(label, total=None)
        result = func()
        progress.update(task, description="[green]Finalizado[/green]")
    return result


def _finish(results):
    report = build_report(results)
    print_report(report)
    save_report(report)


def _run_path(path, skip_secrets=False, skip_configs=False, skip_dependencies=False, yes=False):
    confirm_authorization(path, yes=yes)
    _finish([_progress("[cyan]Analisando projeto local...[/cyan]", lambda: scan_local_project(path, skip_secrets, skip_configs, skip_dependencies))])


def _run_url(url, verify_paths_deep=False, skip_sensitive_paths=False, skip_headers=False, skip_cookies=False, skip_forms=False, timeout=8, yes=False):
    confirm_authorization(url, yes=yes)
    _finish([_progress("[cyan]Analisando URL...[/cyan]", lambda: scan_url(url, skip_sensitive_paths, skip_headers, skip_cookies, skip_forms, verify_paths_deep, timeout))])


def _run_ports(host, ports="common", timeout=1.0, no_banner=False, yes=False):
    confirm_authorization(host, yes=yes)
    confirm_full_port_scan(ports, yes=yes)
    _finish([_progress("[cyan]Verificando portas...[/cyan]", lambda: scan_ports(host, ports, timeout, not no_banner))])


def _run_portpaths(host, ports, paths="", path_file="", scheme="auto", timeout=8, verify_deep=True, yes=False):
    confirm_authorization(f"{host} portas={ports} caminhos={paths or path_file or 'default'}", yes=yes)
    confirm_full_port_scan(ports, yes=yes)
    _finish([_progress("[cyan]Verificando portas+caminhos...[/cyan]", lambda: scan_port_paths(host, ports, paths, path_file, scheme, timeout, verify_deep))])


def _run_cors(target, paths="", origin="https://evil-test.local", timeout=8, yes=False):
    confirm_authorization(f"CORS {target}", yes=yes)
    _finish([_progress("[cyan]Testando CORS com origem controlada...[/cyan]", lambda: scan_cors(target, paths, origin, timeout))])


def _run_frontend(url, download_js=False, timeout=8, max_js=12, yes=False):
    confirm_authorization(f"Frontend {url}", yes=yes)
    _finish([_progress("[cyan]Decodificando e analisando frontend...[/cyan]", lambda: scan_frontend(url, download_js, timeout, max_js))])


def _run_deep(target, paths="", path_file="", rpc_names="", origin="https://evil-test.local", timeout=8, yes=False):
    confirm_authorization(f"Rotas profundas {target}", yes=yes)
    _finish([_progress("[cyan]Enviando requisições seguras para rotas profundas...[/cyan]", lambda: scan_deep_routes(target, paths, path_file, rpc_names, origin, timeout))])


def _run_business(domain, yes=False):
    confirm_authorization(domain, yes=yes)
    base_https = _https_url(domain)
    host = _host_from_target(domain)
    results = []
    results.append(_progress("[cyan]Fingerprint...[/cyan]", lambda: scan_fingerprint(base_https)))
    results.append(_progress("[cyan]TLS...[/cyan]", lambda: scan_tls(base_https)))
    results.append(_progress("[cyan]DNS...[/cyan]", lambda: scan_dns(host)))
    results.append(_progress("[cyan]URL profunda...[/cyan]", lambda: scan_url(base_https, verify_paths_deep=True)))
    results.append(_progress("[cyan]Frontend decode/config...[/cyan]", lambda: scan_frontend(base_https, download_js=True)))
    results.append(_progress("[cyan]CORS...[/cyan]", lambda: scan_cors(base_https)))
    results.append(_progress("[cyan]Rotas profundas...[/cyan]", lambda: scan_deep_routes(base_https)))
    results.append(_progress("[cyan]Portas principais...[/cyan]", lambda: scan_ports(host, "80,443,8080,8443,5000", 1.0)))
    results.append(_progress("[cyan]Portas+caminhos...[/cyan]", lambda: scan_port_paths(host, "80,443,8080,8443,5000", "/admin,/login,/dashboard,/painel,/api,/api/users,/docs,/swagger,/swagger-ui,/redoc,/openapi.json,/.env,/.git/config,/backup.zip,/db.sql,/phpinfo.php", verify_deep=True)))
    results.append(_progress("[cyan]API docs/endpoints...[/cyan]", lambda: scan_api(base_https)))
    _finish(results)


def _run_audit(site: str, api: str = "", ports: str = "80,443,8080,8443,5000", yes: bool = False):
    site_url = _https_url(site)
    host = _host_from_target(site)
    targets_for_confirm = f"site={site_url}" + (f" api={api}" if api else "")
    confirm_authorization(targets_for_confirm, yes=yes)
    confirm_full_port_scan(ports, yes=yes)
    results = []
    results.append(_progress("[cyan]Fingerprint do site...[/cyan]", lambda: scan_fingerprint(site_url)))
    results.append(_progress("[cyan]TLS do site...[/cyan]", lambda: scan_tls(site_url)))
    results.append(_progress("[cyan]DNS do host...[/cyan]", lambda: scan_dns(host)))
    results.append(_progress("[cyan]URL/headers/paths do site...[/cyan]", lambda: scan_url(site_url, verify_paths_deep=True)))
    results.append(_progress("[cyan]Frontend decode + JS/source maps...[/cyan]", lambda: scan_frontend(site_url, download_js=True, max_js=14)))
    results.append(_progress("[cyan]CORS do site...[/cyan]", lambda: scan_cors(site_url)))
    results.append(_progress("[cyan]Rotas profundas do site...[/cyan]", lambda: scan_deep_routes(site_url)))
    results.append(_progress("[cyan]Portas e caminhos do host...[/cyan]", lambda: scan_port_paths(host, ports, "/admin,/login,/dashboard,/painel,/api,/api/admin,/api/users,/docs,/swagger,/swagger-ui,/redoc,/openapi.json,/.env,/.git/config,/backup.zip,/db.sql,/database.sql,/phpinfo.php", verify_deep=True)))
    results.append(_progress("[cyan]API docs do site...[/cyan]", lambda: scan_api(site_url)))
    if api:
        api_url = _https_url(api)
        results.append(_progress("[cyan]CORS da API...[/cyan]", lambda: scan_cors(api_url)))
        results.append(_progress("[cyan]Rotas profundas da API...[/cyan]", lambda: scan_deep_routes(api_url)))
        results.append(_progress("[cyan]API docs/endpoints da API...[/cyan]", lambda: scan_api(api_url)))
    _finish(results)


@scan_app.command("path")
def scan_path(path: str = ".", skip_secrets: bool = False, skip_configs: bool = False, skip_dependencies: bool = False, yes: bool = False):
    print_banner(); require_terms(); _run_path(path, skip_secrets, skip_configs, skip_dependencies, yes)


@scan_app.command("url")
def scan_website(url: str, verify_paths_deep: bool = False, skip_sensitive_paths: bool = False, skip_headers: bool = False, skip_cookies: bool = False, skip_forms: bool = False, timeout: int = 8, yes: bool = False):
    print_banner(); require_terms(); _run_url(url, verify_paths_deep, skip_sensitive_paths, skip_headers, skip_cookies, skip_forms, timeout, yes)


@scan_app.command("ports")
def scan_target_ports(host: str, ports: str = "common", timeout: float = 1.0, no_banner: bool = False, yes: bool = False):
    print_banner(); require_terms(); _run_ports(host, ports, timeout, no_banner, yes)


@scan_app.command("portpaths")
def scan_portpaths_command(host: str, ports: str = "80,443", paths: str = "", path_file: str = "", scheme: str = "auto", timeout: int = 8, verify_deep: bool = True, yes: bool = False):
    print_banner(); require_terms(); _run_portpaths(host, ports, paths, path_file, scheme, timeout, verify_deep, yes)


@scan_app.command("dns")
def scan_dns_command(domain: str, yes: bool = False):
    print_banner(); require_terms(); confirm_authorization(domain, yes=yes); _finish([_progress("[cyan]Analisando DNS...[/cyan]", lambda: scan_dns(domain))])


@scan_app.command("tls")
def scan_tls_command(target: str, timeout: int = 8, yes: bool = False):
    print_banner(); require_terms(); confirm_authorization(target, yes=yes); _finish([_progress("[cyan]Analisando TLS...[/cyan]", lambda: scan_tls(target, timeout))])


@scan_app.command("fingerprint")
def scan_fingerprint_command(url: str, timeout: int = 8, yes: bool = False):
    print_banner(); require_terms(); confirm_authorization(url, yes=yes); _finish([_progress("[cyan]Fingerprint...[/cyan]", lambda: scan_fingerprint(url, timeout))])


@scan_app.command("api")
def scan_api_command(target: str, timeout: int = 8, yes: bool = False):
    print_banner(); require_terms(); confirm_authorization(target, yes=yes); _finish([_progress("[cyan]Analisando API...[/cyan]", lambda: scan_api(target, timeout))])


@scan_app.command("cors")
def scan_cors_command(target: str, paths: str = "", origin: str = "https://evil-test.local", timeout: int = 8, yes: bool = False):
    """Testa CORS com OPTIONS e GET usando origem controlada, sem cookies/tokens."""
    print_banner(); require_terms(); _run_cors(target, paths, origin, timeout, yes)


@scan_app.command("frontend")
def scan_frontend_command(url: str, download_js: bool = True, timeout: int = 8, max_js: int = 12, yes: bool = False):
    """Baixa HTML, detecta/decodifica window.__APP_CONFIG__, revisa JS e source maps."""
    print_banner(); require_terms(); _run_frontend(url, download_js, timeout, max_js, yes)


@scan_app.command("deep")
def scan_deep_command(target: str, paths: str = "", path_file: str = "", rpc_names: str = "", origin: str = "https://evil-test.local", timeout: int = 8, yes: bool = False):
    """Envia GET/OPTIONS seguros para rotas profundas e RPC-like sem credenciais."""
    print_banner(); require_terms(); _run_deep(target, paths, path_file, rpc_names, origin, timeout, yes)


@scan_app.command("webhook")
def scan_webhook_command(url: str, timeout: int = 8, safe_post_probe: bool = False, yes: bool = False):
    print_banner(); require_terms(); confirm_authorization(url, yes=yes)
    if safe_post_probe:
        confirm_safe_post_probe(yes=yes)
    _finish([_progress("[cyan]Analisando webhook...[/cyan]", lambda: scan_webhook(url, timeout, safe_post_probe))])


@scan_app.command("business")
def scan_business(domain: str, yes: bool = False):
    print_banner(); require_terms(); _run_business(domain, yes)


@scan_app.command("audit")
def scan_audit(site: str, api: str = "", ports: str = "80,443,8080,8443,5000", yes: bool = False):
    """Modo mais completo: site + frontend decode + CORS + rotas + API + portas + relatório total."""
    print_banner(); require_terms(); _run_audit(site, api, ports, yes)


@scan_app.command("all")
def scan_all(path: str = ".", url: Optional[str] = None, ports_host: Optional[str] = None, ports: str = "common", portpaths_host: Optional[str] = None, portpaths_ports: str = "80,443", portpaths_paths: str = "", dns_domain: Optional[str] = None, tls_target: Optional[str] = None, fingerprint_url: Optional[str] = None, api_target: Optional[str] = None, webhook_url: Optional[str] = None, cors_target: Optional[str] = None, frontend_url: Optional[str] = None, deep_target: Optional[str] = None, verify_paths_deep: bool = False, yes: bool = False):
    print_banner(); require_terms(); target = f"path={path}"; confirm_authorization(target, yes=yes); confirm_full_port_scan(ports, yes=yes); confirm_full_port_scan(portpaths_ports, yes=yes)
    results = [_progress("[cyan]Local...[/cyan]", lambda: scan_local_project(path))]
    if url: results.append(_progress("[cyan]URL...[/cyan]", lambda: scan_url(url, verify_paths_deep=verify_paths_deep)))
    if ports_host: results.append(_progress("[cyan]Portas...[/cyan]", lambda: scan_ports(ports_host, ports)))
    if portpaths_host: results.append(_progress("[cyan]Portpaths...[/cyan]", lambda: scan_port_paths(portpaths_host, portpaths_ports, portpaths_paths, verify_deep=True)))
    if dns_domain: results.append(_progress("[cyan]DNS...[/cyan]", lambda: scan_dns(dns_domain)))
    if tls_target: results.append(_progress("[cyan]TLS...[/cyan]", lambda: scan_tls(tls_target)))
    if fingerprint_url: results.append(_progress("[cyan]Fingerprint...[/cyan]", lambda: scan_fingerprint(fingerprint_url)))
    if api_target: results.append(_progress("[cyan]API...[/cyan]", lambda: scan_api(api_target)))
    if webhook_url: results.append(_progress("[cyan]Webhook...[/cyan]", lambda: scan_webhook(webhook_url)))
    if cors_target: results.append(_progress("[cyan]CORS...[/cyan]", lambda: scan_cors(cors_target)))
    if frontend_url: results.append(_progress("[cyan]Frontend...[/cyan]", lambda: scan_frontend(frontend_url, download_js=True)))
    if deep_target: results.append(_progress("[cyan]Deep routes...[/cyan]", lambda: scan_deep_routes(deep_target)))
    _finish(results)


@report_app.callback(invoke_without_command=True)
def report_default(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        print_banner(); require_terms(); r = load_last_report(); print_report(r) if r else console.print("[yellow]Nenhum relatório encontrado.[/yellow]")


@report_app.command("summary")
def report_summary():
    print_banner(); require_terms(); r = load_last_report(); print_summary(r) if r else console.print("[yellow]Nenhum relatório encontrado.[/yellow]")


@report_app.command("client")
def report_client():
    print_banner(); require_terms(); r = load_last_report(); console.print(client_report(r) if r else "[yellow]Nenhum relatório encontrado.[/yellow]")


@report_app.command("open")
def report_open():
    print_banner(); require_terms(); p = open_last_html(); console.print(f"[green]Aberto:[/green] {p}" if p else "[yellow]Nenhum relatório HTML encontrado.[/yellow]")


@report_app.command("last-text")
def report_last_text():
    print_banner(); require_terms(); p = open_last_text(); console.print(f"[green]Último resumo TXT:[/green] {p}" if p else "[yellow]Nenhum resumo TXT encontrado.[/yellow]")


@fix_app.command("suggest")
def fix_suggest():
    print_banner(); require_terms(); r = load_last_report()
    if not r:
        console.print("[yellow]Nenhum relatório encontrado.[/yellow]")
        return
    suggestions = fix_suggestions(r)
    if not suggestions:
        console.print("[green]Nenhuma sugestão específica gerada.[/green]")
        return
    for i, s in enumerate(suggestions, 1):
        console.print(f"[cyan]{i}.[/cyan] {s}")


if __name__ == "__main__":
    app()
