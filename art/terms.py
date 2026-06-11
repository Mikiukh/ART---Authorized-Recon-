# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import json
from datetime import datetime, timezone
from rich.console import Console
from art.config import TERMS_FILE, HOME_DIR, VERSION, MOB_WATERMARK, BUILD_NAME

console = Console()

TERMS_TEXT = f'''
[bold cyan]{BUILD_NAME} - Authorized Recon Tool[/bold cyan]
[dim]MOB Watermark Build • Local-first defensive scanner[/dim]

Antes de continuar, confirme:

[1] Eu entendo que a ART deve ser usada apenas em sistemas próprios ou autorizados.
[2] Eu sou responsável pelo uso da ferramenta e pela autorização do alvo.
[3] Eu não usarei a ART para invadir, derrubar, roubar dados, burlar login ou abusar de terceiros.
[4] Eu entendo que a ART roda localmente e gera relatórios no meu computador.
[5] Eu entendo que a ART não faz brute force, credential stuffing, DoS, malware, persistência ou stealth scanning.
[6] Eu entendo que checks de CORS, rotas, frontend config, portas, DNS e TLS são indicadores defensivos e precisam de validação manual.
[7] Eu não vou publicar tokens, cookies, dados pessoais ou segredos encontrados em relatórios.

Digite [bold green]EU ACEITO[/bold green] ou [bold green]I ACCEPT[/bold green] para continuar:
'''

def terms_accepted() -> bool:
    try:
        if not TERMS_FILE.exists():
            return False
        data = json.loads(TERMS_FILE.read_text(encoding="utf-8"))
        return bool(data.get("accepted")) and str(data.get("version", "")).startswith("7")
    except Exception:
        return False

def accept_terms_interactive() -> bool:
    console.print(TERMS_TEXT)
    answer = input("> ").strip()
    if answer not in {"EU ACEITO", "I ACCEPT"}:
        console.print("[red]Termos não aceitos. Encerrando.[/red]")
        return False
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    TERMS_FILE.write_text(json.dumps({"accepted": True, "tool": "ART", "version": VERSION, "watermark": MOB_WATERMARK, "accepted_at": datetime.now(timezone.utc).isoformat()}, indent=4), encoding="utf-8")
    console.print("[green]Termos aceitos. A ART está pronta para uso autorizado.[/green]")
    return True

def require_terms():
    if not terms_accepted():
        console.print("[red]Uso bloqueado: você precisa aceitar os termos V7 antes de usar a ART.[/red]")
        console.print("Execute: [bold cyan]art init[/bold cyan]")
        raise SystemExit(1)

def confirm_authorization(target: str, yes: bool = False):
    if yes:
        return
    console.print()
    console.print(f"[bold]Alvo:[/bold] {target}")
    console.print("[yellow]Confirme que você tem autorização para analisar este alvo.[/yellow]")
    answer = input("Continuar? [s/N]: ").strip().lower()
    if answer not in {"s", "sim", "y", "yes"}:
        console.print("[red]Scan cancelado pelo usuário.[/red]")
        raise SystemExit(1)

def confirm_full_port_scan(ports_spec: str, yes: bool = False):
    if ports_spec != "full" or yes:
        return
    console.print("[bold yellow]Scan completo de portas solicitado: 1-65535[/bold yellow]")
    answer = input('Digite "PORTAS AUTORIZADAS" para continuar: ').strip()
    if answer != "PORTAS AUTORIZADAS":
        console.print("[red]Scan completo de portas cancelado.[/red]")
        raise SystemExit(1)

def confirm_safe_post_probe(yes: bool = False):
    if yes:
        return
    console.print("[bold yellow]Probe POST seguro solicitado.[/bold yellow]")
    answer = input('Digite "WEBHOOK AUTORIZADO" para continuar: ').strip()
    if answer != "WEBHOOK AUTORIZADO":
        console.print("[red]Probe POST cancelado.[/red]")
        raise SystemExit(1)
