# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from art.config import VERSION, MOB_WATERMARK, BUILD_NAME

console = Console()

def print_banner():
    title = Text()
    title.append(" █████╗ ██████╗ ████████╗ ", style="bold cyan")
    title.append("V7\n", style="bold magenta")
    title.append("██╔══██╗██╔══██╗╚══██╔══╝ ", style="cyan")
    title.append("Authorized Recon Tool\n", style="bold white")
    title.append("███████║██████╔╝   ██║    ", style="cyan")
    title.append("CORS • Rotas • Frontend Decode • Reports\n", style="white")
    title.append("██╔══██║██╔══██╗   ██║    ", style="cyan")
    title.append(f"Local-first • White-hat • {MOB_WATERMARK}\n", style="dim")
    title.append("██║  ██║██║  ██║   ██║    ", style="cyan")
    title.append(f"{BUILD_NAME} v{VERSION}", style="dim")
    console.print()
    console.print(Panel.fit(title, border_style="bright_cyan", padding=(1, 4)))

def print_section(title: str):
    console.print()
    console.rule(f"[bold cyan]{title}[/bold cyan]", style="cyan")
