# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import json
import webbrowser
from html import escape
from datetime import datetime
from pathlib import Path
from typing import List, Dict, Any
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from art.config import HOME_DIR, LAST_REPORT_FILE, LAST_HTML_FILE, LAST_TEXT_FILE, MOB_WATERMARK, VERSION, BUILD_NAME
from art.core.safety import redact_text

console = Console()
SEVERITY_WEIGHT = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
ORDER = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
STYLE = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "blue", "INFO": "dim"}


def flatten_findings(results):
    out = []
    for r in results or []:
        out.extend(r.get("findings", []) or [])
    return out


def calculate_score(findings):
    score = 100
    for f in findings:
        score -= SEVERITY_WEIGHT.get(f.get("severity", "INFO"), 0)
    return max(score, 0)


def severity_counts(findings):
    return {s: sum(1 for f in findings if f.get("severity") == s) for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]}


def build_report(results):
    findings = flatten_findings(results)
    counts = severity_counts(findings)
    return {
        "tool": "ART",
        "build": BUILD_NAME,
        "version": VERSION,
        "watermark": MOB_WATERMARK,
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "score": calculate_score(findings),
        "total_findings": len(findings),
        "severity_counts": counts,
        "executive_summary": _executive_summary_from_counts(counts, calculate_score(findings)),
        "results": results,
    }


def _executive_summary_from_counts(counts, score):
    if counts.get("CRITICAL") or counts.get("HIGH"):
        return "Existem achados de alta prioridade que devem ser corrigidos antes de considerar o alvo saudável."
    if counts.get("MEDIUM"):
        return "Foram encontrados riscos moderados ou configurações fracas que merecem correção."
    if score < 100:
        return "A análise encontrou apenas pontos informativos/baixos, mas ainda recomenda revisão manual."
    return "Nenhum achado conhecido foi identificado nesta análise inicial."


def print_summary(report):
    findings = flatten_findings(report.get("results", []))
    counts = severity_counts(findings)
    table = Table(title=f"Resumo {BUILD_NAME}")
    table.add_column("Item")
    table.add_column("Valor")
    table.add_row("Score", f"{report.get('score')}/100")
    table.add_row("Total de achados", str(len(findings)))
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        table.add_row(s, str(counts[s]))
    console.print(table)


def print_report(report):
    findings = flatten_findings(report["results"])
    console.print()
    console.print(Panel.fit(
        f"[bold cyan]{BUILD_NAME} Report[/bold cyan]\n"
        f"[white]Nota de segurança: {report['score']}/100[/white]\n"
        f"[yellow]Achados: {len(findings)}[/yellow]\n"
        f"[dim]{report.get('executive_summary','')}[/dim]\n"
        f"[dim]Watermark: {report.get('watermark','MOB')}[/dim]",
        border_style="bright_cyan",
    ))
    for r in report["results"]:
        console.print(f"[green]✓[/green] Scan: [bold]{r.get('type')}[/bold] | Target: {r.get('target')}")
        for k, label in [("open_ports", "Portas abertas"), ("http_services", "Serviços web confirmados"), ("routes_checked", "Rotas checadas"), ("paths_count", "Caminhos"), ("origin_tested", "Origem CORS")]:
            if k in r:
                console.print(f"  {label}: {r.get(k)}")
        if "inventory" in r:
            console.print(f"  Itens inventariados: {len(r.get('inventory') or [])}")
        if "scanned_files" in r:
            console.print(f"  Arquivos analisados: {r.get('scanned_files')}")
    if not findings:
        console.print("[bold green]Nenhum problema conhecido foi encontrado nessa análise inicial.[/bold green]")
        return
    table = Table(title="Achados de segurança")
    for col in ["Risco", "Conf.", "Categoria", "Problema", "Local", "Linha"]:
        table.add_column(col)
    for f in sorted(findings, key=lambda x: ORDER.get(x.get("severity", "INFO"), 0), reverse=True):
        sev = f.get("severity", "INFO")
        style = STYLE.get(sev, "white")
        table.add_row(f"[{style}]{sev}[/{style}]", f.get("confidence", "-"), f.get("category", "-"), f.get("title", "-"), f.get("file") or f.get("target") or "-", str(f.get("line") or "-"))
    console.print(table)
    console.print("[bold cyan]Recomendações detalhadas[/bold cyan]")
    for i, f in enumerate(sorted(findings, key=lambda x: ORDER.get(x.get("severity", "INFO"), 0), reverse=True), 1):
        sev = f.get("severity", "INFO")
        console.print(f"\n[bold]{i}. {sev} - {f.get('title')}[/bold]")
        console.print(f"[dim]Target:[/dim] {f.get('target')}")
        if f.get("evidence"):
            console.print(f"[dim]Evidência:[/dim] {redact_text(f.get('evidence'), 900)}")
        console.print(f"[red]Problema:[/red] {f.get('description')}")
        console.print(f"[green]Correção:[/green] {f.get('recommendation')}")


def _inventory_html(report):
    blocks = []
    for r in report.get("results", []):
        inv = r.get("inventory") or []
        if not inv:
            continue
        headers = sorted({k for item in inv[:80] for k in item.keys()})
        header_html = "".join(f"<th>{escape(h)}</th>" for h in headers)
        rows = []
        for item in inv[:250]:
            rows.append("<tr>" + "".join(f"<td>{escape(redact_text(item.get(h,''), 700))}</td>" for h in headers) + "</tr>")
        extra = "" if len(inv) <= 250 else f"<p class='muted'>Mostrando 250 de {len(inv)} itens. Veja JSON para inventário completo.</p>"
        blocks.append(f"<section class='card'><h2>Inventário: {escape(r.get('type',''))} <span>{escape(str(r.get('target','')))}</span></h2>{extra}<div class='tablewrap'><table><tr>{header_html}</tr>{''.join(rows)}</table></div></section>")
    return "".join(blocks)


def _finding_rows(findings):
    rows = []
    for f in findings:
        sev = escape(f.get("severity", "INFO"))
        rows.append(
            f"""<tr class="{sev.lower()}">
<td><span class="pill {sev.lower()}">{sev}</span></td>
<td>{escape(f.get('confidence',''))}</td>
<td>{escape(f.get('category',''))}</td>
<td><strong>{escape(f.get('title',''))}</strong><br><small>{escape(f.get('target') or f.get('file') or '')}</small></td>
<td>{escape(f.get('description') or '')}<br><br><strong>Correção:</strong> {escape(f.get('recommendation') or '')}<br><em>{escape(redact_text(f.get('evidence') or '', 900))}</em></td>
</tr>"""
        )
    return "\n".join(rows)


def _html_report(report):
    findings = sorted(flatten_findings(report["results"]), key=lambda x: ORDER.get(x.get("severity", "INFO"), 0), reverse=True)
    counts = report.get("severity_counts") or severity_counts(findings)
    cards = "".join(f"<div class='metric {s.lower()}'><b>{counts.get(s,0)}</b><span>{s}</span></div>" for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
    rows = _finding_rows(findings)
    return f'''<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(BUILD_NAME)} Report</title>
<style>
:root{{--bg:#070b18;--panel:#0f172a;--panel2:#111c33;--line:#263a63;--txt:#e5f0ff;--muted:#94a3b8;--cyan:#22d3ee;--mag:#c084fc;--green:#34d399;--red:#fb7185;--yellow:#facc15;--blue:#60a5fa}}
*{{box-sizing:border-box}}body{{margin:0;font-family:Inter,Segoe UI,Arial,sans-serif;background:radial-gradient(circle at top left,#122455,#070b18 45%),#070b18;color:var(--txt);padding:30px}}
.hero{{border:1px solid #244a72;background:linear-gradient(135deg,rgba(34,211,238,.18),rgba(192,132,252,.10)),rgba(15,23,42,.92);border-radius:24px;padding:28px;box-shadow:0 24px 90px rgba(0,0,0,.35);margin-bottom:22px}}
h1{{margin:.1rem 0;font-size:34px;letter-spacing:.3px}}.subtitle{{color:var(--muted);margin:8px 0 0}}.score{{font-size:54px;color:var(--cyan);font-weight:900;line-height:1}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-top:20px}}
.metric{{background:#0b1224;border:1px solid var(--line);border-radius:18px;padding:16px}}.metric b{{display:block;font-size:30px}}.metric span{{color:var(--muted);font-size:12px;letter-spacing:.08em}}.critical b,.high b{{color:var(--red)}}.medium b{{color:var(--yellow)}}.low b{{color:var(--blue)}}.info b{{color:var(--muted)}}
.card{{background:rgba(15,23,42,.93);border:1px solid var(--line);border-radius:20px;padding:20px;margin:18px 0;box-shadow:0 14px 50px rgba(0,0,0,.22)}}h2{{margin-top:0;color:#dffaff}}h2 span{{display:block;color:var(--muted);font-size:13px;font-weight:400;margin-top:4px}}.tablewrap{{overflow:auto;border-radius:14px;border:1px solid #22385d}}table{{width:100%;border-collapse:collapse;background:#0a1222}}th,td{{border-bottom:1px solid #203453;padding:11px;text-align:left;vertical-align:top;font-size:13px}}th{{background:#17223a;color:#c7eaff;position:sticky;top:0}}tr:hover{{background:#101b33}}.pill{{display:inline-block;border-radius:999px;padding:4px 9px;font-weight:800;font-size:11px}}.pill.critical,.pill.high{{background:rgba(251,113,133,.14);color:#fecdd3}}.pill.medium{{background:rgba(250,204,21,.14);color:#fde68a}}.pill.low{{background:rgba(96,165,250,.14);color:#bfdbfe}}.pill.info{{background:rgba(148,163,184,.15);color:#cbd5e1}}em,small,.muted{{color:var(--muted)}}.watermark{{color:var(--muted);font-size:12px;margin-top:18px}}
</style>
</head>
<body>
<section class="hero">
  <div class="score">{report.get('score')}/100</div>
  <h1>{escape(BUILD_NAME)} Security Report</h1>
  <p class="subtitle">{escape(report.get('executive_summary',''))}</p>
  <p class="subtitle">Criado em {escape(report.get('created_at',''))} • Watermark {escape(report.get('watermark','MOB'))}</p>
  <div class="grid">{cards}</div>
</section>
<section class="card">
  <h2>Achados</h2>
  <div class="tablewrap"><table><tr><th>Risco</th><th>Conf.</th><th>Categoria</th><th>Problema</th><th>Detalhes e correção</th></tr>{rows}</table></div>
</section>
{_inventory_html(report)}
<p class="watermark">ART é uma ferramenta local-first para auditoria autorizada. Valide manualmente os achados antes de decisões finais.</p>
</body></html>'''


def _text_report(report):
    findings = sorted(flatten_findings(report.get("results", [])), key=lambda x: ORDER.get(x.get("severity", "INFO"), 0), reverse=True)
    counts = report.get("severity_counts") or severity_counts(findings)
    lines = []
    lines.append(f"{BUILD_NAME} - RESUMO EXECUTIVO")
    lines.append("=" * 72)
    lines.append(f"Data: {report.get('created_at')}")
    lines.append(f"Score: {report.get('score')}/100")
    lines.append(f"Resumo: {report.get('executive_summary')}")
    lines.append(f"Achados: CRITICAL={counts['CRITICAL']} HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFO']}")
    lines.append("")
    lines.append("SCANS EXECUTADOS")
    for r in report.get("results", []):
        lines.append(f"- {r.get('type')} :: {r.get('target')} :: inventário={len(r.get('inventory') or [])} :: achados={len(r.get('findings') or [])}")
    lines.append("")
    lines.append("ACHADOS PRIORITÁRIOS")
    if not findings:
        lines.append("Nenhum achado conhecido nesta análise inicial.")
    for i, f in enumerate(findings, 1):
        lines.append(f"{i}. [{f.get('severity')}] {f.get('title')} ({f.get('category')})")
        lines.append(f"   Local: {f.get('target') or f.get('file') or '-'}")
        if f.get("evidence"):
            lines.append(f"   Evidência: {redact_text(f.get('evidence'), 700)}")
        lines.append(f"   Correção: {f.get('recommendation')}")
        lines.append("")
    lines.append("OBS: ART não faz exploração destrutiva, brute force ou DoS. Valide manualmente.")
    return "\n".join(lines)


def save_report(report):
    HOME_DIR.mkdir(parents=True, exist_ok=True)
    reports_dir = Path.cwd() / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = reports_dir / f"art-report-{stamp}.json"
    html_path = reports_dir / f"art-report-{stamp}.html"
    txt_path = reports_dir / f"art-resumo-{stamp}.txt"
    md_path = reports_dir / f"art-report-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding="utf-8")
    html_path.write_text(_html_report(report), encoding="utf-8")
    text = _text_report(report)
    txt_path.write_text(text, encoding="utf-8")
    md_path.write_text(text, encoding="utf-8")
    LAST_REPORT_FILE.write_text(json.dumps(report, indent=4, ensure_ascii=False), encoding="utf-8")
    LAST_HTML_FILE.write_text(str(html_path.resolve()), encoding="utf-8")
    LAST_TEXT_FILE.write_text(str(txt_path.resolve()), encoding="utf-8")
    console.print(f"\n[green]Relatório JSON salvo em:[/green] {json_path}")
    console.print(f"[green]Relatório HTML salvo em:[/green] {html_path}")
    console.print(f"[green]Resumo TXT salvo em:[/green] {txt_path}")
    return json_path


def load_last_report():
    if not LAST_REPORT_FILE.exists():
        return None
    return json.loads(LAST_REPORT_FILE.read_text(encoding="utf-8"))


def open_last_html():
    if LAST_HTML_FILE.exists():
        path = LAST_HTML_FILE.read_text(encoding="utf-8").strip()
        if path:
            webbrowser.open(Path(path).as_uri())
            return path
    return None


def open_last_text():
    if LAST_TEXT_FILE.exists():
        path = LAST_TEXT_FILE.read_text(encoding="utf-8").strip()
        return path
    return None


def client_report(report):
    if not report:
        return "Nenhum relatório encontrado."
    return _text_report(report)


def fix_suggestions(report):
    findings = flatten_findings(report.get("results", []))
    suggestions = []
    for f in findings:
        title = (f.get("title") or "").lower()
        cat = (f.get("category") or "").lower()
        rec = f.get("recommendation")
        if rec:
            suggestions.append(rec)
        if "cors" in title or "cors" in cat:
            suggestions.append('Restrinja CORS: não use "*" com credenciais; permita só domínios confiáveis como https://26a8k.com.')
            suggestions.append("Remova headers expostos como x-token-data/x-auth-tag se não forem essenciais.")
        if "frontend" in cat or "config" in title:
            suggestions.append("Remova do frontend configurações internas que não são necessárias ao cliente e mantenha validações no backend.")
        if "source map" in title:
            suggestions.append("Remova arquivos .map do ambiente de produção ou proteja o acesso.")
        if "rota" in title or "endpoint" in title or "authorization" in cat:
            suggestions.append("Garanta 401/403 para rotas sensíveis sem login e autorização por usuário no backend.")
        if "https" in title or "tls" in cat:
            suggestions.append("Ative HTTPS com certificado válido e redirecione HTTP para HTTPS.")
        if "cookie" in title:
            suggestions.append("Configure cookies sensíveis com Secure, HttpOnly e SameSite adequado.")
        if "admin" in title or "login" in title:
            suggestions.append("Proteja painéis com autenticação forte, rate limit, MFA quando possível e logs.")
        if ".env" in title or "segredo" in title or "secret" in cat:
            suggestions.append("Remova segredos da webroot/repositório e rotacione credenciais.")
    return sorted(set(suggestions))
