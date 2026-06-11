# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import re
import json
from pathlib import Path
from typing import List
from art.core.models import Finding
from art.rules.local_rules import LOCAL_RULES

IGNORED_DIRS = {".git", "venv", "env", "__pycache__", "node_modules", ".next", "dist", "build", ".venv", ".idea", ".vscode", "reports", ".pytest_cache", ".mypy_cache"}
ALLOWED_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".json", ".env", ".txt", ".yml", ".yaml", ".html", ".css", ".php", ".java", ".go", ".rb", ".md", ".toml", ".ini", ".cfg", ".conf", ".sql"}

def _should_ignore(path: Path) -> bool:
    return any(part in IGNORED_DIRS for part in path.parts)

def _should_scan(path: Path) -> bool:
    if _should_ignore(path):
        return False
    if path.name == ".env":
        return True
    return path.suffix.lower() in ALLOWED_EXTENSIONS

def _line_number(content: str, index: int) -> int:
    return content[:index].count("\n") + 1

def _dependency_findings(root: Path) -> List[Finding]:
    findings = []
    req = root / "requirements.txt"
    if req.exists():
        for i, line in enumerate(req.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            s = line.strip()
            if s and not s.startswith("#") and not s.startswith("-") and "==" not in s and ">=" not in s and "~=" not in s:
                findings.append(Finding("Dependência Python sem versão fixa/mínima", "LOW", "Dependencies", str(root), "Dependências sem versão podem mudar inesperadamente.", "Use versões fixas ou mínimas revisadas.", f"requirements.txt linha {i}: {s}", "requirements.txt", i, "medium"))
    package = root / "package.json"
    if package.exists():
        try:
            data = json.loads(package.read_text(encoding="utf-8", errors="ignore"))
            for section in ["dependencies", "devDependencies"]:
                for name, version in (data.get(section, {}) or {}).items():
                    if str(version).strip() in {"*", "latest"}:
                        findings.append(Finding("Dependência Node com versão insegura/genérica", "LOW", "Dependencies", str(root), "Usar '*' ou 'latest' pode instalar versões inesperadas.", "Use versões fixas ou ranges controlados.", f"{section}: {name}={version}", "package.json", None, "medium"))
        except Exception:
            pass
    return findings

def scan_local_project(project_path: str, skip_secrets: bool = False, skip_configs: bool = False, skip_dependencies: bool = False) -> dict:
    root = Path(project_path).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"Caminho não encontrado: {root}")
    if not root.is_dir():
        raise NotADirectoryError(f"O caminho não é uma pasta: {root}")
    findings: List[Finding] = []
    scanned_files = 0
    for file_path in root.rglob("*"):
        if not file_path.is_file() or not _should_scan(file_path):
            continue
        scanned_files += 1
        relative = str(file_path.relative_to(root))
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            content = ""
        for rule in LOCAL_RULES:
            category = rule.get("category", "")
            if skip_secrets and category == "Secrets":
                continue
            if skip_configs and category in {"Backend", "Web"}:
                continue
            if file_path.name in rule.get("filename_exact", []):
                findings.append(Finding(rule["title"], rule["severity"], category, str(root), rule["description"], rule["recommendation"], f"Arquivo encontrado: {relative}", relative, None, "high"))
            if file_path.suffix.lower() in rule.get("suffixes", []):
                findings.append(Finding(rule["title"], rule["severity"], category, str(root), rule["description"], rule["recommendation"], f"Arquivo com extensão sensível: {relative}", relative, None, "medium"))
            for pattern in rule.get("patterns", []):
                for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                    findings.append(Finding(rule["title"], rule["severity"], category, str(root), rule["description"], rule["recommendation"], f"Padrão detectado: {pattern}", relative, _line_number(content, match.start()), "medium"))
    if not skip_dependencies:
        findings.extend(_dependency_findings(root))
    return {"type": "local", "target": str(root), "scanned_files": scanned_files, "findings": [f.to_dict() for f in findings], "watermark": "MOB"}
