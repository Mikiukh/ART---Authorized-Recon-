# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
import re
from typing import Any, Dict

SENSITIVE_KEY_RE = re.compile(r"(authorization|bearer|cookie|set-cookie|token|secret|password|passwd|session|jwt|api[_-]?key|private[_-]?key|client[_-]?secret|x-token-data|x-auth-tag|cpf|phone|email|telefone)", re.I)

TOKENISH_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}")
COOKIE_RE = re.compile(r"(?i)((?:set-cookie|cookie)\s*:\s*)[^\n\r]+")
LONG_SECRET_RE = re.compile(r"([A-Za-z0-9_\-]{24,}\.[A-Za-z0-9_\-]{12,}\.[A-Za-z0-9_\-]{12,}|[A-Za-z0-9+/=]{48,})")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"(?<!\d)(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)?9?\d{4}[-\s]?\d{4}(?!\d)")

def is_sensitive_key(key: str) -> bool:
    return bool(SENSITIVE_KEY_RE.search(str(key)))

def redact_text(text: Any, limit: int = 500) -> str:
    s = str(text or "")
    s = COOKIE_RE.sub(r"\1[REDACTED]", s)
    s = TOKENISH_RE.sub(r"\1[REDACTED]", s)
    s = EMAIL_RE.sub("[EMAIL_REDACTED]", s)
    s = PHONE_RE.sub("[PHONE_REDACTED]", s)
    s = LONG_SECRET_RE.sub("[LONG_VALUE_REDACTED]", s)
    return s[:limit]

def redact_headers(headers: Dict[str, Any]) -> Dict[str, str]:
    out = {}
    for k, v in dict(headers or {}).items():
        if is_sensitive_key(k):
            out[str(k)] = "[REDACTED]"
        else:
            out[str(k)] = redact_text(v, limit=240)
    return out

def summarize_json_keys(obj: Any, max_depth: int = 4, max_items: int = 80):
    keys = []
    def walk(value, path="", depth=0):
        if len(keys) >= max_items or depth > max_depth:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                p = f"{path}.{k}" if path else str(k)
                keys.append(p)
                walk(v, p, depth + 1)
                if len(keys) >= max_items:
                    break
        elif isinstance(value, list):
            if value:
                walk(value[0], f"{path}[]", depth + 1)
    walk(obj)
    return keys

def sensitive_key_hits(obj: Any, max_hits: int = 40):
    hits = []
    def walk(value, path=""):
        if len(hits) >= max_hits:
            return
        if isinstance(value, dict):
            for k, v in value.items():
                p = f"{path}.{k}" if path else str(k)
                if is_sensitive_key(k):
                    non_empty = v not in (None, "", [], {})
                    hits.append({"path": p, "non_empty": bool(non_empty), "value_sample": "[REDACTED]" if non_empty else ""})
                walk(v, p)
        elif isinstance(value, list):
            for idx, item in enumerate(value[:2]):
                walk(item, f"{path}[{idx}]")
    walk(obj)
    return hits
