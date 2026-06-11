# MOB WATERMARK - ART V7 Authorized Recon Tool - Pedro Ricardo Project
from dataclasses import dataclass, asdict
from typing import Optional, Dict, Any

@dataclass
class Finding:
    title: str
    severity: str
    category: str
    target: str
    description: str
    recommendation: str
    evidence: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    confidence: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["watermark"] = "MOB"
        return data
