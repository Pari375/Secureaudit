from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class AuditResult:
    name: str
    status: str
    risk: str
    details: Dict[str, str] = field(default_factory=dict)
    findings: List[str] = field(default_factory=list)
    recommendation: str = ""
