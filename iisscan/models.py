"""Result types shared by the scanner, the terminal reporter and the web UI."""

from dataclasses import asdict, dataclass, field
from typing import List

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "PASS"]
STATUSES = ["VULNERABLE", "PASS", "INFO", "ERROR"]

# Manual check states, used by the interactive CLI and the web UI checklist.
MANUAL_STATES = ["pending", "done", "vulnerable", "n/a"]


@dataclass
class Finding:
    check: str               # id of the check that produced it
    name: str
    severity: str            # CRITICAL | HIGH | MEDIUM | LOW | INFO | PASS
    status: str              # VULNERABLE | PASS | INFO | ERROR
    detail: str
    evidence: List[str] = field(default_factory=list)
    recommendation: str = ""
    references: List[str] = field(default_factory=list)
    # Tags link findings to the manual follow-up checks they make relevant.
    tags: List[str] = field(default_factory=list)

    def to_dict(self):
        return asdict(self)

    @classmethod
    def from_dict(cls, d):
        return cls(**{k: d.get(k) for k in cls.__dataclass_fields__ if k in d})


@dataclass
class ManualCheck:
    id: str
    title: str
    why: str
    steps: List[str]
    commands: List[str] = field(default_factory=list)
    references: List[str] = field(default_factory=list)
    triggers: List[str] = field(default_factory=list)   # finding tags that make it a priority
    # Filled in per scan:
    priority: bool = False
    context: List[str] = field(default_factory=list)
    status: str = "pending"
    notes: str = ""

    def to_dict(self):
        return asdict(self)
