from dataclasses import dataclass, asdict

SEVERITY = {"low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    tool: str
    rule: str
    severity: str          # low | medium | high
    file: str
    line: int
    message: str
    verdict: str = ""      # filled by the LLM: real | likely_false_positive | unsure
    explanation: str = ""
    fix: str = ""

    def to_dict(self):
        return asdict(self)
