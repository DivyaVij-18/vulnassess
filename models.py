"""Shared data structures."""
from dataclasses import dataclass, asdict

SEVERITIES = ["High", "Medium", "Low", "Informational"]
SEVERITY_WEIGHT = {"High": 10, "Medium": 5, "Low": 2, "Informational": 0}


@dataclass
class PortResult:
    port: int
    state: str = "open"
    service: str = "unknown"
    banner: str = ""

    def to_dict(self):
        return asdict(self)


@dataclass
class Finding:
    title: str
    severity: str          # one of SEVERITIES
    category: str          # e.g. "Exposed Service", "HTTP", "TLS", "Information Disclosure"
    description: str       # why it was identified
    recommendation: str    # basic mitigation
    port: int | None = None

    def to_dict(self):
        return asdict(self)


def sort_findings(findings):
    order = {s: i for i, s in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: (order.get(f["severity"], 9), f.get("port") or 0))


def count_by_severity(findings):
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    return counts


def overall_risk(findings):
    counts = count_by_severity(findings)
    for level in ("High", "Medium", "Low"):
        if counts[level]:
            return level
    return "Informational"


def risk_score(findings):
    return sum(SEVERITY_WEIGHT.get(f["severity"], 0) for f in findings)
