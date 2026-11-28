"""Pipeline: Target -> Port Scan -> Service ID -> Security Checks -> Classification."""
import time
from datetime import datetime

from . import scanner
from .checks import run_checks
from .models import count_by_severity, overall_risk, risk_score, sort_findings


def run_assessment(host, ip, ports, timeout=1.0, workers=100, progress=None):
    start = time.time()
    started_at = datetime.now().isoformat(timespec="seconds")
    open_ports = scanner.scan(ip, ports, timeout, workers, progress)
    findings = sort_findings([f.to_dict() for f in run_checks(host, ip, open_ports)])
    return {
        "id": None,
        "target": host,
        "ip": ip,
        "started_at": started_at,
        "duration": round(time.time() - start, 2),
        "ports_scanned": len(ports),
        "ports": [p.to_dict() for p in open_ports],
        "findings": findings,
        "counts": count_by_severity(findings),
        "overall_risk": overall_risk(findings),
        "risk_score": risk_score(findings),
    }
