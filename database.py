"""SQLite storage for assessment history."""
import sqlite3
from pathlib import Path

from .models import count_by_severity, overall_risk, risk_score

DEFAULT_DB = Path(__file__).resolve().parent.parent / "assessments.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS assessments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL, ip TEXT NOT NULL, started_at TEXT NOT NULL,
    duration REAL, ports_scanned INTEGER, overall_risk TEXT, risk_score INTEGER
);
CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    port INTEGER, state TEXT, service TEXT, banner TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id INTEGER NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    title TEXT, severity TEXT, category TEXT, port INTEGER, description TEXT, recommendation TEXT
);
"""


def connect(db_path=DEFAULT_DB):
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA)
    return conn


def save_assessment(a, db_path=DEFAULT_DB):
    with connect(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO assessments (target, ip, started_at, duration, ports_scanned, overall_risk, risk_score) "
            "VALUES (?,?,?,?,?,?,?)",
            (a["target"], a["ip"], a["started_at"], a["duration"], a["ports_scanned"], a["overall_risk"], a["risk_score"]))
        aid = cur.lastrowid
        conn.executemany(
            "INSERT INTO ports (assessment_id, port, state, service, banner) VALUES (?,?,?,?,?)",
            [(aid, p["port"], p["state"], p["service"], p["banner"]) for p in a["ports"]])
        conn.executemany(
            "INSERT INTO findings (assessment_id, title, severity, category, port, description, recommendation) "
            "VALUES (?,?,?,?,?,?,?)",
            [(aid, f["title"], f["severity"], f["category"], f["port"], f["description"], f["recommendation"])
             for f in a["findings"]])
    conn.close()
    return aid


def list_assessments(db_path=DEFAULT_DB):
    conn = connect(db_path)
    rows = [dict(r) for r in conn.execute("SELECT a.*, (SELECT COUNT(*) FROM ports WHERE assessment_id=a.id) AS open_ports FROM assessments a ORDER BY a.id DESC")]
    conn.close()
    return rows


def get_assessment(aid, db_path=DEFAULT_DB):
    conn = connect(db_path)
    row = conn.execute("SELECT * FROM assessments WHERE id=?", (aid,)).fetchone()
    if not row:
        conn.close()
        return None
    a = dict(row)
    a["ports"] = [dict(r) for r in conn.execute(
        "SELECT port, state, service, banner FROM ports WHERE assessment_id=? ORDER BY port", (aid,))]
    order = "CASE severity WHEN 'High' THEN 0 WHEN 'Medium' THEN 1 WHEN 'Low' THEN 2 ELSE 3 END"
    a["findings"] = [dict(r) for r in conn.execute(
        f"SELECT title, severity, category, port, description, recommendation FROM findings "
        f"WHERE assessment_id=? ORDER BY {order}, port", (aid,))]
    conn.close()
    a["counts"] = count_by_severity(a["findings"])
    return a


def compare(id_old, id_new, db_path=DEFAULT_DB):
    """Difference between two assessments (new/resolved ports and findings)."""
    old, new = get_assessment(id_old, db_path), get_assessment(id_new, db_path)
    if not old or not new:
        return None
    ports_old, ports_new = {p["port"] for p in old["ports"]}, {p["port"] for p in new["ports"]}
    f_old = {(f["title"], f["port"]) for f in old["findings"]}
    f_new = {(f["title"], f["port"]) for f in new["findings"]}
    return {
        "old": old, "new": new,
        "new_ports": sorted(ports_new - ports_old), "closed_ports": sorted(ports_old - ports_new),
        "new_findings": sorted(f_new - f_old, key=lambda x: (x[1] or 0, x[0])),
        "resolved_findings": sorted(f_old - f_new, key=lambda x: (x[1] or 0, x[0])),
    }
