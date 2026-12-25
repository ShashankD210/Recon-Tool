"""Local scan history, change detection, heuristic exposure scoring, and PDF output."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

RISKY_PORTS = {
    21: "FTP exposed", 23: "Telnet exposed", 445: "SMB exposed",
    3306: "MySQL exposed", 5432: "PostgreSQL exposed",
    6379: "Redis exposed", 27017: "MongoDB exposed",
}


def assess_report(report):
    """Return explainable exposure indicators, not a vulnerability verdict."""
    score, findings = 0, []
    http = report.get("http") or {}
    https = http.get("https") if isinstance(http, dict) else None
    if not isinstance(https, dict) or https.get("error"):
        score += 10
        findings.append({"indicator": "HTTPS response not observed", "points": 10, "severity": "low"})
    else:
        headers = {str(k).lower(): str(v) for k, v in (https.get("headers") or {}).items()}
        for header, points, label in (
            ("strict-transport-security", 8, "HSTS header not observed"),
            ("content-security-policy", 5, "Content-Security-Policy header not observed"),
            ("x-content-type-options", 3, "X-Content-Type-Options header not observed"),
        ):
            if header not in headers:
                score += points
                findings.append({"indicator": label, "points": points, "severity": "informational"})
        if headers.get("server") or headers.get("x-powered-by"):
            score += 3
            findings.append({"indicator": "Server technology header disclosed", "points": 3, "severity": "informational"})
    for raw_port in (report.get("port_scan") or {}):
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        if port in RISKY_PORTS:
            score += 10
            findings.append({"indicator": RISKY_PORTS[port], "points": 10, "severity": "review"})
    score = min(score, 100)
    band = "low" if score < 15 else "moderate" if score < 35 else "elevated" if score < 60 else "high"
    return {
        "score": score, "band": band,
        "method": "Heuristic exposure indicators; not a vulnerability scan or proof of exploitability.",
        "findings": findings,
    }


def _prepare_private_database(path):
    """Create or restrict the history database before SQLite opens it.

    The database contains full scan reports, so it must not briefly inherit
    permissive process umask defaults. Reject symlinks where the platform
    provides O_NOFOLLOW; also check existing paths on platforms without it.
    """
    path = Path(path)
    if not hasattr(os, "O_NOFOLLOW") and path.is_symlink():
        raise OSError("Refusing to use a symlink as the scan-history database")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(path, 0o600)
    finally:
        os.close(fd)


def record_scan(report, database_path):
    """Persist a target snapshot and compare discovered subdomains with its prior scan."""
    target = str(report.get("host") or report.get("target") or "unknown").lower()
    discovered = report.get("subdomains_found")
    current = sorted(set(discovered)) if isinstance(discovered, list) else []
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    _prepare_private_database(path)
    connection = sqlite3.connect(str(path))
    try:
        connection.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                subdomains_json TEXT NOT NULL,
                report_json TEXT NOT NULL
            )"""
        )
        previous = connection.execute(
            "SELECT scanned_at, subdomains_json FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        old = set(json.loads(previous[1])) if previous else set()
        now = datetime.now(timezone.utc).isoformat()
        connection.execute(
            "INSERT INTO scans(target, scanned_at, subdomains_json, report_json) VALUES (?, ?, ?, ?)",
            (target, now, json.dumps(current), json.dumps(report, default=str)),
        )
        connection.commit()
    finally:
        connection.close()
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return {
        "database": str(path), "previous_scan": previous[0] if previous else None,
        "added_subdomains": sorted(set(current) - old),
        "removed_subdomains": sorted(old - set(current)),
        "current_subdomain_count": len(current),
    }


def write_pdf_report(report, output_path):
    """Write a compact PDF summary; ReportLab is an optional dependency."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, Preformatted
    except ImportError as exc:
        raise RuntimeError(
            "PDF export requires optional dependencies: install with "
            "'python -m pip install -r requirements-pdf.txt'"
        ) from exc
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], alignment=TA_CENTER))
    story = [
        Paragraph("Reconnaissance Report", styles["ReportTitle"]),
        Paragraph("Authorized-use-only assessment summary", styles["Italic"]),
        Spacer(1, 5 * mm),
        Paragraph("Target: " + escape(str(report.get("host", report.get("target", "unknown")))), styles["Heading2"]),
        Paragraph("Generated: " + escape(str(report.get("generated_at", "unknown"))), styles["BodyText"]),
    ]
    risk = report.get("risk_assessment") or {}
    story.extend([
        Spacer(1, 3 * mm),
        Paragraph("Heuristic exposure score: {} ({})".format(
            escape(str(risk.get("score", "not assessed"))), escape(str(risk.get("band", "unknown")))
        ), styles["Heading2"]),
        Paragraph(escape(str(risk.get("method", ""))), styles["BodyText"]),
    ])
    rows = [["Indicator", "Points", "Severity"]]
    for item in risk.get("findings", []):
        rows.append([
            Paragraph(escape(str(item.get("indicator", ""))), styles["BodyText"]),
            str(item.get("points", 0)), str(item.get("severity", "")),
        ])
    table = Table(rows, repeatRows=1, colWidths=[105 * mm, 20 * mm, 35 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#263445")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("PADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([table, Spacer(1, 5 * mm)])
    for section in ("dns", "subdomains_found", "live_subdomains", "http", "well_known_files", "port_scan", "history"):
        if section in report:
            story.append(Paragraph(escape(section.replace("_", " ").title()), styles["Heading2"]))
            story.append(Preformatted(json.dumps(report[section], indent=2, default=str)[:12000], styles["Code"]))
            story.append(Spacer(1, 3 * mm))
    SimpleDocTemplate(str(destination), pagesize=A4, rightMargin=16*mm, leftMargin=16*mm,
                      topMargin=16*mm, bottomMargin=16*mm).build(story)
    try:
        os.chmod(destination, 0o600)
    except OSError:
        pass
    return str(destination)
