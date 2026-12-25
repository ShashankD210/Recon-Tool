"""Read-only, loopback-only dashboard for local Recon Tool scan history.

Run: python recon_dashboard.py --db reports/history.sqlite3
The server deliberately binds to 127.0.0.1 only and exposes no write routes.
"""
from __future__ import annotations

import argparse
import html
import json
import sqlite3
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit


def read_history(database_path, limit=50, target=None):
    """Read a bounded history view using SQLite read-only mode."""
    limit = max(1, min(int(limit), 100))
    path = Path(database_path).expanduser().resolve()
    if not path.is_file():
        return []
    uri = "file:" + quote(str(path), safe="/") + "?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=2)
        try:
            query = (
                "SELECT target, scanned_at, subdomains_json "
                "FROM scans"
            )
            params = []
            if target:
                query += " WHERE target = ?"
                params.append(target.lower())
            query += " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            rows = connection.execute(query, params).fetchall()
        finally:
            connection.close()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return []
        raise
    history = []
    for host, scanned_at, subdomains_json in rows:
        try:
            names = json.loads(subdomains_json)
            count = len(names) if isinstance(names, list) else 0
        except (TypeError, ValueError):
            count = 0
        history.append({
            "target": str(host), "scanned_at": str(scanned_at),
            "subdomain_count": count,
        })
    return history


def render_dashboard(rows, database_path):
    """Render escaped HTML without scripts, external assets, or write controls."""
    entries = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            html.escape(row["target"]),
            html.escape(row["scanned_at"]),
            row["subdomain_count"],
        )
        for row in rows
    )
    if not entries:
        entries = '<tr><td colspan="3">No scan history found.</td></tr>'
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Recon Tool — Local Scan History</title>
<style>
body{{font:16px system-ui,sans-serif;max-width:960px;margin:3rem auto;padding:0 1rem;background:#10141c;color:#e8edf5}}
h1{{font-size:1.6rem}}p{{color:#aab6c8}}table{{width:100%;border-collapse:collapse;background:#192130}}
th,td{{padding:.8rem;text-align:left;border-bottom:1px solid #344155;overflow-wrap:anywhere}}
th{{color:#aab6c8}}.notice{{padding:1rem;border:1px solid #8a6d35;border-radius:8px}}
</style></head><body>
<h1>Recon Tool — Local Scan History</h1>
<p class="notice">Read-only local view. This dashboard is intended for access
from this computer only. Do not expose it to a network or reverse proxy.</p>
<p>Database: <code>{}</code></p>
<table><thead><tr><th>Target</th><th>Scanned at (UTC)</th>
<th>Discovered subdomains</th></tr></thead><tbody>{}</tbody></table>
</body></html>""".format(html.escape(str(database_path)), entries)


class DashboardHandler(BaseHTTPRequestHandler):
    database_path = Path("reports/history.sqlite3")

    def _send(self, status, body):
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.client_address[0] not in ("127.0.0.1", "::1"):
            self._send(403, "Local access only")
            return
        parsed = urlsplit(self.path)
        if parsed.path != "/":
            self._send(404, "Not found")
            return
        params = parse_qs(parsed.query)
        try:
            limit = int(params.get("limit", ["50"])[0])
            if not 1 <= limit <= 100:
                raise ValueError
        except ValueError:
            self._send(400, "limit must be between 1 and 100")
            return
        target = params.get("target", [None])[0]
        if target is not None and len(target) > 253:
            self._send(400, "target filter is too long")
            return
        try:
            rows = read_history(self.database_path, limit=limit, target=target)
            self._send(200, render_dashboard(rows, self.database_path))
        except sqlite3.Error:
            self._send(500, "Unable to read scan history")


def serve(database_path="reports/history.sqlite3", host="127.0.0.1", port=8765):
    if host not in ("127.0.0.1", "::1", "localhost"):
        raise ValueError("Dashboard must bind to loopback only")
    handler = type("ConfiguredDashboardHandler", (DashboardHandler,), {
        "database_path": Path(database_path),
    })
    server = ThreadingHTTPServer((host, port), handler)
    print("Read-only dashboard listening at http://{}:{}/".format(host, server.server_port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description="Serve a read-only local scan-history dashboard.")
    parser.add_argument("--db", default="reports/history.sqlite3", help="SQLite history database")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback address only")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    try:
        serve(args.db, args.host, args.port)
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
