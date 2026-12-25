#!/usr/bin/env python3
"""
Recon Toolkit
======================
Aggregates publicly available information about a domain for authorized
security assessments, bug bounty recon, or asset-inventory purposes.

Passive techniques (default — no packets sent to the target beyond normal
HTTP page loads and DNS lookups):
  1. WHOIS lookup
  2. DNS record enumeration (A, AAAA, MX, NS, TXT, SOA)
  3. Subdomain discovery via Certificate Transparency logs (crt.sh)
  4. HTTP banner / header grab + basic tech fingerprinting
  5. robots.txt / sitemap.xml discovery
  6. Shodan lookup (optional, --shodan-key) — queries Shodan's existing
     scan database for the target's primary IP; Shodan does the scanning,
     not this script

Active technique (opt-in only):
  7. Common-port TCP connect scan (--scan-ports), gated behind an explicit
     --i-am-authorized flag since it directly contacts the target host

Output:
  Every scan automatically writes BOTH a JSON and an HTML report to the
  `reports/` directory (timestamped). Use --json FILE / --html FILE to write
  to explicit paths instead.

IMPORTANT: Only run this against domains/assets you own or have explicit
written authorization to test. Unauthorized reconnaissance of third-party
systems may violate computer-fraud laws (e.g., CFAA in the US) even though
most techniques here only touch public data sources.

Usage:
    python3 recon_tool.py example.com
    python3 recon_tool.py example.com --json report.json --html report.html
    python3 recon_tool.py example.com --shodan-key YOUR_KEY
    python3 recon_tool.py example.com --scan-ports --i-am-authorized
"""

import argparse
import concurrent.futures
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.parse
from datetime import datetime
from pathlib import Path

from recon_history import assess_report, record_scan, write_pdf_report
from recon_plugins import PluginError, run_plugins

import requests

try:
    import whois as pywhois
except Exception:
    pywhois = None

try:
    import dns.resolver
except Exception:
    dns = None

REQUEST_TIMEOUT = (5, 8)
MAX_RESPONSE_BYTES = 256 * 1024
MAX_CT_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_SHODAN_RESPONSE_BYTES = 256 * 1024
USER_AGENT = "PassiveReconToolkit/1.1 (+authorized-use-only)"

# Common ports checked by the optional (opt-in) port scanner. This is a small,
# well-known set — not a stealth/evasion scanner. For serious active scanning
# use Nmap directly against assets you're authorized to test.
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}

# Every scan automatically writes both a JSON and an HTML report here
# (unless an explicit --json/--html path overrides it).
DEFAULT_OUTPUT_DIR = "reports"


def safe_filename(name):
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(name))


def open_private_text_file(path):
    """Open a report file with owner-only permissions from the outset.

    O_NOFOLLOW is used where available so an unexpected symlink cannot redirect
    report output to another file.
    """
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o600)
        else:
            os.chmod(path, 0o600)
        return os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise


def write_reports(report, json_path=None, html_path=None, output_dir=DEFAULT_OUTPUT_DIR):
    """Persist the full report as both JSON and HTML.

    Returns the (json_path, html_path) actually written. When no explicit path
    is given, unique timestamped files are created under `output_dir`.
    """
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    target = report.get("host") or report.get("target") or "target"
    base = f"{safe_filename(target)}_{stamp}"
    json_path = json_path or os.path.join(output_dir, base + ".json")
    html_path = html_path or os.path.join(output_dir, base + ".html")

    # Restrict report files to the current user where the platform supports it.
    with open_private_text_file(json_path) as f:
        json.dump(report, f, indent=2, default=str)
    generate_html_report(report, html_path)
    try:
        os.chmod(html_path, 0o600)
    except OSError:
        pass
    return json_path, html_path


def banner(title):
    print(f"\n{'=' * 60}\n{title}\n{'=' * 60}")


def normalize_target(raw):
    """Validate and normalize a domain, IP address, or HTTP(S) URL."""
    raw = (raw or "").strip()
    if not raw or any(ord(ch) < 32 for ch in raw):
        raise ValueError("Target must be a non-empty value without control characters")

    scheme = None
    port = None
    if "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(raw)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("Only HTTP and HTTPS target URLs are supported")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Target URLs must not contain embedded credentials")
            if not parsed.hostname:
                raise ValueError("Target URL must include a hostname")
            scheme = parsed.scheme.lower()
            port = parsed.port
            host = parsed.hostname
        except ValueError as exc:
            raise ValueError(f"Invalid target URL: {exc}") from exc
    else:
        host = raw
        # Bracketed IPv6 literals are accepted; unbracketed IPv6 is also valid.
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]
        elif host.count(":") == 1:
            maybe_host, maybe_port = host.rsplit(":", 1)
            if maybe_port.isdigit():
                host, port = maybe_host, int(maybe_port)

    try:
        ip = ipaddress.ip_address(host)
        host = ip.compressed
        is_ip = True
    except ValueError:
        is_ip = False
        host = host.rstrip(".").lower()
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Target contains an invalid internationalized domain name") from exc
        if len(host) > 253 or not host:
            raise ValueError("Target hostname is invalid or too long")
        labels = host.split(".")
        if any(not label or len(label) > 63 or
               not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
               for label in labels):
            raise ValueError("Target must be a valid DNS hostname")

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Target port must be between 1 and 65535")

    return {"raw": raw, "host": host, "scheme": scheme, "is_ip": is_ip, "port": port}


def get_reverse_dns(ip):
    """PTR lookup for an IP target (reverse DNS)."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


# ---------------------------------------------------------------------------
# 1. WHOIS
# ---------------------------------------------------------------------------
def get_whois(domain):
    if pywhois is None:
        return {"error": "python-whois not installed"}
    try:
        w = pywhois.whois(domain)
        return {
            "registrar": w.registrar,
            "creation_date": str(w.creation_date),
            "expiration_date": str(w.expiration_date),
            "name_servers": w.name_servers,
            "org": getattr(w, "org", None),
            "emails": w.emails,
        }
    except Exception as e:
        return {"error": str(e)}


# ---------------------------------------------------------------------------
# 2. DNS enumeration
# ---------------------------------------------------------------------------
def get_dns_records(domain):
    if dns is None:
        return {"error": "dnspython not installed"}

    records = {}
    resolver = dns.resolver.Resolver()
    resolver.timeout = REQUEST_TIMEOUT
    resolver.lifetime = REQUEST_TIMEOUT

    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "SOA"]:
        try:
            answers = resolver.resolve(domain, rtype)
            records[rtype] = [str(r) for r in answers]
        except Exception:
            records[rtype] = []
    return records


# ---------------------------------------------------------------------------
# 3. Subdomain discovery via Certificate Transparency (crt.sh)
# ---------------------------------------------------------------------------
def is_domain_or_subdomain(candidate, domain):
    """Return True only for an exact DNS name or a label-boundary suffix."""
    candidate = candidate.strip().lower().rstrip(".")
    domain = domain.strip().lower().rstrip(".")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    return candidate == domain or candidate.endswith("." + domain)


def get_subdomains_crtsh(domain):
    """Fetch CT results with redirects disabled and a strict response-size cap."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        resp = requests.get(
            url, timeout=15, headers={"User-Agent": USER_AGENT},
            allow_redirects=False, stream=True,
        )
        try:
            resp.raise_for_status()
            chunks, total = [], 0
            for chunk in resp.iter_content(chunk_size=16 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_CT_RESPONSE_BYTES:
                    raise ValueError("Certificate Transparency response exceeded size limit")
                chunks.append(chunk)
            data = json.loads(b"".join(chunks).decode("utf-8"))
        finally:
            resp.close()
        if not isinstance(data, list):
            raise ValueError("Certificate Transparency response must be a JSON array")
        subs = set()
        for entry in data:
            if not isinstance(entry, dict):
                continue
            name_value = entry.get("name_value", "")
            if not isinstance(name_value, str):
                continue
            for line in name_value.split("\n"):
                candidate = line.strip().lower().rstrip(".")
                if is_domain_or_subdomain(candidate, domain):
                    subs.add(candidate[2:] if candidate.startswith("*.") else candidate)
        return sorted(subs)
    except Exception as e:
        return {"error": str(e)}


def resolve_subdomains(subdomains, max_workers=20):
    """Resolve which discovered subdomains are currently live (A record)."""
    live = {}

    def resolve_one(sub):
        try:
            ip = socket.gethostbyname(sub)
            return sub, ip
        except Exception:
            return sub, None

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for sub, ip in ex.map(resolve_one, subdomains):
            if ip:
                live[sub] = ip
    return live


# ---------------------------------------------------------------------------
# 4. HTTP header / tech fingerprint
# ---------------------------------------------------------------------------
class _PinnedTLSAdapter(requests.adapters.HTTPAdapter):
    """TLS adapter that connects to a pinned IP but authenticates the DNS name."""

    def __init__(self, hostname):
        self.hostname = hostname
        super().__init__()

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        # urllib3 uses server_hostname for SNI and assert_hostname for certificate
        # hostname verification. The URL itself contains only the validated IP.
        pool_kwargs["server_hostname"] = self.hostname
        pool_kwargs["assert_hostname"] = self.hostname
        return super().init_poolmanager(
            connections, maxsize, block=block, **pool_kwargs
        )


def _pinned_get(url, hostname, addresses, allow_private=False, **kwargs):
    """GET a URL using only prevalidated IPs, without a second DNS lookup.

    The URL is rewritten to a validated literal address. HTTP Host and TLS
    SNI/certificate verification continue to use the original hostname.
    Environment proxies are disabled so an external proxy cannot resolve the
    hostname independently and bypass the address pin.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Pinned HTTP requests require an HTTP(S) URL")
    candidates = list(addresses or [])
    if not candidates:
        candidates = validate_http_target(hostname, allow_private=allow_private)
    if not candidates:
        raise ValueError("HTTP target did not resolve to a validated IP address")

    base_headers = dict(kwargs.get("headers", {}) or {})
    last_error = None
    for candidate in candidates:
        address = validate_destination_address(
            candidate, allow_private=allow_private, activity="HTTP requests"
        )
        ip_netloc = format_netloc(address.compressed, parsed.port)
        pinned_url = urllib.parse.urlunsplit((
            parsed.scheme, ip_netloc, parsed.path, parsed.query, parsed.fragment
        ))
        host_header = format_netloc(hostname, parsed.port)
        session = requests.Session()
        session.trust_env = False
        if parsed.scheme == "https":
            session.mount("https://", _PinnedTLSAdapter(hostname))
        request_headers = dict(base_headers)
        request_headers["Host"] = host_header
        request_kwargs = dict(kwargs)
        request_kwargs.pop("headers", None)
        try:
            response = session.get(
                pinned_url, headers=request_headers, **request_kwargs
            )
            return session, response
        except requests.RequestException as exc:
            last_error = exc
            session.close()
    if last_error is not None:
        raise last_error
    raise requests.ConnectionError("No validated HTTP destination was available")


def format_netloc(host, port=None):
    """Format IPv6 literals correctly when building HTTP URLs."""
    try:
        parsed_ip = ipaddress.ip_address(host)
        host = f"[{host}]" if parsed_ip.version == 6 else host
    except ValueError:
        pass
    return f"{host}:{port}" if port else host


def get_http_info(host, schemes=None, port=None, addresses=None,
                  allow_private=False):
    result = {}
    schemes = schemes or ["https", "http"]
    addresses = addresses or validate_http_target(
        host, allow_private=allow_private
    )
    for scheme in schemes:
        netloc = format_netloc(host, port)
        url = f"{scheme}://{netloc}"
        session = None
        resp = None
        try:
            session, resp = _pinned_get(
                url, host, addresses, allow_private=allow_private,
                timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT},
                allow_redirects=False, stream=True,
            )
            try:
                result[scheme] = {
                    "status_code": resp.status_code,
                    "final_url": url,
                    "redirect_location": resp.headers.get("Location"),
                    "server": resp.headers.get("Server"),
                    "powered_by": resp.headers.get("X-Powered-By"),
                    "headers": dict(resp.headers),
                }
            finally:
                resp.close()
        except Exception as e:
            result[scheme] = {"error": str(e)}
        finally:
            if session is not None:
                session.close()
    return result


# ---------------------------------------------------------------------------
# 5. robots.txt / sitemap.xml
# ---------------------------------------------------------------------------
def get_well_known_files(host, schemes=None, port=None, addresses=None,
                         allow_private=False):
    result = {}
    schemes = schemes or ["https", "http"]
    addresses = addresses or validate_http_target(
        host, allow_private=allow_private
    )
    for scheme in schemes:
        netloc = format_netloc(host, port)
        for path in ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt"]:
            url = f"{scheme}://{netloc}{path}"
            session = None
            resp = None
            try:
                session, resp = _pinned_get(
                    url, host, addresses, allow_private=allow_private,
                    timeout=REQUEST_TIMEOUT, headers={"User-Agent": USER_AGENT},
                    allow_redirects=False, stream=True,
                )
                try:
                    snippet = None
                    if resp.status_code == 200:
                        chunks = []
                        total = 0
                        for chunk in resp.iter_content(chunk_size=4096):
                            if not chunk:
                                continue
                            remaining = MAX_RESPONSE_BYTES - total
                            chunks.append(chunk[:remaining])
                            total += min(len(chunk), remaining)
                            if total >= MAX_RESPONSE_BYTES:
                                break
                        snippet = b"".join(chunks).decode(
                            resp.encoding or "utf-8", errors="replace"
                        )[:300]
                    result[f"{scheme}:{path}"] = {
                        "status_code": resp.status_code,
                        "redirect_location": resp.headers.get("Location"),
                        "snippet": snippet,
                    }
                finally:
                    resp.close()
            except Exception as e:
                result[f"{scheme}:{path}"] = {"error": str(e)}
            finally:
                if session is not None:
                    session.close()
    return result


# ---------------------------------------------------------------------------
# 6. Shodan (optional — requires API key)
# ---------------------------------------------------------------------------
def get_shodan_info(ip, api_key):
    """Fetch bounded Shodan metadata without following redirects or leaking keys."""
    url = f"https://api.shodan.io/shodan/host/{ip}"
    resp = None
    try:
        resp = requests.get(
            url, params={"key": api_key}, timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": USER_AGENT}, allow_redirects=False, stream=True,
        )
        if resp.status_code == 404:
            return {"info": "No Shodan data for this host"}
        resp.raise_for_status()

        chunks, total = [], 0
        for chunk in resp.iter_content(chunk_size=16 * 1024):
            if not chunk:
                continue
            total += len(chunk)
            if total > MAX_SHODAN_RESPONSE_BYTES:
                raise ValueError("Shodan response exceeded size limit")
            chunks.append(chunk)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Shodan returned invalid JSON") from exc
        if not isinstance(data, dict):
            raise ValueError("Shodan response must be a JSON object")

        raw_vulns = data.get("vulns")
        raw_ports = data.get("ports")
        raw_hostnames = data.get("hostnames")
        raw_services = data.get("data")
        services = []
        if isinstance(raw_services, list):
            for item in raw_services[:100]:
                if not isinstance(item, dict):
                    continue
                services.append({
                    "port": item.get("port"),
                    "transport": item.get("transport"),
                    "product": item.get("product"),
                    "version": item.get("version"),
                })
        return {
            "org": data.get("org") if isinstance(data.get("org"), str) else None,
            "isp": data.get("isp") if isinstance(data.get("isp"), str) else None,
            "os": data.get("os") if isinstance(data.get("os"), str) else None,
            "ports": [p for p in raw_ports[:256] if isinstance(p, int)]
                     if isinstance(raw_ports, list) else [],
            "hostnames": [h for h in raw_hostnames[:256] if isinstance(h, str)]
                         if isinstance(raw_hostnames, list) else [],
            "vulns": sorted(v for v in raw_vulns[:256] if isinstance(v, str))
                     if isinstance(raw_vulns, list) else [],
            "services": services,
        }
    except requests.RequestException as exc:
        # Exception strings can contain the request URL, including the API key.
        return {"error": "Shodan request failed ({})".format(type(exc).__name__)}
    except ValueError as exc:
        return {"error": str(exc)}
    finally:
        if resp is not None:
            resp.close()


# ---------------------------------------------------------------------------
# 7. Opt-in active port scanner
# ---------------------------------------------------------------------------
def validate_destination_address(ip, allow_private=False, activity="Network access"):
    """Reject unsafe destinations; private ranges need an explicit opt-in."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise ValueError("A literal IPv4 or IPv6 address is required") from exc

    # Classify IPv4-mapped IPv6 by its embedded IPv4 address as well.
    classified = getattr(address, "ipv4_mapped", None) or address
    if (classified.is_loopback or classified.is_link_local or
            classified.is_unspecified or classified.is_multicast or
            classified.is_reserved):
        raise ValueError(
            "{} is blocked for loopback, link-local, unspecified, "
            "multicast, and reserved addresses".format(activity)
        )
    if classified.is_private:
        if allow_private:
            return address
        raise ValueError(
            "Private-network {} is disabled by default; use the explicit "
            "private-target opt-in only for an authorized network".format(activity.lower())
        )
    if not classified.is_global:
        raise ValueError(
            "{} is blocked for non-global addresses that are not eligible "
            "private-network targets".format(activity)
        )
    return address


def validate_scan_address(ip, allow_private=False):
    """Validate a literal destination before an active TCP port scan."""
    return validate_destination_address(
        ip, allow_private=allow_private, activity="Port scanning"
    )


def validate_http_target(host, allow_private=False):
    """Resolve once and validate every address for pinned passive HTTP requests.

    Callers must pass the returned addresses to _pinned_get so the HTTP
    connection cannot perform a second DNS lookup.
    """
    try:
        literal = ipaddress.ip_address(host)
        candidates = [literal.compressed]
    except ValueError:
        try:
            answers = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValueError("Unable to resolve HTTP target before making requests") from exc
        candidates = sorted({answer[4][0] for answer in answers if answer and answer[4]})
    if not candidates:
        raise ValueError("HTTP target did not resolve to an IP address")
    for candidate in candidates:
        validate_destination_address(
            candidate, allow_private=allow_private, activity="HTTP requests"
        )
    return candidates


def scan_ports(ip, ports=None, timeout=1.5, max_workers=50, allow_private=False):
    """
    Active TCP connect scan against a small set of common ports.
    This is ACTIVE reconnaissance (unlike everything else in this script) —
    it directly touches the target host. Only enabled via --scan-ports and
    requires the --i-am-authorized flag as a deliberate confirmation step.
    """
    address = validate_scan_address(ip, allow_private=allow_private)

    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0 < timeout <= 30:
        raise ValueError("Port scan timeout must be greater than 0 and at most 30 seconds")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int) or not 1 <= max_workers <= 100:
        raise ValueError("Port scan workers must be between 1 and 100")

    ports = COMMON_PORTS if ports is None else ports
    if not isinstance(ports, dict) or not ports:
        raise ValueError("Ports must be a non-empty mapping of port numbers to service names")
    for port in ports:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Every scanned port must be an integer between 1 and 65535")

    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    open_ports = {}

    def check_port(port):
        try:
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                destination = (address.compressed, port, 0, 0) if family == socket.AF_INET6 else (address.compressed, port)
                if sock.connect_ex(destination) == 0:
                    return port, True
        except OSError:
            pass
        return port, False

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
        for port, is_open in ex.map(check_port, ports):
            if is_open:
                open_ports[port] = ports[port]
    return open_ports


# ---------------------------------------------------------------------------
# HTML report generation
# ---------------------------------------------------------------------------
def generate_html_report(report, out_path):
    def esc(val):
        return (
            str(val)
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def kv_table(d):
        if not isinstance(d, dict):
            return f"<pre>{esc(d)}</pre>"
        rows = "".join(
            f"<tr><th>{esc(k)}</th><td><pre>{esc(json.dumps(v, indent=2, default=str))}</pre></td></tr>"
            for k, v in d.items()
        )
        return f"<table>{rows}</table>"

    subs = report.get("subdomains_found", [])
    live = report.get("live_subdomains", {})
    sub_rows = "".join(
        f"<tr><td>{esc(s)}</td><td>{esc(live.get(s, '—'))}</td></tr>"
        for s in (subs if isinstance(subs, list) else [])
    )

    open_ports = report.get("port_scan", {})
    port_rows = "".join(
        f"<tr><td>{esc(p)}</td><td>{esc(svc)}</td></tr>" for p, svc in open_ports.items()
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
   <title>Recon Report — {esc(report.get('host', report.get('target')))}</title>
<style>
  :root {{
    --bg: #0f1117; --panel: #161923; --border: #262a38;
    --text: #e5e7eb; --muted: #9099ab; --accent: #6ee7b7;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    background: var(--bg); color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    margin: 0; padding: 2.5rem 1.5rem;
  }}
  .wrap {{ max-width: 960px; margin: 0 auto; }}
  h1 {{ font-size: 1.6rem; margin-bottom: 0.2rem; }}
  .meta {{ color: var(--muted); font-size: 0.85rem; margin-bottom: 2rem; }}
  section {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.25rem;
  }}
  h2 {{
    font-size: 1.05rem; margin-top: 0; color: var(--accent);
    border-bottom: 1px solid var(--border); padding-bottom: 0.5rem;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
  th, td {{ text-align: left; padding: 0.4rem 0.6rem; vertical-align: top; }}
  th {{ color: var(--muted); width: 160px; white-space: nowrap; }}
  tr {{ border-bottom: 1px solid var(--border); }}
  pre {{ white-space: pre-wrap; word-break: break-word; margin: 0; font-size: 0.8rem; }}
  .warn {{
    background: #2a1f14; border: 1px solid #5c4420; color: #f0c987;
    padding: 0.75rem 1rem; border-radius: 8px; font-size: 0.85rem; margin-bottom: 1.5rem;
  }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Reconnaissance Report</h1>
  <div class="meta">Target: {esc(report.get('host', report.get('target')))} &nbsp;·&nbsp; Generated: {esc(report.get('generated_at'))}</div>
  <div class="warn">For use only on assets you own or are explicitly authorized to test.</div>

  <section><h2>Risk Assessment (heuristic)</h2>{kv_table(report.get('risk_assessment', {}))}</section>
  <section><h2>Scan History</h2>{kv_table(report.get('history', {}))}</section>
  <section><h2>WHOIS</h2>{kv_table(report.get('whois', {}))}</section>
  <section><h2>DNS Records</h2>{kv_table(report.get('dns', {}))}</section>

  <section>
    <h2>Subdomains ({len(subs) if isinstance(subs, list) else 0} found, {len(live)} live)</h2>
    <table><tr><th>Subdomain</th><th>Resolved IP</th></tr>{sub_rows or '<tr><td colspan=2>None found</td></tr>'}</table>
  </section>

  <section><h2>HTTP Fingerprint</h2>{kv_table(report.get('http', {}))}</section>
  <section><h2>Well-Known Files</h2>{kv_table(report.get('well_known_files', {}))}</section>
"""

    if "shodan" in report:
        html += f'<section><h2>Shodan</h2>{kv_table(report.get("shodan", {}))}</section>\n'

    if open_ports or "port_scan" in report:
        html += f"""<section>
    <h2>Open Ports (active scan)</h2>
    <table><tr><th>Port</th><th>Service</th></tr>{port_rows or '<tr><td colspan=2>None open (of ports checked)</td></tr>'}</table>
  </section>
"""

    html += """</div>
</body>
</html>"""

    with open_private_text_file(out_path) as f:
        f.write(html)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def run_recon(target, shodan_key=None, do_port_scan=False, authorized=False, allow_private_targets=False, allow_private_http_targets=False):
    target = normalize_target(target)
    if do_port_scan and not authorized:
        raise ValueError("Active port scanning requires explicit authorization confirmation")
    host = target["host"]
    is_ip = target["is_ip"]
    # When a URL (scheme) was supplied, probe that scheme first, then the other.
    schemes = [target["scheme"], ("https" if target["scheme"] == "http" else "http")] \
        if target["scheme"] else ["https", "http"]
    schemes = [s for s in schemes if s]

    report = {
        "target": target["raw"],
        "host": host,
        "is_ip": is_ip,
        "generated_at": datetime.now(datetime.now().astimezone().tzinfo).isoformat(),
    }

    if is_ip:
        report["input_type"] = "ip"
        resolved = get_reverse_dns(host)
        report["reverse_dns"] = resolved
        whois_target = host
    else:
        report["input_type"] = "domain"
        whois_target = host

    banner(f"WHOIS — {whois_target}")
    report["whois"] = get_whois(whois_target)
    print(json.dumps(report["whois"], indent=2, default=str))

    if is_ip:
        banner(f"REVERSE DNS (PTR) — {host}")
        report["dns"] = {"PTR": [resolved] if resolved else []}
        print(json.dumps(report["dns"], indent=2, default=str))
    else:
        banner(f"DNS RECORDS — {host}")
        report["dns"] = get_dns_records(host)
        print(json.dumps(report["dns"], indent=2, default=str))

    if not is_ip:
        banner(f"SUBDOMAINS (Certificate Transparency) — {host}")
        subs = get_subdomains_crtsh(host)
        report["subdomains_found"] = subs
        if isinstance(subs, list):
            print(f"Found {len(subs)} unique subdomains. Resolving liveness...")
            live = resolve_subdomains(subs[:200])  # cap to keep it fast
            report["live_subdomains"] = live
            for sub, ip in sorted(live.items()):
                print(f"  {sub:<40} -> {ip}")
            print(f"\n{len(live)} of {min(len(subs), 200)} checked subdomains resolved live.")
        else:
            print(subs)
    else:
        report["subdomains_found"] = []
        print("Subdomain discovery via Certificate Transparency is skipped for IP targets.")

    banner(f"HTTP HEADERS / FINGERPRINT — {host}")
    http_addresses = None
    try:
        http_addresses = validate_http_target(
            host, allow_private=allow_private_http_targets
        )
        report["http"] = get_http_info(
            host, schemes=schemes, port=target["port"],
            addresses=http_addresses,
            allow_private=allow_private_http_targets,
        )
    except ValueError as exc:
        report["http"] = {
            scheme: {"error": "HTTP request blocked: {}".format(exc)}
            for scheme in schemes
        }
    for scheme, info in report["http"].items():
        print(f"[{scheme}] {json.dumps(info, indent=2, default=str)}")

    banner(f"WELL-KNOWN FILES — {host}")
    if any(info.get("error", "").startswith("HTTP request blocked:")
           for info in report["http"].values()):
        reason = next(info["error"] for info in report["http"].values()
                      if info.get("error", "").startswith("HTTP request blocked:"))
        report["well_known_files"] = {
            "{}:{}".format(scheme, path): {"error": reason}
            for scheme in schemes
            for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")
        }
    else:
        report["well_known_files"] = get_well_known_files(
            host, schemes=schemes, port=target["port"],
            addresses=http_addresses,
            allow_private=allow_private_http_targets,
        )
    print(json.dumps(report["well_known_files"], indent=2, default=str))

    # Resolve the primary IP once, reused by Shodan lookup and port scan.
    # Keep all A/AAAA answers so active scans can reject mixed or unsafe DNS sets.
    primary_ip = host if is_ip else None
    resolved_addresses = [host] if is_ip else (
        list(report["dns"].get("A") or []) + list(report["dns"].get("AAAA") or [])
    )
    if not primary_ip and resolved_addresses:
        primary_ip = resolved_addresses[0]

    if shodan_key and primary_ip:
        banner(f"SHODAN — {primary_ip}")
        report["shodan"] = get_shodan_info(primary_ip, shodan_key)
        print(json.dumps(report["shodan"], indent=2, default=str))

    if do_port_scan and primary_ip:
        # Refuse the entire DNS answer set if any address is unsafe.
        for candidate_ip in resolved_addresses:
            validate_scan_address(candidate_ip, allow_private=allow_private_targets)
        banner(f"ACTIVE PORT SCAN — {primary_ip}")
        print(f"Scanning {len(COMMON_PORTS)} common ports on {primary_ip}...")
        open_ports = scan_ports(primary_ip, allow_private=allow_private_targets)
        report["port_scan"] = open_ports
        if open_ports:
            for port, svc in sorted(open_ports.items()):
                print(f"  {port:<6} open  ({svc})")
        else:
            print("  No open ports found among the common set checked.")

    return report


def main():
    parser = argparse.ArgumentParser(
        description="Passive reconnaissance toolkit (authorized use only)."
    )
    parser.add_argument("target", help="Target domain, IP address, or URL, e.g. example.com, 93.184.216.34, https://example.com")
    parser.add_argument("--json", help="Write full report to a JSON file", metavar="FILE")
    parser.add_argument("--html", help="Write full report to an HTML file", metavar="FILE")
    parser.add_argument("--pdf", help="Optionally write a PDF report (requires requirements-pdf.txt)", metavar="FILE")
    parser.add_argument("--history-db", default=os.path.join(DEFAULT_OUTPUT_DIR, "history.sqlite3"), help="SQLite scan-history database (default: reports/history.sqlite3)")
    parser.add_argument("--no-history", action="store_true", help="Do not persist scan history")
    parser.add_argument("--plugin", action="append", default=[], metavar="NAME", help="Run a specifically named trusted installed plugin (may execute code)")
    parser.add_argument(
        "--shodan-key",
        default=os.environ.get("SHODAN_API_KEY"),
        help="Shodan API key (prefer SHODAN_API_KEY environment variable)",
        metavar="KEY",
    )
    parser.add_argument(
        "--scan-ports", action="store_true",
        help="Enable ACTIVE TCP port scan of the domain's primary IP (requires --i-am-authorized)",
    )
    parser.add_argument(
        "--i-am-authorized", action="store_true",
        help="Confirms you own or are explicitly authorized to actively scan this target",
    )
    parser.add_argument(
        "--allow-private-targets", action="store_true",
        help="Additionally permits private-network scan targets (requires both other active-scan flags)",
    )
    parser.add_argument(
        "--allow-private-http-targets", action="store_true",
        help="Additionally permits passive HTTP checks against private IP targets",
    )
    args = parser.parse_args()

    print("Passive Recon Toolkit — for use only on assets you own or are")
    print("explicitly authorized to test.\n")

    do_port_scan = False
    if args.allow_private_targets and not args.scan_ports:
        parser.error("--allow-private-targets is meaningful only with --scan-ports")
    if args.scan_ports:
        if not args.i_am_authorized:
            print(
                "Refusing to run --scan-ports without --i-am-authorized.\n"
                "Port scanning is ACTIVE reconnaissance — it sends packets directly to the\n"
                "target host, unlike the passive checks above. Re-run with both flags once\n"
                "you've confirmed you own or are authorized to test this target:\n\n"
                f"    python3 {sys.argv[0]} {args.target} --scan-ports --i-am-authorized\n"
            )
            sys.exit(1)
        do_port_scan = True

    try:
        report = run_recon(
            args.target, shodan_key=args.shodan_key,
            do_port_scan=do_port_scan, authorized=args.i_am_authorized,
            allow_private_targets=args.allow_private_targets,
            allow_private_http_targets=args.allow_private_http_targets,
        )
    except ValueError as exc:
        parser.error(str(exc))

    # Add explainable indicators and persist a local snapshot for change detection.
    report["risk_assessment"] = assess_report(report)
    try:
        plugin_results = run_plugins(report, args.plugin)
    except PluginError as exc:
        parser.error(str(exc))
    if plugin_results:
        report["plugins"] = plugin_results
    if not args.no_history:
        report["history"] = record_scan(report, args.history_db)

    json_path, html_path = write_reports(
        report, json_path=args.json, html_path=args.html
    )
    print(f"\nJSON report written to {json_path}")
    print(f"HTML report written to {html_path}")
    if args.pdf:
        write_pdf_report(report, args.pdf)
        print(f"PDF report written to {args.pdf}")


if __name__ == "__main__":
    main()
