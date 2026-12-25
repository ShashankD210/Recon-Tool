# Recon Tool

A passive (and optionally active) reconnaissance toolkit for authorized
security assessments, bug-bounty recon, and asset inventory. It aggregates
publicly available information about a domain from well-known public sources.

> **⚠️ Only run this against domains/assets you own or have explicit written
> authorization to test.** Unauthorized reconnaissance of third-party systems
> may violate computer-fraud laws (e.g., CFAA in the US), even when only public
> data sources are used.

## Features

| # | Technique | Type |
|---|-----------|------|
| 1 | WHOIS lookup | Passive |
| 2 | DNS record enumeration (A, AAAA, MX, NS, TXT, SOA) | Passive |
| 3 | Subdomain discovery via Certificate Transparency logs (crt.sh) | Passive |
| 4 | HTTP banner / header grab + basic tech fingerprinting | Passive |
| 5 | robots.txt / sitemap.xml / security.txt discovery | Passive |
| 6 | Shodan lookup (optional, `--shodan-key`) | Passive |
| 7 | Common-port TCP connect scan (`--scan-ports`, opt-in) | **Active** |

Active port scanning directly contacts the target host and is gated behind an
explicit `--i-am-authorized` flag. Loopback, link-local, unspecified,
multicast, reserved, and other non-global destinations are blocked. Private
IPv4/IPv6 network targets are blocked by default and require the additional
`--allow-private-targets` flag. Both flags must be supplied alongside
`--scan-ports`; the extra flag never overrides the blocked special-purpose
address classes. DNS answers are checked as a set, so a mixed public/private or
public/loopback response aborts the active scan rather than silently selecting
one address.

## Requirements

- Python 3.10+
- Dependencies listed in `requirements.txt` (`requests` required; WHOIS and DNS support are optional at runtime)

## Installation

This environment is externally managed (PEP 668), so install into a virtual
environment created inside the folder:

```bash
cd Recon-Tool
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

Then run the tool with the activated venv (`./recon_tool.py` or `python
recon_tool.py ...`). Running with the system `python3` will report the optional
dependencies as "not installed".

`requests` is required. `python-whois` and `dnspython` are optional at runtime;
the tool reports a clear message if either is unavailable. Dependencies are
declared in `requirements.txt`. Install test tooling with
`python -m pip install -r requirements-dev.txt` and run
`python -m pytest -q`.

Passive HTTP and well-known-file requests resolve the target once and reject
loopback, link-local, unspecified, multicast, reserved, and other non-global
addresses. Private IPv4/IPv6 HTTP targets are blocked by default and require
`--allow-private-http-targets`. This is separate from
`--allow-private-targets`, which applies only to active port scans. Requests
connect directly to one of the validated literal IP addresses, preserve the
original hostname in the HTTP Host header and TLS SNI/certificate verification,
disable environment-provided proxies, and do not follow redirects. This pins
the destination against DNS rebinding between preflight and connection.

The HTTP checks do not follow redirects automatically and bound the amount of
well-known-file content read. Certificate Transparency responses are also
streamed with a 2 MiB cap; oversized or malformed responses are reported as
lookup errors. IPv6 literals are bracketed correctly in generated HTTP URLs.
Redirect destinations are reported for manual review rather than contacted
automatically. Report files are created with owner-only permissions where
supported and are excluded from Git by `.gitignore`.

## Usage

The positional `target` accepts a **domain**, a **bare IP address**, or a full
**URL** (including scheme and optional port). The tool adapts each check:

- **Domain** — full recon (WHOIS, forward DNS, subdomain/CT, HTTP, files, Shodan, port scan).
- **IP address** — reverse DNS (PTR) instead of forward DNS, no Certificate
  Transparency subdomain lookup, and the IP is used directly for HTTP, Shodan,
  and port scan.
- **URL** — scheme (and port, if present) is honored for the HTTP/well-known
  checks; the host is extracted for the rest.

```bash
# Basic passive recon — domain, IP, or URL all accepted
python3 recon_tool.py example.com
python3 recon_tool.py 93.184.216.34
python3 recon_tool.py https://example.com
python3 recon_tool.py http://example.com:8080

# Save full report as JSON and HTML
python3 recon_tool.py example.com --json report.json --html report.html

# Enrich the primary IP with Shodan data (avoid putting secrets in shell history)
export SHODAN_API_KEY="YOUR_KEY"
python3 recon_tool.py example.com

# Active port scan (requires explicit authorization)
python3 recon_tool.py 93.184.216.34 --scan-ports --i-am-authorized

# Explicitly allow passive HTTP checks against an authorized private host
python3 recon_tool.py https://192.168.1.10 --allow-private-http-targets

# Explicitly allow a private address for an authorized active scan
python3 recon_tool.py 192.168.1.10 --scan-ports --i-am-authorized --allow-private-targets --allow-private-http-targets
```

If `--scan-ports` is supplied without `--i-am-authorized`, the tool refuses to
run the active scan and exits.

## History, exposure indicators, and PDF export

Each scan stores a local SQLite snapshot in `reports/history.sqlite3` by
default. The report identifies newly discovered and no-longer-seen subdomains
relative to the previous scan of the same target. Use `--history-db PATH` to
choose another database or `--no-history` to disable persistence.

The history database contains full report data and is created/restricted to
owner-only permissions before SQLite opens it. Symlink database paths are
rejected on platforms without a no-follow open flag. Keep the database on a
trusted local filesystem and protect backups with the same permissions.

A transparent heuristic exposure score is included in JSON/HTML output. It
highlights observable configuration indicators and selected exposed services;
it is **not** a vulnerability scan, exploitability assessment, or substitute
for manual validation. Port-based indicators are included only when the
authorized active port scan was run.

PDF export is optional:

```bash
python -m pip install -r requirements-pdf.txt
python recon_tool.py example.com --pdf reports/example.pdf
```

## Container

Build and run with Docker (reports are written to the mounted local folder):

```bash
docker build -t recon-tool .
mkdir -p reports
sudo chown 10001:10001 reports
docker run --rm --read-only --tmpfs /tmp --user 10001:10001 \
  -v "$PWD/reports:/app/reports" recon-tool example.com
```

The image runs as a non-root user. Do not bake secrets into the image; pass
Shodan credentials at runtime using a secret manager or environment variable.
Active scanning remains subject to the explicit authorization flag. Docker
network isolation is deployment-specific: apply outbound allow-lists with your
host firewall, orchestrator network policy, or a dedicated egress proxy. Do
not use `--network none` for normal scans because passive lookups require
outbound DNS and HTTPS access.

## Local dashboard (read-only)

After at least one scan has populated the SQLite history database, start the
local dashboard:

```bash
python recon_dashboard.py --db reports/history.sqlite3
```

Open `http://127.0.0.1:8765/` in your browser. The dashboard binds strictly to
the IPv4 loopback address, reads SQLite in read-only mode, escapes stored
values, and exposes no scan or mutation endpoints. Do not expose it through a
network-facing reverse proxy or change its bind address.

## Trusted opt-in plugins

Third-party plugins are Python code and execute with the same OS permissions
as this tool. No plugin is imported automatically. Only install plugins from
sources you trust, review their code and dependencies, and explicitly request
each one by its installed entry-point name:

```bash
python recon_tool.py example.com --plugin my_trusted_plugin
```

Plugins register a callable under the `recon_tool.plugins` entry-point group.
The callable receives a copy of the report and must return a dictionary; output
is namespaced under `plugins` and capped at 64 KiB. This result-size cap limits
report growth, not plugin privileges or execution time. A plugin is arbitrary
Python code, not a sandbox; do not enable untrusted plugins.

## Output

- `--json FILE` — writes the full structured report as JSON.
- `--html FILE` — writes a formatted, styled HTML report.
- `--pdf FILE` — optionally writes a PDF report (requires
  `requirements-pdf.txt`).
- `--history-db PATH` — selects the SQLite history database.
- `--no-history` — disables scan-history persistence.

## Development, SBOM, and security notes

Run the automated checks locally:

```bash
python -m pip install -r requirements-dev.txt
python -m compileall -q recon_tool.py recon_history.py recon_dashboard.py recon_plugins.py tests
python -m pytest -q
```

The CI test matrix covers Python 3.10, 3.11, 3.12, 3.13, and 3.14. Python 3.14
is included as an additional compatibility check; the project's declared
minimum remains Python 3.10. The Docker image currently uses Python 3.12.

The monthly **Software bill of materials** workflow generates a CycloneDX JSON
inventory for the direct Python runtime requirements and uploads it as a
30-day GitHub Actions artifact.

The container scan workflow also generates a CycloneDX SBOM from the built
Docker image, covering operating-system packages and Python libraries, and
uploads it as a 30-day artifact. For non-pull-request runs, GitHub creates a
signed build-provenance attestation for that SBOM using the GitHub artifact
attestation service. The attestation is for the SBOM file, not a published
container image: this repository currently builds and scans a local CI image
but does not publish an image to a registry. Verify the downloaded SBOM with
GitHub CLI using `gh attestation verify image-sbom.cdx.json --repo
ShashankD210/Recon-Tool` after downloading the attestation subject artifact.

The Python SBOM covers declared runtime requirements; the image SBOM additionally
covers packages present in the built image. These are inventories, not proof
that a dependency is safe. The separate dependency-audit and container-scan
workflows continue to perform vulnerability checks.

The active scanner requires both `--scan-ports` and
`--i-am-authorized`. The same authorization check is enforced by the Python
API when `run_recon(..., do_port_scan=True)` is called programmatically.
Only use the tool on assets you own or have explicit permission to assess.

## Deployment network security and image signing

See [`.github/DEPLOYMENT_SECURITY.md`](.github/DEPLOYMENT_SECURITY.md) for a least-privilege outbound network policy, inbound/runtime hardening guidance, and the prerequisites for Cosign image signing and image-level provenance. These controls must be applied in the actual deployment environment; the repository does not manage host or orchestrator firewall rules. Image signing is deferred until a registry publishing workflow exists.

## File notes

- Known environment caveat: on systems with a mismatched `pyOpenSSL` /
  `cryptography` version, `import dns.resolver` can raise an `AttributeError`
  (`module 'lib' has no attribute 'GEN_EMAIL'`). The import guard catches this
  so the rest of the tool still runs; install a compatible `dnspython` +
  `pyOpenSSL` / `cryptography` pair to enable DNS enumeration.
