# mass-scqlmap: SQLMap Orchestration Wrapper

A standalone wrapper application around the SQLMap Python package for
authorized security assessments. Provides a clean, extensible architecture
for orchestrating SQLMap scans with safety controls, reporting, and
discovery.

## Features

- **Safe by Default**: Domain allowlist enforcement, scope validation,
  dry-run mode, and authorization token protection
- **Clean Architecture**: Adapter, Repository, Strategy, and Factory
  patterns for maintainability and extensibility
- **SQLMap Integration**: Uses SQLMap's REST API (`sqlmapapi.py -s`)
  for asynchronous scan execution with configurable profiles
- **Discovery**: Built-in BFS web crawling with robots.txt awareness,
  link extraction, and scope filtering
- **Reporting**: Standalone HTML reports with severity summaries,
  plus JSON and CSV export formats
- **Storage**: SQLite persistence for scan history, findings, and
  target inventory with indexed query support
- **CLI**: Comprehensive argparse-based interface with scan, discover,
  report, status, cancel, stats, and profile commands
- **Configurable Profiles**: Quick (fast), Deep (thorough), and
  Stealth (minimal noise) scan profiles
- **Auto Tamper**: Automatically selects tamper scripts based on
  detected DBMS and WAF fingerprinting
- **Proxy Support**: HTTP, HTTPS, SOCKS4, and SOCKS5 proxies
- **Form Scanning**: Parses HTML forms and tests POST parameters
- **Header Scanning**: Tests User-Agent, Referer, and Host headers
  for injection
- **Mass Scanning**: Load hundreds of targets from a file

## Project Structure

```
mass-scqlmap/
├── pyproject.toml              # Project metadata and dependencies
├── main.py                     # Package entry point
├── sqlmap/                     # SQLMap vendor directory
└── wrapper/
    ├── __init__.py
    ├── config/
    │   ├── wrapper.yaml        # Main configuration
    │   ├── profiles.yaml       # Scan profile definitions
    │   └── targets.yaml        # Target definitions
    ├── data/                   # SQLite database storage
    ├── docker/                 # Docker support files
    ├── docs/
    │   ├── index.md            # Documentation index
    │   ├── quickstart.md       # Quick start guide
    │   ├── configuration.md    # Configuration reference
    │   ├── architecture.md     # Architecture documentation
    │   └── upgrade_guide.md    # SQLMap upgrade guide
    ├── requirements.txt        # Python dependencies
    ├── src/
    │   ├── cli/
    │   │   └── cli.py          # CLI entry point and command handlers
    │   ├── core/
    │   │   ├── exceptions/     # Typed exception hierarchy
    │   │   ├── interfaces/     # Abstract interfaces (Adapter, Repository, Strategy)
    │   │   ├── models/         # Pydantic domain models
    │   │   ├── services/       # Service orchestration layer
    │   │   └── tamper_manager.py  # Auto tamper script selection
    │   ├── discovery/
    │   │   ├── crawler.py      # BFS web crawler
    │   │   ├── scope_validator.py  # Domain/path scope enforcement
    │   │   └── target_provider.py  # Target loading from URLs, files, crawls
    │   ├── reporting/
    │   │   ├── dashboards/     # Scan history and statistics dashboard
    │   │   └── exporters/      # HTML, JSON, CSV report exporters
    │   ├── sqlmap_adapter/
    │   │   ├── loader.py       # SQLMap package discovery and import
    │   │   ├── mapper.py       # SQLMap result to domain model mapping
    │   │   └── runner.py       # SQLMap REST API scan execution
    │   └── storage/
    │       ├── repositories/   # SQLite repository implementations
    │       └── sqlite/         # Database manager and schema
    └── tests/                  # Test suite
```

## Quick Start

```bash
# Install dependencies
pip install -r wrapper/requirements.txt

# Run a scan
python -m wrapper.src.cli.cli scan https://example.com/page.php?id=1

# Generate a report
python -m wrapper.src.cli.cli report <scan-id> --format html
```

See the [wrapper documentation](wrapper/docs/index.md) for detailed guides.

## CLI Reference

The CLI is invoked through the `scqlmap-wrapper` entry point (when installed as a
package) or directly via `python -m wrapper.src.cli.cli` from the project root.

```bash
scqlmap-wrapper --help
# or
python -m wrapper.src.cli.cli --help
```

Global options:

| Argument | Shorthand | Description |
|----------|-----------|-------------|
| `--verbose` | `-v` | Enable verbose output |
| `--help` | `-h` | Show help message |

### Commands Overview

| Command | Description |
|---------|-------------|
| `scan` | Run a SQL injection scan against one or more targets |
| `discover` | Crawl a web application to discover injectable URLs |
| `profile` | List or display scan profile details |
| `report` | Generate an HTML, JSON, or CSV report for a completed scan |
| `list` | List recent scan history |
| `status` | Show the status of a specific scan |
| `cancel` | Cancel a running scan |
| `stats` | Show summary statistics across all scans |

---

### `scan` — Run a SQL Injection Scan

```bash
scqlmap-wrapper scan [-h] [--targets TARGETS] [--proxy PROXY]
                     [--profile {quick,deep,stealth}] [--dry-run]
                     [--output OUTPUT] [--format {html,json,csv}]
                     [urls ...]
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `urls` | One or more target URLs to scan. Multiple URLs are space-separated, e.g. `scan url1 url2 url3` |

**Options:**

| Argument | Shorthand | Default | Description |
|----------|-----------|---------|-------------|
| `--targets` | `-t` | None | Path to a file containing target URLs (one per line). Lines starting with `#` are ignored as comments. |
| `--proxy` | None | None | Proxy URL for all scan requests. Supports `http://`, `https://`, `socks4://`, `socks5://` schemes. |
| `--profile` | `-p` | `quick` | Scan profile: `quick` (fast, minimal), `deep` (thorough), `stealth` (slow, low noise). |
| `--dry-run` | None | False | Validate the configuration and list targets without executing SQLMap. Creates a dry-run scan record in the database. |
| `--output` | `-o` | None | File path prefix for the generated report. The format extension is appended automatically. |
| `--format` | `-f` | `html` | Report output format: `html`, `json`, or `csv`. |

**Examples:**

```bash
# Single URL scan
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1

# Scan with proxy (Burp Suite interception)
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --proxy http://127.0.0.1:8080

# Scan with SOCKS5 proxy (Tor)
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --proxy socks5://127.0.0.1:9050

# Deep profile scan from target file
scqlmap-wrapper scan --targets targets.txt --profile deep

# Mass scan with output report
scqlmap-wrapper scan --targets targets.txt --profile deep \
    --output mass-scan-results --format html

# Dry run (validate without scanning)
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 --dry-run

# Scan multiple URLs directly
scqlmap-wrapper scan \
    http://testasp.vulnweb.com/showforum.asp?id=1 \
    http://testasp.vulnweb.com/showcategory.asp?id=1 \
    http://testasp.vulnweb.com/newuser.asp
```

---

### `discover` — Crawl a Site for Injectable Targets

```bash
scqlmap-wrapper discover [-h] [--depth DEPTH] [--output OUTPUT]
                         [--format {txt,json}]
                         url
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `url` | Seed URL to start crawling from |

**Options:**

| Argument | Shorthand | Default | Description |
|----------|-----------|---------|-------------|
| `--depth` | `-d` | `2` | Maximum crawl depth. Depth 1 only crawls links on the seed page. Depth 2 follows links from depth-1 pages, and so on. |
| `--output` | `-o` | None | Output file for discovered targets. If omitted, results are printed to stdout only. |
| `--format` | None | `json` | Output format: `txt` (one URL per line, compatible with `--targets` input) or `json` (structured with metadata). |

**Examples:**

```bash
# Default discovery (depth 2)
scqlmap-wrapper discover http://testasp.vulnweb.com/

# Shallow crawl, save as target file for scanning
scqlmap-wrapper discover http://testasp.vulnweb.com/ \
    --depth 1 --format txt -o targets.txt

# Deep crawl with JSON output
scqlmap-wrapper discover http://testasp.vulnweb.com/ \
    --depth 3 --format json -o discovered.json
```

**Targets file format** (compatible with `scan --targets`):

```
http://testasp.vulnweb.com/showforum.asp?id=1
http://testasp.vulnweb.com/showcategory.asp?id=1
http://testasp.vulnweb.com/newuser.asp
```

Lines starting with `#` are treated as comments and ignored.

---

### `profile` — View Scan Profile Details

```bash
scqlmap-wrapper profile [-h] [{quick,deep,stealth}]
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `name` | (Optional) Profile name: `quick`, `deep`, or `stealth`. If omitted, lists all profiles with a summary. |

**Examples:**

```bash
# List all profiles
scqlmap-wrapper profile

# Show quick profile details
scqlmap-wrapper profile quick

# Show deep profile details
scqlmap-wrapper profile deep

# Show stealth profile details
scqlmap-wrapper profile stealth
```

**Profile Reference:**

| Field | quick | deep | stealth | Description |
|-------|-------|------|---------|-------------|
| `technique` | BEUSTQ | BEUSTQ | BEUSTQ | SQL injection techniques: B=Boolean blind, E=Error-based, U=Union query, S=Stacked queries, T=Time blind, Q=Inline queries |
| `level` | 1 | 5 | 1 | Test intensity 1-5 (higher = more payloads and boundaries tested) |
| `risk` | 1 | 3 | 1 | Payload risk 1-3 (higher risk includes OR/AND and heavy-time payloads) |
| `threads` | 5 | 2 | 1 | Concurrent HTTP request threads |
| `delay` | 0s | 1s | 5s | Delay between requests in seconds |
| `timeout` | 30s | 60s | 120s | Per-request timeout in seconds |
| `retries` | 1 | 3 | 0 | Connection retry attempts on failure |
| `random_agent` | true | true | true | Random User-Agent header per request |
| `text_only` | false | false | true | Compare pages using only text content (ignores JS, CSS, HTML tags) |
| `check_forms` | true | true | true | Parse HTML forms and test POST parameters |
| `check_headers` | true | true | true | Test User-Agent, Referer, Host headers for injection |
| `auto_tamper` | true | true | true | Auto-select tamper scripts based on detected DBMS/WAF |
| `tamper_scripts` | [] | `between, randomcase, comment` | `space2comment, between` | Explicit tamper scripts (used as extras when auto_tamper is true) |

---

### `report` — Generate a Scan Report

```bash
scqlmap-wrapper report [-h] [--format {html,json,csv}] [--output OUTPUT]
                       scan_id
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `scan_id` | UUID of the completed scan (obtain from `list` or the output of `scan`) |

**Options:**

| Argument | Shorthand | Default | Description |
|----------|-----------|---------|-------------|
| `--format` | `-f` | `html` | Report format: `html` (standalone with severity summaries), `json`, or `csv` |
| `--output` | `-o` | `report` | Output file path (without extension; the format extension is appended) |

**Examples:**

```bash
# Generate HTML report
scqlmap-wrapper report <scan-id> --format html -o report

# Generate JSON report for programmatic processing
scqlmap-wrapper report <scan-id> --format json -o findings

# Generate CSV report for spreadsheet import
scqlmap-wrapper report <scan-id> --format csv -o findings
```

---

### `list` — List Recent Scans

```bash
scqlmap-wrapper list [-h] [--limit LIMIT]
```

**Options:**

| Argument | Shorthand | Default | Description |
|----------|-----------|---------|-------------|
| `--limit` | `-l` | `20` | Maximum number of scans to display (from last 7 days) |

**Example:**

```bash
# List last 10 scans
scqlmap-wrapper list --limit 10
```

**Output:**

```
Recent Scans (last 7 days, showing 10):
ID                                    Status       Targets  Findings   Started
------------------------------------------------------------------------------------------
a1b2c3d4-...                          completed    3/3      5          2026-05-30 14:22:01
e5f6g7h8-...                          running      1/3      2          2026-05-30 14:30:15
```

---

### `status` — Show Scan Status

```bash
scqlmap-wrapper status [-h] scan_id
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `scan_id` | UUID of the scan to query |

**Example:**

```bash
scqlmap-wrapper status <scan-id>
```

**Output:**

```
Scan Status: COMPLETED
  ID: a1b2c3d4-...
  Targets: 3/3
  Started: 2026-05-30 14:22:01
  Completed: 2026-05-30 14:25:33
  Findings: 5
  Logs: 3 entries
```

---

### `cancel` — Cancel a Running Scan

```bash
scqlmap-wrapper cancel [-h] scan_id
```

**Positional Arguments:**

| Argument | Description |
|----------|-------------|
| `scan_id` | UUID of the scan to cancel |

**Example:**

```bash
scqlmap-wrapper cancel <scan-id>
```

---

### `stats` — Show Summary Statistics

```bash
scqlmap-wrapper stats [-h]
```

**Example:**

```bash
scqlmap-wrapper stats
```

**Output:**

```
Summary Statistics:
  Total Scans: 12
  Completed: 8
  Failed: 2
  Running: 1
  Total Findings: 47
  Critical: 3
  High: 12
  Medium: 22
  Low: 10
```

---

## Real-World Examples

The following examples use the public test site `http://testasp.vulnweb.com/`
(Acunetix TestASP), which is intentionally vulnerable and authorized for
security testing.

### Full Workflow: Discover, Scan, and Report

```bash
# Step 1: Discover injectable targets
scqlmap-wrapper discover http://testasp.vulnweb.com/ \
    --depth 1 --format txt -o targets.txt

# Step 2: Review the discovered targets
cat targets.txt
# Expected output includes URLs like:
# http://testasp.vulnweb.com/showforum.asp?id=1
# http://testasp.vulnweb.com/showcategory.asp?id=1
# http://testasp.vulnweb.com/newuser.asp

# Step 3: Mass scan all discovered targets with deep profile
scqlmap-wrapper scan --targets targets.txt \
    --profile deep \
    --output testasp-report --format html

# Step 4: Check scan status
scqlmap-wrapper list --limit 5

# Step 5: Check detailed status of a specific scan
scqlmap-wrapper status <scan-id>

# Step 6: View summary statistics
scqlmap-wrapper stats
```

### Proxy Scenarios

```bash
# Intercept traffic through Burp Suite for manual review
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --proxy http://127.0.0.1:8080

# Route traffic through Tor for anonymity
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --proxy socks5://127.0.0.1:9050
```

### Dry Run Validation

```bash
# Validate configuration without executing scans
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --proxy http://127.0.0.1:8080 --dry-run

# Output:
# Dry-run scan created: <uuid>
#   Targets: 1
#   Profile: quick
#   Proxy: http://127.0.0.1:8080
#   Auto Tamper: true
#   Tamper Scripts: (auto-selected at scan time)
#   Random Agent: true
```

## Feature Highlights

### Auto Tamper

When `auto_tamper` is enabled (default: `true`), the `TamperScriptManager`
automatically selects SQLMap tamper scripts based on the detected DBMS and
WAF fingerprinting.

**DBMS-specific tamper scripts:**

| DBMS | Tamper Scripts |
|------|---------------|
| MySQL | `space2mysqlblank`, `space2mysqldash`, `between`, `randomcase`, `ifnull2ifisnull` |
| MSSQL | `space2mssqlblank`, `space2mssqlhash`, `sp_password`, `between`, `randomcase` |
| Oracle | `substring2leftright`, `greatest`, `between` |
| PostgreSQL | `between`, `randomcase`, `greatest` |
| SQLite | `between`, `randomcase` |
| Access | `between` |
| Firebird | `substring2leftright` |
| Sybase | `between` |
| SAP Max DB | `between` |

**WAF-specific tamper scripts:**

| WAF | Tamper Scripts |
|-----|---------------|
| Cloudflare | `xforwardedfor`, `between`, `randomcase`, `space2comment` |
| ModSecurity | `modsecurityversioned`, `modsecurityzeroversioned`, `space2comment`, `randomcase` |
| Bluecoat | `bluecoat`, `space2comment`, `dunion` |
| Barracuda | `between`, `randomcase` |
| F5 BIG-IP | `space2comment`, `randomcase` |
| Imperva | `between`, `chardoubleencode` |
| Sucuri | `space2comment`, `between` |
| Varnish | `varnish`, `space2comment` |
| Wordfence | `space2comment`, `randomcase` |
| Generic | `between`, `randomcase`, `commentbeforeparentheses`, `multiplespaces`, `space2comment` |

**WAF Detection:** The wrapper probes for WAF presence via SQLMap's
`identifyWaf` flag. It also inspects HTTP response headers for known WAF
signatures (e.g., `cf-ray` for Cloudflare, `mod_security` for ModSecurity,
`bigip` for F5, `x-sucuri-id` for Sucuri).

When the profile has explicit `tamper_scripts` configured and `auto_tamper`
is also enabled (default behavior for all built-in profiles), the explicit
scripts are appended to the auto-selected list. This allows, for example,
the `deep` profile's `between+randomcase+comment` to be combined with
additional DBMS-specific tampers at scan time.

### Form Scanning

When `check_forms` is enabled (default: `true`), the wrapper instructs SQLMap
to parse HTML forms on the target page, extract all POST input fields, and
test each parameter for SQL injection. This covers:

- Login forms
- Search forms
- Contact forms
- Any `<form>` element with `<input>`, `<select>`, or `<textarea>` fields

Form scanning requires `level >= 1` (all built-in profiles satisfy this).

### Header Scanning

When `check_headers` is enabled (default: `true`), the wrapper instructs SQLMap
to test the following HTTP headers for SQL injection:

- `User-Agent`
- `Referer`
- `Host`

The wrapper auto-escalates the SQLMap level to at least `3` when header
scanning is enabled, as header injection tests require higher levels.

### Proxy Support

The wrapper supports multiple proxy schemes:

| Scheme | Example | Use Case |
|--------|---------|----------|
| `http://` | `http://127.0.0.1:8080` | Burp Suite, OWASP ZAP, mitmproxy |
| `https://` | `https://proxy.example.com:3128` | HTTPS forward proxy |
| `socks4://` | `socks4://127.0.0.1:1080` | SOCKS4 proxy |
| `socks5://` | `socks5://127.0.0.1:9050` | Tor SOCKS proxy |

The `--proxy` flag on the `scan` command overrides any proxy setting
from the selected profile.

### Mass Scanning

Target files are plain text files with one URL per line:

```bash
# targets.txt
http://testasp.vulnweb.com/showforum.asp?id=1
http://testasp.vulnweb.com/showcategory.asp?id=1
http://testasp.vulnweb.com/newuser.asp
```

Lines starting with `#` are treated as comments:

```bash
# targets.txt with comments
# Discovered on 2026-05-30
http://testasp.vulnweb.com/showforum.asp?id=1
http://testasp.vulnweb.com/showcategory.asp?id=1
```

Mass scan invocation:

```bash
scqlmap-wrapper scan --targets targets.txt --profile deep
```

The wrapper also supports combining inline URLs with file-based targets:

```bash
# Scans http://testasp.vulnweb.com/showforum.asp?id=1 AND all URLs in targets.txt
scqlmap-wrapper scan http://testasp.vulnweb.com/showforum.asp?id=1 \
    --targets targets.txt
```

## Architecture

```
                     CLI Layer
                        |
                    Service Layer
                   /    |      \
            Adapters  Discovery  Reporting
                |                    |
           SQLMap REST API          Storage (SQLite)
```

The wrapper uses four core design patterns:

- **Adapter**: SQLMap interactions via `ScannerAdapter` interface
- **Repository**: Data persistence via `ScanRepository`, `FindingRepository`,
  `TargetRepository`
- **Strategy**: Configurable scan profiles and report export formats
- **Factory**: Scanner and profile instance creation

## Configuration

Primary configuration file: `wrapper/config/wrapper.yaml`

Key sections:
- `sqlmap`: SQLMap path and REST API connection settings
- `scope`: Domain allowlist, exclusion lists, strict enforcement
- `scanning`: Default profile, concurrency, auto-approve settings
- `rate_limiting`: Request throttling and backoff
- `discovery`: Crawl depth, URL limits, robots.txt respect
- `storage`: Database path and retention policy
- `logging`: Log level, file path, rotation settings
- `security`: Authorization token, audit logging, dry-run defaults

## Known Issues

### SQLMap REST API Task Creation

The `SQLMapRunner` currently has an issue in the `_start_scan_task` method
where it uses `POST /scan/new` with a JSON options payload. This is **not**
a valid SQLMap REST API endpoint for creating and starting a scan task. The
correct SQLMap REST API workflow is:

1. `GET /task/new` — Create a new task and receive a `taskid`
2. `POST /scan/{taskid}/start` — Set scan options and start the scan
3. `GET /scan/{taskid}/status` — Poll for scan completion
4. `GET /scan/{taskid}/data` — Retrieve scan results

The current implementation incorrectly uses the combined endpoint and will
result in an error when the SQLMap REST API server rejects the request.
This is a known issue scheduled for correction in a future update.

## Requirements

- Python 3.11+
- SQLMap (vendored or installed)

Dependencies: pydantic, pyyaml, aiohttp, aiosqlite, beautifulsoup4, lxml
