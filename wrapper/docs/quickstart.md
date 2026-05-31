# Quick Start Guide

## Prerequisites

- Python 3.11+
- SQLMap (included as vendor or installed via pip)

## Installation

### Option 1: Local Installation

1. Install dependencies:
   ```bash
   pip install -r wrapper/requirements.txt
   ```

2. Verify SQLMap is available:
   ```bash
   python -c "import sqlmap; print(sqlmap.__file__)"
   ```

3. Run the CLI:
   ```bash
   python -m wrapper.src.cli.cli --help
   ```

### Option 2: Docker

1. Build the Docker image:
   ```bash
   docker compose -f wrapper/docker/docker-compose.yaml build
   ```

2. Run commands:
   ```bash
   docker compose -f wrapper/docker/docker-compose.yaml run scanner scan https://example.com?id=1
   ```

## First Scan

1. Configure allowed domains in `wrapper/config/wrapper.yaml`:
   ```yaml
   scope:
     allowed_domains:
       - example.com
   ```

2. Run a quick scan:
   ```bash
   python -m wrapper.src.cli.cli scan https://example.com/page.php?id=1
   ```

3. Generate a report:
   ```bash
   python -m wrapper.src.cli.cli report <scan-id> --format html
   ```

## CLI Commands

| Command | Description |
|---------|-------------|
| `scan` | Run a scan against targets |
| `profile` | List or show scan profiles |
| `report` | Generate a report for a completed scan |
| `discover` | Discover targets from a seed URL |
| `list` | List recent scans |
| `status` | Show scan status |
| `cancel` | Cancel a running scan |
| `stats` | Show summary statistics |

## Scan Profiles

- **quick**: Fast scan, minimal testing (level 1, risk 1, 5 threads)
- **deep**: Thorough scan (level 5, risk 3, 2 threads, tamper scripts)
- **stealth**: Minimal noise (level 1, risk 1, 1 thread, 5s delay)
