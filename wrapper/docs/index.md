# SQLMap Orchestration Wrapper

## Overview

A standalone wrapper application around the SQLMap Python package for
authorized security assessments. Provides a clean, extensible architecture
for orchestrating SQLMap scans with safety controls, reporting, and discovery.

## Key Features

- **Safe by Default**: Domain allowlist enforcement, scope validation, dry-run mode
- **Clean Architecture**: Adapter, Repository, Strategy, and Factory patterns
- **SQLMap Integration**: Uses SQLMap's REST API for async scan execution
- **Discovery**: Built-in web crawling with robots.txt awareness
- **Reporting**: HTML, JSON, and CSV report generation
- **Storage**: SQLite persistence for scan history and findings
- **CLI**: Comprehensive command-line interface
- **Docker**: Ready-to-use container support

## Documentation

- [Quick Start](quickstart.md)
- [Configuration](configuration.md)
- [Architecture](architecture.md)
- [Upgrade Guide](upgrade_guide.md)
