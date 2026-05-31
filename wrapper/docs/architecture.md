# Architecture

## Design Patterns

### Adapter Pattern

All SQLMap interactions are encapsulated behind the `ScannerAdapter` interface
in `wrapper/src/core/interfaces/interfaces.py`. The `SQLMapRunner` class in
`wrapper/src/sqlmap_adapter/runner.py` implements this adapter, wrapping
SQLMap's REST API (`sqlmapapi.py -s`) as an asynchronous scanner. It manages
the API server lifecycle, dispatches scan tasks per target, polls for
completion, and handles cancellation, timeout, and error paths.

The `SQLMapLoader` in `wrapper/src/sqlmap_adapter/loader.py` adapts the
discovery of the SQLMap Python package from multiple sources: a configured
source path, installed site-packages, or a local `sqlmap/` directory.

The `SQLMapResultMapper` in `wrapper/src/sqlmap_adapter/mapper.py` adapts
the raw JSON payload from SQLMap's REST API into domain `Finding` objects
with appropriate severity classification.

### Repository Pattern

Data persistence is abstracted behind repository interfaces and implemented
with SQLite:

- `SQLiteScanRepository` -- scan CRUD operations
- `SQLiteFindingRepository` -- finding persistence and queries
- `SQLiteTargetRepository` -- target persistence

All repositories are defined in `wrapper/src/storage/repositories/repositories.py`
and backed by `DatabaseManager` in `wrapper/src/storage/sqlite/database.py`.

### Strategy Pattern

- **Scan Profiles**: `ScanProfileStrategy` via `ScanProfileFactory` in
  `wrapper/src/core/services/services.py` provides three built-in strategies:
  quick, deep, and stealth. Each defines technique selection, test intensity,
  concurrency, network tolerance, and WAF evasion tactics.

- **Report Exporters**: `ReportExporter` interface with `BaseExporter`
  subclasses for HTML, JSON, and CSV formats in
  `wrapper/src/reporting/exporters/`.

### Factory Pattern

- `ScannerFactory` / `SQLMapScannerFactory` in
  `wrapper/src/core/services/services.py` creates configured scanner instances
  with the appropriate loader, mapper, and API connection parameters.

- `ScanProfileFactory` creates profile strategy instances by name.

## Domain Models

All models use Pydantic `BaseModel` for validation and serialization and
are defined in `wrapper/src/core/models/models.py`:

| Model | Purpose |
|-------|---------|
| `ScanProfile` | Controls SQLMap behaviour: techniques, intensity, concurrency |
| `Target` | A single web target with request context (URL, method, data, cookies) |
| `ScanConfig` | Bundles a profile with targets and authorization boundaries |
| `ScanResult` | Tracks scan lifecycle from PENDING through COMPLETED/FAILED/CANCELLED |
| `Finding` | A single security finding -- vulnerable endpoint, technique, payload, DBMS |
| `DiscoveryResult` | Results from web crawling -- discovered URLs, stats, crawl depth |

## Exception Hierarchy

Custom exceptions in `wrapper/src/core/exceptions/exceptions.py` provide a
typed error model across all layers:

```
WrapperException
├── ConfigurationError (ConfigFileNotFound, ConfigValidation, MissingRequiredField)
├── ScanError (ScanNotFound, ScanAlreadyRunning, ScanCancelled, ScanFailed, ScanApprovalRequired)
├── SQLMapAdapterError (SQLMapImport, SQLMapInitialization, SQLMapExecution, SQLMapTimeout, SQLMapNotFound)
├── DiscoveryError (CrawlError, InvalidTargetURL, RobotsExcluded)
├── ScopeValidationError (DomainNotAllowed, UnauthorizedTarget)
├── StorageError (DatabaseConnection, RecordNotFound, StorageWrite)
├── ReportingError (ExportError, TemplateNotFound)
└── CLIError (InvalidArgument)
```

## Layer Architecture

```
  +-----------------------------------------------------------+
  |                      CLI Layer                             |
  |       wrapper/src/cli/cli.py (argparse-based CLI)          |
  |       Commands: scan, profile, report, discover,           |
  |                list, status, cancel, stats                  |
  +-----------------------------------------------------------+
                          | calls
  +-----------------------------------------------------------+
  |                    Service Layer                            |
  |  wrapper/src/core/services/services.py                     |
  |                                                            |
  |  ScannerService     -- scan lifecycle orchestration        |
  |  DiscoveryService   -- crawl + scope validation            |
  |  ReportingService   -- report generation & export          |
  |  ScanProfileFactory -- profile strategy provider           |
  |  SQLMapScannerFactory -- scanner instance factory          |
  +-----------------------------------------------------------+
         |            |               |               |
  +----------+  +----------+  +-------------+  +--------------+
  | Adapters |  |Discovery |  |  Reporting  |  |   Storage    |
  |----------|  |----------|  |-------------|  |--------------|
  |SQLMapRun |  | Crawler  |  | HTMLExporter|  |SQLiteScanRep |
  |SQLMapLoad|  |ScopeValid|  | JSONExporter|  |SQLiteFinding |
  |ResultMap |  |TargProvid|  | CSVExporter |  |SQLiteTarget  |
  |          |  |          |  | Dashboard   |  |DatabaseMgr   |
  +----------+  +----------+  +-------------+  +--------------+
                          |
  +-----------------------------------------------------------+
  |                    SQLMap Engine                            |
  |     sqlmapapi.py - REST API server (started per session)   |
  +-----------------------------------------------------------+
```

## Data Flow

```
  CLI Command
      |
      v
  Service Layer (ScannerService / DiscoveryService / ReportingService)
      |
      +-- [scan] --> ScanProfileFactory.get_profile("quick|deep|stealth")
      |                 |
      |                 v
      |             ScanConfig (profile + targets + auth boundaries)
      |                 |
      |                 v
      |             SQLMapRunner (via ScannerFactory)
      |                 |
      |                 +-- SQLMapLoader.load_sqlmap() --> finds sqlmap package
      |                 +-- initialize() --> starts sqlmapapi.py -s subprocess
      |                 +-- scan(config) --> POST /scan/new per target
      |                 |       |
      |                 |       +-- ScopeValidator.is_url_allowed() --> scope enforcement
      |                 |       +-- Poll GET /scan/<id>/status until finished
      |                 |       +-- GET /scan/<id>/data for results
      |                 |       +-- SQLMapResultMapper.map_task_to_findings()
      |                 |       +-- ScanResult (status, findings, logs)
      |                 |
      |                 v
      |             ScanRepository.save_scan() + FindingRepository.save_finding()
      |                 |
      |                 v
      |             [CLI output] / [Dashboard stats]
      |
      +-- [discover] --> Crawler.discover(seed_url, max_depth)
      |                    |
      |                    +-- robots.txt parsing
      |                    +-- BFS crawl with depth tracking
      |                    +-- URL normalization & deduplication
      |                    +-- ScopeValidator filtering
      |                    |
      |                    v
      |                DiscoveryResult (targets, stats)
      |
      +-- [report] --> ReportingService.generate_report(scan_id, format)
                         |
                         +-- Exporter.export_scan() (HTML / JSON / CSV)
                         |
                         v
                     Report bytes (written to file)
```

## Safety Controls

### Domain Allowlist Enforcement

All targets pass through `ScopeValidator` (`wrapper/src/discovery/scope_validator.py`)
before any scan is executed. The validator checks:

1. URL scheme is `http` or `https`
2. Domain is in the configured `allowed_domains` list (when non-empty)
3. Domain is not in `excluded_domains`
4. Path matches `allowed_paths` (when configured)
5. Path is not in `excluded_paths`

### Dry-Run Mode

When `--dry-run` is passed, the scan validates the configuration and logs
what would be scanned without executing any SQLMap commands.

### Rate Limiting

Configurable `requests_per_second` and `delay_between_requests` protect
target infrastructure and avoid overwhelming the target.

### Audit Logging

All scan operations are logged with structured context including scan ID,
target URLs, timestamps, and outcomes.

### Authorization Token

The wrapper supports an authorization token (`WRAPPER_AUTH_TOKEN` environment
variable) that must be provided before scans are approved, preventing
unauthorized usage.

## Database Schema

The SQLite database (`wrapper/data/scans.db`) stores four tables:

| Table | Purpose |
|-------|---------|
| `scans` | Scan metadata, status, timing, logs, error info |
| `findings` | Individual vulnerability findings linked to scans |
| `targets` | Known targets with request context |
| `scan_targets` | Many-to-many relationship between scans and targets |
