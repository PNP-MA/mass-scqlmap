"""Core service implementations - orchestration layer for the wrapper."""
import logging
from datetime import datetime
from uuid import UUID, uuid4

from wrapper.src.core.exceptions.exceptions import (
    ScanAlreadyRunningError, ScanNotFoundError,
)
from wrapper.src.core.interfaces.interfaces import (
    DiscoveryService as DiscoveryServiceInterface,
    LoggerService, ScannerAdapter, ScannerFactory,
)
from wrapper.src.core.models.models import (
    DiscoveryResult, ScanConfig, ScanProfile,
    ScanResult, ScanStatus, Target,
)
from wrapper.src.discovery.crawler import Crawler
from wrapper.src.discovery.scope_validator import ScopeValidator
from wrapper.src.discovery.target_provider import TargetProvider
from wrapper.src.reporting.dashboards.dashboard import Dashboard
from wrapper.src.reporting.exporters.base import BaseExporter
from wrapper.src.reporting.exporters.csv_exporter import CSVExporter
from wrapper.src.reporting.exporters.html_exporter import HTMLExporter
from wrapper.src.reporting.exporters.json_exporter import JSONExporter
from wrapper.src.sqlmap_adapter.loader import SQLMapLoader
from wrapper.src.sqlmap_adapter.mapper import SQLMapResultMapper
from wrapper.src.sqlmap_adapter.runner import SQLMapRunner
from wrapper.src.storage.repositories.repositories import (
    SQLiteFindingRepository, SQLiteScanRepository, SQLiteTargetRepository,
)
from wrapper.src.storage.sqlite.database import DatabaseManager


class StructuredLogger(LoggerService):
    """Structured logging service with scan context."""

    def __init__(self, name: str = "wrapper"):
        self._logger = logging.getLogger(name)

    def info(self, message: str, **kwargs) -> None:
        extra = f" [{', '.join(f'{k}={v}' for k, v in kwargs.items())}]" if kwargs else ""
        self._logger.info(f"{message}{extra}")

    def warning(self, message: str, **kwargs) -> None:
        extra = f" [{', '.join(f'{k}={v}' for k, v in kwargs.items())}]" if kwargs else ""
        self._logger.warning(f"{message}{extra}")

    def error(self, message: str, **kwargs) -> None:
        extra = f" [{', '.join(f'{k}={v}' for k, v in kwargs.items())}]" if kwargs else ""
        self._logger.error(f"{message}{extra}")

    def debug(self, message: str, **kwargs) -> None:
        extra = f" [{', '.join(f'{k}={v}' for k, v in kwargs.items())}]" if kwargs else ""
        self._logger.debug(f"{message}{extra}")


class ScanProfileFactory:
    """Factory for creating scan profile strategies."""

    @staticmethod
    def quick_profile() -> ScanProfile:
        """Quick scan - minimal testing."""
        return ScanProfile(
            name="quick",
            technique="BEUSTQ",
            level=1,
            risk=1,
            threads=5,
            delay=0,
            timeout=30,
            retries=1,
            check_forms=True,
            check_headers=True,
        )

    @staticmethod
    def deep_profile() -> ScanProfile:
        """Deep scan - thorough testing with higher levels."""
        return ScanProfile(
            name="deep",
            technique="BEUSTQ",
            level=5,
            risk=3,
            threads=2,
            delay=1,
            timeout=60,
            retries=3,
            check_forms=True,
            check_headers=True,
        )

    @staticmethod
    def stealth_profile() -> ScanProfile:
        """Stealth scan - minimal noise, slow."""
        return ScanProfile(
            name="stealth",
            technique="BEUSTQ",
            level=1,
            risk=1,
            threads=1,
            delay=5,
            timeout=120,
            retries=0,
            random_agent=True,
            check_forms=True,
            check_headers=True,
        )

    @staticmethod
    def get_profile(name: str) -> ScanProfile:
        """Get a profile by name."""
        profiles = {
            "quick": ScanProfileFactory.quick_profile,
            "deep": ScanProfileFactory.deep_profile,
            "stealth": ScanProfileFactory.stealth_profile,
        }
        factory = profiles.get(name.lower())
        if factory:
            return factory()

        # Default to quick if unknown
        return ScanProfileFactory.quick_profile()

    @staticmethod
    def list_profiles() -> list[str]:
        return ["quick", "deep", "stealth"]


class ScannerService:
    """Orchestrates the full scan lifecycle."""

    def __init__(
        self,
        scanner: ScannerAdapter,
        scan_repo: SQLiteScanRepository,
        finding_repo: SQLiteFindingRepository,
        target_repo: SQLiteTargetRepository,
        db: DatabaseManager,
        logger: LoggerService | None = None,
    ):
        self._scanner = scanner
        self._scan_repo = scan_repo
        self._finding_repo = finding_repo
        self._target_repo = target_repo
        self._db = db
        self._logger = logger or StructuredLogger()

    async def create_scan(
        self,
        targets: list[Target],
        profile: ScanProfile | str = "quick",
        dry_run: bool = False,
        authorized_domains: list[str] | None = None,
    ) -> ScanResult:
        """Create a new scan configuration."""
        if isinstance(profile, str):
            profile = ScanProfileFactory.get_profile(profile)

        config = ScanConfig(
            id=uuid4(),
            profile=profile,
            targets=targets,
            authorized_domains=authorized_domains or [],
            dry_run=dry_run,
        )

        scan = ScanResult(
            id=uuid4(),
            config_id=config.id,
            status=ScanStatus.PENDING,
            targets_total=len(targets),
        )

        # Save to storage
        await self._scan_repo.save_scan(scan)
        for target in targets:
            await self._target_repo.save_target(target)

        self._logger.info("Created scan", scan_id=str(scan.id), targets=len(targets))
        return scan

    async def execute_scan(self, scan_id: UUID) -> ScanResult:
        """Execute a scan by ID."""
        scan = await self._scan_repo.get_scan(scan_id)
        if not scan:
            raise ScanNotFoundError(f"Scan {scan_id} not found")

        if scan.status == ScanStatus.RUNNING:
            raise ScanAlreadyRunningError(f"Scan {scan_id} is already running")

        # Get config (reconstruct from scan)
        config = ScanConfig(
            id=scan.config_id,
            profile=ScanProfileFactory.get_profile("quick"),
            targets=[],  # Would need full target repo fetch
            authorized_domains=[],
            dry_run=False,
        )

        self._logger.info("Executing scan", scan_id=str(scan_id))

        # Delegate to the scanner adapter
        result = await self._scanner.scan(config)

        # Persist results
        await self._scan_repo.save_scan(result)
        for finding in result.findings:
            await self._finding_repo.save_finding(finding)

        self._logger.info(
            "Scan completed",
            scan_id=str(scan_id),
            status=result.status.value,
            findings=len(result.findings),
        )

        return result

    async def scan_config(self, config: ScanConfig) -> ScanResult:
        """Execute a scan directly from a config object.
        
        Persists the scan and findings to storage after execution.
        """
        scan = ScanResult(
            id=uuid4(),
            config_id=config.id,
            status=ScanStatus.RUNNING,
            targets_total=len(config.targets),
            started_at=datetime.utcnow(),
        )
        await self._scan_repo.save_scan(scan)
        for target in config.targets:
            await self._target_repo.save_target(target)

        self._logger.info("Executing scan from config", scan_id=str(scan.id))

        result = await self._scanner.scan(config)

        result.id = scan.id
        result.config_id = config.id
        await self._scan_repo.save_scan(result)
        for finding in result.findings:
            await self._finding_repo.save_finding(finding)

        self._logger.info(
            "Scan completed",
            scan_id=str(scan.id),
            status=result.status.value,
            findings=len(result.findings),
        )
        return result

    async def cancel_scan(self, scan_id: UUID) -> bool:
        """Cancel a running scan."""
        scan = await self._scan_repo.get_scan(scan_id)
        if not scan:
            raise ScanNotFoundError(f"Scan {scan_id} not found")

        await self._scanner.cancel_scan(scan_id)
        scan.status = ScanStatus.CANCELLED
        scan.completed_at = datetime.utcnow()
        await self._scan_repo.save_scan(scan)

        self._logger.info("Scan cancelled", scan_id=str(scan_id))
        return True

    async def get_scan(self, scan_id: UUID) -> ScanResult | None:
        """Get scan details."""
        return await self._scan_repo.get_scan(scan_id)

    async def list_scans(self, limit: int = 50) -> list[ScanResult]:
        """List recent scans."""
        return await self._scan_repo.list_scans(limit=limit)

    async def delete_scan(self, scan_id: UUID) -> bool:
        """Delete a scan."""
        return await self._scan_repo.delete_scan(scan_id)

    async def initialize_scanner(self) -> None:
        """Initialize the scanner (start SQLMap API)."""
        await self._scanner.initialize()

    async def shutdown_scanner(self) -> None:
        """Shutdown the scanner."""
        await self._scanner.shutdown()


class DiscoveryService(DiscoveryServiceInterface):
    """Orchestrates web crawling and target discovery."""

    def __init__(
        self,
        crawler: Crawler,
        scope_validator: ScopeValidator,
        target_provider: TargetProvider,
        logger: LoggerService | None = None,
    ):
        self._crawler = crawler
        self._scope_validator = scope_validator
        self._target_provider = target_provider
        self._logger = logger or StructuredLogger()

    async def discover(self, seed_url: str, max_depth: int = 2) -> DiscoveryResult:
        """Discover URLs from a seed URL."""
        self._logger.info("Starting discovery", seed=seed_url, depth=max_depth)
        result = await self._crawler.discover(seed_url, max_depth=max_depth)
        self._logger.info("Discovery completed", urls=result.total_urls_visited, targets=len(result.discovered_targets))
        return result

    async def validate_scope(self, url: str, allowed_domains: list[str]) -> bool:
        """Validate if a URL is within allowed scope."""
        validator = ScopeValidator(allowed_domains=allowed_domains)
        return validator.is_url_allowed(url)

    async def discover_and_validate(
        self,
        seed_url: str,
        max_depth: int = 2,
        allowed_domains: list[str] | None = None,
    ) -> list[Target]:
        """Discover and filter targets through scope validation."""
        if allowed_domains:
            self._scope_validator = ScopeValidator(allowed_domains=allowed_domains)

        return await self._target_provider.from_crawl(seed_url, max_depth=max_depth)


class ReportingService:
    """Orchestrates report generation and export."""

    def __init__(
        self,
        scan_repo: SQLiteScanRepository,
        finding_repo: SQLiteFindingRepository,
        dashboard: Dashboard,
        json_exporter: JSONExporter | None = None,
        csv_exporter: CSVExporter | None = None,
        html_exporter: HTMLExporter | None = None,
        logger: LoggerService | None = None,
    ):
        self._scan_repo = scan_repo
        self._finding_repo = finding_repo
        self._dashboard = dashboard
        self._exporters: dict[str, BaseExporter] = {}

        if json_exporter:
            self._exporters["json"] = json_exporter
        if csv_exporter:
            self._exporters["csv"] = csv_exporter
        if html_exporter:
            self._exporters["html"] = html_exporter

        self._logger = logger or StructuredLogger()

    async def generate_report(self, scan_id: UUID, format: str = "html") -> bytes:
        """Generate a report for a scan in the specified format."""
        scan = await self._scan_repo.get_scan(scan_id)
        if not scan:
            raise ScanNotFoundError(f"Scan {scan_id} not found")

        exporter = self._exporters.get(format.lower())
        if not exporter:
            raise ValueError(f"Unsupported format: {format}. Supported: {', '.join(self._exporters.keys())}")

        self._logger.info("Generating report", scan_id=str(scan_id), format=format)
        return await exporter.export_scan(scan)

    async def export_findings(self, scan_id: UUID, format: str = "json") -> bytes:
        """Export findings for a scan."""
        findings = await self._finding_repo.get_findings_by_scan(scan_id)

        exporter = self._exporters.get(format.lower())
        if not exporter:
            raise ValueError(f"Unsupported format: {format}")

        return await exporter.export_findings(findings)

    async def get_scan_history(self, hours: int = 24) -> list[ScanResult]:
        """Get recent scan history."""
        return await self._dashboard.get_recent_scans(hours=hours)

    async def get_summary_stats(self) -> dict:
        """Get summary statistics."""
        return await self._dashboard.get_summary_stats()


class SQLMapScannerFactory(ScannerFactory):
    """Factory for creating SQLMap scanner instances."""

    def __init__(
        self,
        sqlmap_path: str | None = None,
        api_host: str = "127.0.0.1",
        api_port: int = 8775,
        logger: LoggerService | None = None,
    ):
        self._sqlmap_path = sqlmap_path
        self._api_host = api_host
        self._api_port = api_port
        self._logger = logger or StructuredLogger()

    def create_scanner(self, config: dict | None = None) -> ScannerAdapter:
        """Create a SQLMapRunner instance."""
        sqlmap_path = config.get("sqlmap_path") if config else self._sqlmap_path
        api_host = config.get("api_host", self._api_host) if config else self._api_host
        api_port = config.get("api_port", self._api_port) if config else self._api_port
        progress_callback = config.get("progress_callback") if config else None

        loader = SQLMapLoader(source_path=sqlmap_path)
        mapper = SQLMapResultMapper()

        runner = SQLMapRunner(
            loader=loader,
            mapper=mapper,
            api_host=api_host,
            api_port=api_port,
            progress_callback=progress_callback,
        )

        self._logger.info("Created scanner instance", api=f"{api_host}:{api_port}")
        return runner  # type: ignore[return-value]  # SQLMapRunner implements ScannerAdapter
