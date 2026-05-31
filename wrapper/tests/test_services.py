"""Tests for service layer."""

from __future__ import annotations

from uuid import UUID, uuid4
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from wrapper.src.core.exceptions.exceptions import (
    ScanAlreadyRunningError,
    ScanNotFoundError,
)
from wrapper.src.core.models.models import (
    Finding,
    RiskCategory,
    ScanProfile,
    ScanResult,
    ScanStatus,
    Target,
)
from wrapper.src.core.services.services import (
    DiscoveryService,
    ReportingService,
    ScannerService,
    ScanProfileFactory,
    SQLMapScannerFactory,
    StructuredLogger,
)


# ===================================================================
# ScanProfileFactory
# ===================================================================

class TestScanProfileFactory:
    def test_quick_profile(self):
        p = ScanProfileFactory.quick_profile()
        assert p.name == "quick"
        assert p.level == 1
        assert p.risk == 1
        assert p.threads == 5
        assert p.delay == 0
        assert p.timeout == 30
        assert p.retries == 1

    def test_deep_profile(self):
        p = ScanProfileFactory.deep_profile()
        assert p.name == "deep"
        assert p.level == 5
        assert p.risk == 3
        assert p.threads == 2
        assert p.delay == 1
        assert p.timeout == 60
        assert p.retries == 3

    def test_stealth_profile(self):
        p = ScanProfileFactory.stealth_profile()
        assert p.name == "stealth"
        assert p.level == 1
        assert p.risk == 1
        assert p.threads == 1
        assert p.delay == 5
        assert p.timeout == 120
        assert p.retries == 0
        assert p.random_agent is True

    def test_get_profile_by_name(self):
        p = ScanProfileFactory.get_profile("deep")
        assert p.name == "deep"
        assert p.level == 5

    def test_get_profile_case_insensitive(self):
        p = ScanProfileFactory.get_profile("DEEP")
        assert p.name == "deep"

    def test_get_profile_unknown_falls_back_to_quick(self):
        p = ScanProfileFactory.get_profile("unknown")
        assert p.name == "quick"

    def test_get_profile_empty_string(self):
        p = ScanProfileFactory.get_profile("")
        assert p.name == "quick"

    def test_list_profiles(self):
        profiles = ScanProfileFactory.list_profiles()
        assert "quick" in profiles
        assert "deep" in profiles
        assert "stealth" in profiles
        assert len(profiles) == 3


# ===================================================================
# ScannerService
# ===================================================================

class TestScannerService:
    """Test ScannerService with mocked dependencies."""

    @pytest.mark.asyncio
    async def test_create_scan(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db, sample_targets,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.create_scan(
            targets=sample_targets,
            profile="quick",
        )
        assert result.status == ScanStatus.PENDING
        assert result.targets_total == 2
        assert mock_scan_repo.save_scan.called
        assert mock_target_repo.save_target.call_count == 2

    @pytest.mark.asyncio
    async def test_create_scan_with_profile_object(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db, sample_targets,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        profile = ScanProfileFactory.deep_profile()
        result = await service.create_scan(
            targets=sample_targets,
            profile=profile,
        )
        assert result.status == ScanStatus.PENDING
        assert mock_scan_repo.save_scan.called

    @pytest.mark.asyncio
    async def test_create_scan_with_domains(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db, sample_targets,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.create_scan(
            targets=sample_targets,
            profile="stealth",
            authorized_domains=["example.com"],
        )
        assert result.status == ScanStatus.PENDING

    @pytest.mark.asyncio
    async def test_execute_scan(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        """Execute an existing scan."""
        scan_id = uuid4()
        config_id = uuid4()
        stored_scan = ScanResult(
            id=scan_id,
            config_id=config_id,
            status=ScanStatus.PENDING,
        )
        mock_scan_repo.get_scan.return_value = stored_scan

        completed_scan = ScanResult(
            id=scan_id,
            config_id=config_id,
            status=ScanStatus.COMPLETED,
            findings=[],
        )
        mock_scanner_adapter.scan.return_value = completed_scan

        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.execute_scan(scan_id)
        assert result.status == ScanStatus.COMPLETED
        assert mock_scanner_adapter.scan.called

    @pytest.mark.asyncio
    async def test_execute_scan_not_found(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        mock_scan_repo.get_scan.return_value = None
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        with pytest.raises(ScanNotFoundError):
            await service.execute_scan(uuid4())

    @pytest.mark.asyncio
    async def test_execute_scan_already_running(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        scan_id = uuid4()
        running_scan = ScanResult(
            id=scan_id,
            config_id=uuid4(),
            status=ScanStatus.RUNNING,
        )
        mock_scan_repo.get_scan.return_value = running_scan

        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        with pytest.raises(ScanAlreadyRunningError):
            await service.execute_scan(scan_id)

    @pytest.mark.asyncio
    async def test_cancel_scan(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        scan_id = uuid4()
        scan = ScanResult(id=scan_id, config_id=uuid4(), status=ScanStatus.RUNNING)
        mock_scan_repo.get_scan.return_value = scan

        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.cancel_scan(scan_id)
        assert result is True
        assert scan.status == ScanStatus.CANCELLED
        assert mock_scanner_adapter.cancel_scan.called
        assert mock_scan_repo.save_scan.called

    @pytest.mark.asyncio
    async def test_cancel_scan_not_found(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        mock_scan_repo.get_scan.return_value = None
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        with pytest.raises(ScanNotFoundError):
            await service.cancel_scan(uuid4())

    @pytest.mark.asyncio
    async def test_get_scan(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        scan_id = uuid4()
        mock_scan_repo.get_scan.return_value = ScanResult(
            id=scan_id, config_id=uuid4(),
        )
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.get_scan(uuid4())
        assert result is not None

    @pytest.mark.asyncio
    async def test_get_scan_not_found(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        mock_scan_repo.get_scan.return_value = None
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.get_scan(uuid4())
        assert result is None

    @pytest.mark.asyncio
    async def test_list_scans(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        mock_scan_repo.list_scans.return_value = [
            ScanResult(id=uuid4(), config_id=uuid4()),
        ]
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        scans = await service.list_scans(limit=10)
        assert len(scans) == 1

    @pytest.mark.asyncio
    async def test_delete_scan(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        mock_scan_repo.delete_scan.return_value = True
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.delete_scan(uuid4())
        assert result is True

    @pytest.mark.asyncio
    async def test_initialize_scanner(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        await service.initialize_scanner()
        assert mock_scanner_adapter.initialize.called

    @pytest.mark.asyncio
    async def test_shutdown_scanner(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        await service.shutdown_scanner()
        assert mock_scanner_adapter.shutdown.called

    @pytest.mark.asyncio
    async def test_create_scan_with_dry_run(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db, sample_targets,
    ):
        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.create_scan(
            targets=sample_targets,
            profile="quick",
            dry_run=True,
        )
        assert result.status == ScanStatus.PENDING


# ===================================================================
# DiscoveryService
# ===================================================================

class TestDiscoveryService:
    @pytest.mark.asyncio
    async def test_discover(
        self, mock_crawler, mock_scope_validator, mock_target_provider, mock_logger,
    ):
        from wrapper.src.core.models.models import DiscoveryResult
        mock_crawler.discover.return_value = DiscoveryResult(
            seed_url="https://example.com",
            total_urls_visited=5,
            crawl_depth=2,
        )

        service = DiscoveryService(
            crawler=mock_crawler,
            scope_validator=mock_scope_validator,
            target_provider=mock_target_provider,
            logger=mock_logger,
        )
        result = await service.discover("https://example.com", max_depth=2)
        assert result.seed_url == "https://example.com"
        assert result.total_urls_visited == 5

    @pytest.mark.asyncio
    async def test_validate_scope(
        self, mock_crawler, mock_scope_validator, mock_target_provider,
    ):
        service = DiscoveryService(
            crawler=mock_crawler,
            scope_validator=mock_scope_validator,
            target_provider=mock_target_provider,
        )
        result = await service.validate_scope("https://example.com", ["example.com"])
        assert result is True

    @pytest.mark.asyncio
    async def test_discover_and_validate(
        self, mock_crawler, mock_scope_validator, mock_target_provider,
    ):
        mock_target_provider.from_crawl.return_value = [
            Target(url="https://example.com/page"),
        ]

        service = DiscoveryService(
            crawler=mock_crawler,
            scope_validator=mock_scope_validator,
            target_provider=mock_target_provider,
        )
        result = await service.discover_and_validate(
            "https://example.com",
            max_depth=2,
            allowed_domains=["example.com"],
        )
        assert len(result) == 1
        assert result[0].url == "https://example.com/page"

    @pytest.mark.asyncio
    async def test_discover_and_validate_without_domains(
        self, mock_crawler, mock_scope_validator, mock_target_provider,
    ):
        mock_target_provider.from_crawl.return_value = []

        service = DiscoveryService(
            crawler=mock_crawler,
            scope_validator=mock_scope_validator,
            target_provider=mock_target_provider,
        )
        result = await service.discover_and_validate("https://example.com")
        assert result == []

    @pytest.mark.asyncio
    async def test_discover_with_logger(
        self, mock_crawler, mock_scope_validator, mock_target_provider,
    ):
        from wrapper.src.core.models.models import DiscoveryResult
        mock_crawler.discover.return_value = DiscoveryResult(
            seed_url="https://example.com",
            discovered_targets=[],
            total_urls_visited=0,
            crawl_depth=0,
            duration_seconds=0.0,
        )

        service = DiscoveryService(
            crawler=mock_crawler,
            scope_validator=mock_scope_validator,
            target_provider=mock_target_provider,
        )
        result = await service.discover("https://example.com")
        assert result is not None


# ===================================================================
# ReportingService
# ===================================================================

class TestReportingService:
    @pytest.mark.asyncio
    async def test_generate_report(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
        mock_json_exporter, mock_html_exporter,
    ):
        scan_id = uuid4()
        mock_scan_repo.get_scan.return_value = ScanResult(
            id=scan_id, config_id=uuid4(), status=ScanStatus.COMPLETED,
        )

        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
            html_exporter=mock_html_exporter,
        )
        result = await service.generate_report(scan_id, format="html")
        assert result == b"<html>scan</html>"

    @pytest.mark.asyncio
    async def test_generate_report_not_found(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
    ):
        mock_scan_repo.get_scan.return_value = None
        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
        )
        with pytest.raises(ScanNotFoundError):
            await service.generate_report(uuid4(), format="html")

    @pytest.mark.asyncio
    async def test_generate_report_unsupported_format(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
    ):
        scan_id = uuid4()
        mock_scan_repo.get_scan.return_value = ScanResult(
            id=scan_id, config_id=uuid4(),
        )
        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
        )
        with pytest.raises(ValueError, match="Unsupported format"):
            await service.generate_report(scan_id, format="pdf")

    @pytest.mark.asyncio
    async def test_export_findings(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
        mock_json_exporter,
    ):
        mock_finding_repo.get_findings_by_scan.return_value = []
        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
            json_exporter=mock_json_exporter,
        )
        result = await service.export_findings(uuid4(), format="json")
        assert result == b'{"findings": []}'

    @pytest.mark.asyncio
    async def test_export_findings_unsupported_format(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
    ):
        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
        )
        with pytest.raises(ValueError, match="Unsupported format"):
            await service.export_findings(uuid4(), format="xml")

    @pytest.mark.asyncio
    async def test_get_scan_history(
        self, mock_scan_repo, mock_finding_repo, mock_dashboard,
    ):
        mock_dashboard.get_recent_scans.return_value = [
            ScanResult(id=uuid4(), config_id=uuid4()),
        ]
        service = ReportingService(
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            dashboard=mock_dashboard,
        )
        scans = await service.get_scan_history(hours=48)
        assert len(scans) == 1

    @pytest.mark.asyncio
    async def test_logger_custom_name(self):
        logger = StructuredLogger(name="custom")
        assert logger._logger.name == "custom"


class TestSQLMapScannerFactory:
    """Test SQLMapScannerFactory creation."""

    def test_create_scanner_default(self):
        factory = SQLMapScannerFactory()
        scanner = factory.create_scanner()
        assert scanner is not None

    def test_create_scanner_with_config(self):
        factory = SQLMapScannerFactory()
        scanner = factory.create_scanner({
            "sqlmap_path": "/fake/path",
            "api_host": "0.0.0.0",
            "api_port": 9999,
        })
        assert scanner is not None

    def test_create_scanner_with_partial_config(self):
        factory = SQLMapScannerFactory(api_host="10.0.0.1", api_port=8888)
        scanner = factory.create_scanner({})
        assert scanner is not None

    def test_create_scanner_no_config_uses_defaults(self):
        factory = SQLMapScannerFactory(
            sqlmap_path="/opt/sqlmap",
            api_host="0.0.0.0",
            api_port=9999,
        )
        scanner = factory.create_scanner()
        assert scanner is not None

    def test_create_scanner_with_logger(self, mock_logger):
        factory = SQLMapScannerFactory(logger=mock_logger)
        scanner = factory.create_scanner({"api_host": "127.0.0.1", "api_port": 8775})
        assert scanner is not None
        assert mock_logger.info.called


class TestStructuredLogger:
    def test_info(self, mock_logger):
        logger = StructuredLogger()
        logger._logger = mock_logger
        logger.info("test message")
        mock_logger.info.assert_called_with("test message")

    def test_info_with_kwargs(self, mock_logger):
        logger = StructuredLogger()
        logger._logger = mock_logger
        logger.info("scan done", scan_id="abc", findings=5)
        mock_logger.info.assert_called_with(
            "scan done [scan_id=abc, findings=5]"
        )

    def test_warning(self, mock_logger):
        logger = StructuredLogger()
        logger._logger = mock_logger
        logger.warning("warning message")
        mock_logger.warning.assert_called_with("warning message")

    def test_error(self, mock_logger):
        logger = StructuredLogger()
        logger._logger = mock_logger
        logger.error("error message")
        mock_logger.error.assert_called_with("error message")

    def test_debug(self, mock_logger):
        logger = StructuredLogger()
        logger._logger = mock_logger
        logger.debug("debug message")
        mock_logger.debug.assert_called_with("debug message")

    def test_logger_name_default(self):
        logger = StructuredLogger()
        assert logger._logger.name == "wrapper"

    def test_logger_custom_name(self):
        logger = StructuredLogger(name="custom")
        assert logger._logger.name == "custom"


class TestCoverageEdgeCases:
    """Test remaining uncovered lines in services.py."""

    @pytest.mark.asyncio
    async def test_execute_scan_with_findings_persisted(
        self, mock_scanner_adapter, mock_scan_repo, mock_finding_repo,
        mock_target_repo, mock_db,
    ):
        """Verify findings are persisted during execute_scan (line 202)."""
        from datetime import datetime
        scan_id = uuid4()
        config_id = uuid4()
        stored_scan = ScanResult(
            id=scan_id, config_id=config_id, status=ScanStatus.PENDING,
        )
        mock_scan_repo.get_scan.return_value = stored_scan

        finding = Finding(
            id=uuid4(), scan_id=scan_id, target_id=uuid4(),
            url="https://example.com", title="Test",
        )
        completed_scan = ScanResult(
            id=scan_id, config_id=config_id, status=ScanStatus.COMPLETED,
            findings=[finding],
            started_at=datetime.utcnow(),
            completed_at=datetime.utcnow(),
        )
        mock_scanner_adapter.scan.return_value = completed_scan

        service = ScannerService(
            scanner=mock_scanner_adapter,
            scan_repo=mock_scan_repo,
            finding_repo=mock_finding_repo,
            target_repo=mock_target_repo,
            db=mock_db,
        )
        result = await service.execute_scan(scan_id)
        assert result.status == ScanStatus.COMPLETED
        assert len(result.findings) == 1
        assert mock_finding_repo.save_finding.called
