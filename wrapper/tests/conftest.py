"""Shared test fixtures and configuration."""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import AsyncGenerator
from unittest.mock import AsyncMock, MagicMock
from uuid import UUID, uuid4

import pytest

from wrapper.src.core.models.models import (
    DiscoveryResult,
    Finding,
    HttpMethod,
    RiskCategory,
    ScanConfig,
    ScanProfile,
    ScanResult,
    ScanStatus,
    Target,
)


# ---------------------------------------------------------------------------
# Domain model fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def sample_target() -> Target:
    return Target(
        url="https://example.com/page.php?id=1",
        method=HttpMethod.GET,
    )


@pytest.fixture
def sample_targets() -> list[Target]:
    return [
        Target(url="https://example.com/page.php?id=1"),
        Target(url="https://example.com/search?q=test"),
    ]


@pytest.fixture
def sample_profile() -> ScanProfile:
    return ScanProfile(
        name="test-profile",
        technique="BEUSTQ",
        level=1,
        risk=1,
        threads=2,
    )


@pytest.fixture
def sample_finding() -> Finding:
    return Finding(
        id=uuid4(),
        scan_id=uuid4(),
        target_id=uuid4(),
        url="https://example.com/page.php?id=1",
        parameter="id",
        payload="1' AND '1'='1",
        technique="B",
        title="SQL Injection in parameter 'id'",
        description="Boolean-based blind SQL injection.",
        risk_category=RiskCategory.HIGH,
        dbms="MySQL",
    )


@pytest.fixture
def sample_findings(sample_finding) -> list[Finding]:
    scan_id = sample_finding.scan_id
    target_id = sample_finding.target_id
    return [
        sample_finding,
        Finding(
            id=uuid4(),
            scan_id=scan_id,
            target_id=target_id,
            url="https://example.com/page.php?id=1",
            parameter="id",
            technique="E",
            title="Error-based SQLi",
            risk_category=RiskCategory.CRITICAL,
            dbms="MySQL",
        ),
    ]


@pytest.fixture
def sample_scan_result() -> ScanResult:
    scan_id = uuid4()
    target_id = uuid4()
    config_id = uuid4()

    findings = [
        Finding(
            id=uuid4(),
            scan_id=scan_id,
            target_id=target_id,
            url="https://example.com/page.php?id=1",
            parameter="id",
            technique="B",
            title="Boolean-based blind SQLi",
            risk_category=RiskCategory.HIGH,
            dbms="MySQL",
        ),
        Finding(
            id=uuid4(),
            scan_id=scan_id,
            target_id=target_id,
            url="https://example.com/page.php?id=1",
            parameter="id",
            technique="E",
            title="Error-based SQLi",
            risk_category=RiskCategory.CRITICAL,
            dbms="MySQL",
        ),
    ]

    return ScanResult(
        id=scan_id,
        config_id=config_id,
        status=ScanStatus.COMPLETED,
        findings=findings,
        targets_scanned=3,
        targets_total=5,
        started_at=datetime.utcnow(),
        completed_at=datetime.utcnow(),
        logs=["Scan started", "Target 1 completed", "Target 2 completed"],
        metadata={"target": "example.com"},
    )


@pytest.fixture
def sample_scan_config(sample_targets, sample_profile) -> ScanConfig:
    return ScanConfig(
        id=uuid4(),
        profile=sample_profile,
        targets=sample_targets,
        authorized_domains=["example.com"],
    )


@pytest.fixture
def sample_discovery_result() -> DiscoveryResult:
    return DiscoveryResult(
        seed_url="https://example.com",
        discovered_targets=[
            Target(url="https://example.com/page.php?id=1"),
            Target(url="https://example.com/about"),
        ],
        total_urls_visited=10,
        crawl_depth=2,
        duration_seconds=5.5,
    )


# ---------------------------------------------------------------------------
# Mocked service dependencies
# ---------------------------------------------------------------------------

@pytest.fixture
def mock_scanner_adapter() -> AsyncMock:
    scanner = AsyncMock()
    scanner.initialize = AsyncMock()
    scanner.scan = AsyncMock(return_value=ScanResult(
        id=uuid4(), config_id=uuid4(), status=ScanStatus.COMPLETED,
    ))
    scanner.cancel_scan = AsyncMock()
    scanner.get_scan_status = AsyncMock()
    scanner.shutdown = AsyncMock()
    return scanner


@pytest.fixture
def mock_scan_repo() -> AsyncMock:
    repo = AsyncMock()
    repo.save_scan = AsyncMock()
    repo.get_scan = AsyncMock(return_value=None)
    repo.list_scans = AsyncMock(return_value=[])
    repo.delete_scan = AsyncMock(return_value=True)
    return repo


@pytest.fixture
def mock_finding_repo() -> AsyncMock:
    repo = AsyncMock()
    repo.save_finding = AsyncMock()
    repo.get_findings_by_scan = AsyncMock(return_value=[])
    repo.get_findings_by_target = AsyncMock(return_value=[])
    return repo


@pytest.fixture
def mock_target_repo() -> AsyncMock:
    repo = AsyncMock()
    repo.save_target = AsyncMock()
    repo.get_target = AsyncMock()
    repo.list_targets = AsyncMock(return_value=[])
    return repo


@pytest.fixture
def mock_db() -> AsyncMock:
    db = AsyncMock()
    db.initialize = AsyncMock()
    db.close = AsyncMock()
    db.execute = AsyncMock()
    return db


@pytest.fixture
def mock_logger() -> MagicMock:
    return MagicMock()


@pytest.fixture
def mock_crawler() -> AsyncMock:
    c = AsyncMock()
    c.discover = AsyncMock()
    return c


@pytest.fixture
def mock_discovery_service() -> AsyncMock:
    ds = AsyncMock()
    ds.discover = AsyncMock()
    ds.validate_scope = AsyncMock(return_value=True)
    ds.discover_and_validate = AsyncMock(return_value=[])
    return ds


@pytest.fixture
def mock_dashboard() -> AsyncMock:
    d = AsyncMock()
    d.get_recent_scans = AsyncMock(return_value=[])
    d.get_summary_stats = AsyncMock(return_value={
        "total_scans": 0,
        "completed_scans": 0,
        "failed_scans": 0,
        "running_scans": 0,
        "total_targets": 0,
        "targets_scanned": 0,
        "total_findings": 0,
        "critical_findings": 0,
        "high_findings": 0,
        "medium_findings": 0,
        "low_findings": 0,
        "unique_dbmss": [],
    })
    return d


@pytest.fixture
def mock_json_exporter() -> AsyncMock:
    exp = AsyncMock()
    exp.export_scan = AsyncMock(return_value=b'{"scan": {}}')
    exp.export_findings = AsyncMock(return_value=b'{"findings": []}')
    exp.format_name = MagicMock(return_value="json")
    return exp


@pytest.fixture
def mock_csv_exporter() -> AsyncMock:
    exp = AsyncMock()
    exp.export_scan = AsyncMock(return_value=b"id,url\n1,test")
    exp.export_findings = AsyncMock(return_value=b"id,url\n1,test")
    exp.format_name = MagicMock(return_value="csv")
    return exp


@pytest.fixture
def mock_html_exporter() -> AsyncMock:
    exp = AsyncMock()
    exp.export_scan = AsyncMock(return_value=b"<html>scan</html>")
    exp.export_findings = AsyncMock(return_value=b"<html>findings</html>")
    exp.format_name = MagicMock(return_value="html")
    return exp


@pytest.fixture
def mock_scope_validator() -> MagicMock:
    sv = MagicMock()
    sv.is_url_allowed = MagicMock(return_value=True)
    sv.validate_target = MagicMock(return_value={"allowed": True})
    return sv


@pytest.fixture
def mock_target_provider() -> AsyncMock:
    tp = AsyncMock()
    tp.from_urls = AsyncMock(return_value=[])
    tp.from_file = AsyncMock(return_value=[])
    tp.from_crawl = AsyncMock(return_value=[])
    return tp


# ---------------------------------------------------------------------------
# Event loop for async tests
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def event_loop():
    """Create an instance of the default event loop for the test session."""
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()
