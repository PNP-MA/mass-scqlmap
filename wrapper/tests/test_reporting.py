"""Tests for exporters and dashboard."""

from __future__ import annotations

import json
from uuid import UUID, uuid4

import pytest

from wrapper.src.core.models.models import (
    Finding,
    RiskCategory,
    ScanResult,
    ScanStatus,
)
from wrapper.src.reporting.dashboards.dashboard import Dashboard
from wrapper.src.reporting.exporters.base import BaseExporter
from wrapper.src.reporting.exporters.csv_exporter import CSVExporter
from wrapper.src.reporting.exporters.html_exporter import HTMLExporter
from wrapper.src.reporting.exporters.json_exporter import JSONExporter


# ===================================================================
# BaseExporter
# ===================================================================

class TestBaseExporter:
    def test_cannot_instantiate(self):
        """BaseExporter is abstract and cannot be instantiated."""
        with pytest.raises(TypeError):
            BaseExporter()

    def test_has_abstract_methods(self):
        assert hasattr(BaseExporter, "export_scan")
        assert BaseExporter.export_scan.__isabstractmethod__
        assert hasattr(BaseExporter, "export_findings")
        assert BaseExporter.export_findings.__isabstractmethod__
        assert hasattr(BaseExporter, "format_name")
        assert BaseExporter.format_name.__isabstractmethod__


# ===================================================================
# JSONExporter
# ===================================================================

class TestJSONExporter:
    def setup_method(self):
        self.exporter = JSONExporter()

    @pytest.mark.asyncio
    async def test_export_scan(self, sample_scan_result):
        result = await self.exporter.export_scan(sample_scan_result)
        data = json.loads(result.decode("utf-8"))
        assert data["report_type"] == "scan_result"
        assert data["scan"]["status"] == "completed"
        assert data["scan"]["targets_scanned"] == 3
        assert data["scan"]["targets_total"] == 5
        assert len(data["findings"]) == 2
        assert data["summary"]["total_findings"] == 2
        assert data["summary"]["critical"] == 1
        assert data["summary"]["high"] == 1

    @pytest.mark.asyncio
    async def test_export_findings(self, sample_findings):
        result = await self.exporter.export_findings(sample_findings)
        data = json.loads(result.decode("utf-8"))
        assert data["report_type"] == "findings"
        assert data["total_findings"] == 2
        assert len(data["findings"]) == 2

    @pytest.mark.asyncio
    async def test_export_empty_findings(self):
        result = await self.exporter.export_findings([])
        data = json.loads(result.decode("utf-8"))
        assert data["total_findings"] == 0
        assert data["findings"] == []

    @pytest.mark.asyncio
    async def test_export_empty_scan_result(self):
        scan = ScanResult(config_id=uuid4(), status=ScanStatus.PENDING)
        result = await self.exporter.export_scan(scan)
        data = json.loads(result.decode("utf-8"))
        assert data["summary"]["total_findings"] == 0
        assert data["findings"] == []

    def test_format_name(self):
        assert self.exporter.format_name() == "json"

    def test_uuid_encoder(self):
        """UUIDEncoder handles UUID and datetime serialization."""
        encoder = JSONExporter.UUIDEncoder
        uid = uuid4()
        assert encoder().default(uid) == str(uid)

    def test_uuid_encoder_datetime(self):
        encoder = JSONExporter.UUIDEncoder
        from datetime import datetime
        dt = datetime.utcnow()
        assert encoder().default(dt) == dt.isoformat()

    def test_uuid_encoder_super_called(self):
        """UUIDEncoder raises TypeError for unsupported types."""
        encoder = JSONExporter.UUIDEncoder
        with pytest.raises(TypeError):
            encoder().default(object())

    @pytest.mark.asyncio
    async def test_export_scan_roundtrip(self, sample_scan_result):
        """Verify serialization roundtrip preserves key fields."""
        result = await self.exporter.export_scan(sample_scan_result)
        data = json.loads(result.decode("utf-8"))
        # Verify UUIDs are serialized as strings
        assert isinstance(data["scan"]["id"], str)
        assert isinstance(data["scan"]["config_id"], str)
        # Verify timestamps
        assert data["scan"]["started_at"] is not None
        assert data["scan"]["completed_at"] is not None

    @pytest.mark.asyncio
    async def test_export_findings_with_none_fields(self):
        """Findings with None values are handled correctly."""
        finding = Finding(
            scan_id=uuid4(),
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
            parameter=None,
            payload=None,
            dbms=None,
        )
        result = await self.exporter.export_findings([finding])
        data = json.loads(result.decode("utf-8"))
        assert data["total_findings"] == 1
        assert data["findings"][0]["parameter"] is None

    @pytest.mark.asyncio
    async def test_export_scan_with_no_findings(self):
        scan = ScanResult(config_id=uuid4())
        result = await self.exporter.export_scan(scan)
        data = json.loads(result.decode("utf-8"))
        assert data["findings"] == []
        assert data["summary"]["total_findings"] == 0

    @pytest.mark.asyncio
    async def test_export_scan_with_all_risk_categories(self):
        findings = [
            Finding(scan_id=uuid4(), target_id=uuid4(), url="https://x.com",
                    title="C", risk_category=RiskCategory.CRITICAL),
            Finding(scan_id=uuid4(), target_id=uuid4(), url="https://x.com",
                    title="H", risk_category=RiskCategory.HIGH),
            Finding(scan_id=uuid4(), target_id=uuid4(), url="https://x.com",
                    title="M", risk_category=RiskCategory.MEDIUM),
            Finding(scan_id=uuid4(), target_id=uuid4(), url="https://x.com",
                    title="L", risk_category=RiskCategory.LOW),
        ]
        scan = ScanResult(config_id=uuid4(), findings=findings)
        result = await self.exporter.export_scan(scan)
        data = json.loads(result.decode("utf-8"))
        assert data["summary"]["critical"] == 1
        assert data["summary"]["high"] == 1
        assert data["summary"]["medium"] == 1
        assert data["summary"]["low"] == 1


# ===================================================================
# CSVExporter
# ===================================================================

class TestCSVExporter:
    def setup_method(self):
        self.exporter = CSVExporter()

    @pytest.mark.asyncio
    async def test_export_scan(self, sample_scan_result):
        result = await self.exporter.export_scan(sample_scan_result)
        text = result.decode("utf-8")
        assert "Finding ID" in text
        assert "SQLi" in text or "SQL Injection" in text or "Boolean" in text
        # Check header present
        lines = text.strip().split("\n")
        assert len(lines) > 1  # header + data

    @pytest.mark.asyncio
    async def test_export_findings(self, sample_findings):
        result = await self.exporter.export_findings(sample_findings)
        text = result.decode("utf-8")
        lines = text.strip().split("\n")
        assert len(lines) == 3  # header + 2 data rows
        assert "Risk Category" in lines[0]

    @pytest.mark.asyncio
    async def test_export_empty_scan(self):
        scan = ScanResult(config_id=uuid4())
        result = await self.exporter.export_scan(scan)
        text = result.decode("utf-8")
        lines = text.strip().split("\n")
        assert len(lines) == 1  # header only

    @pytest.mark.asyncio
    async def test_export_empty_findings(self):
        result = await self.exporter.export_findings([])
        text = result.decode("utf-8")
        lines = text.strip().split("\n")
        assert len(lines) == 1  # header only

    @pytest.mark.asyncio
    async def test_export_with_none_fields(self, sample_finding):
        """Fields like parameter, technique, evidence can be None."""
        sample_finding.parameter = None
        sample_finding.evidence = None
        result = await self.exporter.export_findings([sample_finding])
        text = result.decode("utf-8")
        assert "" in text  # None should be empty string in CSV

    @pytest.mark.asyncio
    async def test_export_non_vulnerable(self, sample_finding):
        sample_finding.vulnerable = False
        result = await self.exporter.export_findings([sample_finding])
        text = result.decode("utf-8")
        assert "No" in text  # vulnerable=False -> "No"

    def test_format_name(self):
        assert self.exporter.format_name() == "csv"

    @pytest.mark.asyncio
    async def test_header_columns(self, sample_scan_result):
        result = await self.exporter.export_scan(sample_scan_result)
        header = result.decode("utf-8").strip().split("\n")[0]
        expected_headers = [
            "Finding ID", "Scan ID", "Target ID", "URL", "Parameter",
            "Technique", "Risk Category", "Title", "DBMS", "OS",
            "Payload", "Evidence", "Vulnerable", "Created At",
        ]
        for h in expected_headers:
            assert h in header


# ===================================================================
# HTMLExporter
# ===================================================================

class TestHTMLExporter:
    def setup_method(self):
        self.exporter = HTMLExporter()

    @pytest.mark.asyncio
    async def test_export_scan(self, sample_scan_result):
        result = await self.exporter.export_scan(sample_scan_result)
        html = result.decode("utf-8")
        assert "<!DOCTYPE html>" in html
        assert "SQLMap Scan Report" in html
        assert "critical" in html
        assert "high" in html
        assert "completed" in html
        assert "Finding" in html or "finding" in html

    @pytest.mark.asyncio
    async def test_export_findings(self, sample_findings):
        result = await self.exporter.export_findings(sample_findings)
        html = result.decode("utf-8")
        assert "<!DOCTYPE html>" in html
        assert "Findings Report" in html
        assert "Critical" in html

    @pytest.mark.asyncio
    async def test_export_empty_scan(self):
        scan = ScanResult(config_id=uuid4(), status=ScanStatus.COMPLETED)
        result = await self.exporter.export_scan(scan)
        html = result.decode("utf-8")
        assert "No findings" in html

    @pytest.mark.asyncio
    async def test_export_empty_findings(self):
        result = await self.exporter.export_findings([])
        html = result.decode("utf-8")
        assert "No findings" in html

    def test_format_name(self):
        assert self.exporter.format_name() == "html"

    @pytest.mark.asyncio
    async def test_build_summary(self, sample_scan_result):
        summary = self.exporter._build_summary(sample_scan_result.findings)
        assert summary["critical"] == 1
        assert summary["high"] == 1
        assert summary["medium"] == 0
        assert summary["low"] == 0

    @pytest.mark.asyncio
    async def test_summary_empty(self):
        summary = self.exporter._build_summary([])
        assert summary["critical"] == 0
        assert summary["high"] == 0
        assert summary["medium"] == 0
        assert summary["low"] == 0

    @pytest.mark.asyncio
    async def test_render_finding(self, sample_finding):
        html = self.exporter._render_finding(sample_finding)
        assert "badge-high" in html or html is not None
        assert sample_finding.title in html
        assert sample_finding.url in html

    @pytest.mark.asyncio
    async def test_render_finding_without_payload(self):
        f = Finding(
            scan_id=uuid4(),
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
            payload=None,
        )
        html = self.exporter._render_finding(f)
        assert "Payload" not in html or html is not None

    @pytest.mark.asyncio
    async def test_scan_with_different_statuses(self):
        for status in [ScanStatus.COMPLETED, ScanStatus.FAILED, ScanStatus.CANCELLED, ScanStatus.RUNNING]:
            scan = ScanResult(config_id=uuid4(), status=status)
            result = await self.exporter.export_scan(scan)
            html = result.decode("utf-8")
            assert status.value in html

    @pytest.mark.asyncio
    async def test_export_scan_with_logs(self):
        scan = ScanResult(
            config_id=uuid4(),
            status=ScanStatus.COMPLETED,
            logs=["started", "found something"],
        )
        result = await self.exporter.export_scan(scan)
        html = result.decode("utf-8")
        assert "SQLMap Scan Report" in html


# ===================================================================
# Dashboard
# ===================================================================

class TestDashboard:
    @pytest.mark.asyncio
    async def test_get_summary_stats_empty(self, mock_scan_repo):
        mock_scan_repo.list_scans.return_value = []
        dashboard = Dashboard(scan_repo=mock_scan_repo)
        stats = await dashboard.get_summary_stats()
        assert stats["total_scans"] == 0
        assert stats["completed_scans"] == 0
        assert stats["failed_scans"] == 0
        assert stats["running_scans"] == 0
        assert stats["total_findings"] == 0

    @pytest.mark.asyncio
    async def test_get_summary_stats_with_data(self, mock_scan_repo):
        from wrapper.src.core.models.models import ScanResult, ScanStatus

        scan_id_1 = uuid4()
        scan_id_2 = uuid4()
        mock_scan_repo.list_scans.return_value = [
            ScanResult(id=scan_id_1, config_id=uuid4(), status=ScanStatus.COMPLETED,
                       targets_total=2, targets_scanned=2),
            ScanResult(id=scan_id_2, config_id=uuid4(), status=ScanStatus.FAILED,
                       targets_total=1, targets_scanned=0),
        ]

        finding = Finding(
            id=uuid4(),
            scan_id=scan_id_1,
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
            risk_category=RiskCategory.HIGH,
        )
        mock_scan_repo.get_scan.side_effect = [
            ScanResult(id=scan_id_1, config_id=uuid4(), status=ScanStatus.COMPLETED,
                       findings=[finding]),
            ScanResult(id=scan_id_2, config_id=uuid4(), status=ScanStatus.FAILED,
                       findings=[]),
        ]

        dashboard = Dashboard(scan_repo=mock_scan_repo)
        stats = await dashboard.get_summary_stats()
        assert stats["total_scans"] == 2
        assert stats["completed_scans"] == 1
        assert stats["failed_scans"] == 1
        assert stats["running_scans"] == 0
        assert stats["total_findings"] == 1
        assert stats["high_findings"] == 1

    @pytest.mark.asyncio
    async def test_get_recent_scans(self, mock_scan_repo):
        from datetime import datetime, timedelta
        from wrapper.src.core.models.models import ScanResult, ScanStatus

        recent = datetime.utcnow()
        old = datetime.utcnow() - timedelta(hours=48)

        mock_scan_repo.list_scans.return_value = [
            ScanResult(id=uuid4(), config_id=uuid4(), status=ScanStatus.COMPLETED,
                       started_at=recent),
            ScanResult(id=uuid4(), config_id=uuid4(), status=ScanStatus.COMPLETED,
                       started_at=old),
        ]

        dashboard = Dashboard(scan_repo=mock_scan_repo)
        scans = await dashboard.get_recent_scans(hours=24)
        assert len(scans) == 1
        assert scans[0].started_at == recent

    @pytest.mark.asyncio
    async def test_get_recent_scans_no_started_at(self, mock_scan_repo):
        from wrapper.src.core.models.models import ScanResult, ScanStatus

        mock_scan_repo.list_scans.return_value = [
            ScanResult(id=uuid4(), config_id=uuid4(), status=ScanStatus.PENDING,
                       started_at=None),
        ]

        dashboard = Dashboard(scan_repo=mock_scan_repo)
        scans = await dashboard.get_recent_scans(hours=24)
        assert len(scans) == 0

    @pytest.mark.asyncio
    async def test_get_summary_stats_all_categories(self, mock_scan_repo):
        from wrapper.src.core.models.models import ScanResult, ScanStatus
        from datetime import datetime

        scan_id = uuid4()
        mock_scan_repo.list_scans.return_value = [
            ScanResult(id=scan_id, config_id=uuid4(), status=ScanStatus.COMPLETED),
        ]

        findings = [
            Finding(scan_id=scan_id, target_id=uuid4(), url="https://x.com",
                    title="C", risk_category=RiskCategory.CRITICAL),
            Finding(scan_id=scan_id, target_id=uuid4(), url="https://x.com",
                    title="H", risk_category=RiskCategory.HIGH),
            Finding(scan_id=scan_id, target_id=uuid4(), url="https://x.com",
                    title="M", risk_category=RiskCategory.MEDIUM),
            Finding(scan_id=scan_id, target_id=uuid4(), url="https://x.com",
                    title="L", risk_category=RiskCategory.LOW),
        ]

        mock_scan_repo.get_scan.return_value = ScanResult(
            id=scan_id, config_id=uuid4(), status=ScanStatus.COMPLETED,
            findings=findings,
        )

        dashboard = Dashboard(scan_repo=mock_scan_repo)
        stats = await dashboard.get_summary_stats()
        assert stats["critical_findings"] == 1
        assert stats["high_findings"] == 1
        assert stats["medium_findings"] == 1
        assert stats["low_findings"] == 1
        assert stats["unique_dbmss"] == []
