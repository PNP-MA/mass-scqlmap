"""JSON report exporter."""
import json
from datetime import datetime
from uuid import UUID

from wrapper.src.reporting.exporters.base import BaseExporter
from wrapper.src.core.models.models import Finding, ScanResult


class JSONExporter(BaseExporter):
    """Exports scan results to JSON format."""

    class UUIDEncoder(json.JSONEncoder):
        def default(self, obj):
            if isinstance(obj, UUID):
                return str(obj)
            if isinstance(obj, datetime):
                return obj.isoformat()
            return super().default(obj)

    async def export_scan(self, scan: ScanResult) -> bytes:
        """Export full scan as JSON."""
        data = self._scan_to_dict(scan)
        return json.dumps(data, indent=2, cls=self.UUIDEncoder).encode("utf-8")

    async def export_findings(self, findings: list[Finding]) -> bytes:
        """Export findings as JSON."""
        data = [self._finding_to_dict(f) for f in findings]
        return json.dumps(
            {
                "report_type": "findings",
                "generated_at": datetime.utcnow().isoformat(),
                "total_findings": len(findings),
                "findings": data,
            },
            indent=2,
            cls=self.UUIDEncoder,
        ).encode("utf-8")

    def format_name(self) -> str:
        return "json"

    def _scan_to_dict(self, scan: ScanResult) -> dict:
        return {
            "report_type": "scan_result",
            "generated_at": datetime.utcnow().isoformat(),
            "scan": {
                "id": scan.id,
                "config_id": scan.config_id,
                "status": scan.status.value,
                "targets_scanned": scan.targets_scanned,
                "targets_total": scan.targets_total,
                "started_at": scan.started_at,
                "completed_at": scan.completed_at,
                "error": scan.error,
                "logs": scan.logs,
                "metadata": scan.metadata,
            },
            "findings": [self._finding_to_dict(f) for f in scan.findings],
            "summary": {
                "total_findings": len(scan.findings),
                "critical": sum(1 for f in scan.findings if f.risk_category.value == "critical"),
                "high": sum(1 for f in scan.findings if f.risk_category.value == "high"),
                "medium": sum(1 for f in scan.findings if f.risk_category.value == "medium"),
                "low": sum(1 for f in scan.findings if f.risk_category.value == "low"),
            },
        }

    def _finding_to_dict(self, finding: Finding) -> dict:
        return {
            "id": finding.id,
            "scan_id": finding.scan_id,
            "target_id": finding.target_id,
            "url": finding.url,
            "parameter": finding.parameter,
            "payload": finding.payload,
            "technique": finding.technique,
            "title": finding.title,
            "description": finding.description,
            "risk_category": finding.risk_category.value,
            "dbms": finding.dbms,
            "os": finding.os,
            "vulnerable": finding.vulnerable,
            "evidence": finding.evidence,
            "created_at": finding.created_at,
        }
