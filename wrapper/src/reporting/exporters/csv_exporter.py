"""CSV report exporter."""
import csv
import io

from wrapper.src.reporting.exporters.base import BaseExporter
from wrapper.src.core.models.models import Finding, ScanResult


class CSVExporter(BaseExporter):
    """Exports scan results to CSV format."""

    async def export_scan(self, scan: ScanResult) -> bytes:
        """Export scan findings as CSV."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow(
            [
                "Finding ID",
                "Scan ID",
                "Target ID",
                "URL",
                "Parameter",
                "Technique",
                "Risk Category",
                "Title",
                "DBMS",
                "OS",
                "Payload",
                "Evidence",
                "Vulnerable",
                "Created At",
            ]
        )

        # Data rows
        for finding in scan.findings:
            writer.writerow(
                [
                    str(finding.id),
                    str(finding.scan_id),
                    str(finding.target_id),
                    finding.url,
                    finding.parameter or "",
                    finding.technique or "",
                    finding.risk_category.value,
                    finding.title,
                    finding.dbms or "",
                    finding.os or "",
                    finding.payload or "",
                    finding.evidence or "",
                    "Yes" if finding.vulnerable else "No",
                    finding.created_at.isoformat() if finding.created_at else "",
                ]
            )

        return output.getvalue().encode("utf-8")

    async def export_findings(self, findings: list[Finding]) -> bytes:
        """Export findings as CSV."""
        output = io.StringIO()
        writer = csv.writer(output)

        writer.writerow(
            [
                "Finding ID",
                "Scan ID",
                "Target ID",
                "URL",
                "Parameter",
                "Technique",
                "Risk Category",
                "Title",
                "DBMS",
                "OS",
                "Payload",
                "Evidence",
                "Vulnerable",
                "Created At",
            ]
        )

        for finding in findings:
            writer.writerow(
                [
                    str(finding.id),
                    str(finding.scan_id),
                    str(finding.target_id),
                    finding.url,
                    finding.parameter or "",
                    finding.technique or "",
                    finding.risk_category.value,
                    finding.title,
                    finding.dbms or "",
                    finding.os or "",
                    finding.payload or "",
                    finding.evidence or "",
                    "Yes" if finding.vulnerable else "No",
                    finding.created_at.isoformat() if finding.created_at else "",
                ]
            )

        return output.getvalue().encode("utf-8")

    def format_name(self) -> str:
        return "csv"
