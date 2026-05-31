"""Scan history dashboard."""
import logging
from datetime import datetime, timedelta

from wrapper.src.core.models.models import Finding, RiskCategory, ScanResult, ScanStatus
from wrapper.src.storage.repositories.repositories import SQLiteScanRepository


class Dashboard:
    """Generates scan history and summary dashboards."""

    def __init__(self, scan_repo: SQLiteScanRepository, logger: logging.Logger | None = None):
        self._scan_repo = scan_repo
        self._logger = logger or logging.getLogger(__name__)

    async def get_recent_scans(self, hours: int = 24) -> list[ScanResult]:
        """Get scans from the last N hours."""
        scans = await self._scan_repo.list_scans(limit=100)
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        return [
            s
            for s in scans
            if s.started_at and s.started_at >= cutoff
        ]

    async def get_summary_stats(self) -> dict:
        """Get summary statistics across all scans."""
        scans = await self._scan_repo.list_scans(limit=1000)

        total_scans = len(scans)
        completed = sum(1 for s in scans if s.status == ScanStatus.COMPLETED)
        failed = sum(1 for s in scans if s.status == ScanStatus.FAILED)
        running = sum(1 for s in scans if s.status == ScanStatus.RUNNING)

        total_targets = sum(s.targets_total for s in scans)
        total_scanned = sum(s.targets_scanned for s in scans)

        # Collect all findings
        all_findings: list[Finding] = []
        for scan in scans:
            full_scan = await self._scan_repo.get_scan(scan.id)
            if full_scan:
                all_findings.extend(full_scan.findings)

        return {
            "total_scans": total_scans,
            "completed_scans": completed,
            "failed_scans": failed,
            "running_scans": running,
            "total_targets": total_targets,
            "targets_scanned": total_scanned,
            "total_findings": len(all_findings),
            "critical_findings": sum(1 for f in all_findings if f.risk_category == RiskCategory.CRITICAL),
            "high_findings": sum(1 for f in all_findings if f.risk_category == RiskCategory.HIGH),
            "medium_findings": sum(1 for f in all_findings if f.risk_category == RiskCategory.MEDIUM),
            "low_findings": sum(1 for f in all_findings if f.risk_category == RiskCategory.LOW),
            "unique_dbmss": list(set(f.dbms for f in all_findings if f.dbms)),
        }
