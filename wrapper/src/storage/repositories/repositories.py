"""Repository implementations for persisting scan data."""
import json
import logging
from uuid import UUID

from wrapper.src.core.interfaces.interfaces import (
    FindingRepository as FindingRepositoryInterface,
    ScanRepository as ScanRepositoryInterface,
    TargetRepository as TargetRepositoryInterface,
)
from wrapper.src.core.models.models import Finding, HttpMethod, RiskCategory, ScanResult, ScanStatus, Target
from wrapper.src.storage.sqlite.database import DatabaseManager


class SQLiteScanRepository(ScanRepositoryInterface):
    """SQLite implementation of ScanRepository."""

    def __init__(self, db: DatabaseManager, logger: logging.Logger | None = None):
        self._db = db
        self._logger = logger or logging.getLogger(__name__)

    async def save_scan(self, scan: ScanResult) -> None:
        """Persist a scan result."""
        await self._db.execute(
            """INSERT OR REPLACE INTO scans
            (id, config_id, status, targets_scanned, targets_total, started_at, completed_at, error, logs, metadata)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(scan.id),
                str(scan.config_id),
                scan.status.value,
                scan.targets_scanned,
                scan.targets_total,
                self._db._datetime_to_str(scan.started_at),
                self._db._datetime_to_str(scan.completed_at),
                scan.error,
                self._db._list_to_json(scan.logs),
                self._db._dict_to_json(scan.metadata),
            ),
        )

        # Persist findings
        for finding in scan.findings:
            await self._db.execute(
                """INSERT OR REPLACE INTO findings
                (id, scan_id, target_id, url, parameter, payload, technique, title, description,
                 risk_category, dbms, os, vulnerable, evidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    str(finding.id),
                    str(finding.scan_id),
                    str(finding.target_id),
                    finding.url,
                    finding.parameter,
                    finding.payload,
                    finding.technique,
                    finding.title,
                    finding.description,
                    finding.risk_category.value,
                    finding.dbms,
                    finding.os,
                    1 if finding.vulnerable else 0,
                    finding.evidence,
                ),
            )

    async def get_scan(self, scan_id: UUID) -> ScanResult | None:
        """Retrieve a scan by ID with its findings."""
        row = await self._db.fetch_one("SELECT * FROM scans WHERE id = ?", (str(scan_id),))
        if not row:
            return None

        # Get findings for this scan
        finding_rows = await self._db.fetch_all(
            "SELECT * FROM findings WHERE scan_id = ?", (str(scan_id),)
        )

        scan = ScanResult(
            id=UUID(row["id"]),
            config_id=UUID(row["config_id"]),
            status=ScanStatus(row["status"]),
            targets_scanned=row["targets_scanned"],
            targets_total=row["targets_total"],
            started_at=self._db._str_to_datetime(row.get("started_at")),
            completed_at=self._db._str_to_datetime(row.get("completed_at")),
            error=row.get("error"),
            logs=json.loads(row.get("logs", "[]")),
            metadata=json.loads(row.get("metadata", "{}")),
            findings=[self._row_to_finding(f) for f in finding_rows],
        )
        return scan

    async def list_scans(self, limit: int = 50, offset: int = 0) -> list[ScanResult]:
        """List recent scans."""
        rows = await self._db.fetch_all(
            "SELECT * FROM scans ORDER BY created_at DESC LIMIT ? OFFSET ?",
            (limit, offset),
        )
        return [
            ScanResult(
                id=UUID(r["id"]),
                config_id=UUID(r["config_id"]),
                status=ScanStatus(r["status"]),
                targets_scanned=r["targets_scanned"],
                targets_total=r["targets_total"],
                started_at=self._db._str_to_datetime(r.get("started_at")),
                completed_at=self._db._str_to_datetime(r.get("completed_at")),
                error=r.get("error"),
                logs=json.loads(r.get("logs", "[]")),
                metadata=json.loads(r.get("metadata", "{}")),
            )
            for r in rows
        ]

    async def delete_scan(self, scan_id: UUID) -> bool:
        """Delete a scan and its findings."""
        await self._db.execute("DELETE FROM findings WHERE scan_id = ?", (str(scan_id),))
        cursor = await self._db.execute("DELETE FROM scans WHERE id = ?", (str(scan_id),))
        return cursor.rowcount > 0

    def _row_to_finding(self, row: dict) -> Finding:
        return Finding(
            id=UUID(row["id"]),
            scan_id=UUID(row["scan_id"]),
            target_id=UUID(row["target_id"]),
            url=row["url"],
            parameter=row.get("parameter"),
            payload=row.get("payload"),
            technique=row.get("technique"),
            title=row["title"],
            description=row.get("description", ""),
            risk_category=RiskCategory(row.get("risk_category", "medium")),
            dbms=row.get("dbms"),
            os=row.get("os"),
            vulnerable=bool(row.get("vulnerable", 1)),
            evidence=row.get("evidence"),
        )


class SQLiteFindingRepository(FindingRepositoryInterface):
    """SQLite implementation of FindingRepository."""

    def __init__(self, db: DatabaseManager, logger: logging.Logger | None = None):
        self._db = db
        self._logger = logger or logging.getLogger(__name__)

    async def save_finding(self, finding: Finding) -> None:
        """Persist a finding."""
        await self._db.execute(
            """INSERT OR REPLACE INTO findings
            (id, scan_id, target_id, url, parameter, payload, technique, title, description,
             risk_category, dbms, os, vulnerable, evidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                str(finding.id),
                str(finding.scan_id),
                str(finding.target_id),
                finding.url,
                finding.parameter,
                finding.payload,
                finding.technique,
                finding.title,
                finding.description,
                finding.risk_category.value,
                finding.dbms,
                finding.os,
                1 if finding.vulnerable else 0,
                finding.evidence,
            ),
        )

    async def get_findings_by_scan(self, scan_id: UUID) -> list[Finding]:
        """Get all findings for a scan."""
        rows = await self._db.fetch_all(
            "SELECT * FROM findings WHERE scan_id = ?", (str(scan_id),)
        )
        return [self._row_to_finding(r) for r in rows]

    async def get_findings_by_target(self, target_id: UUID) -> list[Finding]:
        """Get all findings for a target."""
        rows = await self._db.fetch_all(
            "SELECT * FROM findings WHERE target_id = ?", (str(target_id),)
        )
        return [self._row_to_finding(r) for r in rows]

    def _row_to_finding(self, row: dict) -> Finding:
        return Finding(
            id=UUID(row["id"]),
            scan_id=UUID(row["scan_id"]),
            target_id=UUID(row["target_id"]),
            url=row["url"],
            parameter=row.get("parameter"),
            payload=row.get("payload"),
            technique=row.get("technique"),
            title=row["title"],
            description=row.get("description", ""),
            risk_category=RiskCategory(row.get("risk_category", "medium")),
            dbms=row.get("dbms"),
            os=row.get("os"),
            vulnerable=bool(row.get("vulnerable", 1)),
            evidence=row.get("evidence"),
        )


class SQLiteTargetRepository(TargetRepositoryInterface):
    """SQLite implementation of TargetRepository."""

    def __init__(self, db: DatabaseManager, logger: logging.Logger | None = None):
        self._db = db
        self._logger = logger or logging.getLogger(__name__)

    async def save_target(self, target: Target) -> None:
        """Persist a target."""
        await self._db.execute(
            """INSERT OR REPLACE INTO targets
            (id, url, method, data, cookie, source_url, depth)
            VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                str(target.id),
                target.url,
                target.method.value,
                target.data,
                target.cookie,
                target.source_url,
                target.depth,
            ),
        )

    async def get_target(self, target_id: UUID) -> Target | None:
        """Retrieve a target by ID."""
        row = await self._db.fetch_one(
            "SELECT * FROM targets WHERE id = ?", (str(target_id),)
        )
        if not row:
            return None
        return self._row_to_target(row)

    async def list_targets(self) -> list[Target]:
        """List all known targets."""
        rows = await self._db.fetch_all("SELECT * FROM targets")
        return [self._row_to_target(r) for r in rows]

    def _row_to_target(self, row: dict) -> Target:
        return Target(
            id=UUID(row["id"]),
            url=row["url"],
            method=HttpMethod(row.get("method", "GET")),
            data=row.get("data"),
            cookie=row.get("cookie"),
            source_url=row.get("source_url"),
            depth=row.get("depth", 0),
        )
