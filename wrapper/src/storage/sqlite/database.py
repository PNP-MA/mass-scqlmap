"""SQLite database manager for persisting scan data."""
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import aiosqlite

from wrapper.src.core.exceptions.exceptions import DatabaseConnectionError, StorageWriteError


class DatabaseManager:
    """Manages SQLite database connection and schema for scan persistence."""

    def __init__(self, db_path: str = "wrapper/data/scans.db", logger: logging.Logger | None = None):
        self._db_path = db_path
        self._logger = logger or logging.getLogger(__name__)
        self._connection: aiosqlite.Connection | None = None

    async def initialize(self) -> None:
        """Initialize the database and create tables if needed."""
        db_dir = Path(self._db_path).parent
        db_dir.mkdir(parents=True, exist_ok=True)

        try:
            self._connection = await aiosqlite.connect(self._db_path)
            self._connection.row_factory = aiosqlite.Row
            await self._create_tables()
            self._logger.info(f"Database initialized at {self._db_path}")
        except aiosqlite.Error as e:
            raise DatabaseConnectionError(f"Failed to initialize database: {e}", original=e)

    async def _create_tables(self) -> None:
        """Create the database schema."""
        schema = """
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            config_id TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            targets_scanned INTEGER DEFAULT 0,
            targets_total INTEGER DEFAULT 0,
            started_at TEXT,
            completed_at TEXT,
            error TEXT,
            logs TEXT DEFAULT '[]',
            metadata TEXT DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS findings (
            id TEXT PRIMARY KEY,
            scan_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            url TEXT NOT NULL,
            parameter TEXT,
            payload TEXT,
            technique TEXT,
            title TEXT NOT NULL,
            description TEXT DEFAULT '',
            risk_category TEXT NOT NULL DEFAULT 'medium',
            dbms TEXT,
            os TEXT,
            vulnerable INTEGER DEFAULT 1,
            evidence TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            FOREIGN KEY (scan_id) REFERENCES scans(id)
        );

        CREATE TABLE IF NOT EXISTS targets (
            id TEXT PRIMARY KEY,
            url TEXT NOT NULL,
            method TEXT DEFAULT 'GET',
            data TEXT,
            cookie TEXT,
            source_url TEXT,
            depth INTEGER DEFAULT 0,
            discovered_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS scan_targets (
            scan_id TEXT NOT NULL,
            target_id TEXT NOT NULL,
            PRIMARY KEY (scan_id, target_id),
            FOREIGN KEY (scan_id) REFERENCES scans(id),
            FOREIGN KEY (target_id) REFERENCES targets(id)
        );

        CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id);
        CREATE INDEX IF NOT EXISTS idx_findings_target_id ON findings(target_id);
        CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status);
        CREATE INDEX IF NOT EXISTS idx_scans_created_at ON scans(created_at);
        """

        try:
            await self._connection.executescript(schema)
            await self._connection.commit()
        except aiosqlite.Error as e:
            raise StorageWriteError(f"Failed to create database schema: {e}", original=e)

    async def execute(self, query: str, params: tuple = ()) -> Any:
        """Execute a query and return cursor."""
        if not self._connection:
            raise DatabaseConnectionError("Database not initialized. Call initialize() first.")
        try:
            cursor = await self._connection.execute(query, params)
            await self._connection.commit()
            return cursor
        except aiosqlite.Error as e:
            raise StorageWriteError(f"Query failed: {e}", original=e)

    async def fetch_one(self, query: str, params: tuple = ()) -> dict | None:
        """Fetch a single row as dict."""
        cursor = await self.execute(query, params)
        row = await cursor.fetchone()
        return dict(row) if row else None

    async def fetch_all(self, query: str, params: tuple = ()) -> list[dict]:
        """Fetch all rows as list of dicts."""
        cursor = await self.execute(query, params)
        rows = await cursor.fetchall()
        return [dict(row) for row in rows]

    async def close(self) -> None:
        """Close the database connection."""
        if self._connection:
            await self._connection.close()
            self._connection = None

    # --- Helper serialization methods ---

    @staticmethod
    def _datetime_to_str(dt: datetime | None) -> str | None:
        return dt.isoformat() if dt else None

    @staticmethod
    def _str_to_datetime(s: str | None) -> datetime | None:
        return datetime.fromisoformat(s) if s else None

    @staticmethod
    def _uuid_to_str(u: UUID) -> str:
        return str(u)

    @staticmethod
    def _list_to_json(items: list) -> str:
        return json.dumps(items)

    @staticmethod
    def _dict_to_json(d: dict) -> str:
        return json.dumps(d)
