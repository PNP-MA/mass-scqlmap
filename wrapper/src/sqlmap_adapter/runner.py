"""SQLMap scan runner - executes and manages scans.

The :class:`SQLMapRunner` wraps SQLMap's REST API (``sqlmapapi.py -s``)
as an asynchronous scanner.  It manages the API server lifecycle,
dispatches scan tasks per target, polls for completion, maps raw
results via :class:`~wrapper.src.sqlmap_adapter.mapper.SQLMapResultMapper`,
and handles cancellation / timeout / error paths.
"""

from __future__ import annotations

import asyncio
import logging
import sys
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import aiohttp

from wrapper.src.core.exceptions.exceptions import (
    SQLMapExecutionError,
    SQLMapInitializationError,
    SQLMapTimeoutError,
)
from wrapper.src.core.models.models import (
    ScanConfig,
    ScanResult,
    ScanStatus,
    Target,
)
from wrapper.src.core.tamper_manager import TamperScriptManager
from wrapper.src.sqlmap_adapter.loader import SQLMapLoader
from wrapper.src.sqlmap_adapter.mapper import SQLMapResultMapper

_logger = logging.getLogger(__name__)


class SQLMapRunner:
    """Runs SQLMap scans using the REST API.

    Parameters
    ----------
    loader
        Initialised :class:`SQLMapLoader` that has found sqlmap.
    mapper
        Initialised :class:`SQLMapResultMapper` for result conversion.
    api_host
        Host the local sqlmapapi process binds to.
    api_port
        Port the local sqlmapapi process listens on.
    logger
        Optional override logger.
    """

    def __init__(
        self,
        loader: SQLMapLoader,
        mapper: SQLMapResultMapper,
        api_host: str = "127.0.0.1",
        api_port: int = 8777,
        logger: logging.Logger | None = None,
        progress_callback: Callable[[str, str, str], None] | None = None,
    ) -> None:
        self._loader = loader
        self._mapper = mapper
        self._api_host = api_host
        self._api_port = api_port
        self._logger = logger or _logger
        self._progress_callback = progress_callback

        self._api_base_url = f"http://{api_host}:{api_port}"
        self._admin_token: str | None = None
        self._server_process: asyncio.subprocess.Process | None = None
        self._running_scans: dict[str, asyncio.Task] = {}

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Start the SQLMap REST API server subprocess.
        
        Finds sqlmap, then starts ``sqlmapapi.py -s`` as a subprocess.
        Health-check uses ``GET /version`` (the only lightweight endpoint
        that responds without a task context).
        
        If the configured port is busy, auto-increments up to 5 times.
        """
        self._loader.load_sqlmap()

        sqlmap_path = self._loader.get_module_path()
        if not sqlmap_path:
            raise SQLMapInitializationError("SQLMap path not available after load")

        server_script = str(Path(sqlmap_path) / "sqlmapapi.py")
        
        # Try the configured port, then increment if busy
        port = self._api_port
        max_port_attempts = 5
        started = False

        for attempt in range(max_port_attempts):
            try_port = port + attempt
            self._api_base_url = f"http://{self._api_host}:{try_port}"
            
            # Check if port is already occupied by a sqlmap instance
            try:
                async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=3)) as session:
                    async with session.get(f"{self._api_base_url}/version") as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            if data.get("success"):
                                self._logger.info(
                                    "Re-using existing SQLMap API at %s:%s",
                                    self._api_host, try_port,
                                )
                                self._api_port = try_port
                                return
            except (aiohttp.ClientError, asyncio.TimeoutError):
                pass

            self._logger.info(
                "Starting SQLMap API server at %s:%s (attempt %d/%d)",
                self._api_host, try_port, attempt + 1, max_port_attempts,
            )

            self._server_process = await asyncio.create_subprocess_exec(
                sys.executable,
                server_script,
                "-s",
                "-H", self._api_host,
                "-p", str(try_port),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            # Wait for server to become healthy
            for health_attempt in range(20):
                try:
                    async with aiohttp.ClientSession(
                        timeout=aiohttp.ClientTimeout(total=3)
                    ) as session:
                        async with session.get(f"{self._api_base_url}/version") as resp:
                            if resp.status == 200:
                                data = await resp.json()
                                if data.get("success"):
                                    self._admin_token = ""
                                    self._api_port = try_port
                                    self._logger.info(
                                        "SQLMap API server started at %s:%s",
                                        self._api_host, try_port,
                                    )
                                    started = True
                                    break
                except (aiohttp.ClientError, asyncio.TimeoutError, ConnectionError):
                    pass
                await asyncio.sleep(1)

            if started:
                break
            
            # Kill the failed process before retrying
            if self._server_process:
                self._server_process.terminate()
                try:
                    await asyncio.wait_for(self._server_process.wait(), timeout=5)
                except asyncio.TimeoutError:
                    self._server_process.kill()
                self._server_process = None

        if not started:
            raise SQLMapInitializationError(
                f"SQLMap API server failed to start after {max_port_attempts} port attempts"
            )

    async def shutdown(self) -> None:
        """Stop the SQLMap API server subprocess gracefully."""
        if self._server_process:
            self._logger.info("Shutting down SQLMap API server ...")
            self._server_process.terminate()
            try:
                await asyncio.wait_for(self._server_process.wait(), timeout=10)
            except asyncio.TimeoutError:
                self._logger.warning("SQLMap API server did not exit; killing.")
                self._server_process.kill()
                await self._server_process.wait()
            self._server_process = None
            self._logger.info("SQLMap API server stopped.")

    # ------------------------------------------------------------------
    # Scan execution
    # ------------------------------------------------------------------

    async def scan(self, config: ScanConfig) -> ScanResult:
        """Execute a scan for all targets in *config*.

        Parameters
        ----------
        config
            Fully populated scan configuration including targets and
            profile parameters.

        Returns
        -------
        ScanResult
            Result object with status, findings, and log messages.
        """
        scan_id = uuid.uuid4()
        result = ScanResult(
            id=scan_id,
            config_id=config.id,
            status=ScanStatus.RUNNING,
            targets_total=len(config.targets),
            started_at=datetime.utcnow(),
        )

        if config.dry_run:
            result.status = ScanStatus.COMPLETED
            result.targets_scanned = result.targets_total
            result.completed_at = datetime.utcnow()
            result.logs.append("DRY RUN: No actual scanning performed")
            return result

        try:
            for target in config.targets:
                profile_name = config.profile.name if config.profile else "default"
                self._logger.info("Starting scan for %s", target.url)
                if self._progress_callback:
                    self._progress_callback(target.url, "scanning", profile_name)

                task_id = await self._start_scan_task(target, config)

                timeout = config.profile.timeout * 10  # generous per-task timeout
                task_result = await self._poll_scan_task(task_id, timeout)

                target_findings = self._mapper.map_task_to_findings(
                    task_result, target, scan_id
                )
                result.findings.extend(target_findings)
                result.targets_scanned += 1
                result.logs.append(
                    f"Completed scan for {target.url} "
                    f"({len(target_findings)} finding(s))"
                )
                if self._progress_callback:
                    self._progress_callback(
                        target.url, "done", f"{len(target_findings)} finding(s)"
                    )

            result.status = ScanStatus.COMPLETED

        except asyncio.CancelledError:
            result.status = ScanStatus.CANCELLED
            result.logs.append("Scan was cancelled by user")
            self._logger.warning("Scan %s cancelled", scan_id)
            if self._progress_callback:
                self._progress_callback("", "error", "Scan cancelled by user")

        except Exception as exc:
            result.status = ScanStatus.FAILED
            result.error = str(exc)
            result.logs.append(f"Scan failed: {exc}")
            self._logger.exception("Scan %s failed", scan_id)
            if self._progress_callback:
                self._progress_callback("", "error", str(exc))

        finally:
            result.completed_at = datetime.utcnow()

        return result

    async def cancel_scan(self, scan_id: UUID) -> None:
        """Cancel a running scan (placeholder — wired up later)."""
        self._logger.info("Cancelling scan %s", scan_id)
        # TODO: send DELETE /scan/<task_id> for tracked tasks

    async def get_scan_status(self, scan_id: UUID) -> ScanResult | None:
        """Return stored result (placeholder — wired up later)."""
        return None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    async def _start_scan_task(self, target: Target, config: ScanConfig) -> str:
        """Create and start a scan task via the correct SQLMap REST API flow.

        Steps:
        1. ``GET /task/new`` — create a new task, receive ``taskid``
        2. ``POST /scan/<taskid>/start`` — set options and start the scan

        Returns
        -------
        str
            Task ID assigned by the sqlmap API server.
        """
        options = self._build_scan_options(target, config)

        async with aiohttp.ClientSession() as session:
            # Step 1: Create a new task
            self._logger.debug("Creating new scan task via /task/new")
            async with session.get(
                f"{self._api_base_url}/task/new",
            ) as resp:
                data: dict[str, Any] = await resp.json()
                if not data.get("success"):
                    raise SQLMapExecutionError(
                        f"Failed to create scan task: {data}"
                    )
                task_id: str = data.get("taskid", "")
                if not task_id:
                    raise SQLMapExecutionError(
                        f"No taskid in response: {data}"
                    )
                self._logger.debug("Task created: %s", task_id)

            # Step 2: Start the scan with options
            self._logger.debug(
                "Starting scan task %s for %s", task_id, target.url
            )
            async with session.post(
                f"{self._api_base_url}/scan/{task_id}/start",
                json=options,
            ) as resp:
                start_data = await resp.json()
                if not start_data.get("success"):
                    raise SQLMapExecutionError(
                        f"Failed to start scan task {task_id}: {start_data}"
                    )
                self._logger.debug(
                    "Scan task %s started (engine %s)",
                    task_id, start_data.get("engineid", "?"),
                )

            return task_id

    async def _poll_scan_task(self, task_id: str, timeout: int) -> dict[str, Any]:
        """Poll ``GET /scan/<id>/status`` until completion.

        Parameters
        ----------
        task_id
            Task ID returned by :meth:`_start_scan_task`.
        timeout
            Maximum wall-clock seconds to wait.

        Returns
        -------
        dict
            The task data payload from ``GET /scan/<id>/data``.

        Raises
        ------
        SQLMapTimeoutError
            If the poll exceeds *timeout* seconds.
        SQLMapExecutionError
            If the task status is ``"error"``.
        """
        deadline = time.monotonic() + timeout

        async with aiohttp.ClientSession() as session:
            while True:
                elapsed = time.monotonic()
                if elapsed >= deadline:
                    raise SQLMapTimeoutError(
                        f"Scan task {task_id} timed out after {timeout}s"
                    )

                try:
                    async with session.get(
                        f"{self._api_base_url}/scan/{task_id}/status",
                    ) as resp:
                        data: dict[str, Any] = await resp.json()
                except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                    # Transient — retry after a short sleep
                    self._logger.debug(
                        "Poll error for task %s: %s; retrying ...", task_id, exc
                    )
                    await asyncio.sleep(2)
                    continue

                status: str = data.get("status", "")

                if status == "running":
                    await asyncio.sleep(2)
                    continue

                if status in ("finished", "terminated"):
                    # Brief delay to ensure data is populated
                    await asyncio.sleep(1)
                    return await self._fetch_task_data(task_id, session)

                if status == "error":
                    err_msg: str = data.get("error", "Unknown error")
                    raise SQLMapExecutionError(
                        f"Scan task {task_id} failed: {err_msg}"
                    )

                # Unknown status — keep polling
                await asyncio.sleep(2)

    async def _fetch_task_data(
        self, task_id: str, session: aiohttp.ClientSession
    ) -> dict[str, Any]:
        """Fetch scan data from ``GET /scan/<id>/data``."""
        async with session.get(
            f"{self._api_base_url}/scan/{task_id}/data",
        ) as resp:
            return await resp.json()  # type: ignore[return-value]

    def _build_scan_options(
        self, target: Target, config: ScanConfig
    ) -> dict[str, Any]:
        """Translate a *target* + *config* into sqlmap REST API options.

        The returned dict uses the key names expected by sqlmap's
        ``/scan/new`` endpoint.
        """
        options: dict[str, Any] = {
            "url": target.url,
            "method": target.method.value,
            "technique": config.profile.technique,
            "level": config.profile.level,
            "risk": config.profile.risk,
            "threads": config.profile.threads,
            "delay": config.profile.delay,
            "timeout": config.profile.timeout,
            "retries": config.profile.retries,
            "randomAgent": config.profile.random_agent,
            "textOnly": config.profile.text_only,
            "batch": True,
            "smart": True,
            "identifyWaf": True,
        }

        # POST data
        if target.data:
            options["data"] = target.data

        # Cookies
        if target.cookie:
            options["cookie"] = target.cookie
        if config.profile.cookies:
            options["cookie"] = config.profile.cookies

        # Custom headers
        if config.profile.headers:
            options["headers"] = config.profile.headers

        # --- Proxy Support ---
        if config.profile.proxy:
            options["proxy"] = config.profile.proxy
        if config.profile.proxy_file:
            options["proxyFile"] = config.profile.proxy_file

        # --- Form parameter testing ---
        # When the target already has POST data (form extracted by our crawler),
        # pass it directly. Do NOT use --crawl or --forms here — those cause
        # SQLMap to re-crawl every target and test discovered URLs instead of
        # the target's own parameters, which breaks detection.
        # Our wrapper already discovers form targets during auto-discover.
        if config.profile.check_headers:
            effective_level = config.profile.level
            if effective_level < 3:
                effective_level = 3
            options["level"] = effective_level

        # --- Auto Tamper Script Selection ---
        auto_tampers = TamperScriptManager.build_profile_tampers(
            profile=config.profile,
        )

        if auto_tampers:
            options["tamper"] = ",".join(auto_tampers)
        elif config.profile.tamper_scripts:
            options["tamper"] = ",".join(config.profile.tamper_scripts)

        return options
