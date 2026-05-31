"""Tests for CLI argument parsing and commands."""

from __future__ import annotations

import argparse
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest

from wrapper.src.cli.cli import CLI
from wrapper.src.core.models.models import ScanResult, ScanStatus


class TestCLIParser:
    """Test argument parsing without running the CLI."""

    def setup_method(self):
        self.cli = CLI()

    def test_parser_builds_successfully(self):
        parser = self.cli._build_parser()
        assert parser is not None
        assert parser.prog == "scqlmap-wrapper"

    def test_scan_command_minimal(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["scan", "https://example.com"])
        assert args.command == "scan"
        assert args.urls == ["https://example.com"]
        assert args.profile == "quick"
        assert args.dry_run is False
        assert args.output is None
        assert args.format == "html"

    def test_scan_command_with_options(self):
        parser = self.cli._build_parser()
        args = parser.parse_args([
            "scan",
            "https://example.com/page1",
            "https://example.com/page2",
            "--profile", "deep",
            "--dry-run",
            "--output", "report",
            "--format", "json",
        ])
        assert args.urls == ["https://example.com/page1", "https://example.com/page2"]
        assert args.profile == "deep"
        assert args.dry_run is True
        assert args.output == "report"
        assert args.format == "json"

    def test_scan_command_invalid_profile(self):
        parser = self.cli._build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["scan", "https://example.com", "--profile", "invalid"])

    def test_scan_command_invalid_format(self):
        parser = self.cli._build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["scan", "https://example.com", "--format", "pdf"])

    def test_profile_command_list(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["profile"])
        assert args.command == "profile"
        assert args.name is None

    def test_profile_command_with_name(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["profile", "deep"])
        assert args.name == "deep"

    def test_profile_command_invalid_name(self):
        parser = self.cli._build_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["profile", "invalid"])

    def test_discover_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["discover", "https://example.com"])
        assert args.command == "discover"
        assert args.url == "https://example.com"
        assert args.depth == 2
        assert args.output is None

    def test_discover_command_with_options(self):
        parser = self.cli._build_parser()
        args = parser.parse_args([
            "discover", "https://example.com",
            "--depth", "3",
            "--output", "targets.json",
        ])
        assert args.depth == 3
        assert args.output == "targets.json"

    def test_list_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["list"])
        assert args.command == "list"
        assert args.limit == 20

    def test_list_command_with_limit(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["list", "--limit", "5"])
        assert args.limit == 5

    def test_report_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["report", "123e4567-e89b-12d3-a456-426614174000"])
        assert args.command == "report"
        assert args.scan_id == "123e4567-e89b-12d3-a456-426614174000"
        assert args.format == "html"
        assert args.output == "report"

    def test_report_command_with_options(self):
        parser = self.cli._build_parser()
        args = parser.parse_args([
            "report", "123e4567-e89b-12d3-a456-426614174000",
            "--format", "json",
            "--output", "myreport",
        ])
        assert args.format == "json"
        assert args.output == "myreport"

    def test_status_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["status", "123e4567-e89b-12d3-a456-426614174000"])
        assert args.command == "status"
        assert args.scan_id == "123e4567-e89b-12d3-a456-426614174000"

    def test_cancel_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["cancel", "123e4567-e89b-12d3-a456-426614174000"])
        assert args.command == "cancel"

    def test_stats_command(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["stats"])
        assert args.command == "stats"

    def test_verbose_flag(self):
        parser = self.cli._build_parser()
        # --verbose lives on the main parser, so it must come before the subcommand
        args = parser.parse_args(["--verbose", "scan", "https://example.com"])
        assert args.verbose is True

    def test_no_command(self):
        """When no command is given, no 'func' attribute is set."""
        parser = self.cli._build_parser()
        args = parser.parse_args([])
        assert not hasattr(args, "func")

    def test_extra_urls(self):
        parser = self.cli._build_parser()
        args = parser.parse_args(["scan", "https://a.com", "https://b.com", "https://c.com"])
        assert len(args.urls) == 3


class TestCLICommands:
    """Test CLI command handlers with mocked services."""

    @pytest.mark.asyncio
    async def test_cmd_profile_with_name(self):
        cli = CLI()
        args = argparse.Namespace(name="deep", func=cli._cmd_profile)
        exit_code = await cli._cmd_profile(args)
        assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_profile_without_name(self):
        cli = CLI()
        args = argparse.Namespace(name=None, func=cli._cmd_profile)
        exit_code = await cli._cmd_profile(args)
        assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_scan_dry_run(self):
        cli = CLI()
        # Mock _scan_repo for dry-run path (no scanner needed)
        from unittest.mock import AsyncMock
        cli._scan_repo = AsyncMock()
        cli._scan_repo.save_scan = AsyncMock()

        args = argparse.Namespace(
            urls=["https://example.com/page.php?id=1"],
            targets=None,
            proxy=None,
            profile="quick",
            dry_run=True,
            output=None,
            format="html",
            verbose=False,
            func=cli._cmd_scan,
        )
        exit_code = await cli._cmd_scan(args)
        assert exit_code == 0
        cli._scan_repo.save_scan.assert_awaited_once()

    @pytest.mark.asyncio
    async def test_cmd_list(self):
        cli = CLI()
        args = argparse.Namespace(limit=20, func=cli._cmd_list)
        with patch.object(cli, "_reporting_service") as mock_rs:
            mock_rs.get_scan_history = AsyncMock(return_value=[])
            exit_code = await cli._cmd_list(args)
            assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_stats(self):
        cli = CLI()
        args = argparse.Namespace(func=cli._cmd_stats)
        with patch.object(cli, "_reporting_service") as mock_rs:
            mock_rs.get_summary_stats = AsyncMock(return_value={
                "total_scans": 5,
                "completed_scans": 3,
                "failed_scans": 1,
                "running_scans": 1,
                "total_findings": 10,
                "critical_findings": 2,
                "high_findings": 3,
                "medium_findings": 4,
                "low_findings": 1,
            })
            exit_code = await cli._cmd_stats(args)
            assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_status_not_found(self):
        cli = CLI()
        args = argparse.Namespace(scan_id=str(uuid4()), func=cli._cmd_status)
        with patch.object(cli, "_scan_repo") as mock_repo:
            mock_repo.get_scan = AsyncMock(return_value=None)
            exit_code = await cli._cmd_status(args)
            assert exit_code == 1

    @pytest.mark.asyncio
    async def test_cmd_status_found(self):
        cli = CLI()
        scan_id = uuid4()
        args = argparse.Namespace(scan_id=str(scan_id), func=cli._cmd_status)
        scan = ScanResult(id=scan_id, config_id=uuid4(), status=ScanStatus.COMPLETED)
        with patch.object(cli, "_scan_repo") as mock_repo:
            mock_repo.get_scan = AsyncMock(return_value=scan)
            exit_code = await cli._cmd_status(args)
            assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_cancel_with_service(self):
        cli = CLI()
        scan_id = uuid4()
        args = argparse.Namespace(scan_id=str(scan_id), func=cli._cmd_cancel)
        cli._scan_service = AsyncMock()
        cli._scan_service.cancel_scan = AsyncMock(return_value=True)
        exit_code = await cli._cmd_cancel(args)
        assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_cancel_via_repo(self):
        cli = CLI()
        scan_id = uuid4()
        args = argparse.Namespace(scan_id=str(scan_id), func=cli._cmd_cancel)
        cli._scan_service = None
        cli._scan_repo = AsyncMock()
        cli._scan_repo.get_scan = AsyncMock(return_value=ScanResult(
            id=scan_id, config_id=uuid4(), status=ScanStatus.RUNNING,
        ))
        exit_code = await cli._cmd_cancel(args)
        assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_cancel_not_found(self):
        cli = CLI()
        args = argparse.Namespace(scan_id=str(uuid4()), func=cli._cmd_cancel)
        cli._scan_service = None
        cli._scan_repo = AsyncMock()
        cli._scan_repo.get_scan = AsyncMock(return_value=None)
        exit_code = await cli._cmd_cancel(args)
        assert exit_code == 1

    @pytest.mark.asyncio
    async def test_cmd_discover(self):
        cli = CLI()
        args = argparse.Namespace(
            url="https://example.com",
            depth=2,
            output=None,
            func=cli._cmd_discover,
        )
        with patch.object(cli, "_discovery_service") as mock_ds:
            from wrapper.src.core.models.models import DiscoveryResult
            mock_ds.discover = AsyncMock(return_value=DiscoveryResult(
                seed_url="https://example.com",
                total_urls_visited=5,
                crawl_depth=2,
                duration_seconds=3.0,
            ))
            exit_code = await cli._cmd_discover(args)
            assert exit_code == 0

    @pytest.mark.asyncio
    async def test_cmd_report(self, tmp_path):
        cli = CLI()
        scan_id = uuid4()
        output_path = tmp_path / "output"
        args = argparse.Namespace(
            scan_id=str(scan_id),
            format="json",
            output=str(output_path),
            func=cli._cmd_report,
        )
        with (
            patch.object(cli, "_reporting_service") as mock_rs,
        ):
            mock_rs.generate_report = AsyncMock(return_value=b'{"report": "test"}')

            # Set _db explicitly so the finally block doesn't fail
            cli._db = AsyncMock()
            cli._db.close = AsyncMock()

            exit_code = await cli._cmd_report(args)
            assert exit_code == 0

    @pytest.mark.asyncio
    async def test_format_duration(self):
        from datetime import datetime, timedelta
        start = datetime(2024, 1, 1, 10, 0, 0)
        end = datetime(2024, 1, 1, 10, 0, 30)
        assert CLI._format_duration(start, end) == "30s"

    def test_format_duration_minutes(self):
        from datetime import datetime, timedelta
        start = datetime(2024, 1, 1, 10, 0, 0)
        end = datetime(2024, 1, 1, 10, 5, 30)
        assert CLI._format_duration(start, end) == "5m 30s"

    def test_format_duration_hours(self):
        from datetime import datetime, timedelta
        start = datetime(2024, 1, 1, 10, 0, 0)
        end = datetime(2024, 1, 1, 13, 45, 0)
        assert CLI._format_duration(start, end) == "3h 45m"

    def test_format_duration_none(self):
        from datetime import datetime
        assert CLI._format_duration(None, None) == "N/A"
        assert CLI._format_duration(None, datetime.utcnow()) == "N/A"
        assert CLI._format_duration(datetime.utcnow(), None) == "N/A"


class TestCLIInitAndRun:
    """Test CLI initialization and run flow."""

    @pytest.mark.asyncio
    async def test_initialize_sets_up_db_and_services(self):
        cli = CLI()
        with (
            patch("wrapper.src.cli.cli.DatabaseManager") as mock_db_cls,
            patch("wrapper.src.cli.cli.SQLiteScanRepository"),
            patch("wrapper.src.cli.cli.SQLiteFindingRepository"),
            patch("wrapper.src.cli.cli.SQLiteTargetRepository"),
            patch("wrapper.src.cli.cli.JSONExporter"),
            patch("wrapper.src.cli.cli.CSVExporter"),
            patch("wrapper.src.cli.cli.HTMLExporter"),
            patch("wrapper.src.cli.cli.Dashboard"),
            patch("wrapper.src.cli.cli.Crawler"),
            patch("wrapper.src.cli.cli.ScopeValidator"),
            patch("wrapper.src.cli.cli.TargetProvider"),
            patch("wrapper.src.cli.cli.DiscoveryService"),
            patch("wrapper.src.cli.cli.SQLMapScannerFactory"),
        ):
            mock_db = AsyncMock()
            mock_db_cls.return_value = mock_db

            await cli.initialize(db_path=":memory:")
            assert cli._db is not None
            assert cli._reporting_service is not None
            assert cli._discovery_service is not None
            assert cli._scanner_factory is not None

    @pytest.mark.asyncio
    async def test_ensure_scanner_initializes_when_none(self):
        """_ensure_scanner creates and initializes scanner when scan_service is None."""
        cli = CLI()
        cli._scanner_factory = MagicMock()
        cli._scan_repo = MagicMock()
        cli._finding_repo = MagicMock()
        cli._target_repo = MagicMock()
        cli._db = MagicMock()

        mock_scanner = AsyncMock()
        cli._scanner_factory.create_scanner.return_value = mock_scanner

        service = await cli._ensure_scanner()
        assert service is not None
        assert mock_scanner.initialize.called
        assert cli._scan_service is service

    @pytest.mark.asyncio
    async def test_ensure_scanner_reuses_existing(self):
        """_ensure_scanner returns existing scan_service without reinitializing."""
        cli = CLI()
        existing = MagicMock()
        cli._scan_service = existing

        service = await cli._ensure_scanner()
        assert service is existing

    @pytest.mark.asyncio
    async def test_run_calls_db_close_in_finally(self):
        """The finally block in run() calls db.close() even on success."""
        cli = CLI()
        with patch.object(cli, "_build_parser") as mock_build:
            parser = MagicMock()
            async def fake_cmd(args):
                return 0
            args = argparse.Namespace(func=fake_cmd)
            parser.parse_args.return_value = args
            mock_build.return_value = parser

            mock_db = AsyncMock()
            with (
                patch.object(cli, "initialize", new_callable=AsyncMock),
                patch.object(cli, "_db", mock_db),
            ):
                exit_code = await cli.run([])
                assert exit_code == 0
                assert mock_db.close.called

    @pytest.mark.asyncio
    async def test_run_with_no_command(self):
        """When no command is given, the run method returns 1."""
        cli = CLI()
        with patch.object(cli, "_build_parser") as mock_build:
            parser = MagicMock()
            args = argparse.Namespace()
            parser.parse_args.return_value = args
            mock_build.return_value = parser

            exit_code = await cli.run([])
            assert exit_code == 1

    @pytest.mark.asyncio
    async def test_run_with_error(self):
        cli = CLI()
        with patch.object(cli, "_build_parser") as mock_build:
            parser = MagicMock()
            args = argparse.Namespace(
                func=MagicMock(side_effect=RuntimeError("test error")),
                verbose=False,
            )
            parser.parse_args.return_value = args
            mock_build.return_value = parser

            with patch.object(cli, "initialize", new_callable=AsyncMock):
                exit_code = await cli.run([])
                assert exit_code == 1

    @pytest.mark.asyncio
    async def test_run_with_error_verbose(self):
        cli = CLI()
        with patch.object(cli, "_build_parser") as mock_build:
            parser = MagicMock()
            args = argparse.Namespace(
                func=MagicMock(side_effect=RuntimeError("test error")),
                verbose=True,
            )
            parser.parse_args.return_value = args
            mock_build.return_value = parser

            with patch.object(cli, "initialize", new_callable=AsyncMock):
                exit_code = await cli.run([])
                assert exit_code == 1
