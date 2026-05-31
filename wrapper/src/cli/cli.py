"""CLI interface for the SQLMap Orchestration Wrapper."""
import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from uuid import UUID

from wrapper.src.core.models.models import ScanProfile, ScanResult, ScanStatus, Target
from wrapper.src.core.services.services import (
    DiscoveryService, ReportingService, ScannerService,
    ScanProfileFactory, SQLMapScannerFactory, StructuredLogger,
)
from wrapper.src.discovery.crawler import Crawler
from wrapper.src.discovery.scope_validator import ScopeValidator
from wrapper.src.discovery.target_provider import TargetProvider
from wrapper.src.reporting.dashboards.dashboard import Dashboard
from wrapper.src.reporting.exporters.csv_exporter import CSVExporter
from wrapper.src.reporting.exporters.html_exporter import HTMLExporter
from wrapper.src.reporting.exporters.json_exporter import JSONExporter
from wrapper.src.storage.repositories.repositories import (
    SQLiteFindingRepository, SQLiteScanRepository, SQLiteTargetRepository,
)
from wrapper.src.storage.sqlite.database import DatabaseManager


class CLI:
    """Command-line interface for the SQLMap wrapper."""

    def __init__(self):
        self._logger = StructuredLogger()
        self._db: DatabaseManager | None = None
        self._scan_service: ScannerService | None = None
        self._reporting_service: ReportingService | None = None
        self._discovery_service: DiscoveryService | None = None
        self._scanner_factory: SQLMapScannerFactory | None = None
        self._scan_repo: SQLiteScanRepository | None = None
        self._finding_repo: SQLiteFindingRepository | None = None
        self._target_repo: SQLiteTargetRepository | None = None

    async def initialize(self, db_path: str = "wrapper/data/scans.db") -> None:
        """Initialize the database and services."""
        self._db = DatabaseManager(db_path=db_path, logger=logging.getLogger())
        await self._db.initialize()

        self._scan_repo = SQLiteScanRepository(self._db)
        self._finding_repo = SQLiteFindingRepository(self._db)
        self._target_repo = SQLiteTargetRepository(self._db)

        # Initialize reporter
        json_exp = JSONExporter()
        csv_exp = CSVExporter()
        html_exp = HTMLExporter()
        dashboard = Dashboard(self._scan_repo)

        self._reporting_service = ReportingService(
            scan_repo=self._scan_repo,
            finding_repo=self._finding_repo,
            dashboard=dashboard,
            json_exporter=json_exp,
            csv_exporter=csv_exp,
            html_exporter=html_exp,
        )

        # Initialize discovery
        crawler = Crawler(max_depth=2)
        scope_validator = ScopeValidator()
        target_provider = TargetProvider(
            scope_validator=scope_validator,
            crawler=crawler,
        )

        self._discovery_service = DiscoveryService(
            crawler=crawler,
            scope_validator=scope_validator,
            target_provider=target_provider,
        )

        # Initialize scanner factory (but don't start API server yet)
        self._scanner_factory = SQLMapScannerFactory()
        self._scan_service = None  # Will be created when running scans

    async def _ensure_scanner(
        self,
        progress_callback: Callable[[str, str, str], None] | None = None,
    ) -> ScannerService:
        """Ensure scanner service is initialized."""
        if self._scan_service is None:
            config_dict: dict = {}
            if progress_callback:
                config_dict["progress_callback"] = progress_callback
            scanner = self._scanner_factory.create_scanner(config_dict)
            await scanner.initialize()

            self._scan_service = ScannerService(
                scanner=scanner,
                scan_repo=self._scan_repo,
                finding_repo=self._finding_repo,
                target_repo=self._target_repo,
                db=self._db,
            )
        return self._scan_service

    async def run(self, argv: list[str] | None = None) -> int:
        """Run the CLI."""
        parser = self._build_parser()
        args = parser.parse_args(argv)

        if not hasattr(args, "func"):
            parser.print_help()
            return 1

        await self.initialize()

        try:
            return await args.func(args)
        except Exception as e:
            self._logger.error(f"Command failed: {e}")
            if hasattr(args, "verbose") and args.verbose:
                import traceback
                traceback.print_exc()
            return 1
        finally:
            if self._db:
                await self._db.close()

    def _build_parser(self) -> argparse.ArgumentParser:
        """Build the argument parser."""
        parser = argparse.ArgumentParser(
            prog="scqlmap-wrapper",
            description="SQLMap Orchestration Wrapper - Authorized Security Testing",
            epilog="For authorized security testing only. Ensure proper authorization before scanning.",
        )
        parser.add_argument("--verbose", "-v", action="store_true", help="Enable verbose output")

        subparsers = parser.add_subparsers(title="commands", dest="command")

        # scan command
        scan_parser = subparsers.add_parser("scan", help="Run a scan against targets")
        scan_parser.add_argument("urls", nargs="*", help="Target URLs to scan (or use --targets for file-based)")
        scan_parser.add_argument("--targets", "-t", help="File containing target URLs (one per line)")
        scan_parser.add_argument("--proxy", help="Proxy URL (e.g. http://127.0.0.1:8080, socks5://127.0.0.1:1080)")
        scan_parser.add_argument("--profile", "-p", choices=["quick", "deep", "stealth"], default="quick", help="Scan profile")
        scan_parser.add_argument("--dry-run", action="store_true", help="Dry run (no actual scanning)")
        scan_parser.add_argument("--output", "-o", help="Output report file path")
        scan_parser.add_argument("--format", "-f", choices=["html", "json", "csv"], default="html", help="Report format")
        scan_parser.set_defaults(func=self._cmd_scan)

        # profile command
        profile_parser = subparsers.add_parser("profile", help="List or show scan profiles")
        profile_parser.add_argument("name", nargs="?", choices=["quick", "deep", "stealth"], help="Profile name")
        profile_parser.set_defaults(func=self._cmd_profile)

        # report command
        report_parser = subparsers.add_parser("report", help="Generate a report for a completed scan")
        report_parser.add_argument("scan_id", help="Scan ID (UUID)")
        report_parser.add_argument("--format", "-f", choices=["html", "json", "csv"], default="html", help="Report format")
        report_parser.add_argument("--output", "-o", default="report", help="Output file path (without extension)")
        report_parser.set_defaults(func=self._cmd_report)

        # discover command
        discover_parser = subparsers.add_parser("discover", help="Discover targets from a seed URL")
        discover_parser.add_argument("url", help="Seed URL to start crawling from")
        discover_parser.add_argument("--depth", "-d", type=int, default=2, help="Crawl depth")
        discover_parser.add_argument("--output", "-o", help="Output file for discovered targets")
        discover_parser.add_argument("--format", choices=["txt", "json"], default="json", help="Output format (default: json)")
        discover_parser.set_defaults(func=self._cmd_discover)

        # list command
        list_parser = subparsers.add_parser("list", help="List recent scans")
        list_parser.add_argument("--limit", "-l", type=int, default=20, help="Number of scans to show")
        list_parser.set_defaults(func=self._cmd_list)

        # status command
        status_parser = subparsers.add_parser("status", help="Show scan status")
        status_parser.add_argument("scan_id", help="Scan ID (UUID)")
        status_parser.set_defaults(func=self._cmd_status)

        # cancel command
        cancel_parser = subparsers.add_parser("cancel", help="Cancel a running scan")
        cancel_parser.add_argument("scan_id", help="Scan ID (UUID)")
        cancel_parser.set_defaults(func=self._cmd_cancel)

        # stats command
        stats_parser = subparsers.add_parser("stats", help="Show summary statistics")
        stats_parser.set_defaults(func=self._cmd_stats)

        # verify command
        verify_parser = subparsers.add_parser("verify", help="Check if targets are allowed by scope/blacklist")
        verify_parser.add_argument("urls", nargs="+", help="URLs to check")
        verify_parser.add_argument("--blacklist", "-b", default="../links.txt", help="Path to domain blacklist file")
        verify_parser.set_defaults(func=self._cmd_verify)

        return parser

    async def _cmd_scan(self, args: argparse.Namespace) -> int:
        """Execute the scan command - supports inline URLs and --targets file."""
        if args.dry_run:
            self._logger.info("DRY RUN - No actual scanning will be performed")

        # Collect targets from args.urls and/or --targets file
        target_urls: list[str] = list(args.urls) if args.urls else []

        if args.targets:
            targets_file = Path(args.targets)
            if not targets_file.exists():
                self._logger.error(f"Targets file not found: {args.targets}")
                return 1

            file_urls = [
                line.strip() for line in targets_file.read_text().splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
            target_urls.extend(file_urls)
            self._logger.info(f"Loaded {len(file_urls)} targets from {args.targets}")

        if not target_urls:
            self._logger.error("No targets specified. Provide URLs or use --targets <file>")
            return 1

        self._logger.info(f"Total targets to scan: {len(target_urls)}")

        # Auto-discover: crawl bare domains (no query params) to find injectable URLs
        final_targets: list[Target] = []
        seed_urls = []
        direct_urls = []

        for url in target_urls:
            from urllib.parse import urlparse
            import re
            parsed = urlparse(url)
            has_query = parsed.query or url.endswith("?")
            has_path_param = bool(re.search(r"/\d+", parsed.path))
            if has_query or has_path_param:
                direct_urls.append(url)
            else:
                seed_urls.append(url)

        # Scan direct URLs with params immediately
        for url in direct_urls:
            final_targets.append(Target(url=url))

        # Crawl seed URLs to discover injectable targets
        if seed_urls and not args.dry_run:
            print(f"\n{self._colorize(' Auto-discovering targets...', 'cyan')}")
            print(f"{self._colorize(' ─' * 25, 'dim')}")
            
            for seed in seed_urls:
                print(f"  {self._colorize('Crawling:', 'bold')} {seed} (depth 2)")
                try:
                    result = await self._discovery_service.discover(seed, max_depth=2)
                    
                    discovered = result.discovered_targets
                    injectable = [t for t in discovered if self._has_params(t)]
                    
                    self._logger.info(
                        f"Discovered {len(discovered)} URLs, "
                        f"{len(injectable)} injectable candidates from {seed}"
                    )
                    
                    print(f"  {self._colorize('Visited:', 'dim')} {result.total_urls_visited} pages "
                          f"({self._colorize(f'{len(injectable)} targets found', 'green')})")
                    
                    for t in injectable:
                        print(f"    {self._colorize('→', 'cyan')} {t.url}"
                              + (f" {self._colorize('[POST]', 'yellow')}" if t.data else ""))
                        final_targets.append(t)
                        
                except Exception as e:
                    self._logger.warning(f"Crawl failed for {seed}: {e}")
                    # Fall back to scanning the seed URL directly
                    final_targets.append(Target(url=seed))
            
            print(f"{self._colorize(' ─' * 25, 'dim')}")
            print()
        elif seed_urls and args.dry_run:
            # Dry run: just list what would be crawled
            print(f"\n{self._colorize(' Auto-discover targets (dry-run):', 'cyan')}")
            for seed in seed_urls:
                print(f"  {self._colorize('Seed:', 'bold')} {seed} {self._colorize('(would crawl depth 2)', 'dim')}")
                final_targets.append(Target(url=seed))
        
        # If no targets with params found, use seed URLs directly
        if not final_targets:
            for url in target_urls:
                final_targets.append(Target(url=url))

        # Deduplicate targets: same URL + method + data = same target
        seen = set()
        deduped = []
        for t in final_targets:
            from urllib.parse import urlparse
            # Use path + method + data as dedup key (ignore retURL / return URL params)
            parsed = urlparse(t.url)
            key = (parsed.path, t.method.value, t.data or "")
            if key not in seen:
                seen.add(key)
                deduped.append(t)
        if len(deduped) < len(final_targets):
            self._logger.info(f"Deduplicated: {len(final_targets)} → {len(deduped)} targets")

        targets = deduped

        # Build profile (with proxy override from CLI)
        profile_name = args.profile
        if args.proxy:
            base_profile = ScanProfileFactory.get_profile(profile_name)
            profile = ScanProfile(
                name=base_profile.name,
                technique=base_profile.technique,
                level=base_profile.level,
                risk=base_profile.risk,
                threads=base_profile.threads,
                delay=base_profile.delay,
                timeout=base_profile.timeout,
                retries=base_profile.retries,
                random_agent=True,
                text_only=base_profile.text_only,
                tamper_scripts=list(base_profile.tamper_scripts),
                proxy=args.proxy,
                auto_tamper=True,
            )
        else:
            profile = ScanProfileFactory.get_profile(profile_name)

        if args.dry_run:
            from uuid import uuid4
            from wrapper.src.core.models.models import ScanConfig
            config = ScanConfig(
                id=uuid4(),
                profile=profile,
                targets=targets,
                authorized_domains=[],
                dry_run=True,
            )
            scan = ScanResult(
                id=uuid4(),
                config_id=config.id,
                status=ScanStatus.COMPLETED,
                targets_total=len(targets),
                targets_scanned=len(targets),
                started_at=datetime.utcnow(),
                completed_at=datetime.utcnow(),
                logs=["DRY RUN: No actual scanning performed"],
            )
            await self._scan_repo.save_scan(scan)

            print(f"\nDry-run scan created: {scan.id}")
            print(f"  Targets: {len(targets)}")
            print(f"  Profile: {profile.name}")
            print(f"  Proxy: {profile.proxy or '(none)'}")
            print(f"  Auto Tamper: {profile.auto_tamper}")
            print(f"  Tamper Scripts: {profile.tamper_scripts or '(auto-selected at scan time)'}")
            print(f"  Random Agent: {profile.random_agent}")
            return 0

        # Wire up per-target progress output
        def _progress_cb(url: str, status: str, detail: str) -> None:
            if status == "scanning":
                print(f"  {self._colorize('Scanning:', 'bold')} {url}  "
                      f"{self._colorize(f'({detail})', 'dim')}", flush=True)
            elif status == "done":
                count_str = detail.split()[0] if detail else "0"
                if count_str != "0":
                    print(f"    {self._colorize(f'Found {detail}', 'green')}")
                else:
                    print(f"    {self._colorize('No vulnerabilities', 'dim')}")
            elif status == "error":
                print(f"    {self._colorize(f'Error: {detail}', 'red')}")

        service = await self._ensure_scanner(progress_callback=_progress_cb)

        from uuid import uuid4
        from wrapper.src.core.models.models import ScanConfig
        config = ScanConfig(
            id=uuid4(),
            profile=profile,
            targets=targets,
            authorized_domains=[],
            dry_run=False,
        )
        self._logger.info("Starting scan execution...")
        print(f"\n{self._colorize('╔══════════════════════════════════════════════╗', 'cyan')}")
        print(f"{self._colorize('║     SQLMap Orchestrated Scan Running...       ║', 'cyan')}")
        print(f"{self._colorize('╚══════════════════════════════════════════════╝', 'cyan')}")
        print()

        result = await service.scan_config(config)

        status_color = "green" if result.status == ScanStatus.COMPLETED else "red"
        status_icon = "\u2713" if result.status == ScanStatus.COMPLETED else "\u2717"

        print(f"\n{self._colorize(f' {status_icon} Scan {result.status.value.upper()}', status_color)}")
        print(f"   {self._colorize('Targets:', 'bold')} {result.targets_scanned}/{result.targets_total}")
        print(f"   {self._colorize('Findings:', 'bold')} {len(result.findings)}")
        print(f"   {self._colorize('Duration:', 'bold')} {self._format_duration(result.started_at, result.completed_at)}")

        if result.findings:
            print(f"\n{self._colorize(' FINDINGS', 'bold')}")
            bar = chr(9472)  # BOX DRAWINGS LIGHT HORIZONTAL
            print(f"{self._colorize(' ' + bar * 30, 'dim')}")
            for f in result.findings:
                risk_colors = {
                    "critical": "red",
                    "high": "red",
                    "medium": "yellow",
                    "low": "green",
                }
                rc = risk_colors.get(f.risk_category.value, "dim")
                warn = chr(9888)  # WARNING SIGN
                print(f"  {self._colorize(warn + f' [{f.risk_category.value.upper()}]', rc)} {f.title}")
                print(f"    {self._colorize('URL:', 'dim')} {f.url}")
                if f.parameter:
                    print(f"    {self._colorize('Parameter:', 'dim')} {f.parameter}")
                if f.technique:
                    tech_names = {"B": "Boolean blind", "E": "Error-based", "U": "Union query",
                                 "S": "Stacked queries", "T": "Time blind", "Q": "Inline queries"}
                    print(f"    {self._colorize('Technique:', 'dim')} {tech_names.get(f.technique, f.technique)}")
                if f.dbms:
                    print(f"    {self._colorize('DBMS:', 'dim')} {f.dbms}")
                if f.payload:
                    print(f"    {self._colorize('Payload:', 'dim')} {f.payload[:120]}...")
                print()
        else:
            print(f"\n  {self._colorize('No vulnerabilities found.', 'yellow')}")

        if result.error:
            print(f"\n  {self._colorize(f'Error: {result.error}', 'red')}")

        if args.output:
            report_bytes = await self._reporting_service.generate_report(
                scan.id, format=args.format
            )
            output_path = f"{args.output}.{args.format}"
            Path(output_path).write_bytes(report_bytes)
            print(f"\n  {self._colorize('Report saved:', 'green')} {output_path}")

        return 0

    async def _cmd_profile(self, args: argparse.Namespace) -> int:
        """Show scan profile details."""
        if args.name:
            profile = ScanProfileFactory.get_profile(args.name)
            print(f"{self._colorize(f'Profile: {profile.name}', 'bold')}")
            print(f"  {self._colorize('Technique:', 'dim')} {profile.technique}")
            print(f"  {self._colorize('Level:', 'dim')} {profile.level}")
            print(f"  {self._colorize('Risk:', 'dim')} {profile.risk}")
            print(f"  {self._colorize('Threads:', 'dim')} {profile.threads}")
            print(f"  {self._colorize('Delay:', 'dim')} {profile.delay}s")
            print(f"  {self._colorize('Timeout:', 'dim')} {profile.timeout}s")
            print(f"  {self._colorize('Retries:', 'dim')} {profile.retries}")
            print(f"  {self._colorize('Random Agent:', 'dim')} {profile.random_agent}")
            print(f"  {self._colorize('Text Only:', 'dim')} {profile.text_only}")
            print(f"  {self._colorize('Proxy:', 'dim')} {profile.proxy or '(none)'}")
            print(f"  {self._colorize('Proxy File:', 'dim')} {profile.proxy_file or '(none)'}")
            print(f"  {self._colorize('Auto Tamper:', 'dim')} {profile.auto_tamper}")
            print(f"  {self._colorize('Check Forms:', 'dim')} {profile.check_forms}")
            print(f"  {self._colorize('Check Headers:', 'dim')} {profile.check_headers}")
            print(f"  {self._colorize('Tamper Scripts:', 'dim')} {profile.tamper_scripts}")
        else:
            print(f"{self._colorize('Available profiles:', 'bold')}")
            for name in ScanProfileFactory.list_profiles():
                profile = ScanProfileFactory.get_profile(name)
                print(f"  {self._colorize(name, 'cyan'):12s} - Level={profile.level}, Risk={profile.risk}, Threads={profile.threads}, Delay={profile.delay}s, Proxy={profile.proxy or 'none'}")
        return 0

    async def _cmd_report(self, args: argparse.Namespace) -> int:
        """Generate a report."""
        scan_id = UUID(args.scan_id)
        report_bytes = await self._reporting_service.generate_report(scan_id, format=args.format)

        output_path = f"{args.output}.{args.format}"
        Path(output_path).write_bytes(report_bytes)
        self._logger.info(f"Report saved to {output_path}")
        return 0

    async def _cmd_discover(self, args: argparse.Namespace) -> int:
        """Discover targets from a seed URL."""
        result = await self._discovery_service.discover(args.url, max_depth=args.depth)

        print(f"\nDiscovery Results:")
        print(f"  Seed URL: {result.seed_url}")
        print(f"  URLs Visited: {result.total_urls_visited}")
        print(f"  Targets Found: {len(result.discovered_targets)}")
        print(f"  Crawl Depth: {result.crawl_depth}")
        print(f"  Duration: {result.duration_seconds:.1f}s")

        for target in result.discovered_targets:
            print(f"  {target.url}")

        if args.output:
            if args.format == "txt":
                # One URL per line - compatible with --targets input format
                Path(args.output).write_text(
                    "\n".join(t.url for t in result.discovered_targets)
                )
            else:
                targets_json = json.dumps(
                    [{"url": t.url, "depth": t.depth, "source": t.source_url} for t in result.discovered_targets],
                    indent=2,
                )
                Path(args.output).write_text(targets_json)
            self._logger.info(f"Targets saved to {args.output}")

        return 0

    async def _cmd_list(self, args: argparse.Namespace) -> int:
        """List recent scans."""
        scans = await self._reporting_service.get_scan_history(hours=24 * 7)  # 7 days

        if not scans:
            print("No scans found.")
            return 0

        print(f"\nRecent Scans (last 7 days, showing {min(len(scans), args.limit)}):")
        print(f"{'ID':<38} {'Status':<12} {'Targets':<8} {'Findings':<10} {'Started':<22}")
        print("-" * 90)

        for scan in scans[:args.limit]:
            findings_count = len(scan.findings) if scan.findings else 0
            started = scan.started_at.strftime("%Y-%m-%d %H:%M:%S") if scan.started_at else "N/A"
            print(f"{str(scan.id):<38} {scan.status.value:<12} {scan.targets_scanned}/{scan.targets_total:<5} {findings_count:<10} {started:<22}")

        return 0

    async def _cmd_status(self, args: argparse.Namespace) -> int:
        """Show scan status."""
        scan_id = UUID(args.scan_id)

        # Try to get scan from repo directly (no scanner init needed for lookup)
        scan = await self._scan_repo.get_scan(scan_id)

        if not scan:
            print(f"Scan {args.scan_id} not found.")
            return 1

        print(f"\nScan Status: {scan.status.value.upper()}")
        print(f"  ID: {scan.id}")
        print(f"  Targets: {scan.targets_scanned}/{scan.targets_total}")
        print(f"  Started: {scan.started_at or 'N/A'}")
        print(f"  Completed: {scan.completed_at or 'N/A'}")
        print(f"  Findings: {len(scan.findings)}")
        print(f"  Logs: {len(scan.logs)} entries")
        if scan.error:
            print(f"  Error: {scan.error}")

        return 0

    async def _cmd_cancel(self, args: argparse.Namespace) -> int:
        """Cancel a scan."""
        scan_id = UUID(args.scan_id)

        if self._scan_service:
            await self._scan_service.cancel_scan(scan_id)
            print(f"Scan {args.scan_id} cancelled.")
        else:
            # Cancel directly via repo if no scanner service initialized
            scan = await self._scan_repo.get_scan(scan_id)
            if scan:
                from wrapper.src.core.models.models import ScanStatus
                from datetime import datetime
                scan.status = ScanStatus.CANCELLED
                scan.completed_at = datetime.utcnow()
                await self._scan_repo.save_scan(scan)
                print(f"Scan {args.scan_id} cancelled (via repo).")
            else:
                print(f"Scan {args.scan_id} not found.")
                return 1

        return 0

    async def _cmd_stats(self, args: argparse.Namespace) -> int:
        """Show summary statistics."""
        stats = await self._reporting_service.get_summary_stats()

        print(f"\nSummary Statistics:")
        print(f"  Total Scans: {stats['total_scans']}")
        print(f"  Completed: {stats['completed_scans']}")
        print(f"  Failed: {stats['failed_scans']}")
        print(f"  Running: {stats['running_scans']}")
        print(f"  Total Findings: {stats['total_findings']}")
        print(f"  Critical: {stats['critical_findings']}")
        print(f"  High: {stats['high_findings']}")
        print(f"  Medium: {stats['medium_findings']}")
        print(f"  Low: {stats['low_findings']}")

        return 0

    async def _cmd_verify(self, args: argparse.Namespace) -> int:
        """Check if URLs pass scope validation and blacklist."""
        from wrapper.src.discovery.scope_validator import ScopeValidator

        validator = ScopeValidator(
            excluded_domains_file=args.blacklist,
        )

        print(f"Domain Blacklist: {args.blacklist}")
        print(f"{'URL':<70} {'Status':<12}")
        print("-" * 82)

        for url in args.urls:
            allowed = validator.is_url_allowed(url)
            status = "✅ ALLOWED" if allowed else "❌ BLOCKED"
            print(f"{url:<70} {status:<12}")

        blocked = sum(1 for url in args.urls if not validator.is_url_allowed(url))
        if blocked:
            print(f"\n⚠ {blocked}/{len(args.urls)} targets blocked by blacklist")
        return 0

    @staticmethod
    def _colorize(text: str, color: str) -> str:
        """Wrap text in ANSI color codes for terminal output.
        
        Returns plain text without color if output is piped
        (not a TTY) to avoid sending raw escape sequences.
        """
        if not sys.stdout.isatty():
            return text
        colors = {
            "green": "\033[92m",
            "yellow": "\033[93m",
            "red": "\033[91m",
            "blue": "\033[94m",
            "cyan": "\033[96m",
            "magenta": "\033[95m",
            "bold": "\033[1m",
            "dim": "\033[2m",
            "reset": "\033[0m",
        }
        c = colors.get(color, "")
        reset = colors["reset"]
        return f"{c}{text}{reset}"

    @staticmethod
    @staticmethod
    def _has_params(t: Target) -> bool:
        """Check if a target has injectable characteristics.
        
        Detects:
        - POST data (form submissions)
        - Query string parameters (?id=1)
        - Path segments that look like numeric IDs (/product_details/15)
        - Known parameter-like patterns in URL paths
        """
        if t.data:
            return True
        from urllib.parse import urlparse
        import re
        parsed = urlparse(t.url)
        if parsed.query:
            return True
        # Check path segments for numeric IDs or known param patterns
        segments = parsed.path.rstrip("/").split("/")
        for seg in segments:
            if seg.isdigit():
                return True
        # Check for common parameter-like patterns
        param_patterns = [r"/\d+", r"/id/\d+", r"/item/\d+", r"/product/\d+",
                         r"\.php\?", r"\.asp\?", r"\.aspx\?", r"\.jsp\?"]
        if any(re.search(p, t.url, re.I) for p in param_patterns):
            return True
        return False

    @staticmethod
    def _format_duration(start, end) -> str:
        if not start or not end:
            return "N/A"
        delta = end - start
        total_seconds = int(delta.total_seconds())
        if total_seconds < 60:
            return f"{total_seconds}s"
        elif total_seconds < 3600:
            return f"{total_seconds // 60}m {total_seconds % 60}s"
        else:
            return f"{total_seconds // 3600}h {(total_seconds % 3600) // 60}m"


def main() -> None:
    """Main entry point."""
    cli = CLI()
    exit_code = asyncio.run(cli.run())
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
