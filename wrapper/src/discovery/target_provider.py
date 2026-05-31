"""Provides targets for scanning from various sources."""
import csv
import json
import logging
from pathlib import Path
from uuid import uuid4

from wrapper.src.core.models.models import Target
from wrapper.src.discovery.crawler import Crawler
from wrapper.src.discovery.scope_validator import ScopeValidator


class TargetProvider:
    """Provides and validates targets from multiple sources.

    Sources:
    - Direct URL list
    - URL file (JSON, CSV, TXT)
    - Crawler (discovered URLs)

    Every target is validated through :class:`ScopeValidator` before
    being returned to the caller.
    """

    def __init__(
        self,
        scope_validator: ScopeValidator,
        crawler: Crawler | None = None,
        logger: logging.Logger | None = None,
    ):
        self._scope_validator = scope_validator
        self._crawler = crawler
        self._logger = logger or logging.getLogger(__name__)

    async def from_urls(self, urls: list[str]) -> list[Target]:
        """Create :class:`Target` objects from a list of URLs.

        Each URL is validated through the configured scope validator.
        Out-of-scope URLs are skipped with a warning log.

        Args:
            urls: One or more URL strings.

        Returns:
            A list of validated Target objects.
        """
        targets: list[Target] = []
        for url in urls:
            url = url.strip()
            if not url:
                continue

            if not self._scope_validator.is_url_allowed(url):
                self._logger.warning(f"Skipping out-of-scope URL: {url}")
                continue

            target = Target(
                id=uuid4(),
                url=url,
            )
            targets.append(target)

        return targets

    async def from_file(self, file_path: str) -> list[Target]:
        """Load targets from a file and validate each one.

        Supported formats:

        * **JSON** (``.json``) — expects a list of objects with a ``url``
          key, or a flat list of URL strings.
        * **CSV** (``.csv``) — expects a ``url``, ``URL``, or ``target``
          column.
        * **TXT** (any other extension) — one URL per line.

        Args:
            file_path: Path to the input file.

        Returns:
            A list of validated Target objects.

        Raises:
            FileNotFoundError: If the file does not exist.
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"Target file not found: {file_path}")

        content = path.read_text()
        targets: list[Target] = []

        if file_path.endswith(".json"):
            data = json.loads(content)
            if isinstance(data, list):
                urls: list[str] = []
                for item in data:
                    if isinstance(item, dict):
                        url = item.get("url", "")
                    else:
                        url = str(item)
                    if url:
                        urls.append(url)
                targets = await self.from_urls(urls)

        elif file_path.endswith(".csv"):
            reader = csv.DictReader(content.splitlines())
            urls = []
            for row in reader:
                url = (
                    row.get("url", "")
                    or row.get("URL", "")
                    or row.get("target", "")
                )
                if url:
                    urls.append(url)
            targets = await self.from_urls(urls)

        else:  # TXT — one URL per line
            urls = [line.strip() for line in content.splitlines() if line.strip()]
            targets = await self.from_urls(urls)

        return targets

    async def from_crawl(self, seed_url: str, max_depth: int = 2) -> list[Target]:
        """Discover targets by crawling a seed URL.

        Discovered URLs are filtered through the configured scope
        validator; out-of-scope URLs are silently dropped.

        Args:
            seed_url: The starting URL for the crawl.
            max_depth: Maximum crawl depth (default 2).

        Returns:
            A list of validated Target objects found during the crawl.

        Raises:
            RuntimeError: If no crawler was configured for this provider.
        """
        if not self._crawler:
            raise RuntimeError("Crawler not configured for this TargetProvider")

        result = await self._crawler.discover(seed_url, max_depth=max_depth)

        # Filter discovered targets through scope validation
        valid_targets: list[Target] = []
        for target in result.discovered_targets:
            if self._scope_validator.is_url_allowed(target.url):
                valid_targets.append(target)
            else:
                self._logger.debug(
                    f"Filtered out-of-scope discovered URL: {target.url}"
                )

        return valid_targets
