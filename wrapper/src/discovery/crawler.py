"""Web crawler for discovering target URLs from seed URLs."""
import logging
import re
from collections import deque
from datetime import datetime
from urllib.parse import urljoin, urlparse, urlunparse
from uuid import uuid4

import aiohttp
from bs4 import BeautifulSoup

from wrapper.src.core.exceptions.exceptions import CrawlError, InvalidTargetURLError
from wrapper.src.core.models.models import DiscoveryResult, HttpMethod, Target


class Crawler:
    """Discovers URLs from seed URLs for authorized security assessments.

    Features:
    - Seed URL ingestion
    - Configurable crawl depth limit
    - Robots.txt awareness (configurable)
    - Duplicate removal
    - Endpoint inventory generation
    """

    def __init__(
        self,
        max_depth: int = 2,
        respect_robots: bool = True,
        max_urls: int = 100,
        allowed_domains: list[str] | None = None,
        exclude_patterns: list[str] | None = None,
        logger: logging.Logger | None = None,
    ):
        self._max_depth = max_depth
        self._respect_robots = respect_robots
        self._max_urls = max_urls
        self._allowed_domains = allowed_domains or []
        self._exclude_patterns = exclude_patterns or [
            r"\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot)$"
        ]
        self._logger = logger or logging.getLogger(__name__)
        self._session: aiohttp.ClientSession | None = None
        self._visited: set[str] = set()
        self._disallowed_paths: set[str] = set()

    async def discover(self, seed_url: str, max_depth: int | None = None) -> DiscoveryResult:
        """Discover URLs from a seed URL by crawling.

        Args:
            seed_url: The starting URL for crawling.
            max_depth: Override the default max depth for this crawl.

        Returns:
            A DiscoveryResult containing all discovered targets and stats.

        Raises:
            InvalidTargetURLError: If the seed URL is invalid.
        """
        depth = max_depth if max_depth is not None else self._max_depth
        start_time = datetime.utcnow()

        if not seed_url or not self._is_valid_url(seed_url):
            raise InvalidTargetURLError(f"Invalid seed URL: {seed_url}")

        self._visited.clear()
        discovered_targets: list[Target] = []

        async with aiohttp.ClientSession() as session:
            self._session = session

            if self._respect_robots:
                await self._load_robots_txt(seed_url)

            queue: deque[tuple[str, int]] = deque()
            queue.append((seed_url, 0))

            while queue and len(self._visited) < self._max_urls:
                url, current_depth = queue.popleft()

                if url in self._visited or current_depth > depth:
                    continue

                if self._is_disallowed(url):
                    self._logger.debug(f"Skipping disallowed URL: {url}")
                    continue

                try:
                    html_content = await self._fetch_url(url)
                    self._visited.add(url)

                    # Add current URL as a target if it has injectable characteristics
                    if self._is_injectable(url):
                        target = Target(
                            id=uuid4(),
                            url=url,
                            source_url=seed_url if url == seed_url else None,
                            depth=current_depth,
                            discovered_at=datetime.utcnow(),
                        )
                        discovered_targets.append(target)

                    # Extract and queue links if we have not hit max depth
                    if current_depth < depth:
                        links = self._extract_links(html_content, url)
                        for link in links:
                            if link not in self._visited:
                                queue.append((link, current_depth + 1))

                    # Extract form targets from every page (depth-independent)
                    form_targets = self.extract_form_targets(html_content, url)
                    for form_target in form_targets:
                        if not any(
                            t.url == form_target.url and t.data == form_target.data
                            for t in discovered_targets
                        ):
                            discovered_targets.append(form_target)

                except CrawlError:
                    continue
                except Exception as e:
                    self._logger.warning(f"Error crawling {url}: {e}")
                    continue

        duration = (datetime.utcnow() - start_time).total_seconds()

        return DiscoveryResult(
            id=uuid4(),
            seed_url=seed_url,
            discovered_targets=discovered_targets,
            total_urls_visited=len(self._visited),
            crawl_depth=depth,
            duration_seconds=duration,
        )

    async def _load_robots_txt(self, seed_url: str) -> None:
        """Fetch and parse robots.txt from the target domain."""
        parsed = urlparse(seed_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        try:
            async with self._session.get(
                robots_url, timeout=aiohttp.ClientTimeout(total=10)
            ) as resp:
                if resp.status == 200:
                    raw_bytes = await resp.read()
                    text = raw_bytes.decode("utf-8", errors="replace")
                    for line in text.splitlines():
                        line = line.strip()
                        if line.lower().startswith("disallow:"):
                            path = line.split(":", 1)[1].strip()
                            if path and path != "/":
                                self._disallowed_paths.add(path)
                    self._logger.debug(
                        f"Loaded robots.txt with {len(self._disallowed_paths)} disallowed paths"
                    )
        except Exception:
            self._logger.debug("Could not fetch robots.txt (ignoring)")

    async def _fetch_url(self, url: str) -> str:
        """Fetch URL content.

        Args:
            url: The URL to fetch.

        Returns:
            The HTML/text content of the response.

        Raises:
            CrawlError: If the fetch fails or returns a non-200 status.
        """
        try:
            async with self._session.get(
                url,
                timeout=aiohttp.ClientTimeout(total=15),
                headers={
                    "User-Agent": (
                        "Mozilla/5.0 (compatible; SecurityScanner/1.0; "
                        "+https://example.com/bot)"
                    )
                },
            ) as resp:
                if resp.status == 200:
                    content_type = resp.headers.get("Content-Type", "")
                    if "text/html" in content_type or "application/json" in content_type:
                        raw = await resp.read()
                        # Try utf-8 first, fall back to common Windows encodings
                        for enc in ("utf-8", "windows-1252", "iso-8859-1", "cp1252"):
                            try:
                                return raw.decode(enc)
                            except (UnicodeDecodeError, LookupError):
                                continue
                        # Last resort: decode with replacement
                        return raw.decode("utf-8", errors="replace")
                    return ""
                raise CrawlError(f"HTTP {resp.status} for {url}")
        except aiohttp.ClientError as e:
            raise CrawlError(f"Failed to fetch {url}: {e}", original=e)

    def _extract_links(self, html: str, base_url: str) -> set[str]:
        """Extract links and form actions from HTML content."""
        links = set()
        try:
            soup = BeautifulSoup(html, "html.parser")

            for tag, attr in [
                ("a", "href"),
                ("form", "action"),
                ("link", "href"),
                ("img", "src"),
                ("script", "src"),
                ("iframe", "src"),
            ]:
                for element in soup.find_all(tag):
                    href = element.get(attr)
                    if href:
                        full_url = urljoin(base_url, href)
                        normalized = self._normalize_url(full_url)
                        if normalized and self._is_same_domain(base_url, normalized):
                            if not any(
                                re.search(p, normalized) for p in self._exclude_patterns
                            ):
                                links.add(normalized)
        except Exception as e:
            self._logger.debug(f"Error extracting links: {e}")

        return links

    def extract_form_targets(self, html: str, base_url: str) -> list[Target]:
        """Extract HTML form actions as scan targets with POST data.

        Parses <form> elements, extracts their action URL, method, and input fields,
        and creates Target objects with proper POST data parameters.
        """
        from urllib.parse import urlencode

        targets: list[Target] = []
        try:
            soup = BeautifulSoup(html, "html.parser")

            for form in soup.find_all("form"):
                action = form.get("action") or ""
                if action:
                    form_url = urljoin(base_url, action)
                else:
                    form_url = base_url

                normalized = self._normalize_url(form_url)
                if not normalized or not self._is_same_domain(base_url, normalized):
                    continue
                if any(re.search(p, normalized) for p in self._exclude_patterns):
                    continue

                form_data = {}
                for input_tag in form.find_all(["input", "textarea", "select"]):
                    name = input_tag.get("name")
                    if name:
                        value = input_tag.get("value", "")
                        input_type = input_tag.get("type", "").lower()
                        if input_type in ("submit", "button", "reset", "image"):
                            continue
                        form_data[name] = value

                method_str = (form.get("method") or "get").upper()
                http_method = HttpMethod.POST if method_str == "POST" else HttpMethod.GET

                if form_data or method_str == "POST":
                    target = Target(
                        id=uuid4(),
                        url=normalized,
                        method=http_method,
                        data=urlencode(form_data) if form_data and method_str == "POST" else None,
                        source_url=base_url,
                        depth=self._max_depth,
                    )
                    targets.append(target)

        except Exception as e:
            self._logger.debug(f"Error extracting forms: {e}")

        return targets

    def _normalize_url(self, url: str) -> str | None:
        """Normalize a URL by removing fragments and standardising.

        Args:
            url: The URL to normalise.

        Returns:
            A clean URL string, or None if the scheme is unsupported.
        """
        try:
            parsed = urlparse(url)
            if parsed.scheme not in ("http", "https"):
                return None
            # Remove fragment
            cleaned = parsed._replace(fragment="")
            return urlunparse(cleaned)
        except Exception:
            return None

    def _is_same_domain(self, base: str, target: str) -> bool:
        """Check whether *target* belongs to the same domain as *base*.

        When ``allowed_domains`` is configured the check is performed
        against that list instead of the base domain.

        Args:
            base: The reference URL.
            target: The URL to check.

        Returns:
            True if the target domain is allowed.
        """
        base_domain = urlparse(base).netloc.lower()
        target_domain = urlparse(target).netloc.lower()

        if not self._allowed_domains:
            return base_domain == target_domain

        return any(
            target_domain == d or target_domain.endswith(f".{d}")
            for d in self._allowed_domains
        )

    def _is_disallowed(self, url: str) -> bool:
        """Check whether *url* is disallowed by the parsed robots.txt rules."""
        path = urlparse(url).path
        return any(path.startswith(disallowed) for disallowed in self._disallowed_paths)

    def _is_valid_url(self, url: str) -> bool:
        """Validate that *url* has a recognised http/https scheme and a netloc."""
        parsed = urlparse(url)
        return bool(parsed.scheme in ("http", "https") and parsed.netloc)

    def _is_injectable(self, url: str) -> bool:
        """Determine whether *url* might be injectable.

        URLs with query parameters or paths deeper than two segments
        are considered potentially injectable.

        Args:
            url: The URL to evaluate.

        Returns:
            True if the URL looks like a candidate for injection testing.
        """
        parsed = urlparse(url)
        return bool(parsed.query) or len(parsed.path.rstrip("/").split("/")) > 2
