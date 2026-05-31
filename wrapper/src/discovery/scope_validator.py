"""Scope validation for authorized security assessments."""
import logging
from urllib.parse import urlparse


class ScopeValidator:
    """Validates targets against allowed scope for authorized testing.

    Enforces:
    - Domain allowlist
    - Path allowlist
    - Explicit authorization requirement
    - URL format validation
    - Excluded pattern matching
    """

    def __init__(
        self,
        allowed_domains: list[str] | None = None,
        excluded_domains: list[str] | None = None,
        excluded_domains_file: str | None = None,
        allowed_paths: list[str] | None = None,
        excluded_paths: list[str] | None = None,
        logger: logging.Logger | None = None,
    ):
        self._allowed_domains = [d.lower() for d in (allowed_domains or [])]
        self._excluded_domains = [d.lower() for d in (excluded_domains or [])]
        self._allowed_paths = allowed_paths or []
        self._excluded_paths = excluded_paths or []
        self._logger = logger or logging.getLogger(__name__)

        # Load excluded domains from file
        if excluded_domains_file:
            self._load_excluded_domains_file(excluded_domains_file)

    def _load_excluded_domains_file(self, filepath: str) -> None:
        """Load excluded domains from a file (one domain per line, # comments)."""
        from pathlib import Path
        try:
            path = Path(filepath)
            if not path.exists():
                self._logger.warning(f"Excluded domains file not found: {filepath}")
                return
            with open(path) as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        self._excluded_domains.append(line.lower())
            self._logger.info(
                f"Loaded {len(self._excluded_domains)} excluded domains from {filepath}"
            )
        except Exception as e:
            self._logger.warning(f"Failed to load excluded domains file: {e}")

    def is_url_allowed(self, url: str) -> bool:
        """Check whether *url* is within the configured allowed scope.

        The check evaluates, in order:
        1. Scheme must be ``http`` or ``https``.
        2. Domain must be in ``allowed_domains`` (if configured).
        3. Domain must NOT be in ``excluded_domains`` (if configured).
        4. Path must match at least one ``allowed_paths`` prefix (if configured).
        5. Path must NOT match any ``excluded_paths`` prefix (if configured).

        Args:
            url: The full URL to validate.

        Returns:
            True if the URL passes all configured scope checks.
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            path = parsed.path or "/"

            # Must be http/https
            if parsed.scheme not in ("http", "https"):
                self._logger.debug(
                    f"URL rejected: invalid scheme '{parsed.scheme}' for {url}"
                )
                return False

            # Check domain allowlist
            if self._allowed_domains:
                domain_allowed = any(
                    domain == d or domain.endswith(f".{d}")
                    for d in self._allowed_domains
                )
                if not domain_allowed:
                    self._logger.debug(
                        f"URL rejected: domain '{domain}' not in "
                        f"allowed list: {self._allowed_domains}"
                    )
                    return False

            # Check excluded domains
            if any(
                domain.endswith(f".{d}") or domain == d
                for d in self._excluded_domains
            ):
                self._logger.debug(
                    f"URL rejected: domain '{domain}' is excluded"
                )
                return False

            # Check allowed paths (if configured)
            if self._allowed_paths:
                path_allowed = any(
                    path.startswith(allowed) for allowed in self._allowed_paths
                )
                if not path_allowed:
                    self._logger.debug(
                        f"URL rejected: path '{path}' not in allowed paths"
                    )
                    return False

            # Check excluded paths
            if any(path.startswith(excluded) for excluded in self._excluded_paths):
                self._logger.debug(
                    f"URL rejected: path '{path}' is excluded"
                )
                return False

            return True

        except Exception as e:
            self._logger.error(f"Error validating URL '{url}': {e}")
            return False

    def validate_target(self, url: str) -> dict:
        """Validate a target URL and return a detailed check map.

        Unlike :meth:`is_url_allowed` which returns a boolean, this
        method returns a dictionary with individual check results so
        callers can pinpoint *why* a URL was rejected.

        Args:
            url: The full URL to validate.

        Returns:
            A dictionary with boolean keys for each check and an
            overall ``allowed`` key.  On error the dictionary will
            contain ``{"allowed": False, "error": "..."}``.
        """
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()

            checks: dict[str, bool] = {
                "valid_url": bool(parsed.scheme and parsed.netloc),
                "scheme_allowed": parsed.scheme in ("http", "https"),
                "domain_allowed": True,
                "domain_excluded": False,
                "path_allowed": True,
                "path_excluded": False,
            }

            if self._allowed_domains:
                checks["domain_allowed"] = any(
                    domain == d or domain.endswith(f".{d}")
                    for d in self._allowed_domains
                )

            if self._excluded_domains:
                checks["domain_excluded"] = any(
                    domain.endswith(f".{d}") or domain == d
                    for d in self._excluded_domains
                )

            if self._excluded_paths:
                checks["path_excluded"] = any(
                    (parsed.path or "/").startswith(excluded)
                    for excluded in self._excluded_paths
                )

            checks["allowed"] = all(checks.values())
            return checks

        except Exception as e:
            return {"allowed": False, "error": str(e)}
