"""Abstract interfaces for the SQLMap wrapper using the Adapter, Repository, Strategy, and Factory patterns."""

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING
from uuid import UUID

# Use TYPE_CHECKING to avoid circular imports at runtime
if TYPE_CHECKING:
    from wrapper.src.core.models.models import (
        Target,
        ScanResult,
        Finding,
        ScanProfile,
        ScanConfig,
        DiscoveryResult,
    )


# ---------------------------------------------------------------------------
# Strategy Pattern: Scan Profile
# ---------------------------------------------------------------------------
class ScanProfileStrategy(ABC):
    """Strategy for different scan profiles (e.g., quick, deep, stealth)."""

    @abstractmethod
    def get_profile(self) -> "ScanProfile":
        """Get the scan profile configuration."""
        ...


# ---------------------------------------------------------------------------
# Adapter Pattern: Scanner
# ---------------------------------------------------------------------------
class ScannerAdapter(ABC):
    """Adapter interface for SQLMap scanner interaction."""

    @abstractmethod
    async def initialize(self) -> None:
        """Initialize the scanner (e.g., start SQLMap API server)."""
        ...

    @abstractmethod
    async def scan(self, config: "ScanConfig") -> "ScanResult":
        """Execute a scan with given configuration."""
        ...

    @abstractmethod
    async def cancel_scan(self, scan_id: UUID) -> None:
        """Cancel a running scan."""
        ...

    @abstractmethod
    async def get_scan_status(self, scan_id: UUID) -> "ScanResult":
        """Get the current status/results of a scan."""
        ...

    @abstractmethod
    async def shutdown(self) -> None:
        """Shutdown the scanner and release resources."""
        ...


# ---------------------------------------------------------------------------
# Adapter Pattern: Target Provider
# ---------------------------------------------------------------------------
class TargetProvider(ABC):
    """Interface for providing targets to scan."""

    @abstractmethod
    async def get_targets(self) -> list["Target"]:
        """Get the list of targets to scan."""
        ...

    @abstractmethod
    async def validate_target(self, target: "Target") -> bool:
        """Validate if a target is allowed to be scanned."""
        ...


# ---------------------------------------------------------------------------
# Repository Pattern: Storage
# ---------------------------------------------------------------------------
class ScanRepository(ABC):
    """Repository for scan data persistence."""

    @abstractmethod
    async def save_scan(self, scan: "ScanResult") -> None:
        """Persist a scan result."""
        ...

    @abstractmethod
    async def get_scan(self, scan_id: UUID) -> "ScanResult | None":
        """Retrieve a scan by ID."""
        ...

    @abstractmethod
    async def list_scans(self, limit: int = 50, offset: int = 0) -> list["ScanResult"]:
        """List recent scans with pagination."""
        ...

    @abstractmethod
    async def delete_scan(self, scan_id: UUID) -> bool:
        """Delete a scan record."""
        ...


class FindingRepository(ABC):
    """Repository for findings persistence."""

    @abstractmethod
    async def save_finding(self, finding: "Finding") -> None:
        """Persist a finding."""
        ...

    @abstractmethod
    async def get_findings_by_scan(self, scan_id: UUID) -> list["Finding"]:
        """Get all findings for a scan."""
        ...

    @abstractmethod
    async def get_findings_by_target(self, target_id: UUID) -> list["Finding"]:
        """Get all findings for a target."""
        ...


class TargetRepository(ABC):
    """Repository for target persistence."""

    @abstractmethod
    async def save_target(self, target: "Target") -> None:
        """Persist a target."""
        ...

    @abstractmethod
    async def get_target(self, target_id: UUID) -> "Target | None":
        """Retrieve a target by ID."""
        ...

    @abstractmethod
    async def list_targets(self) -> list["Target"]:
        """List all known targets."""
        ...


# ---------------------------------------------------------------------------
# Adapter Pattern: Reporter
# ---------------------------------------------------------------------------
class ScanReporter(ABC):
    """Interface for generating scan reports."""

    @abstractmethod
    async def generate_report(self, scan: "ScanResult", format: str = "html") -> bytes:
        """Generate a report in the specified format."""
        ...

    @abstractmethod
    async def export_findings(
        self, findings: list["Finding"], format: str = "json"
    ) -> bytes:
        """Export findings in the specified format."""
        ...


# ---------------------------------------------------------------------------
# Strategy Pattern: Report Format
# ---------------------------------------------------------------------------
class ReportExporter(ABC):
    """Strategy interface for different report export formats."""

    @abstractmethod
    async def export(
        self, scan: "ScanResult", findings: list["Finding"]
    ) -> bytes:
        """Export scan data to a specific format."""
        ...


# ---------------------------------------------------------------------------
# Configuration Loader
# ---------------------------------------------------------------------------
class ConfigurationLoader(ABC):
    """Interface for loading configuration."""

    @abstractmethod
    async def load_config(self, path: str) -> dict:
        """Load configuration from a path."""
        ...

    @abstractmethod
    async def validate_config(self, config: dict) -> bool:
        """Validate configuration schema."""
        ...


# ---------------------------------------------------------------------------
# Factory Pattern: Scanner Factory
# ---------------------------------------------------------------------------
class ScannerFactory(ABC):
    """Factory interface for creating scanner instances."""

    @abstractmethod
    def create_scanner(self, config: dict) -> "ScannerAdapter":
        """Create a scanner instance based on configuration."""
        ...


# ---------------------------------------------------------------------------
# Logger Service
# ---------------------------------------------------------------------------
class LoggerService(ABC):
    """Abstract logging service."""

    @abstractmethod
    def info(self, message: str, **kwargs) -> None:
        """Log an info message."""
        ...

    @abstractmethod
    def warning(self, message: str, **kwargs) -> None:
        """Log a warning message."""
        ...

    @abstractmethod
    def error(self, message: str, **kwargs) -> None:
        """Log an error message."""
        ...

    @abstractmethod
    def debug(self, message: str, **kwargs) -> None:
        """Log a debug message."""
        ...


# ---------------------------------------------------------------------------
# Discovery Service Interface
# ---------------------------------------------------------------------------
class DiscoveryService(ABC):
    """Interface for web crawling / discovery operations."""

    @abstractmethod
    async def discover(
        self, seed_url: str, max_depth: int = 2
    ) -> "DiscoveryResult":
        """Discover URLs from a seed URL."""
        ...

    @abstractmethod
    async def validate_scope(
        self, url: str, allowed_domains: list[str]
    ) -> bool:
        """Validate if a URL is within the allowed scope."""
        ...
