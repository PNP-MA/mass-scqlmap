"""Base exporter strategy using the Strategy Pattern."""
from abc import ABC, abstractmethod
from wrapper.src.core.models.models import Finding, ScanResult


class BaseExporter(ABC):
    """Abstract base for all report exporters."""

    @abstractmethod
    async def export_scan(self, scan: ScanResult) -> bytes:
        """Export a full scan report."""
        ...

    @abstractmethod
    async def export_findings(self, findings: list[Finding]) -> bytes:
        """Export findings list."""
        ...

    @abstractmethod
    def format_name(self) -> str:
        """Get the format name (e.g., 'json', 'csv', 'html')."""
        ...
