"""Interfaces package for the SQLMap wrapper.

Exposes all abstract base classes (Adapter, Repository, Strategy, Factory patterns).
"""

from .interfaces import (
    ScanProfileStrategy,
    ScannerAdapter,
    TargetProvider,
    ScanRepository,
    FindingRepository,
    TargetRepository,
    ScanReporter,
    ReportExporter,
    ConfigurationLoader,
    ScannerFactory,
    LoggerService,
    DiscoveryService,
)

__all__ = [
    "ScanProfileStrategy",
    "ScannerAdapter",
    "TargetProvider",
    "ScanRepository",
    "FindingRepository",
    "TargetRepository",
    "ScanReporter",
    "ReportExporter",
    "ConfigurationLoader",
    "ScannerFactory",
    "LoggerService",
    "DiscoveryService",
]
