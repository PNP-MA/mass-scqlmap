"""Example test to verify the test suite is configured correctly."""


def test_import_core_models():
    """Verify core models can be imported."""
    from wrapper.src.core.models.models import (
        DiscoveryResult,
        Finding,
        HttpMethod,
        RiskCategory,
        ScanConfig,
        ScanProfile,
        ScanResult,
        ScanStatus,
        Target,
    )
    assert all([
        DiscoveryResult, Finding, HttpMethod, RiskCategory,
        ScanConfig, ScanProfile, ScanResult, ScanStatus, Target,
    ])


def test_import_exceptions():
    """Verify exceptions can be imported."""
    from wrapper.src.core.exceptions.exceptions import WrapperException
    assert WrapperException


def test_import_interfaces():
    """Verify interfaces can be imported."""
    from wrapper.src.core.interfaces.interfaces import (
        ScannerAdapter,
        TargetProvider,
        ScanRepository,
        FindingRepository,
        ScanReporter,
        ReportExporter,
        ScannerFactory,
        ConfigurationLoader,
        LoggerService,
        DiscoveryService,
        ScanProfileStrategy,
    )
    assert all([
        ScannerAdapter, TargetProvider, ScanRepository,
        FindingRepository, ScanReporter, ReportExporter,
        ScannerFactory, ConfigurationLoader, LoggerService,
        DiscoveryService, ScanProfileStrategy,
    ])


def test_import_services():
    """Verify services can be imported."""
    from wrapper.src.core.services.services import (
        ScannerService,
        DiscoveryService,
        ReportingService,
        SQLMapScannerFactory,
        ScanProfileFactory,
        StructuredLogger,
    )
    assert all([
        ScannerService, DiscoveryService, ReportingService,
        SQLMapScannerFactory, ScanProfileFactory, StructuredLogger,
    ])


def test_import_cli():
    """Verify CLI module can be imported."""
    from wrapper.src.cli.cli import CLI, main
    assert CLI
    assert callable(main)
