"""Test interfaces - verify all ABCs cannot be instantiated directly."""

import pytest

from wrapper.src.core.interfaces.interfaces import (
    ConfigurationLoader,
    DiscoveryService,
    FindingRepository,
    LoggerService,
    ReportExporter,
    ScanProfileStrategy,
    ScanReporter,
    ScanRepository,
    ScannerAdapter,
    ScannerFactory,
    TargetProvider,
    TargetRepository,
)


class TestInterfacesAreAbstract:
    """Verify that abstract interfaces cannot be instantiated."""

    def test_scanner_adapter_abstract(self):
        with pytest.raises(TypeError):
            ScannerAdapter()

    def test_target_provider_abstract(self):
        with pytest.raises(TypeError):
            TargetProvider()

    def test_scan_repository_abstract(self):
        with pytest.raises(TypeError):
            ScanRepository()

    def test_finding_repository_abstract(self):
        with pytest.raises(TypeError):
            FindingRepository()

    def test_target_repository_abstract(self):
        with pytest.raises(TypeError):
            TargetRepository()

    def test_scan_reporter_abstract(self):
        with pytest.raises(TypeError):
            ScanReporter()

    def test_report_exporter_abstract(self):
        with pytest.raises(TypeError):
            ReportExporter()

    def test_scanner_factory_abstract(self):
        with pytest.raises(TypeError):
            ScannerFactory()

    def test_config_loader_abstract(self):
        with pytest.raises(TypeError):
            ConfigurationLoader()

    def test_logger_service_abstract(self):
        with pytest.raises(TypeError):
            LoggerService()

    def test_discovery_service_abstract(self):
        with pytest.raises(TypeError):
            DiscoveryService()

    def test_scan_profile_strategy_abstract(self):
        with pytest.raises(TypeError):
            ScanProfileStrategy()


class TestAbstractMethods:
    """Verify all abstract methods are defined on interfaces."""

    def test_scanner_adapter_methods(self):
        methods = ["initialize", "scan", "cancel_scan", "get_scan_status", "shutdown"]
        for m in methods:
            assert hasattr(ScannerAdapter, m)
            assert getattr(ScannerAdapter, m).__isabstractmethod__

    def test_target_provider_methods(self):
        methods = ["get_targets", "validate_target"]
        for m in methods:
            assert hasattr(TargetProvider, m)
            assert getattr(TargetProvider, m).__isabstractmethod__

    def test_scan_repository_methods(self):
        methods = ["save_scan", "get_scan", "list_scans", "delete_scan"]
        for m in methods:
            assert hasattr(ScanRepository, m)
            assert getattr(ScanRepository, m).__isabstractmethod__

    def test_finding_repository_methods(self):
        methods = ["save_finding", "get_findings_by_scan", "get_findings_by_target"]
        for m in methods:
            assert hasattr(FindingRepository, m)
            assert getattr(FindingRepository, m).__isabstractmethod__

    def test_target_repository_methods(self):
        methods = ["save_target", "get_target", "list_targets"]
        for m in methods:
            assert hasattr(TargetRepository, m)
            assert getattr(TargetRepository, m).__isabstractmethod__

    def test_scan_reporter_methods(self):
        methods = ["generate_report", "export_findings"]
        for m in methods:
            assert hasattr(ScanReporter, m)
            assert getattr(ScanReporter, m).__isabstractmethod__

    def test_report_exporter_methods(self):
        assert hasattr(ReportExporter, "export")
        assert ReportExporter.export.__isabstractmethod__

    def test_configuration_loader_methods(self):
        methods = ["load_config", "validate_config"]
        for m in methods:
            assert hasattr(ConfigurationLoader, m)
            assert getattr(ConfigurationLoader, m).__isabstractmethod__

    def test_scanner_factory_methods(self):
        assert hasattr(ScannerFactory, "create_scanner")
        assert ScannerFactory.create_scanner.__isabstractmethod__

    def test_logger_service_methods(self):
        methods = ["info", "warning", "error", "debug"]
        for m in methods:
            assert hasattr(LoggerService, m)
            assert getattr(LoggerService, m).__isabstractmethod__

    def test_discovery_service_interface_methods(self):
        methods = ["discover", "validate_scope"]
        for m in methods:
            assert hasattr(DiscoveryService, m)
            assert getattr(DiscoveryService, m).__isabstractmethod__

    def test_scan_profile_strategy_methods(self):
        assert hasattr(ScanProfileStrategy, "get_profile")
        assert ScanProfileStrategy.get_profile.__isabstractmethod__
