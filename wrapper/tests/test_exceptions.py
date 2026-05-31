"""Tests for the exception hierarchy.

All custom exceptions should inherit from ``WrapperException`` so that
callers can catch a single base type at the top level while still
having the granularity to handle specific error types.
"""

from __future__ import annotations

import pytest

from wrapper.src.core.exceptions.exceptions import (
    # Base
    WrapperException,
    # Configuration
    CLIError,
    ConfigFileNotFoundError,
    ConfigValidationError,
    ConfigurationError,
    MissingRequiredFieldError,
    # Discovery
    CrawlError,
    DiscoveryError,
    InvalidTargetURLError,
    RobotsExcludedError,
    # Reporting
    ExportError,
    ReportingError,
    TemplateNotFoundError,
    # SQLMap Adapter
    SQLMapAdapterError,
    SQLMapExecutionError,
    SQLMapImportError,
    SQLMapInitializationError,
    SQLMapNotFoundError,
    SQLMapTimeoutError,
    # Scan
    ScanAlreadyRunningError,
    ScanApprovalRequiredError,
    ScanCancelledError,
    ScanError,
    ScanFailedError,
    ScanNotFoundError,
    # Scope
    DomainNotAllowedError,
    ScopeValidationError,
    UnauthorizedTargetError,
    # Storage
    DatabaseConnectionError,
    RecordNotFoundError,
    StorageError,
    StorageWriteError,
    # CLI
    InvalidArgumentError,
)

# All exception classes that should be part of the hierarchy
ALL_EXCEPTIONS = [
    # Base
    WrapperException,
    # Configuration
    ConfigurationError,
    ConfigFileNotFoundError,
    ConfigValidationError,
    MissingRequiredFieldError,
    # Scan
    ScanError,
    ScanNotFoundError,
    ScanAlreadyRunningError,
    ScanCancelledError,
    ScanFailedError,
    ScanApprovalRequiredError,
    # SQLMap Adapter
    SQLMapAdapterError,
    SQLMapImportError,
    SQLMapInitializationError,
    SQLMapExecutionError,
    SQLMapTimeoutError,
    SQLMapNotFoundError,
    # Discovery
    DiscoveryError,
    CrawlError,
    InvalidTargetURLError,
    RobotsExcludedError,
    # Scope
    ScopeValidationError,
    DomainNotAllowedError,
    UnauthorizedTargetError,
    # Storage
    StorageError,
    DatabaseConnectionError,
    RecordNotFoundError,
    StorageWriteError,
    # Reporting
    ReportingError,
    ExportError,
    TemplateNotFoundError,
    # CLI
    CLIError,
    InvalidArgumentError,
]


class TestExceptionHierarchy:
    """Verify every custom exception inherits from WrapperException."""

    @pytest.mark.parametrize("exc_cls", ALL_EXCEPTIONS)
    def test_inherits_from_wrapper_exception(self, exc_cls):
        assert issubclass(exc_cls, WrapperException)

    def test_wrapper_exception_is_base(self):
        assert issubclass(WrapperException, Exception)

    def test_scan_exceptions_chain(self):
        assert issubclass(ScanNotFoundError, ScanError)
        assert issubclass(ScanAlreadyRunningError, ScanError)
        assert issubclass(ScanCancelledError, ScanError)
        assert issubclass(ScanFailedError, ScanError)
        assert issubclass(ScanApprovalRequiredError, ScanError)

    def test_sqlmap_exceptions_chain(self):
        assert issubclass(SQLMapImportError, SQLMapAdapterError)
        assert issubclass(SQLMapInitializationError, SQLMapAdapterError)
        assert issubclass(SQLMapExecutionError, SQLMapAdapterError)
        assert issubclass(SQLMapTimeoutError, SQLMapAdapterError)
        assert issubclass(SQLMapNotFoundError, SQLMapAdapterError)

    def test_discovery_exceptions_chain(self):
        assert issubclass(CrawlError, DiscoveryError)
        assert issubclass(InvalidTargetURLError, DiscoveryError)
        assert issubclass(RobotsExcludedError, DiscoveryError)

    def test_scope_exceptions_chain(self):
        assert issubclass(DomainNotAllowedError, ScopeValidationError)
        assert issubclass(UnauthorizedTargetError, ScopeValidationError)

    def test_storage_exceptions_chain(self):
        assert issubclass(DatabaseConnectionError, StorageError)
        assert issubclass(RecordNotFoundError, StorageError)
        assert issubclass(StorageWriteError, StorageError)

    def test_reporting_exceptions_chain(self):
        assert issubclass(ExportError, ReportingError)
        assert issubclass(TemplateNotFoundError, ReportingError)

    def test_config_exceptions_chain(self):
        assert issubclass(ConfigFileNotFoundError, ConfigurationError)
        assert issubclass(ConfigValidationError, ConfigurationError)
        assert issubclass(MissingRequiredFieldError, ConfigurationError)

    def test_cli_exceptions_chain(self):
        assert issubclass(InvalidArgumentError, CLIError)


class TestExceptionConstruction:
    """Verify exceptions can be constructed with messages and original exceptions."""

    def test_simple_message(self):
        exc = WrapperException("test error")
        assert str(exc) == "test error"

    def test_original_exception(self):
        original = ValueError("original error")
        exc = WrapperException("wrapped error", original=original)
        assert str(exc) == "wrapped error"
        assert exc.original is original

    def test_default_original_is_none(self):
        exc = WrapperException("test")
        assert exc.original is None

    def test_default_message_empty(self):
        exc = WrapperException()
        assert str(exc) == ""

    def test_scan_not_found_with_message(self):
        exc = ScanNotFoundError("Scan 123 not found")
        assert str(exc) == "Scan 123 not found"

    def test_catch_parent_type(self):
        """Specific exceptions can be caught by their parent type."""
        exc = SQLMapImportError("failed to import", original=ImportError("no module"))
        assert isinstance(exc, SQLMapAdapterError)
        assert isinstance(exc, WrapperException)
        assert isinstance(exc, Exception)

    def test_catch_scan_parent(self):
        exc = ScanAlreadyRunningError("already running")
        assert isinstance(exc, ScanError)
        assert isinstance(exc, WrapperException)

    def test_all_exception_types_constructible(self):
        """Every exception type can be constructed with a message."""
        for exc_cls in ALL_EXCEPTIONS:
            exc = exc_cls("test message")
            assert str(exc) == "test message"
            assert isinstance(exc, WrapperException)

    def test_all_exceptions_with_original(self):
        """Every exception type can wrap an original exception."""
        original = RuntimeError("root cause")
        for exc_cls in ALL_EXCEPTIONS:
            if exc_cls is WrapperException:
                continue  # already tested above
            exc = exc_cls("wrapped", original=original)
            assert exc.original is original
            assert isinstance(exc, WrapperException)
