"""Exception hierarchy for the SQLMap Orchestration Wrapper."""

from .exceptions import (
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
    # Scope Validation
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
)

__all__ = [
    # Base
    "WrapperException",
    # Configuration
    "ConfigurationError",
    "ConfigFileNotFoundError",
    "ConfigValidationError",
    "MissingRequiredFieldError",
    # Scan
    "ScanError",
    "ScanNotFoundError",
    "ScanAlreadyRunningError",
    "ScanCancelledError",
    "ScanFailedError",
    "ScanApprovalRequiredError",
    # SQLMap Adapter
    "SQLMapAdapterError",
    "SQLMapImportError",
    "SQLMapInitializationError",
    "SQLMapExecutionError",
    "SQLMapTimeoutError",
    "SQLMapNotFoundError",
    # Discovery
    "DiscoveryError",
    "CrawlError",
    "InvalidTargetURLError",
    "RobotsExcludedError",
    # Scope Validation
    "ScopeValidationError",
    "DomainNotAllowedError",
    "UnauthorizedTargetError",
    # Storage
    "StorageError",
    "DatabaseConnectionError",
    "RecordNotFoundError",
    "StorageWriteError",
    # Reporting
    "ReportingError",
    "ExportError",
    "TemplateNotFoundError",
    # CLI
    "CLIError",
    "InvalidArgumentError",
]
