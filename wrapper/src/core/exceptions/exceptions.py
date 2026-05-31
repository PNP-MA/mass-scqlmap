"""Custom exception hierarchy for the SQLMap Orchestration Wrapper."""


class WrapperException(Exception):
    """Base exception for all wrapper exceptions."""

    def __init__(self, message: str = "", original: Exception | None = None):
        self.original = original
        super().__init__(message)


# --- Configuration Exceptions ---
class ConfigurationError(WrapperException):
    """Base for configuration errors."""


class ConfigFileNotFoundError(ConfigurationError):
    """Configuration file not found."""


class ConfigValidationError(ConfigurationError):
    """Configuration validation failed."""


class MissingRequiredFieldError(ConfigurationError):
    """Required configuration field is missing."""


# --- Scan Exceptions ---
class ScanError(WrapperException):
    """Base for scan-related errors."""


class ScanNotFoundError(ScanError):
    """Scan not found."""


class ScanAlreadyRunningError(ScanError):
    """Scan is already running."""


class ScanCancelledError(ScanError):
    """Scan was cancelled."""


class ScanFailedError(ScanError):
    """Scan execution failed."""


class ScanApprovalRequiredError(ScanError):
    """Scan requires approval before execution."""


# --- SQLMap Adapter Exceptions ---
class SQLMapAdapterError(WrapperException):
    """Base for SQLMap adapter errors."""


class SQLMapImportError(SQLMapAdapterError):
    """Failed to import SQLMap module."""


class SQLMapInitializationError(SQLMapAdapterError):
    """Failed to initialize SQLMap."""


class SQLMapExecutionError(SQLMapAdapterError):
    """SQLMap execution failed."""


class SQLMapTimeoutError(SQLMapAdapterError):
    """SQLMap scan timed out."""


class SQLMapNotFoundError(SQLMapAdapterError):
    """SQLMap package not found."""


# --- Discovery Exceptions ---
class DiscoveryError(WrapperException):
    """Base for discovery-related errors."""


class CrawlError(DiscoveryError):
    """Web crawling failed."""


class InvalidTargetURLError(DiscoveryError):
    """Target URL is invalid."""


class RobotsExcludedError(DiscoveryError):
    """URL excluded by robots.txt."""


# --- Scope Validation Exceptions ---
class ScopeValidationError(WrapperException):
    """Base for scope validation errors."""


class DomainNotAllowedError(ScopeValidationError):
    """Domain is not in the allowed list."""


class UnauthorizedTargetError(ScopeValidationError):
    """Target is not authorized for scanning."""


# --- Storage Exceptions ---
class StorageError(WrapperException):
    """Base for storage errors."""


class DatabaseConnectionError(StorageError):
    """Database connection failed."""


class RecordNotFoundError(StorageError):
    """Record not found in storage."""


class StorageWriteError(StorageError):
    """Failed to write to storage."""


# --- Reporting Exceptions ---
class ReportingError(WrapperException):
    """Base for reporting errors."""


class ExportError(ReportingError):
    """Report export failed."""


class TemplateNotFoundError(ReportingError):
    """Report template not found."""


# --- CLI Exceptions ---
class CLIError(WrapperException):
    """Base for CLI errors."""


class InvalidArgumentError(CLIError):
    """Invalid CLI argument provided."""
