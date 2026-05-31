"""Core data models for the SQLMap Orchestration Wrapper.

All models use Pydantic BaseModel for validation and serialization.
Enums and dataclasses used where appropriate for type safety.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Optional
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    """Status states for a scan lifecycle."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    APPROVED = "approved"
    REJECTED = "rejected"


class RiskCategory(str, Enum):
    """Severity classification for findings."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class HttpMethod(str, Enum):
    """HTTP methods supported for target requests."""

    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    DELETE = "DELETE"
    PATCH = "PATCH"
    OPTIONS = "OPTIONS"
    HEAD = "HEAD"


class ScanProfile(BaseModel):
    """Scan profile defining how a scan is performed.

    Controls SQLMap behaviour: techniques, intensity, concurrency,
    network tolerance, and evasions.
    """

    name: str = Field(..., description="Profile name")
    technique: str = Field(
        default="BEUSTQ",
        description="SQL injection techniques to use (B: Boolean-based blind, "
        "E: Error-based, U: Union query, S: Stacked queries, "
        "T: Time-based blind, Q: Inline queries)",
    )
    level: int = Field(
        default=1,
        ge=1,
        le=5,
        description="SQLMap level 1-5 (higher = more tests)",
    )
    risk: int = Field(
        default=1,
        ge=1,
        le=3,
        description="SQLMap risk 1-3 (higher = more dangerous tests)",
    )
    threads: int = Field(
        default=1,
        ge=1,
        le=10,
        description="Number of threads for concurrent requests",
    )
    delay: float = Field(
        default=0,
        ge=0,
        description="Delay between requests in seconds",
    )
    timeout: int = Field(
        default=30,
        ge=5,
        description="Timeout per request in seconds",
    )
    retries: int = Field(
        default=3,
        ge=0,
        description="Number of retries on connection failure",
    )
    random_agent: bool = Field(
        default=True,
        description="Use a random User-Agent header",
    )
    text_only: bool = Field(
        default=False,
        description="Compare pages based only on text content (ignore JS, CSS)",
    )
    cookies: Optional[str] = Field(
        default=None,
        description="HTTP cookies to include with requests",
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Additional HTTP headers",
    )
    tamper_scripts: list[str] = Field(
        default_factory=list,
        description="SQLMap tamper scripts to evade WAF filters",
    )
    proxy: Optional[str] = Field(
        default=None,
        description="Proxy URL (e.g. http://127.0.0.1:8080, socks5://127.0.0.1:1080)",
    )
    proxy_file: Optional[str] = Field(
        default=None,
        description="File containing list of proxies (one per line)",
    )
    auto_tamper: bool = Field(
        default=True,
        description="Auto-select tamper scripts based on detected DBMS/WAF",
    )
    check_forms: bool = Field(
        default=True,
        description="Automatically parse and test HTML form inputs (POST body parameters)",
    )
    check_headers: bool = Field(
        default=True,
        description="Test HTTP headers for injection (User-Agent, Referer, Cookie, etc.)",
    )


class Target(BaseModel):
    """Represents a single web target to scan.

    Captures the full request context including method, payload data,
    cookies, and the crawl metadata (source, depth).
    """

    id: UUID = Field(default_factory=uuid4, description="Unique target identifier")
    url: str = Field(..., description="Target URL to scan")
    method: HttpMethod = Field(
        default=HttpMethod.GET,
        description="HTTP method for the request",
    )
    data: Optional[str] = Field(
        default=None,
        description="POST data / request body",
    )
    cookie: Optional[str] = Field(default=None, description="Session cookie")
    params: list[str] = Field(
        default_factory=list,
        description="Specific parameters to test (empty = all)",
    )
    discovered_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="When this target was discovered",
    )
    source_url: Optional[str] = Field(
        default=None,
        description="URL from which this target was discovered (crawl parent)",
    )
    depth: int = Field(
        default=0,
        ge=0,
        description="Crawl depth level (0 = seed URL)",
    )


class Finding(BaseModel):
    """A single security finding discovered by a SQLMap scan.

    Records the vulnerable endpoint, injection technique, payload
    that triggered the vulnerability, and metadata about the DBMS.
    """

    id: UUID = Field(default_factory=uuid4, description="Unique finding identifier")
    scan_id: UUID = Field(..., description="Scan run that produced this finding")
    target_id: UUID = Field(..., description="Target that was found vulnerable")
    url: str = Field(..., description="Vulnerable URL")
    parameter: Optional[str] = Field(
        default=None,
        description="Vulnerable parameter name",
    )
    payload: Optional[str] = Field(
        default=None,
        description="Payload that triggered the vulnerability",
    )
    technique: Optional[str] = Field(
        default=None,
        description="SQL injection technique identifier (B/E/U/S/T/Q)",
    )
    title: str = Field(..., description="Short finding title")
    description: str = Field(
        default="",
        description="Detailed description of the finding",
    )
    risk_category: RiskCategory = Field(
        default=RiskCategory.MEDIUM,
        description="Severity classification",
    )
    dbms: Optional[str] = Field(
        default=None,
        description="Identified database management system",
    )
    os: Optional[str] = Field(
        default=None,
        description="Identified operating system of the target",
    )
    vulnerable: bool = Field(
        default=True,
        description="Whether the target is confirmed vulnerable",
    )
    evidence: Optional[str] = Field(
        default=None,
        description="Evidence string from SQLMap confirming the vulnerability",
    )
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="When this finding was created",
    )


class ScanConfig(BaseModel):
    """Complete configuration for a scan operation.

    Bundles a scan profile with the target list and authorization
    boundaries.  The ``dry_run`` flag allows validation without
    actually executing SQLMap.
    """

    id: UUID = Field(default_factory=uuid4, description="Unique config identifier")
    profile: ScanProfile = Field(..., description="Scan profile to apply")
    targets: list[Target] = Field(..., description="Targets to scan")
    authorized_domains: list[str] = Field(
        ...,
        description="Domain allowlist — targets outside these are rejected",
    )
    dry_run: bool = Field(
        default=False,
        description="If True, validate configuration only; do not scan",
    )
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="When this config was created",
    )


class ScanResult(BaseModel):
    """Complete result of a scan operation.

    Tracks scan lifecycle from PENDING through RUNNING to a terminal
    state (COMPLETED / FAILED / CANCELLED).  Holds all findings,
    timing information, logs, and arbitrary metadata.
    """

    id: UUID = Field(default_factory=uuid4, description="Unique scan result identifier")
    config_id: UUID = Field(..., description="ScanConfig that produced this result")
    status: ScanStatus = Field(
        default=ScanStatus.PENDING,
        description="Current scan status",
    )
    findings: list[Finding] = Field(
        default_factory=list,
        description="Findings discovered during the scan",
    )
    targets_scanned: int = Field(
        default=0,
        ge=0,
    )
    targets_total: int = Field(
        default=0,
        ge=0,
    )
    started_at: Optional[datetime] = Field(
        default=None,
        description="When the scan started executing",
    )
    completed_at: Optional[datetime] = Field(
        default=None,
        description="When the scan reached a terminal state",
    )
    error: Optional[str] = Field(
        default=None,
        description="Error message if the scan failed",
    )
    logs: list[str] = Field(
        default_factory=list,
        description="Scan log messages in chronological order",
    )
    metadata: dict[str, str] = Field(
        default_factory=dict,
        description="Arbitrary key-value metadata for extensibility",
    )


class DiscoveryResult(BaseModel):
    """Result of the web crawling / discovery phase.

    Records all targets found from a seed URL, crawl statistics,
    and any errors encountered during discovery.
    """

    id: UUID = Field(default_factory=uuid4, description="Unique discovery result identifier")
    seed_url: str = Field(..., description="Seed URL that discovery started from")
    discovered_targets: list[Target] = Field(
        default_factory=list,
        description="URLs discovered during crawling",
    )
    total_urls_visited: int = Field(default=0, ge=0)
    crawl_depth: int = Field(default=0, ge=0)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    error: Optional[str] = Field(
        default=None,
        description="Error message if discovery failed",
    )
    created_at: datetime = Field(
        default_factory=datetime.utcnow,
        description="When this result was created",
    )
