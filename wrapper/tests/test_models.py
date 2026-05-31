"""Tests for data models."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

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


# ===================================================================
# Target
# ===================================================================

class TestTarget:
    def test_create_valid(self):
        t = Target(url="https://example.com/test?id=1")
        assert t.url == "https://example.com/test?id=1"
        assert t.method == HttpMethod.GET
        assert isinstance(t.id, UUID)
        assert t.params == []
        assert t.depth == 0
        assert isinstance(t.discovered_at, datetime)

    def test_create_with_all_fields(self):
        tid = uuid4()
        now = datetime.utcnow()
        t = Target(
            id=tid,
            url="https://example.com/post",
            method=HttpMethod.POST,
            data="foo=bar",
            cookie="session=abc",
            params=["foo"],
            discovered_at=now,
            source_url="https://example.com",
            depth=2,
        )
        assert t.id == tid
        assert t.url == "https://example.com/post"
        assert t.method == HttpMethod.POST
        assert t.data == "foo=bar"
        assert t.cookie == "session=abc"
        assert t.params == ["foo"]
        assert t.discovered_at == now
        assert t.source_url == "https://example.com"
        assert t.depth == 2

    def test_empty_url_accepted_by_pydantic(self):
        """Pydantic does not validate non-empty string by default for str fields."""
        t = Target(url="")
        assert t.url == ""

    def test_depth_cannot_be_negative(self):
        with pytest.raises(ValidationError):
            Target(url="https://example.com", depth=-1)

    def test_method_enum_values(self):
        assert HttpMethod.GET == "GET"
        assert HttpMethod.POST == "POST"
        assert HttpMethod.PUT == "PUT"
        assert HttpMethod.DELETE == "DELETE"
        assert HttpMethod.PATCH == "PATCH"
        assert HttpMethod.OPTIONS == "OPTIONS"
        assert HttpMethod.HEAD == "HEAD"

    def test_serialization(self, sample_target):
        d = sample_target.model_dump()
        assert d["url"] == "https://example.com/page.php?id=1"
        assert d["method"] == "GET"
        assert d["depth"] == 0

    def test_deserialization(self):
        data = {
            "url": "https://example.com/test",
            "method": "POST",
            "data": "a=1",
        }
        t = Target(**data)
        assert t.url == "https://example.com/test"
        assert t.method == HttpMethod.POST
        assert t.data == "a=1"


# ===================================================================
# ScanProfile
# ===================================================================

class TestScanProfile:
    def test_create_valid(self):
        p = ScanProfile(name="test")
        assert p.name == "test"
        assert p.technique == "BEUSTQ"
        assert p.level == 1
        assert p.risk == 1
        assert p.threads == 1
        assert p.delay == 0
        assert p.timeout == 30
        assert p.retries == 3
        assert p.random_agent is True
        assert p.text_only is False
        assert p.cookies is None
        assert p.headers == {}
        assert p.tamper_scripts == []

    def test_create_with_all_fields(self, sample_profile):
        assert sample_profile.name == "test-profile"
        assert sample_profile.technique == "BEUSTQ"
        assert sample_profile.level == 1
        assert sample_profile.risk == 1
        assert sample_profile.threads == 2

    def test_level_bounds(self):
        ScanProfile(name="min", level=1, risk=1)
        ScanProfile(name="max", level=5, risk=3, threads=10)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", level=0)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", level=6)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", risk=0)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", risk=4)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", threads=0)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", threads=11)

    def test_delay_timeout_retries_bounds(self):
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", delay=-1)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", timeout=4)
        with pytest.raises(ValidationError):
            ScanProfile(name="bad", retries=-1)

    def test_headers_default_factory(self):
        p = ScanProfile(name="test")
        assert p.headers == {}
        p.headers["X-Custom"] = "val"
        assert p.headers["X-Custom"] == "val"

    def test_serialization(self):
        p = ScanProfile(name="p1", level=3, risk=2, threads=4)
        d = p.model_dump()
        assert d["name"] == "p1"
        assert d["level"] == 3
        assert d["risk"] == 2
        assert d["threads"] == 4


# ===================================================================
# Finding
# ===================================================================

class TestFinding:
    def test_create_valid(self, sample_finding):
        assert isinstance(sample_finding.id, UUID)
        assert isinstance(sample_finding.scan_id, UUID)
        assert isinstance(sample_finding.target_id, UUID)
        assert sample_finding.risk_category == RiskCategory.HIGH
        assert sample_finding.vulnerable is True
        assert isinstance(sample_finding.created_at, datetime)

    def test_default_risk_category(self):
        f = Finding(
            scan_id=uuid4(),
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
        )
        assert f.risk_category == RiskCategory.MEDIUM

    def test_default_vulnerable(self):
        f = Finding(
            scan_id=uuid4(),
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
        )
        assert f.vulnerable is True

    def test_description_defaults_to_empty(self):
        f = Finding(
            scan_id=uuid4(),
            target_id=uuid4(),
            url="https://example.com",
            title="Test",
        )
        assert f.description == ""

    def test_all_risk_categories(self):
        for rc in RiskCategory:
            f = Finding(
                scan_id=uuid4(),
                target_id=uuid4(),
                url="https://example.com",
                title="Test",
                risk_category=rc,
            )
            assert f.risk_category == rc

    def test_serialization(self, sample_finding):
        d = sample_finding.model_dump()
        assert d["title"] == "SQL Injection in parameter 'id'"
        assert d["risk_category"] == "high"
        assert d["vulnerable"] is True

    def test_invalid_no_url(self):
        with pytest.raises(ValidationError):
            Finding(scan_id=uuid4(), target_id=uuid4(), title="Test")


# ===================================================================
# ScanConfig
# ===================================================================

class TestScanConfig:
    def test_create_valid(self, sample_scan_config):
        assert isinstance(sample_scan_config.id, UUID)
        assert sample_scan_config.dry_run is False
        assert len(sample_scan_config.targets) == 2
        assert "example.com" in sample_scan_config.authorized_domains
        assert isinstance(sample_scan_config.profile, ScanProfile)

    def test_dry_run_default(self, sample_targets, sample_profile):
        config = ScanConfig(
            profile=sample_profile,
            targets=sample_targets,
            authorized_domains=["example.com"],
        )
        assert config.dry_run is False

    def test_missing_profile_raises(self):
        with pytest.raises(ValidationError):
            ScanConfig(targets=[], authorized_domains=[])

    def test_missing_targets_raises(self, sample_profile):
        with pytest.raises(ValidationError):
            ScanConfig(profile=sample_profile, authorized_domains=["example.com"])

    def test_missing_authorized_domains_raises(self, sample_profile, sample_targets):
        with pytest.raises(ValidationError):
            ScanConfig(profile=sample_profile, targets=sample_targets)


# ===================================================================
# ScanResult
# ===================================================================

class TestScanResult:
    def test_create_valid(self, sample_scan_result):
        assert isinstance(sample_scan_result.id, UUID)
        assert sample_scan_result.status == ScanStatus.COMPLETED
        assert len(sample_scan_result.findings) == 2
        assert sample_scan_result.targets_scanned == 3
        assert sample_scan_result.targets_total == 5

    def test_default_status(self):
        r = ScanResult(config_id=uuid4())
        assert r.status == ScanStatus.PENDING
        assert r.findings == []
        assert r.targets_scanned == 0
        assert r.targets_total == 0
        assert r.logs == []
        assert r.metadata == {}
        assert r.started_at is None
        assert r.completed_at is None
        assert r.error is None

    def test_non_negative_targets(self):
        with pytest.raises(ValidationError):
            ScanResult(config_id=uuid4(), targets_scanned=-1)
        with pytest.raises(ValidationError):
            ScanResult(config_id=uuid4(), targets_total=-1)

    def test_empty_findings(self):
        r = ScanResult(
            config_id=uuid4(),
            status=ScanStatus.COMPLETED,
        )
        assert len(r.findings) == 0

    def test_with_error(self):
        r = ScanResult(
            config_id=uuid4(),
            status=ScanStatus.FAILED,
            error="Something went wrong",
        )
        assert r.error == "Something went wrong"
        assert r.status == ScanStatus.FAILED

    def test_serialization(self, sample_scan_result):
        d = sample_scan_result.model_dump()
        assert d["status"] == "completed"
        assert d["targets_scanned"] == 3
        assert len(d["findings"]) == 2
        assert d["metadata"]["target"] == "example.com"


# ===================================================================
# DiscoveryResult
# ===================================================================

class TestDiscoveryResult:
    def test_create_valid(self, sample_discovery_result):
        assert sample_discovery_result.seed_url == "https://example.com"
        assert sample_discovery_result.total_urls_visited == 10
        assert sample_discovery_result.crawl_depth == 2
        assert sample_discovery_result.duration_seconds == 5.5
        assert sample_discovery_result.error is None
        assert isinstance(sample_discovery_result.created_at, datetime)

    def test_defaults(self):
        r = DiscoveryResult(seed_url="https://example.com")
        assert r.discovered_targets == []
        assert r.total_urls_visited == 0
        assert r.crawl_depth == 0
        assert r.duration_seconds == 0.0
        assert r.error is None

    def test_non_negative_fields(self):
        with pytest.raises(ValidationError):
            DiscoveryResult(seed_url="https://example.com", total_urls_visited=-1)
        with pytest.raises(ValidationError):
            DiscoveryResult(seed_url="https://example.com", crawl_depth=-1)
        with pytest.raises(ValidationError):
            DiscoveryResult(seed_url="https://example.com", duration_seconds=-1.0)

    def test_with_error(self):
        r = DiscoveryResult(
            seed_url="https://example.com",
            error="Connection refused",
        )
        assert r.error == "Connection refused"

    def test_serialization(self, sample_discovery_result):
        d = sample_discovery_result.model_dump()
        assert d["seed_url"] == "https://example.com"
        assert len(d["discovered_targets"]) == 2


# ===================================================================
# Enums
# ===================================================================

class TestScanStatus:
    def test_values(self):
        assert ScanStatus.PENDING.value == "pending"
        assert ScanStatus.RUNNING.value == "running"
        assert ScanStatus.COMPLETED.value == "completed"
        assert ScanStatus.FAILED.value == "failed"
        assert ScanStatus.CANCELLED.value == "cancelled"
        assert ScanStatus.APPROVED.value == "approved"
        assert ScanStatus.REJECTED.value == "rejected"

    def test_from_string(self):
        assert ScanStatus("completed") == ScanStatus.COMPLETED
        assert ScanStatus("pending") == ScanStatus.PENDING


class TestRiskCategory:
    def test_values(self):
        assert RiskCategory.CRITICAL.value == "critical"
        assert RiskCategory.HIGH.value == "high"
        assert RiskCategory.MEDIUM.value == "medium"
        assert RiskCategory.LOW.value == "low"
        assert RiskCategory.INFO.value == "info"

    def test_from_string(self):
        assert RiskCategory("critical") == RiskCategory.CRITICAL
        assert RiskCategory("low") == RiskCategory.LOW


# ===================================================================
# Cross-model integration
# ===================================================================

class TestModelIntegration:
    def test_scan_with_findings_roundtrip(self, sample_scan_result):
        """Verify findings are properly nested in a scan result."""
        scan = sample_scan_result
        assert all(f.scan_id == scan.id for f in scan.findings)
        assert len(scan.findings) == 2

        # Verify risk categories
        categories = {f.risk_category for f in scan.findings}
        assert RiskCategory.HIGH in categories
        assert RiskCategory.CRITICAL in categories

    def test_scanconfig_with_targets_and_profile(self, sample_scan_config, sample_targets, sample_profile):
        """Verify ScanConfig bundles profile and targets."""
        config = sample_scan_config
        assert config.profile.name == "test-profile"
        assert len(config.targets) == len(sample_targets)
        assert config.authorized_domains == ["example.com"]
