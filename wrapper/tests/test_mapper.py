"""Tests for SQLMapResultMapper."""

from __future__ import annotations

from uuid import UUID, uuid4

from wrapper.src.core.models.models import RiskCategory
from wrapper.src.sqlmap_adapter.mapper import SQLMapResultMapper


class TestMapTaskToFindings:
    """Test mapping raw SQLMap data to Finding domain objects."""

    def setup_method(self):
        self.mapper = SQLMapResultMapper()
        self.scan_id = uuid4()
        # A minimal target-like object
        self.target = type("Target", (), {"id": uuid4(), "url": "https://example.com/page?id=1"})()

    def test_mapping_empty_data_returns_empty_list(self):
        """No 'data' key -> empty list."""
        result = self.mapper.map_task_to_findings({}, self.target, self.scan_id)
        assert result == []

    def test_mapping_data_is_empty_list(self):
        result = self.mapper.map_task_to_findings({"data": []}, self.target, self.scan_id)
        assert result == []

    def test_mapping_data_is_none(self):
        result = self.mapper.map_task_to_findings({"data": None}, self.target, self.scan_id)
        assert result == []

    def test_mapping_single_injection(self):
        task_data = {
            "data": [
                {
                    "status": 1,
                    "type": 1,
                    "value": [
                        {
                            "place": "GET",
                            "parameter": "id",
                            "data": {
                                "1": {
                                    "title": "Boolean-based blind",
                                    "payload": "1' AND '1'='1",
                                    "vector": "error in query",
                                }
                            },
                            "dbms": "MySQL",
                        }
                    ],
                }
            ]
        }
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 1
        f = findings[0]
        assert f.parameter == "id"
        assert f.technique == "B"
        assert f.payload == "1' AND '1'='1"
        assert f.dbms == "MySQL"
        assert f.evidence == "error in query"
        assert f.url == self.target.url
        assert f.scan_id == self.scan_id
        assert f.target_id == self.target.id
        assert f.risk_category == RiskCategory.MEDIUM  # B = blind = MEDIUM

    def test_mapping_multiple_injections(self):
        """Multiple injection entries produce multiple findings."""
        task_data = {
            "data": [
                {
                    "status": 1,
                    "type": 1,
                    "value": [
                        {
                            "place": "GET",
                            "parameter": "id",
                            "data": {"1": {"title": "Boolean", "payload": "1=1"}},
                            "dbms": "MySQL",
                        },
                        {
                            "place": "GET",
                            "parameter": "name",
                            "data": {"2": {"title": "Error-based", "payload": "1 OR 1=1"}},
                            "dbms": "PostgreSQL",
                        },
                    ],
                }
            ]
        }
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 2

    def test_mapping_single_item_transforms_to_list(self):
        """Single value item in the data list produces one finding."""
        task_data = {
            "data": [
                {
                    "status": 1,
                    "type": 1,
                    "value": [
                        {
                            "place": "GET",
                            "parameter": "id",
                            "data": {"2": {"title": "Error-based", "payload": "1' OR '1'='1"}},
                            "dbms": "MySQL",
                        }
                    ],
                }
            ]
        }
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 1

    def test_injection_without_dbms_falls_back(self):
        """When dbms is missing, finding dbms is None."""
        task_data = {
            "data": [
                {
                    "status": 1,
                    "type": 1,
                    "value": [
                        {
                            "place": "GET",
                            "parameter": "id",
                            "data": {
                                "5": {"title": "Time-based blind", "payload": "WAITFOR DELAY"}
                            },
                        }
                    ],
                }
            ]
        }
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 1
        assert findings[0].dbms is None  # no dbms -> None

    def test_injection_item_is_empty(self):
        """Empty items in data list are skipped (no 'type' == 1)."""
        task_data = {"data": [{}, {"2": None}]}
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 0

    def test_item_values_not_dicts_are_skipped(self):
        """Items without type=1 are skipped."""
        task_data = {
            "data": [
                {
                    "1": "not a dict",
                    "2": None,
                    "3": 42,
                }
            ]
        }
        findings = self.mapper.map_task_to_findings(task_data, self.target, self.scan_id)
        assert len(findings) == 0


class TestRiskClassification:
    """Verify risk classification for different techniques."""

    def setup_method(self):
        self.mapper = SQLMapResultMapper()

    def test_technique_b_returns_medium(self):
        result = self.mapper._classify_risk("B")
        assert result == RiskCategory.MEDIUM

    def test_technique_t_returns_medium(self):
        result = self.mapper._classify_risk("T")
        assert result == RiskCategory.MEDIUM

    def test_technique_u_returns_high(self):
        result = self.mapper._classify_risk("U")
        assert result == RiskCategory.HIGH

    def test_technique_e_returns_high(self):
        result = self.mapper._classify_risk("E")
        assert result == RiskCategory.HIGH

    def test_technique_s_returns_critical(self):
        result = self.mapper._classify_risk("S")
        assert result == RiskCategory.CRITICAL

    def test_technique_q_returns_high(self):
        result = self.mapper._classify_risk("Q")
        assert result == RiskCategory.HIGH

    def test_unknown_technique_returns_high(self):
        result = self.mapper._classify_risk("X")
        assert result == RiskCategory.HIGH

    def test_missing_technique_returns_high(self):
        result = self.mapper._classify_risk("")
        assert result == RiskCategory.HIGH

    def test_lowercase_technique(self):
        """Lowercase not recognized — falls through to HIGH."""
        result = self.mapper._classify_risk("b")
        assert result == RiskCategory.HIGH


class TestDescription:
    """Test description generation via _build_description."""

    def setup_method(self):
        self.mapper = SQLMapResultMapper()

    def test_description_with_dbms_and_payload(self):
        desc = self.mapper._build_description(
            "Error-based", "id", "MySQL", "1' OR '1'='1"
        )
        assert "Error-based" in desc
        assert "id" in desc
        assert "MySQL" in desc
        assert "1' OR '1'='1" in desc

    def test_description_without_dbms(self):
        desc = self.mapper._build_description(
            "Boolean-based blind", "id", "", ""
        )
        assert "Boolean-based blind" in desc
        assert "DBMS:" not in desc

    def test_description_with_unknown_dbms(self):
        desc = self.mapper._build_description(
            "Boolean-based blind", "id", "unknown", ""
        )
        assert "DBMS:" in desc
        assert "unknown" in desc

    def test_description_without_payload(self):
        desc = self.mapper._build_description(
            "Stacked queries", "id", "", ""
        )
        assert "Stacked queries" in desc
        assert "Payload:" not in desc

    def test_technique_map_unknown_key(self):
        desc = self.mapper._build_description(
            "Z", "x", "", ""
        )
        assert "Z" in desc

    def test_description_payload_truncated(self):
        long_payload = "A" * 500
        desc = self.mapper._build_description(
            "Boolean-based blind", "id", "", long_payload
        )
        assert len(desc) < 1000  # Payload truncated to 200 chars


class TestBuildFinding:
    """Test the internal _build_finding method."""

    def setup_method(self):
        self.mapper = SQLMapResultMapper()

    def test_empty_dict_returns_none(self):
        result = self.mapper._build_finding({}, "url", uuid4(), uuid4())
        assert result is None

    def test_missing_parameter_returns_none(self):
        result = self.mapper._build_finding(
            {"data": {"1": {"title": "test"}}}, "url", uuid4(), uuid4()
        )
        assert result is None

    def test_nested_data_block(self):
        injection = {
            "parameter": "id",
            "data": {
                "1": {
                    "title": "Boolean-based blind",
                    "payload": "1=1",
                    "vector": "evidence string",
                }
            },
            "dbms": "MySQL",
        }
        result = self.mapper._build_finding(
            injection, "http://example.com", uuid4(), uuid4()
        )
        assert result is not None
        assert result.parameter == "id"
        assert result.dbms == "MySQL"
        assert result.evidence == "evidence string"
        assert result.payload == "1=1"
        assert result.technique == "B"

    def test_no_data_block_returns_none(self):
        injection = {"parameter": "id"}
        result = self.mapper._build_finding(injection, "url", uuid4(), uuid4())
        assert result is None

    def test_empty_data_block_returns_none(self):
        injection = {"parameter": "id", "data": {}}
        result = self.mapper._build_finding(injection, "url", uuid4(), uuid4())
        assert result is None

    def test_non_dict_data_returns_none(self):
        injection = {"parameter": "id", "data": "not a dict"}
        result = self.mapper._build_finding(injection, "url", uuid4(), uuid4())
        assert result is None

    def test_with_technique_5_gives_technique_t(self):
        """Technique key '5' maps to 'T'."""
        injection = {
            "parameter": "id",
            "data": {
                "5": {"title": "Time-based blind", "payload": "WAITFOR DELAY"}
            },
        }
        result = self.mapper._build_finding(
            injection, "http://example.com", uuid4(), uuid4()
        )
        assert result is not None
        assert result.technique == "T"

    def test_dbms_list_joined(self):
        """DBMS as a list is joined into a comma-separated string."""
        injection = {
            "parameter": "id",
            "data": {"1": {"title": "Boolean", "payload": "1=1"}},
            "dbms": ["MySQL", "MariaDB"],
        }
        result = self.mapper._build_finding(
            injection, "http://example.com", uuid4(), uuid4()
        )
        assert result is not None
        assert result.dbms == "MySQL, MariaDB"
