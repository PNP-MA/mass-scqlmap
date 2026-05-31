"""Maps SQLMap scan results to the wrapper's domain models."""

from __future__ import annotations

import logging
from typing import Any
from uuid import UUID, uuid4

from wrapper.src.core.models.models import Finding, RiskCategory

_logger = logging.getLogger(__name__)

# Maps SQLMap technique number to letter code
TECHNIQUE_MAP: dict[str, str] = {
    "1": "B",  # Boolean-based blind
    "2": "E",  # Error-based
    "3": "U",  # UNION query
    "4": "S",  # Stacked queries
    "5": "T",  # Time-based blind
    "6": "Q",  # Inline queries
}

TECHNIQUE_NAMES: dict[str, str] = {
    "1": "Boolean-based blind",
    "2": "Error-based",
    "3": "UNION query",
    "4": "Stacked queries",
    "5": "Time-based blind",
    "6": "Inline queries",
}


class SQLMapResultMapper:
    """Converts raw SQLMap REST API task output into Finding domain objects."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._logger = logger or _logger

    def map_task_to_findings(
        self,
        task_data: dict[str, Any],
        target: Any,
        scan_id: UUID,
    ) -> list[Finding]:
        """Map SQLMap task result data to Finding models.

        Handles the actual SQLMap REST API response format where
        ``data`` is a list of status/value objects.
        """
        findings: list[Finding] = []

        raw_data = task_data.get("data", [])
        if not raw_data or not isinstance(raw_data, list):
            return findings

        target_url: str = getattr(target, "url", "")
        target_id: UUID = getattr(target, "id", uuid4())

        for item in raw_data:
            if not isinstance(item, dict):
                continue
            # Only process type=1 (injection results)
            if item.get("type") != 1:
                continue

            value = item.get("value")
            if not isinstance(value, list):
                continue

            for injection in value:
                if not isinstance(injection, dict):
                    continue

                finding = self._build_finding(
                    injection, target_url, target_id, scan_id
                )
                if finding:
                    findings.append(finding)

        return findings

    def _build_finding(
        self,
        injection: dict[str, Any],
        target_url: str,
        target_id: UUID,
        scan_id: UUID,
    ) -> Finding | None:
        """Build a Finding from a single injection entry."""
        parameter = injection.get("parameter", "")
        if not parameter:
            return None

        data_block = injection.get("data", {})
        if not isinstance(data_block, dict) or not data_block:
            return None

        # Get the first technique key (e.g., "5" for time-based blind)
        tech_key = next(iter(data_block.keys()), "")
        tech_data = data_block.get(tech_key, {})
        if not isinstance(tech_data, dict):
            return None

        technique_letter = TECHNIQUE_MAP.get(tech_key, tech_key)
        technique_name = TECHNIQUE_NAMES.get(tech_key, tech_key)

        # Extract DBMS (can be a list or string)
        dbms_raw = injection.get("dbms", "")
        if isinstance(dbms_raw, list):
            dbms = ", ".join(str(d) for d in dbms_raw if d)
        else:
            dbms = str(dbms_raw) if dbms_raw else ""

        payload = tech_data.get("payload", "")
        title = tech_data.get("title", "")
        evidence = tech_data.get("vector", "")

        return Finding(
            id=uuid4(),
            scan_id=scan_id,
            target_id=target_id,
            url=target_url,
            parameter=parameter,
            payload=payload,
            technique=technique_letter,
            title=title or f"SQL Injection in parameter '{parameter}'",
            description=self._build_description(
                technique_name, parameter, dbms, payload
            ),
            risk_category=self._classify_risk(technique_letter),
            dbms=dbms or None,
            vulnerable=True,
            evidence=evidence,
        )

    @staticmethod
    def _classify_risk(technique: str) -> RiskCategory:
        if technique in ("B", "T"):
            return RiskCategory.MEDIUM
        if technique in ("U", "E"):
            return RiskCategory.HIGH
        if technique == "S":
            return RiskCategory.CRITICAL
        return RiskCategory.HIGH

    @staticmethod
    def _build_description(
        technique_name: str, parameter: str, dbms: str, payload: str
    ) -> str:
        parts = [
            f"SQL Injection ({technique_name}) discovered "
            f"in parameter '{parameter}'."
        ]
        if dbms:
            parts.append(f"DBMS: {dbms}.")
        if payload:
            parts.append(f"Payload: {payload[:200]}")
        return " ".join(parts)
