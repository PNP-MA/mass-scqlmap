"""Tamper script management for automatic WAF/DBMS-based evasion."""
from __future__ import annotations

from wrapper.src.core.models.models import ScanProfile


class TamperScriptManager:
    """Manages automatic selection of SQLMap tamper scripts.

    Provides DBMS-specific and WAF-specific tamper script recommendations,
    and can auto-detect the best tamper scripts based on target information.
    """

    # DBMS-specific tamper scripts
    DBMS_TAMPERS: dict[str, list[str]] = {
        "mysql": [
            "space2mysqlblank",
            "space2mysqldash",
            "between",
            "randomcase",
            "ifnull2ifisnull",
        ],
        "mssql": [
            "space2mssqlblank",
            "space2mssqlhash",
            "sp_password",
            "between",
            "randomcase",
        ],
        "oracle": [
            "substring2leftright",
            "greatest",
            "between",
        ],
        "postgresql": [
            "between",
            "randomcase",
            "greatest",
        ],
        "sqlite": [
            "between",
            "randomcase",
        ],
        "access": [
            "between",
        ],
        "firebird": [
            "substring2leftright",
        ],
        "sybase": [
            "between",
        ],
        "sap max db": [
            "between",
        ],
    }

    # WAF-specific tamper scripts
    WAF_TAMPERS: dict[str, list[str]] = {
        "cloudflare": [
            "xforwardedfor",
            "between",
            "randomcase",
            "space2comment",
        ],
        "modsecurity": [
            "modsecurityversioned",
            "modsecurityzeroversioned",
            "space2comment",
            "randomcase",
        ],
        "bluecoat": [
            "bluecoat",
            "space2comment",
            "dunion",
        ],
        "barracuda": [
            "between",
            "randomcase",
        ],
        "f5 bigip": [
            "space2comment",
            "randomcase",
        ],
        "imperva": [
            "between",
            "chardoubleencode",
        ],
        "sucuri": [
            "space2comment",
            "between",
        ],
        "varnish": [
            "varnish",
            "space2comment",
        ],
        "webappsecure": [
            "between",
            "randomcase",
            "modsecurityversioned",
        ],
        "wordfence": [
            "space2comment",
            "randomcase",
        ],
        "generic": [
            "between",
            "randomcase",
            "commentbeforeparentheses",
            "multiplespaces",
            "space2comment",
        ],
    }

    # Common WAF signatures for probing
    WAF_SIGNATURES: dict[str, list[str]] = {
        "cloudflare": ["cloudflare", "__cfuid", "cf-ray"],
        "modsecurity": ["mod_security", "modsecurity", "not acceptable"],
        "bluecoat": ["bluecoat", "sgos", "proxy-sg"],
        "barracuda": ["barracuda", "barra"],
        "f5 bigip": ["bigip", "f5"],
        "imperva": ["imperva", "incapsula"],
        "sucuri": ["sucuri", "cloudproxy"],
        "varnish": ["varnish"],
    }

    @classmethod
    def get_tampers_for_dbms(cls, dbms: str | None) -> list[str]:
        """Get recommended tamper scripts for a detected DBMS."""
        if not dbms:
            return []

        dbms_lower = dbms.lower().strip()

        # Check for partial matches
        for key, tampers in cls.DBMS_TAMPERS.items():
            if key in dbms_lower or dbms_lower in key:
                return list(tampers)

        return []

    @classmethod
    def get_tampers_for_waf(cls, waf_name: str | None) -> list[str]:
        """Get recommended tamper scripts for a detected WAF."""
        if not waf_name:
            return list(cls.WAF_TAMPERS.get("generic", []))

        waf_lower = waf_name.lower().strip()

        for key, tampers in cls.WAF_TAMPERS.items():
            if key in waf_lower or waf_lower in key:
                return list(tampers)

        # Fall back to generic WAF bypass
        return list(cls.WAF_TAMPERS.get("generic", []))

    @classmethod
    def get_combined_tampers(
        cls,
        dbms: str | None = None,
        waf: str | None = None,
        extra: list[str] | None = None,
    ) -> list[str]:
        """Get combined tamper scripts for DBMS + WAF.

        Merges and deduplicates recommendations from both sources.
        """
        result = []

        if waf:
            result.extend(cls.get_tampers_for_waf(waf))

        if dbms:
            result.extend(cls.get_tampers_for_dbms(dbms))

        if extra:
            result.extend(extra)

        # Deduplicate while preserving order
        seen = set()
        unique = []
        for item in result:
            if item not in seen:
                seen.add(item)
                unique.append(item)

        return unique

    @classmethod
    def is_cloudflare_protected(cls, headers: dict[str, str]) -> bool:
        """Check if response headers indicate Cloudflare protection."""
        headers_lower = {k.lower(): v.lower() for k, v in headers.items()}
        return any(
            sig in str(headers_lower)
            for sig in cls.WAF_SIGNATURES.get("cloudflare", [])
        )

    @classmethod
    def detect_waf_from_headers(cls, headers: dict[str, str]) -> str | None:
        """Detect WAF type from HTTP response headers."""
        if not headers:
            return None

        headers_str = str({k.lower(): v.lower() for k, v in headers.items()})

        for waf_name, signatures in cls.WAF_SIGNATURES.items():
            if any(sig in headers_str for sig in signatures):
                return waf_name

        return None

    @classmethod
    def build_profile_tampers(
        cls,
        profile: ScanProfile,
        dbms: str | None = None,
        waf: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> list[str]:
        """Build the final list of tamper scripts for a scan profile.

        If auto_tamper is enabled on the profile, automatically selects
        appropriate tamper scripts based on DBMS and WAF detection.
        If the profile already has tamper_scripts specified, uses those instead.
        """
        # If profile has explicit tamper scripts, respect those
        if profile.tamper_scripts and not profile.auto_tamper:
            return list(profile.tamper_scripts)

        # If auto_tamper is enabled or no tamper scripts specified
        detected_waf = waf
        if headers and not detected_waf:
            detected_waf = cls.detect_waf_from_headers(headers)

        # Get auto-recommended tampers
        auto_tampers = cls.get_combined_tampers(dbms=dbms, waf=detected_waf)

        # If profile has base tamper scripts, add them as extras
        if profile.tamper_scripts and profile.auto_tamper:
            return cls.get_combined_tampers(
                dbms=dbms,
                waf=detected_waf,
                extra=list(profile.tamper_scripts),
            )

        return auto_tampers


__all__ = ["TamperScriptManager"]
