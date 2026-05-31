"""Discovery module — crawlers, scope validation, and target provisioning."""

from wrapper.src.discovery.crawler import Crawler
from wrapper.src.discovery.scope_validator import ScopeValidator
from wrapper.src.discovery.target_provider import TargetProvider

__all__ = [
    "Crawler",
    "ScopeValidator",
    "TargetProvider",
]
