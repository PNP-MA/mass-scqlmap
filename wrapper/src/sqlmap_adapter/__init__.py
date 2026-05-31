"""SQLMap adapter layer — wraps SQLMap behind the Adapter pattern.

This package provides three adapters that encapsulate all direct
interaction with the SQLMap codebase:

* :class:`~wrapper.src.sqlmap_adapter.loader.SQLMapLoader` —
  discovers and imports the sqlmap Python package.
* :class:`~wrapper.src.sqlmap_adapter.runner.SQLMapRunner` —
  executes scans via sqlmap's REST API (``sqlmapapi.py``).
* :class:`~wrapper.src.sqlmap_adapter.mapper.SQLMapResultMapper` —
  maps raw scan results into :class:`~wrapper.src.core.models.models.Finding`
  domain objects.
"""

from __future__ import annotations

from wrapper.src.sqlmap_adapter.loader import SQLMapLoader
from wrapper.src.sqlmap_adapter.mapper import SQLMapResultMapper
from wrapper.src.sqlmap_adapter.runner import SQLMapRunner

__all__ = [
    "SQLMapLoader",
    "SQLMapResultMapper",
    "SQLMapRunner",
]
