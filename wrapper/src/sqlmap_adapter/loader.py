"""SQLMap package loader - locates and imports sqlmap modules.

The :class:`SQLMapLoader` encapsulates discovery of the sqlmap Python package
from multiple sources (config path, site-packages, local directory) and
provides access to its key submodules for the adapter layer.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from wrapper.src.core.exceptions.exceptions import (
    SQLMapImportError,
    SQLMapNotFoundError,
)


class SQLMapLoader:
    """Locates and imports SQLMap Python modules.

    Discovery priority (highest to lowest):

    1. A configured *source_path* (from wrapper config)
    2. Python's installed packages (``import sqlmap``)
    3. A local ``sqlmap/`` directory relative to the project root

    Once found, :meth:`load_sqlmap` imports the module and its key
    submodules, keeping a reference for the adapter layer.
    """

    def __init__(self, source_path: str | None = None) -> None:
        self._source_path = source_path
        self._sqlmap_path: str | None = None
        self._sqlmap_module: Any = None
        self._initialized = False

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def find_sqlmap(self) -> str:
        """Resolve the absolute path to the sqlmap package directory.

        Raises
        ------
        SQLMapNotFoundError
            If sqlmap cannot be found through any of the configured
            discovery strategies.
        """
        # Priority 1: configured source_path
        path = self._resolve_source_path()
        if path is not None:
            return path

        # Priority 2: installed as Python package
        path = self._resolve_installed_package()
        if path is not None:
            return path

        # Priority 3: local sqlmap/ directory
        path = self._resolve_local_directory()
        if path is not None:
            return path

        raise SQLMapNotFoundError(
            "SQLMap not found. Set source_path in config, install the "
            "sqlmap package, or place it in a local sqlmap/ directory."
        )

    def load_sqlmap(self) -> Any:
        """Import and return the top-level ``sqlmap`` module.

        Prepends the resolved path to ``sys.path`` so that sqlmap's
        relative imports resolve correctly, then imports the key
        submodules used by the adapter layer.

        Returns
        -------
        module
            The imported ``sqlmap`` module.

        Raises
        ------
        SQLMapNotFoundError
            If the package directory cannot be found.
        SQLMapImportError
            If the import itself fails.
        """
        sqlmap_path = self.find_sqlmap()
        if sqlmap_path not in sys.path:
            sys.path.insert(0, sqlmap_path)

        try:
            import sqlmap  # type: ignore[import-untyped]
        except ImportError as exc:
            raise SQLMapImportError(
                f"Failed to import sqlmap from {sqlmap_path}: {exc}",
                original=exc,
            )

        self._sqlmap_module = sqlmap
        self._sqlmap_path = sqlmap_path

        # Pre-warm key submodule imports so callers don't need to
        # re-import them.  These are the modules the runner and mapper
        # rely on.
        try:
            from sqlmap.lib.core.option import init as _sqlmap_init  # noqa: F401
            from sqlmap.lib.controller.controller import start as _sqlmap_start  # noqa: F401
            from sqlmap.lib.core.data import conf  # noqa: F401
            from sqlmap.lib.core.data import kb  # noqa: F401
            from sqlmap.lib.core.enums import CONTENT_TYPE  # noqa: F401
        except ImportError as exc:
            raise SQLMapImportError(
                f"Failed to import sqlmap submodule: {exc}",
                original=exc,
            )

        self._initialized = True
        return sqlmap

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def is_loaded(self) -> bool:
        """``True`` once :meth:`load_sqlmap` has completed successfully."""
        return self._initialized

    def get_module_path(self) -> str | None:
        """Resolved sqlmap package directory, or ``None`` if not yet found."""
        if self._sqlmap_path is not None:
            return self._sqlmap_path
        try:
            return self.find_sqlmap()
        except SQLMapNotFoundError:
            return None

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _resolve_source_path(self) -> str | None:
        if not self._source_path:
            return None
        path = Path(self._source_path)
        # path points to the directory containing sqlmap.py
        if path.exists() and (path / "sqlmap.py").exists():
            return str(path.resolve())
        # path points to sqlmap.py itself
        if path.exists() and path.is_file() and path.name == "sqlmap.py":
            return str(path.parent.resolve())
        return None

    @staticmethod
    def _resolve_installed_package() -> str | None:
        try:
            import sqlmap  # type: ignore[import-untyped]
            return str(Path(sqlmap.__file__).parent.resolve())  # type: ignore[arg-type]
        except ImportError:
            return None

    @staticmethod
    def _resolve_local_directory() -> str | None:
        local_path = Path("sqlmap")
        if local_path.exists() and (local_path / "sqlmap.py").exists():
            return str(local_path.resolve())
        return None
