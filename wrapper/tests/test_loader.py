"""Tests for SQLMapLoader."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from wrapper.src.core.exceptions.exceptions import (
    SQLMapImportError,
    SQLMapNotFoundError,
)
from wrapper.src.sqlmap_adapter.loader import SQLMapLoader


class TestFindSQLMap:
    """Test the find_sqlmap() resolution strategy."""

    def test_find_raises_not_found_when_nothing_available(self):
        """When no source_path, no installed package, no local dir, raise."""
        loader = SQLMapLoader(source_path=None)
        with (
            patch.object(loader, "_resolve_source_path", return_value=None),
            patch.object(loader, "_resolve_installed_package", return_value=None),
            patch.object(loader, "_resolve_local_directory", return_value=None),
        ):
            with pytest.raises(SQLMapNotFoundError):
                loader.find_sqlmap()

    def test_find_uses_source_path_first(self, tmp_path: Path):
        """Priority 1: configured source_path."""
        sqlmap_dir = tmp_path / "sqlmap_src"
        sqlmap_dir.mkdir()
        (sqlmap_dir / "sqlmap.py").write_text("# fake sqlmap")

        loader = SQLMapLoader(source_path=str(sqlmap_dir))
        result = loader.find_sqlmap()
        assert result == str(sqlmap_dir.resolve())

    def test_find_source_path_points_to_sqlmap_py(self, tmp_path: Path):
        """source_path can point directly to sqlmap.py."""
        sqlmap_py = tmp_path / "sqlmap.py"
        sqlmap_py.write_text("# fake sqlmap")

        loader = SQLMapLoader(source_path=str(sqlmap_py))
        result = loader.find_sqlmap()
        assert result == str(tmp_path.resolve())

    def test_find_source_path_invalid_returns_none(self, tmp_path: Path):
        """Invalid source_path falls through."""
        loader = SQLMapLoader(source_path=str(tmp_path / "nonexistent"))
        result = loader._resolve_source_path()
        assert result is None

    def test_find_installed_package(self):
        """Priority 2: installed as Python package."""
        loader = SQLMapLoader()
        with patch.dict("sys.modules", {}):
            # Patch __import__ to return a fake module
            fake_module = MagicMock()
            fake_module.__file__ = "/usr/lib/python3.11/site-packages/sqlmap/__init__.py"
            with patch("builtins.__import__", return_value=fake_module):
                result = loader._resolve_installed_package()
                assert result == str(Path("/usr/lib/python3.11/site-packages/sqlmap").resolve())

    def test_find_installed_package_not_found(self):
        """When sqlmap is not installed, return None."""
        loader = SQLMapLoader()
        with patch("builtins.__import__", side_effect=ImportError("no module named sqlmap")):
            result = loader._resolve_installed_package()
            assert result is None

    def test_find_local_directory(self, tmp_path: Path, monkeypatch):
        """Priority 3: local sqlmap/ directory."""
        (tmp_path / "sqlmap").mkdir()
        (tmp_path / "sqlmap" / "sqlmap.py").write_text("# fake")
        monkeypatch.chdir(tmp_path)
        loader = SQLMapLoader()
        result = loader._resolve_local_directory()
        assert result == str((tmp_path / "sqlmap").resolve())

    def test_find_local_directory_not_found(self):
        """No local sqlmap/ directory returns None."""
        loader = SQLMapLoader()
        with patch.object(Path, "exists", return_value=False):
            result = loader._resolve_local_directory()
            assert result is None

    def test_find_source_path_not_exists(self):
        """source_path that doesn't exist returns None."""
        loader = SQLMapLoader(source_path="/nonexistent/path")
        assert loader._resolve_source_path() is None

    def test_find_source_path_no_sqlmap_py(self, tmp_path: Path):
        """source_path without sqlmap.py returns None."""
        d = tmp_path / "empty_dir"
        d.mkdir()
        loader = SQLMapLoader(source_path=str(d))
        assert loader._resolve_source_path() is None


class TestLoadSQLMap:
    """Test the load_sqlmap() method."""

    def test_load_sqlmap_success(self):
        """Successfully load sqlmap module."""
        loader = SQLMapLoader()
        fake_module = MagicMock()
        fake_module.__file__ = "/fake/sqlmap/__init__.py"

        # Create a fake submodule hierarchy that load_sqlmap tries to import
        fake_lib_core_option = MagicMock()
        fake_lib_controller = MagicMock()
        fake_lib_core_data = MagicMock()
        fake_lib_core_enums = MagicMock()

        # Register all fake submodules in sys.modules so the import chain works
        submodule_paths = {
            "sqlmap": fake_module,
            "sqlmap.lib": MagicMock(),
            "sqlmap.lib.core": MagicMock(),
            "sqlmap.lib.core.option": fake_lib_core_option,
            "sqlmap.lib.controller": MagicMock(),
            "sqlmap.lib.controller.controller": fake_lib_controller,
            "sqlmap.lib.core.data": fake_lib_core_data,
            "sqlmap.lib.core.enums": fake_lib_core_enums,
        }

        with (
            patch.object(loader, "find_sqlmap", return_value="/fake/sqlmap"),
            patch.dict(sys.modules, submodule_paths),
        ):
            result = loader.load_sqlmap()
            assert result is fake_module
            assert loader.is_loaded is True
            assert loader.get_module_path() == "/fake/sqlmap"

    def test_load_sqlmap_not_found(self):
        """When find_sqlmap raises, load_sqlmap re-raises."""
        loader = SQLMapLoader()
        with patch.object(loader, "find_sqlmap", side_effect=SQLMapNotFoundError("not found")):
            with pytest.raises(SQLMapNotFoundError):
                loader.load_sqlmap()

    def test_load_sqlmap_import_error(self):
        """When the import fails, SQLMapImportError is raised."""
        loader = SQLMapLoader()
        with (
            patch.object(loader, "find_sqlmap", return_value="/fake/sqlmap"),
            patch.object(sys, "path", []),
        ):
            with pytest.raises(SQLMapImportError):
                loader.load_sqlmap()

    def test_get_module_path_before_find(self):
        """get_module_path returns None if sqlmap not yet found."""
        loader = SQLMapLoader()
        with (
            patch.object(loader, "find_sqlmap", side_effect=SQLMapNotFoundError("nope")),
        ):
            assert loader.get_module_path() is None

    def test_is_loaded_false_by_default(self):
        """is_loaded should be False before load_sqlmap."""
        loader = SQLMapLoader()
        assert loader.is_loaded is False

    def test_empty_source_path_init(self):
        """source_path=None is valid and defaults to None."""
        loader = SQLMapLoader()
        assert loader._source_path is None


class TestModulePath:
    """Test get_module_path edge cases."""

    def test_module_path_after_find(self):
        loader = SQLMapLoader()
        with (
            patch.object(loader, "find_sqlmap", return_value="/found/sqlmap"),
            patch.object(loader, "_resolve_installed_package", return_value=None),
        ):
            path = loader.get_module_path()
            assert path == "/found/sqlmap"

    def test_module_path_cached(self):
        loader = SQLMapLoader()
        loader._sqlmap_path = "/cached/path"
        path = loader.get_module_path()
        assert path == "/cached/path"


class TestCoverageEdgeCases:
    """Tests for remaining uncovered lines in loader.py."""

    def test_find_priority2_succeeds(self):
        """find_sqlmap succeeds via priority 2 (installed package)."""
        loader = SQLMapLoader(source_path=None)
        with (
            patch.object(loader, "_resolve_source_path", return_value=None),
            patch.object(loader, "_resolve_installed_package", return_value="/usr/lib/sqlmap"),
            patch.object(loader, "_resolve_local_directory", return_value=None),
        ):
            result = loader.find_sqlmap()
            assert result == "/usr/lib/sqlmap"

    def test_find_priority3_succeeds(self):
        """find_sqlmap succeeds via priority 3 (local directory)."""
        loader = SQLMapLoader(source_path=None)
        with (
            patch.object(loader, "_resolve_source_path", return_value=None),
            patch.object(loader, "_resolve_installed_package", return_value=None),
            patch.object(loader, "_resolve_local_directory", return_value="/local/sqlmap"),
        ):
            result = loader.find_sqlmap()
            assert result == "/local/sqlmap"

    def test_load_sqlmap_submodule_import_error(self):
        """load_sqlmap raises SQLMapImportError when submodule imports fail."""
        loader = SQLMapLoader()
        fake_module = MagicMock()
        fake_module.__file__ = "/fake/sqlmap/__init__.py"

        # Only register top-level module, causing submodule imports to fail
        with (
            patch.object(loader, "find_sqlmap", return_value="/fake/sqlmap"),
            patch.dict(sys.modules, {"sqlmap": fake_module}, clear=False),
        ):
            with pytest.raises(SQLMapImportError):
                loader.load_sqlmap()

    def test_resolve_source_path_nonexistent(self):
        """_resolve_source_path returns None when path doesn't exist."""
        loader = SQLMapLoader(source_path="/nonexistent/path")
        assert loader._resolve_source_path() is None

    def test_resolve_source_path_dir_without_sqlmap_py(self, tmp_path):
        """_resolve_source_path returns None when directory exists but has no sqlmap.py."""
        d = tmp_path / "emptydir"
        d.mkdir()
        loader = SQLMapLoader(source_path=str(d))
        assert loader._resolve_source_path() is None

    def test_resolve_source_path_direct_call_no_source(self):
        """_resolve_source_path returns None when source_path is None (unmocked)."""
        loader = SQLMapLoader(source_path=None)
        assert loader._resolve_source_path() is None
