# SQLMap Upgrade Guide

## Overview

The wrapper is designed to be independent of SQLMap's internal implementation.
All interactions go through the adapter layer. To upgrade SQLMap:

## Upgrade Steps

1. **Backup current configuration:**
   ```bash
   cp -r sqlmap sqlmap.backup
   ```

2. **Replace the SQLMap directory:**
   ```bash
   git clone --depth 1 https://github.com/sqlmapproject/sqlmap.git sqlmap-new
   rm -rf sqlmap
   mv sqlmap-new sqlmap
   ```

3. **Verify compatibility:**
   ```bash
   python -c "from wrapper.src.sqlmap_adapter.loader import SQLMapLoader; l = SQLMapLoader(); print(l.load_sqlmap())"
   ```

4. **Run tests:**
   ```bash
   python -m pytest wrapper/tests/ -v
   ```

## Version Compatibility

| SQLMap Version | Wrapper Version | Notes |
|---------------|----------------|-------|
| 1.8.x | 0.1.x | Fully compatible |
| 1.7.x | 0.1.x | Compatible with minor adjustments |

## If Upgrade Breaks

1. Check the REST API endpoints in `sqlmap/sqlmapapi.py`
2. Update `wrapper/src/sqlmap_adapter/runner.py` if API changed
3. Update `wrapper/src/sqlmap_adapter/mapper.py` if response format changed
4. Update `wrapper/src/sqlmap_adapter/loader.py` if import paths changed
