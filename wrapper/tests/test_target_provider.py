"""Tests for TargetProvider."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from wrapper.src.discovery.target_provider import TargetProvider


@pytest.fixture
def provider(mock_scope_validator, mock_crawler):
    return TargetProvider(
        scope_validator=mock_scope_validator,
        crawler=mock_crawler,
    )


@pytest.fixture
def provider_no_crawler(mock_scope_validator):
    return TargetProvider(
        scope_validator=mock_scope_validator,
        crawler=None,
    )


class TestFromUrls:
    """Test creating targets from a URL list."""

    @pytest.mark.asyncio
    async def test_from_urls_with_valid_urls(self, provider, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        urls = [
            "https://example.com/page.php?id=1",
            "https://example.com/search?q=test",
        ]
        targets = await provider.from_urls(urls)
        assert len(targets) == 2
        assert targets[0].url == "https://example.com/page.php?id=1"
        assert targets[1].url == "https://example.com/search?q=test"

    @pytest.mark.asyncio
    async def test_from_urls_filters_out_of_scope(self, provider, mock_scope_validator):
        mock_scope_validator.is_url_allowed.side_effect = [True, False, True]
        urls = [
            "https://example.com/valid",
            "https://evil.com/bad",
            "https://example.com/also-valid",
        ]
        targets = await provider.from_urls(urls)
        assert len(targets) == 2
        assert targets[0].url == "https://example.com/valid"
        assert targets[1].url == "https://example.com/also-valid"

    @pytest.mark.asyncio
    async def test_from_urls_skips_empty_urls(self, provider, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        urls = ["https://example.com/valid", "", "  ", "https://example.com/other"]
        targets = await provider.from_urls(urls)
        assert len(targets) == 2

    @pytest.mark.asyncio
    async def test_from_urls_strips_whitespace(self, provider, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        targets = await provider.from_urls(["  https://example.com/page  "])
        assert len(targets) == 1
        assert targets[0].url == "https://example.com/page"

    @pytest.mark.asyncio
    async def test_from_urls_empty_list(self, provider):
        targets = await provider.from_urls([])
        assert targets == []


class TestFromFile:
    """Test loading targets from files."""

    @pytest.mark.asyncio
    async def test_from_json_file(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        data = [
            {"url": "https://example.com/page1"},
            {"url": "https://example.com/page2"},
        ]
        f = tmp_path / "targets.json"
        f.write_text(json.dumps(data))

        targets = await provider.from_file(str(f))
        assert len(targets) == 2
        assert targets[0].url == "https://example.com/page1"

    @pytest.mark.asyncio
    async def test_from_json_file_flat_list(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        data = ["https://example.com/a", "https://example.com/b"]
        f = tmp_path / "urls.json"
        f.write_text(json.dumps(data))

        targets = await provider.from_file(str(f))
        assert len(targets) == 2

    @pytest.mark.asyncio
    async def test_from_json_file_empty_items(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        data = [{"url": "https://example.com/a"}, {}, {"url": ""}]
        f = tmp_path / "mixed.json"
        f.write_text(json.dumps(data))

        targets = await provider.from_file(str(f))
        assert len(targets) == 1

    @pytest.mark.asyncio
    async def test_from_csv_file(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        f = tmp_path / "targets.csv"
        f.write_text("url,note\nhttps://example.com/a,test1\nhttps://example.com/b,test2\n")

        targets = await provider.from_file(str(f))
        assert len(targets) == 2

    @pytest.mark.asyncio
    async def test_from_csv_file_alternate_headers(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        f = tmp_path / "targets.csv"
        f.write_text("URL,description\nhttps://example.com/a,desc1\n")

        targets = await provider.from_file(str(f))
        assert len(targets) == 1

        f2 = tmp_path / "targets2.csv"
        f2.write_text("target,desc\nhttps://example.com/b,desc2\n")
        targets2 = await provider.from_file(str(f2))
        assert len(targets2) == 1

    @pytest.mark.asyncio
    async def test_from_txt_file(self, provider, tmp_path, mock_scope_validator):
        mock_scope_validator.is_url_allowed.return_value = True
        f = tmp_path / "targets.txt"
        f.write_text("https://example.com/a\nhttps://example.com/b\n")

        targets = await provider.from_file(str(f))
        assert len(targets) == 2

    @pytest.mark.asyncio
    async def test_from_non_existent_file(self, provider):
        with pytest.raises(FileNotFoundError):
            await provider.from_file("/nonexistent/path/file.txt")

    @pytest.mark.asyncio
    async def test_from_file_with_validation(self, provider, tmp_path, mock_scope_validator):
        """Out-of-scope URLs in file are filtered."""
        mock_scope_validator.is_url_allowed.side_effect = [True, False]
        f = tmp_path / "mixed.txt"
        f.write_text("https://example.com/good\nhttps://evil.com/bad\n")

        targets = await provider.from_file(str(f))
        assert len(targets) == 1
        assert targets[0].url == "https://example.com/good"


class TestFromCrawl:
    """Test discovering targets via crawling."""

    @pytest.mark.asyncio
    async def test_from_crawl(self, provider, mock_crawler, mock_scope_validator):
        from wrapper.src.core.models.models import Target
        mock_crawler.discover.return_value = MagicMock(
            discovered_targets=[
                Target(url="https://example.com/page1"),
                Target(url="https://example.com/page2"),
            ],
        )
        mock_scope_validator.is_url_allowed.return_value = True

        targets = await provider.from_crawl("https://example.com", max_depth=2)
        assert len(targets) == 2

    @pytest.mark.asyncio
    async def test_from_crawl_filters_out_of_scope(
        self, provider, mock_crawler, mock_scope_validator
    ):
        from wrapper.src.core.models.models import Target
        mock_crawler.discover.return_value = MagicMock(
            discovered_targets=[
                Target(url="https://example.com/valid"),
                Target(url="https://evil.com/bad"),
            ],
        )
        mock_scope_validator.is_url_allowed.side_effect = [True, False]

        targets = await provider.from_crawl("https://example.com")
        assert len(targets) == 1
        assert targets[0].url == "https://example.com/valid"

    @pytest.mark.asyncio
    async def test_from_crawl_no_crawler(self, provider_no_crawler):
        with pytest.raises(RuntimeError, match="Crawler not configured"):
            await provider_no_crawler.from_crawl("https://example.com")
