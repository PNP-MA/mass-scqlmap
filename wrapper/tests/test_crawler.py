"""Tests for Crawler - tests non-HTTP methods and edge cases."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from wrapper.src.discovery.crawler import Crawler


class TestCrawlerHelpers:
    """Test the static/helper methods that don't require aiohttp."""

    def setup_method(self):
        self.crawler = Crawler()

    def test_is_valid_url_https(self):
        assert self.crawler._is_valid_url("https://example.com/page") is True

    def test_is_valid_url_http(self):
        assert self.crawler._is_valid_url("http://example.com/page") is True

    def test_is_valid_url_invalid_scheme(self):
        assert self.crawler._is_valid_url("ftp://example.com") is False

    def test_is_valid_url_no_netloc(self):
        assert self.crawler._is_valid_url("") is False
        assert self.crawler._is_valid_url("not-a-url") is False

    def test_is_injectable_with_query(self):
        assert self.crawler._is_injectable("https://example.com/page?id=1") is True

    def test_is_injectable_deep_path(self):
        assert self.crawler._is_injectable("https://example.com/a/b/c") is True

    def test_is_injectable_shallow_path(self):
        assert self.crawler._is_injectable("https://example.com/page") is False

    def test_is_injectable_root(self):
        assert self.crawler._is_injectable("https://example.com/") is False

    def test_is_same_domain_matches(self):
        assert self.crawler._is_same_domain("https://example.com/a", "https://example.com/b") is True

    def test_is_same_domain_different(self):
        assert self.crawler._is_same_domain("https://example.com", "https://other.com") is False

    def test_is_same_domain_with_allowed_domains(self):
        c = Crawler(allowed_domains=["example.com"])
        assert c._is_same_domain("https://x.com", "https://sub.example.com") is True
        assert c._is_same_domain("https://x.com", "https://evil.com") is False

    def test_normalize_url_removes_fragment(self):
        result = self.crawler._normalize_url("https://example.com/page#section")
        assert result == "https://example.com/page"

    def test_normalize_url_bad_scheme(self):
        assert self.crawler._normalize_url("ftp://example.com") is None

    def test_normalize_url_invalid(self):
        assert self.crawler._normalize_url("") is None

    def test_is_disallowed_empty(self):
        assert self.crawler._is_disallowed("https://example.com/admin") is False

    def test_is_disallowed_with_paths(self):
        self.crawler._disallowed_paths.add("/admin")
        assert self.crawler._is_disallowed("https://example.com/admin/panel") is True
        assert self.crawler._is_disallowed("https://example.com/public") is False

    def test_extract_links_empty_html(self):
        links = self.crawler._extract_links("", "https://example.com")
        assert links == set()

    def test_extract_links_with_anchors(self):
        html = '<a href="/page1">Link</a><a href="https://example.com/page2">Link2</a>'
        links = self.crawler._extract_links(html, "https://example.com")
        assert "https://example.com/page1" in links
        assert "https://example.com/page2" in links

    def test_extract_links_skips_external(self):
        html = '<a href="https://evil.com/page">Bad</a>'
        links = self.crawler._extract_links(html, "https://example.com")
        assert len(links) == 0

    def test_extract_links_with_exclude_patterns(self):
        c = Crawler(exclude_patterns=[r"\.css$", r"\.js$"])
        html = '<link href="style.css" rel="stylesheet"><a href="/page">Page</a>'
        links = c._extract_links(html, "https://example.com")
        assert "https://example.com/page" in links
        assert len(links) == 1

    def test_extract_links_form_action(self):
        html = '<form action="/login">'
        links = self.crawler._extract_links(html, "https://example.com")
        assert "https://example.com/login" in links

    def test_extract_links_img_src(self):
        """IMG src is extracted when not filtered by patterns."""
        c = Crawler(exclude_patterns=[r"\.nothing$"])
        html = '<img src="/image.png">'
        links = c._extract_links(html, "https://example.com")
        assert "https://example.com/image.png" in links

    def test_extract_links_script_src(self):
        """SCRIPT src is extracted when not filtered by patterns."""
        c = Crawler(exclude_patterns=[r"\.nothing$"])
        html = '<script src="/app.js"></script>'
        links = c._extract_links(html, "https://example.com")
        assert "https://example.com/app.js" in links

    def test_extract_links_iframe_src(self):
        html = '<iframe src="/embed"></iframe>'
        links = self.crawler._extract_links(html, "https://example.com")
        assert "https://example.com/embed" in links

    def test_extract_links_parse_error_returns_empty(self):
        """When BeautifulSoup parsing fails, return empty set."""
        with patch("wrapper.src.discovery.crawler.BeautifulSoup", side_effect=Exception("parse error")):
            links = self.crawler._extract_links("invalid", "https://example.com")
            assert links == set()

    def test_exclude_patterns_default(self):
        c = Crawler()
        assert len(c._exclude_patterns) > 0
        import re
        assert any(re.search(p, "test.css") for p in c._exclude_patterns)
        assert not any(re.search(p, "test.html") for p in c._exclude_patterns)


class TestCrawlerInit:
    """Test crawler initialization parameters."""

    def test_default_values(self):
        c = Crawler()
        assert c._max_depth == 2
        assert c._respect_robots is True
        assert c._max_urls == 100
        assert c._allowed_domains == []
        assert len(c._exclude_patterns) > 0

    def test_custom_values(self):
        c = Crawler(
            max_depth=3,
            respect_robots=False,
            max_urls=50,
            allowed_domains=["example.com"],
            exclude_patterns=[r"\.pdf$"],
        )
        assert c._max_depth == 3
        assert c._respect_robots is False
        assert c._max_urls == 50
        assert c._allowed_domains == ["example.com"]
        assert c._exclude_patterns == [r"\.pdf$"]

    def test_visited_starts_empty(self):
        c = Crawler()
        assert c._visited == set()

    def test_disallowed_paths_starts_empty(self):
        c = Crawler()
        assert c._disallowed_paths == set()

    def test_session_starts_none(self):
        c = Crawler()
        assert c._session is None

    def test_visited_isolation(self):
        """Each Crawler instance has its own visited set."""
        c1 = Crawler()
        c2 = Crawler()
        c1._visited.add("https://example.com/a")
        assert "https://example.com/a" not in c2._visited
