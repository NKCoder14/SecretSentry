"""Unit tests for URL validation."""

from __future__ import annotations

from app.utils.security import normalize_github_url, validate_github_url


class TestValidateGitHubUrl:
    """Tests for validate_github_url function."""

    def test_valid_canonical_urls(self, valid_repo_urls):
        """Test that valid canonical URLs pass validation."""
        for url in valid_repo_urls:
            is_valid, error = validate_github_url(url)
            assert is_valid, f"Expected valid: {url}, got error: {error}"
            assert error is None

    def test_invalid_urls_rejected(self, invalid_repo_urls):
        """Test that invalid URLs are rejected."""
        for url in invalid_repo_urls:
            is_valid, error = validate_github_url(url)
            assert not is_valid, f"Expected invalid: {url}"
            assert error is not None
            assert isinstance(error, str)
            assert len(error) > 0

    def test_embedded_credentials_rejected(self):
        """Test that URLs with embedded credentials are rejected."""
        urls_with_creds = [
            "https://user:pass@github.com/owner/repo",
            "https://token@github.com/owner/repo",
            "https://user:@github.com/owner/repo",
        ]
        for url in urls_with_creds:
            is_valid, error = validate_github_url(url)
            assert not is_valid, f"Expected invalid (credentials): {url}"
            assert "credential" in error.lower()

    def test_non_https_schemes_rejected(self):
        """Test that non-HTTPS schemes are rejected."""
        urls = [
            "http://github.com/owner/repo",
            "git://github.com/owner/repo",
            "ssh://git@github.com/owner/repo",
            "file:///etc/passwd",
            "ext::ssh -o",
        ]
        for url in urls:
            is_valid, error = validate_github_url(url)
            assert not is_valid, f"Expected invalid (scheme): {url}"

    def test_query_params_rejected(self):
        """Test that query parameters are rejected."""
        url = "https://github.com/owner/repo?tab=readme"
        is_valid, error = validate_github_url(url)
        assert not is_valid
        assert "parameter" in error.lower() or "query" in error.lower()

    def test_fragments_rejected(self):
        """Test that URL fragments are rejected."""
        url = "https://github.com/owner/repo#readme"
        is_valid, error = validate_github_url(url)
        assert not is_valid
        assert "fragment" in error.lower() or "#" in error.lower()

    def test_ip_addresses_rejected(self):
        """Test that IP addresses are rejected."""
        url = "https://github.com/192.168.1.1/repo"
        is_valid, error = validate_github_url(url)
        assert not is_valid
        assert "ip" in error.lower()

    def test_port_numbers_rejected(self):
        """Test that port numbers are rejected."""
        url = "https://github.com:8080/owner/repo"
        is_valid, error = validate_github_url(url)
        assert not is_valid
        assert "port" in error.lower()

    def test_empty_url_rejected(self):
        """Test that empty URL is rejected."""
        is_valid, error = validate_github_url("")
        assert not is_valid
        assert error is not None

    def test_none_url_rejected(self):
        """Test that None URL is rejected."""
        is_valid, error = validate_github_url(None)
        assert not is_valid
        assert error is not None

    def test_whitespace_handled(self):
        """Test that whitespace is handled."""
        url = "  https://github.com/owner/repo  "
        is_valid, error = validate_github_url(url)
        assert is_valid


class TestNormalizeGitHubUrl:
    """Tests for normalize_github_url function."""

    def test_removes_trailing_git(self):
        """Test that .git suffix is removed."""
        url = "https://github.com/owner/repo.git"
        normalized = normalize_github_url(url)
        assert normalized == "https://github.com/owner/repo"

    def test_removes_trailing_slash(self):
        """Test that trailing slash is removed."""
        url = "https://github.com/owner/repo/"
        normalized = normalize_github_url(url)
        assert normalized == "https://github.com/owner/repo"

    def test_preserves_valid_url(self):
        """Test that already normalized URL is preserved."""
        url = "https://github.com/owner/repo"
        normalized = normalize_github_url(url)
        assert normalized == url

    def test_handles_whitespace(self):
        """Test that whitespace is stripped."""
        url = "  https://github.com/owner/repo  "
        normalized = normalize_github_url(url)
        assert normalized == "https://github.com/owner/repo"
