"""
Tests for the exposed files scanner module.

DEFENSIVE FOCUS: Identifies exposed sensitive files for security hardening.
NO EXPLOITS: Only checks file existence, no attempts to read/exploit content.
MOCKING: All HTTP requests are mocked, no real file access attempts.
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.scanners.exposed_files import ExposedFilesScanner
import httpx


@pytest.fixture
def scanner():
    """Create an ExposedFilesScanner instance for testing."""
    return ExposedFilesScanner()


# ──────────────────────────────────────────────────────────────
# Test: Target normalization
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_exposed_files_normalize_target(scanner):
    """Test target normalization."""
    assert scanner.normalize_target("example.com") == "https://example.com"
    assert scanner.normalize_target("http://example.com") == "http://example.com"
    assert scanner.normalize_target("https://example.com/") == "https://example.com"
    assert scanner.normalize_target("example.com/path") == "https://example.com/path"


@pytest.mark.asyncio
async def test_exposed_files_normalize_preserves_http(scanner):
    """HTTP scheme should be preserved if explicitly provided."""
    assert scanner.normalize_target("http://example.com") == "http://example.com"


@pytest.mark.asyncio
async def test_exposed_files_normalize_removes_trailing_slash(scanner):
    """Trailing slashes should be removed for consistency."""
    assert scanner.normalize_target("https://example.com/") == "https://example.com"


# ──────────────────────────────────────────────────────────────
# Test: Individual path checking
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_exposed_files_check_path_found(scanner):
    """Test checking a path that returns 200 with content."""
    # Mock HTTP client
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.content = b"x" * 100  # 100 bytes
    mock_response.headers = {"content-type": "text/plain"}
    mock_client.get.return_value = mock_response

    result = await scanner.check_path(mock_client, "https://example.com", "/.env")

    assert result is not None
    assert result["path"] == "/.env"
    assert result["status_code"] == 200
    assert result["content_length"] == 100


@pytest.mark.asyncio
async def test_exposed_files_check_path_not_found(scanner):
    """Test checking a path that returns 404."""
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 404
    mock_client.get.return_value = mock_response

    result = await scanner.check_path(mock_client, "https://example.com", "/.env")

    assert result is None


@pytest.mark.asyncio
async def test_exposed_files_check_path_small_content(scanner):
    """Test that small responses (likely error pages) are filtered out."""
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 200
    mock_response.content = b"Not Found"  # Small content
    mock_client.get.return_value = mock_response

    result = await scanner.check_path(mock_client, "https://example.com", "/.env")

    # Should be None because content is too small
    assert result is None


@pytest.mark.asyncio
async def test_exposed_files_check_path_403_forbidden(scanner):
    """403 Forbidden might indicate file exists but is protected."""
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 403
    mock_response.content = b"Access Denied"
    mock_client.get.return_value = mock_response

    result = await scanner.check_path(mock_client, "https://example.com", "/.git/config")

    # Implementation-dependent: might return finding or None
    # Checking that it doesn't crash
    assert result is None or isinstance(result, dict)


@pytest.mark.asyncio
async def test_exposed_files_check_path_with_redirect(scanner):
    """Test handling of 301/302 redirects."""
    mock_client = AsyncMock()
    mock_response = MagicMock()
    mock_response.status_code = 301
    mock_response.headers = {"location": "/login"}
    mock_client.get.return_value = mock_response

    result = await scanner.check_path(mock_client, "https://example.com", "/.env")

    # Redirects typically mean file not found
    assert result is None


# ──────────────────────────────────────────────────────────────
# Test: Full scan execution
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_exposed_files_run_success(scanner):
    """Test successful exposed files scan."""
    # Mock the entire HTTP client context
    mock_client = AsyncMock()

    async def mock_check_path(client, base_url, path):
        # Simulate finding one exposed file
        if path == "/.env":
            return {
                "path": "/.env",
                "url": f"{base_url}/.env",
                "status_code": 200,
                "content_length": 500,
                "content_type": "text/plain"
            }
        return None

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        with patch.object(scanner, 'check_path', side_effect=mock_check_path):
            result = await scanner.run("example.com")

            assert result["module"] == "exposed_files"
            assert result["target"] == "https://example.com"
            assert result["findings_count"] == 1
            assert result["findings"][0]["path"] == "/.env"
            assert result["severity"] == "high"


@pytest.mark.asyncio
async def test_exposed_files_run_no_findings(scanner):
    """Test scan with no exposed files found."""
    mock_client = AsyncMock()

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        # Mock all paths returning None (not found)
        with patch.object(scanner, 'check_path', return_value=None):
            result = await scanner.run("example.com")

            assert result["module"] == "exposed_files"
            assert result["findings_count"] == 0
            assert result["findings"] == []
            assert result["severity"] == "none"


@pytest.mark.asyncio
async def test_exposed_files_run_multiple_findings(scanner):
    """Test scan finding multiple exposed files."""
    mock_client = AsyncMock()

    async def mock_check_path(client, base_url, path):
        # Simulate finding multiple files
        if path in ["/.env", "/.git/config", "/backup.sql"]:
            return {
                "path": path,
                "url": f"{base_url}{path}",
                "status_code": 200,
                "content_length": 500,
                "content_type": "text/plain"
            }
        return None

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        with patch.object(scanner, 'check_path', side_effect=mock_check_path):
            result = await scanner.run("example.com")

            assert result["findings_count"] >= 1
            assert result["severity"] == "high"


# ──────────────────────────────────────────────────────────────
# Test: Error handling
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_exposed_files_handles_exceptions(scanner):
    """Test that scanner handles exceptions gracefully."""
    with patch('app.scanners.exposed_files.get_http_client', side_effect=Exception("Network error")):
        result = await scanner.run("example.com")

        assert "error" in result
        assert result["module"] == "exposed_files"


@pytest.mark.asyncio
async def test_exposed_files_handles_http_timeout(scanner):
    """Test scanner handles HTTP request timeouts."""
    mock_client = AsyncMock()

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        # Mock timeout error
        mock_client.get.side_effect = httpx.TimeoutException("Request timeout")

        with patch.object(scanner, 'check_path', side_effect=httpx.TimeoutException):
            result = await scanner.run("example.com")

            # Should handle timeout gracefully (not crash)
            assert "error" in result or result["findings_count"] >= 0


@pytest.mark.asyncio
async def test_exposed_files_handles_connection_error(scanner):
    """Test scanner handles connection errors."""
    mock_client = AsyncMock()

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        mock_client.get.side_effect = httpx.ConnectError("Connection failed")

        with patch.object(scanner, 'check_path', side_effect=httpx.ConnectError):
            result = await scanner.run("example.com")

            assert "error" in result or result["findings_count"] >= 0


# ──────────────────────────────────────────────────────────────
# Test: Common sensitive file patterns
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_exposed_files_checks_env_file(scanner):
    """Scanner should check for .env files (common sensitive file)."""
    mock_client = AsyncMock()

    check_paths = []

    async def mock_check_path(client, base_url, path):
        check_paths.append(path)
        return None

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        with patch.object(scanner, 'check_path', side_effect=mock_check_path):
            await scanner.run("example.com")

            # Should have checked .env
            assert any(".env" in p for p in check_paths)


@pytest.mark.asyncio
async def test_exposed_files_checks_git_folder(scanner):
    """Scanner should check for .git folder (version control exposure)."""
    mock_client = AsyncMock()

    check_paths = []

    async def mock_check_path(client, base_url, path):
        check_paths.append(path)
        return None

    with patch('app.scanners.exposed_files.get_http_client') as mock_get_client:
        mock_get_client.return_value.__aenter__.return_value = mock_client

        with patch.object(scanner, 'check_path', side_effect=mock_check_path):
            await scanner.run("example.com")

            # Should have checked .git-related paths
            assert any(".git" in p for p in check_paths)
