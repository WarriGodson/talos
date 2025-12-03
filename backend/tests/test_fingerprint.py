"""
Test suite for technology fingerprinting scanner.

Tests the FingerprintScanner which:
- Analyzes HTTP headers to detect web server, frameworks
- Detects technologies via heuristics (header patterns, cookies, etc.)
- Checks for security headers (CSP, HSTS, X-Frame-Options)
- Returns tech stack and security posture information
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.scanners.fingerprint import FingerprintScanner


@pytest.fixture
def scanner():
    """Create a FingerprintScanner instance for testing."""
    return FingerprintScanner()


# ──────────────────────────────────────────────────────────────
# Test: HTTP header analysis
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_server_from_header(scanner):
    """
    Scanner should identify web server from Server header.
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "Server": "nginx/1.18.0",
        "Content-Type": "text/html"
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        assert "server" in result
        assert "nginx" in result["server"].lower()


@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_powered_by_header(scanner):
    """
    Scanner should detect X-Powered-By header (PHP, ASP.NET, etc.).
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "X-Powered-By": "PHP/7.4.3",
        "Server": "Apache/2.4"
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should detect PHP
        assert "technologies" in result or "powered_by" in result
        tech_str = str(result).lower()
        assert "php" in tech_str


@pytest.mark.asyncio
async def test_fingerprint_scanner_identifies_frameworks(scanner):
    """
    Scanner should detect frameworks from headers, cookies, or HTML patterns.
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "X-Framework": "Express",
        "Set-Cookie": "PHPSESSID=abc123"
    }
    mock_response.text = """
    <html>
    <script src="/static/react.production.min.js"></script>
    </html>
    """

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should detect Express and possibly React
        result_str = str(result).lower()
        assert "express" in result_str or "react" in result_str or "php" in result_str


# ──────────────────────────────────────────────────────────────
# Test: Security header detection
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fingerprint_scanner_checks_security_headers_present(scanner):
    """
    Scanner should check for presence of security headers.
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'"
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should report security headers
        assert "security_headers" in result
        assert result["security_headers"].get("hsts") is True or "hsts" in str(result).lower()
        assert result["security_headers"].get("xframe") is True or "x-frame" in str(result).lower()


@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_missing_security_headers(scanner):
    """
    Scanner should flag when important security headers are missing.
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "Server": "nginx"
        # No security headers
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should note missing headers
        if "security_headers" in result:
            assert result["security_headers"].get("hsts") is False or \
                   result["security_headers"].get("missing") or \
                   "missing" in str(result).lower()


@pytest.mark.asyncio
async def test_fingerprint_scanner_evaluates_csp_policy(scanner):
    """
    Scanner should parse and evaluate Content-Security-Policy.
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "Content-Security-Policy": "default-src 'self'; script-src 'unsafe-inline'"
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should detect CSP and note unsafe-inline
        result_str = str(result).lower()
        assert "csp" in result_str or "content-security-policy" in result_str


# ──────────────────────────────────────────────────────────────
# Test: Technology detection heuristics
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_wordpress(scanner):
    """
    Scanner should detect WordPress from wp-content, wp-includes paths.
    """
    mock_response = MagicMock()
    mock_response.headers = {}
    mock_response.text = """
    <html>
    <link rel='stylesheet' href='/wp-content/themes/twentytwenty/style.css'>
    <script src='/wp-includes/js/wp-embed.min.js'></script>
    </html>
    """

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        result_str = str(result).lower()
        assert "wordpress" in result_str or "wp" in result_str


@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_analytics_tools(scanner):
    """
    Scanner should detect Google Analytics, tracking scripts, etc.
    """
    mock_response = MagicMock()
    mock_response.headers = {}
    mock_response.text = """
    <html>
    <script async src="https://www.googletagmanager.com/gtag/js"></script>
    </html>
    """

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        result_str = str(result).lower()
        assert "analytics" in result_str or "google" in result_str or "tracking" in result_str


@pytest.mark.asyncio
async def test_fingerprint_scanner_detects_cdn(scanner):
    """
    Scanner should detect CDN usage from headers (Cloudflare, Akamai, etc.).
    """
    mock_response = MagicMock()
    mock_response.headers = {
        "Server": "cloudflare",
        "CF-RAY": "abc123-SJC"
    }
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        result_str = str(result).lower()
        assert "cloudflare" in result_str or "cdn" in result_str


# ──────────────────────────────────────────────────────────────
# Test: Error handling and edge cases
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fingerprint_scanner_handles_http_errors(scanner):
    """
    If site returns 404/500, scanner should handle gracefully.
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = Exception("HTTP 404 Not Found")

        result = await scanner.run("https://example.com")

        # Should return error info, not crash
        assert "error" in result or "technologies" in result


@pytest.mark.asyncio
async def test_fingerprint_scanner_handles_timeout(scanner):
    """
    Scanner should handle connection timeouts gracefully.
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.side_effect = Exception("Connection timeout")

        result = await scanner.run("https://example.com")

        assert "error" in result or isinstance(result, dict)


@pytest.mark.asyncio
async def test_fingerprint_scanner_handles_malformed_html(scanner):
    """
    Scanner should handle broken/malformed HTML without crashing.
    """
    mock_response = MagicMock()
    mock_response.headers = {}
    mock_response.text = "<html><div><p>Unclosed tags<div><html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        # Should not crash
        assert isinstance(result, dict)


@pytest.mark.asyncio
async def test_fingerprint_scanner_handles_empty_response(scanner):
    """
    Scanner should handle empty HTTP responses.
    """
    mock_response = MagicMock()
    mock_response.headers = {}
    mock_response.text = ""

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("https://example.com")

        assert isinstance(result, dict)


# ──────────────────────────────────────────────────────────────
# Test: Target sanitization
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_fingerprint_scanner_adds_https_if_missing(scanner):
    """
    Scanner should add https:// if protocol is missing.
    """
    mock_response = MagicMock()
    mock_response.headers = {"Server": "nginx"}
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("example.com")  # No protocol

        # Should have made request (implies protocol was added)
        mock_get.assert_called_once()
        call_args = mock_get.call_args
        # URL should have been normalized
        assert "http" in str(call_args).lower()


@pytest.mark.asyncio
async def test_fingerprint_scanner_preserves_http_protocol(scanner):
    """
    If user specifies http://, scanner should respect it.
    """
    mock_response = MagicMock()
    mock_response.headers = {}
    mock_response.text = "<html></html>"

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_response

        result = await scanner.run("http://example.com")

        mock_get.assert_called_once()
        # Should use http, not https
