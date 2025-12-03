"""
Test suite for Shodan API integration scanner.

Tests the ShodanScanner which:
- Queries Shodan API for host information
- Handles API key validation
- Handles rate limits and errors gracefully
- Returns IP info, open ports, vulnerabilities, organization data
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.scanners.shodan_scan import ShodanScanner


@pytest.fixture
def scanner():
    """Create a ShodanScanner instance for testing."""
    return ShodanScanner()


# ──────────────────────────────────────────────────────────────
# Test: Successful Shodan API queries
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_returns_host_info(scanner):
    """
    When Shodan API key is valid, scanner should return host information.
    """
    mock_shodan_data = {
        "ip_str": "93.184.216.34",
        "org": "EDGECAST",
        "ports": [80, 443],
        "hostnames": ["example.com"],
        "vulns": []
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("93.184.216.34")

            assert "ip" in result or "ip_str" in result
            assert "org" in result or "organization" in result
            assert result.get("ip_str") == "93.184.216.34" or result.get("ip") == "93.184.216.34"


@pytest.mark.asyncio
async def test_shodan_scanner_returns_open_ports(scanner):
    """
    Scanner should include list of open ports from Shodan data.
    """
    mock_shodan_data = {
        "ip_str": "1.2.3.4",
        "ports": [22, 80, 443, 8080]
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            assert "ports" in result
            assert 80 in result["ports"]
            assert 443 in result["ports"]


@pytest.mark.asyncio
async def test_shodan_scanner_includes_vulnerability_data(scanner):
    """
    If Shodan returns vulnerability information, include it in results.
    """
    mock_shodan_data = {
        "ip_str": "1.2.3.4",
        "vulns": ["CVE-2021-44228", "CVE-2022-12345"]
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            # Vulnerability data should be included
            assert "vulns" in result or "vulnerabilities" in result
            if "vulns" in result:
                assert "CVE-2021-44228" in result["vulns"]


# ──────────────────────────────────────────────────────────────
# Test: API key validation
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_handles_missing_api_key(scanner):
    """
    If SHODAN_API_KEY is not configured, scanner should return error message.
    """
    with patch("app.config.settings.shodan_api_key", ""):
        result = await scanner.run("1.2.3.4")

        # Should indicate API key is missing
        assert "error" in result
        assert "api key" in result["error"].lower() or "not configured" in result["error"].lower()


@pytest.mark.asyncio
async def test_shodan_scanner_handles_invalid_api_key(scanner):
    """
    If API key is invalid, Shodan API will return error. Handle gracefully.
    """
    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        # Simulate API key error
        mock_shodan_instance.host.side_effect = Exception("Invalid API key")
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "invalid_key"):
            result = await scanner.run("1.2.3.4")

            assert "error" in result
            assert "invalid" in result["error"].lower() or "api key" in result["error"].lower()


# ──────────────────────────────────────────────────────────────
# Test: Rate limiting and API errors
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_handles_rate_limit(scanner):
    """
    Shodan has rate limits. Scanner should handle 429 errors gracefully.
    """
    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        # Simulate rate limit error
        mock_shodan_instance.host.side_effect = Exception("Rate limit exceeded")
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            assert "error" in result
            assert "rate limit" in result["error"].lower() or "limit" in result["error"].lower()


@pytest.mark.asyncio
async def test_shodan_scanner_handles_network_errors(scanner):
    """
    If Shodan API is unreachable, handle network errors.
    """
    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.side_effect = Exception("Connection timeout")
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            assert "error" in result


@pytest.mark.asyncio
async def test_shodan_scanner_handles_host_not_found(scanner):
    """
    If IP is not in Shodan database, handle gracefully.
    """
    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.side_effect = Exception("No information available")
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("192.168.1.1")  # Private IP unlikely in Shodan

            assert "error" in result or "message" in result


# ──────────────────────────────────────────────────────────────
# Test: Input validation and target handling
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_accepts_ip_address(scanner):
    """
    Scanner should accept valid IPv4 addresses.
    """
    mock_shodan_data = {"ip_str": "8.8.8.8"}

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("8.8.8.8")

            # Should succeed
            assert "ip_str" in result or "ip" in result


@pytest.mark.asyncio
async def test_shodan_scanner_resolves_hostnames_to_ip(scanner):
    """
    If user provides hostname, scanner should resolve to IP first.
    """
    mock_shodan_data = {"ip_str": "93.184.216.34"}

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class, \
         patch("socket.gethostbyname") as mock_dns:

        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        mock_dns.return_value = "93.184.216.34"

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("example.com")

            # Should have resolved DNS and queried Shodan
            mock_dns.assert_called()


@pytest.mark.asyncio
async def test_shodan_scanner_handles_dns_resolution_failure(scanner):
    """
    If hostname cannot be resolved, scanner should return error.
    """
    with patch("socket.gethostbyname") as mock_dns:
        mock_dns.side_effect = OSError("DNS resolution failed")

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("invalid-hostname.local")

            assert "error" in result


# ──────────────────────────────────────────────────────────────
# Test: Data parsing and formatting
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_extracts_organization_info(scanner):
    """
    Scanner should extract and format organization/ISP information.
    """
    mock_shodan_data = {
        "ip_str": "1.2.3.4",
        "org": "Google LLC",
        "isp": "Google Cloud"
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            assert "org" in result or "organization" in result or "isp" in result


@pytest.mark.asyncio
async def test_shodan_scanner_includes_location_data(scanner):
    """
    If available, include geographical location from Shodan.
    """
    mock_shodan_data = {
        "ip_str": "1.2.3.4",
        "country_name": "United States",
        "city": "Mountain View"
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            # Location data should be included if present
            assert "country" in result or "country_name" in result or "city" in result


# ──────────────────────────────────────────────────────────────
# Test: Defensive security focus
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_shodan_scanner_does_not_include_exploit_data(scanner):
    """
    CRITICAL: Scanner should NOT return exploit code or offensive tools.
    Only return defensive information (open ports, services, vulnerabilities).
    """
    mock_shodan_data = {
        "ip_str": "1.2.3.4",
        "vulns": ["CVE-2021-44228"],
        "data": "Some service banner data"
    }

    with patch("app.scanners.shodan_scan.shodan.Shodan") as mock_shodan_class:
        mock_shodan_instance = MagicMock()
        mock_shodan_instance.host.return_value = mock_shodan_data
        mock_shodan_class.return_value = mock_shodan_instance

        with patch("app.config.settings.shodan_api_key", "valid_key"):
            result = await scanner.run("1.2.3.4")

            # Should NOT contain exploit keywords
            result_str = str(result).lower()
            assert "exploit" not in result_str
            assert "payload" not in result_str
            assert "attack" not in result_str
            # Should contain defensive info
            assert "vulns" in result or "cve" in result_str
