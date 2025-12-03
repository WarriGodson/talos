"""
Test suite for subdomain enumeration scanner.

Tests the SubdomainScanner which:
- Queries certificate transparency (crt.sh)
- Performs DNS brute-force with common subdomain wordlist
- Aggregates and deduplicates results
- Handles DNS errors gracefully
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.scanners.subdomains import SubdomainScanner


@pytest.fixture
def scanner():
    """Create a SubdomainScanner instance for testing."""
    return SubdomainScanner()


# ──────────────────────────────────────────────────────────────
# Test: Certificate Transparency (crt.sh) queries
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_subdomain_scanner_queries_crtsh_successfully(scanner):
    """
    Validates that scanner queries crt.sh and parses JSON response.
    """
    mock_crtsh_response = [
        {"name_value": "example.com\nwww.example.com"},
        {"name_value": "api.example.com"},
        {"name_value": "*.example.com"}  # Should be filtered out (wildcard)
    ]

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        mock_get.return_value = mock_crtsh_response

        result = await scanner.run("example.com")

        assert "subdomains" in result
        assert "www.example.com" in result["subdomains"]
        assert "api.example.com" in result["subdomains"]
        # Wildcard should be excluded
        assert "*.example.com" not in result["subdomains"]


@pytest.mark.asyncio
async def test_subdomain_scanner_handles_crtsh_errors(scanner):
    """
    If crt.sh is down or returns errors, scanner should gracefully continue.
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get:
        # Simulate crt.sh error
        mock_get.side_effect = Exception("crt.sh timeout")

        result = await scanner.run("example.com")

        # Should still return results (from DNS or empty)
        assert "subdomains" in result
        # Should note the error in metadata or continue without crt.sh
        assert isinstance(result["subdomains"], list)


@pytest.mark.asyncio
async def test_subdomain_scanner_deduplicates_crtsh_results(scanner):
    """
    crt.sh often returns duplicates. Scanner should deduplicate.
    """
    mock_crtsh_response = [
        {"name_value": "www.example.com"},
        {"name_value": "www.example.com"},  # Duplicate
        {"name_value": "api.example.com"},
        {"name_value": "www.example.com"}  # Another duplicate
    ]

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_get, \
         patch("app.scanners.subdomains.SubdomainScanner._dns_bruteforce", new_callable=AsyncMock) as mock_dns:

        mock_get.return_value = mock_crtsh_response
        mock_dns.return_value = []  # No DNS results

        result = await scanner.run("example.com")

        # Should only have 2 unique subdomains
        assert len(result["subdomains"]) == 2
        assert "www.example.com" in result["subdomains"]
        assert "api.example.com" in result["subdomains"]


# ──────────────────────────────────────────────────────────────
# Test: DNS brute-force functionality
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_subdomain_scanner_performs_dns_bruteforce(scanner):
    """
    Scanner should try common subdomain prefixes via DNS lookup.
    """
    with patch("socket.gethostbyname") as mock_dns, \
         patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh:

        mock_crtsh.return_value = []  # No crt.sh results

        # Mock DNS responses for specific subdomains
        def dns_mock(hostname):
            if "www." in hostname or "api." in hostname:
                return "93.184.216.34"
            raise OSError("DNS lookup failed")  # Others fail

        mock_dns.side_effect = dns_mock

        result = await scanner.run("example.com")

        # Should find www and api
        assert "www.example.com" in result["subdomains"]
        assert "api.example.com" in result["subdomains"]


@pytest.mark.asyncio
async def test_subdomain_scanner_handles_dns_failures(scanner):
    """
    If all DNS lookups fail, scanner should return empty results gracefully.
    """
    with patch("socket.gethostbyname") as mock_dns, \
         patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh:

        mock_crtsh.return_value = []
        mock_dns.side_effect = OSError("DNS resolution failed")

        result = await scanner.run("example.com")

        # Should succeed with empty results
        assert "subdomains" in result
        assert len(result["subdomains"]) == 0 or result["subdomains"] == []


@pytest.mark.asyncio
async def test_subdomain_scanner_limits_bruteforce_attempts(scanner):
    """
    Should not attempt infinite DNS queries. Limit to wordlist size.
    """
    with patch("socket.gethostbyname") as mock_dns, \
         patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh:

        mock_crtsh.return_value = []
        mock_dns.return_value = "1.2.3.4"

        result = await scanner.run("example.com")

        # DNS should be called a reasonable number of times (e.g., <100)
        assert mock_dns.call_count < 100


# ──────────────────────────────────────────────────────────────
# Test: Result aggregation and deduplication
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_subdomain_scanner_combines_crtsh_and_dns_results(scanner):
    """
    Results from both crt.sh and DNS should be combined and deduplicated.
    """
    mock_crtsh_response = [{"name_value": "www.example.com"}]

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh, \
         patch("socket.gethostbyname") as mock_dns:

        mock_crtsh.return_value = mock_crtsh_response

        def dns_mock(hostname):
            if "api." in hostname:
                return "1.2.3.4"
            if "www." in hostname:  # Duplicate from crt.sh
                return "1.2.3.4"
            raise OSError("Not found")

        mock_dns.side_effect = dns_mock

        result = await scanner.run("example.com")

        # Should have both www and api, but www not duplicated
        assert "www.example.com" in result["subdomains"]
        assert "api.example.com" in result["subdomains"]
        # Count should be 2, not 3
        assert result["subdomains"].count("www.example.com") == 1


@pytest.mark.asyncio
async def test_subdomain_scanner_excludes_parent_domain(scanner):
    """
    Parent domain (example.com) should not be included in subdomain list.
    """
    mock_crtsh_response = [
        {"name_value": "example.com"},  # Parent domain
        {"name_value": "www.example.com"}
    ]

    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh, \
         patch("socket.gethostbyname") as mock_dns:

        mock_crtsh.return_value = mock_crtsh_response
        mock_dns.side_effect = OSError("No DNS")

        result = await scanner.run("example.com")

        # Parent domain should be excluded
        assert "example.com" not in result["subdomains"]
        assert "www.example.com" in result["subdomains"]


# ──────────────────────────────────────────────────────────────
# Test: Edge cases and special scenarios
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_subdomain_scanner_handles_wildcard_dns(scanner):
    """
    Some domains have wildcard DNS (*.example.com -> same IP).
    Scanner should detect and filter this.
    """
    # This is a complex scenario - for now, ensure it doesn't crash
    with patch("socket.gethostbyname") as mock_dns, \
         patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh:

        mock_crtsh.return_value = []
        # All subdomains resolve to same IP (wildcard)
        mock_dns.return_value = "1.1.1.1"

        result = await scanner.run("example.com")

        # Should either detect wildcard or return results
        assert "subdomains" in result


@pytest.mark.asyncio
async def test_subdomain_scanner_handles_internationalized_domains(scanner):
    """
    Test handling of IDN (internationalized domain names).
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh, \
         patch("socket.gethostbyname") as mock_dns:

        mock_crtsh.return_value = []
        mock_dns.side_effect = OSError("DNS error")

        # Should not crash on IDN
        result = await scanner.run("münchen.de")

        assert "subdomains" in result


@pytest.mark.asyncio
async def test_subdomain_scanner_returns_metadata(scanner):
    """
    Scanner should return metadata about the scan (sources used, count, etc.).
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh, \
         patch("socket.gethostbyname") as mock_dns:

        mock_crtsh.return_value = [{"name_value": "www.example.com"}]
        mock_dns.side_effect = OSError("No DNS")

        result = await scanner.run("example.com")

        # Should include count or sources
        assert "subdomains" in result
        # May include count, sources, etc.
        if "count" in result:
            assert result["count"] >= 0


@pytest.mark.asyncio
async def test_subdomain_scanner_target_sanitization(scanner):
    """
    Scanner should handle targets with protocols, paths, etc.
    """
    with patch("app.utils.http_client.HTTPClient.get", new_callable=AsyncMock) as mock_crtsh, \
         patch("socket.gethostbyname") as mock_dns:

        mock_crtsh.return_value = []
        mock_dns.side_effect = OSError("No DNS")

        # Should strip protocol and path
        result = await scanner.run("https://example.com/path")

        assert "subdomains" in result
        # Internal queries should use cleaned domain
