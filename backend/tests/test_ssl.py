"""
Tests for the SSL scanner module.

DEFENSIVE FOCUS: Validates SSL/TLS certificates for security assessment.
NO EXPLOITS: Only reads certificate data, no attempts to bypass SSL.
MOCKING: All SSL connections are mocked, no real certificate requests.
"""

import pytest
from unittest.mock import patch, MagicMock
from datetime import datetime, timezone, timedelta
from app.scanners.ssl_check import SSLScanner


@pytest.fixture
def scanner():
    """Create an SSLScanner instance for testing."""
    return SSLScanner()


# ──────────────────────────────────────────────────────────────
# Test: Target cleaning
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_clean_target(scanner):
    """Test target cleaning for SSL scanner."""
    assert scanner.clean_target("https://example.com") == "example.com"
    assert scanner.clean_target("http://example.com") == "example.com"
    assert scanner.clean_target("example.com:443") == "example.com"
    assert scanner.clean_target("https://example.com/path") == "example.com"


@pytest.mark.asyncio
async def test_ssl_scanner_clean_target_with_port(scanner):
    """Custom ports should be stripped."""
    assert scanner.clean_target("example.com:8443") == "example.com"


# ──────────────────────────────────────────────────────────────
# Test: Certificate date parsing
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_parse_cert_date(scanner):
    """Test certificate date parsing."""
    date_str = "Jan 15 00:00:00 2024 GMT"
    parsed = scanner.parse_cert_date(date_str)

    assert isinstance(parsed, datetime)
    assert parsed.year == 2024
    assert parsed.month == 1
    assert parsed.day == 15
    assert parsed.tzinfo == timezone.utc


@pytest.mark.asyncio
async def test_ssl_scanner_parse_cert_date_various_formats(scanner):
    """Test parsing different date formats."""
    date_str_1 = "Dec 31 23:59:59 2025 GMT"
    parsed_1 = scanner.parse_cert_date(date_str_1)
    assert parsed_1.year == 2025
    assert parsed_1.month == 12
    assert parsed_1.day == 31


# ──────────────────────────────────────────────────────────────
# Test: Valid certificate scenarios
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_run_valid_cert(scanner):
    """Test SSL scanner with a valid certificate."""
    # Create mock certificate
    now = datetime.now(timezone.utc)
    not_before = (now - timedelta(days=30)).strftime("%b %d %H:%M:%S %Y GMT")
    not_after = (now + timedelta(days=60)).strftime("%b %d %H:%M:%S %Y GMT")

    mock_cert = {
        'subject': ((('commonName', 'example.com'),),),
        'issuer': ((('organizationName', 'DigiCert Inc'),), (('commonName', 'DigiCert TLS RSA SHA256 2020 CA1'),)),
        'notBefore': not_before,
        'notAfter': not_after,
        'serialNumber': '123456789',
        'version': 3
    }

    # Mock SSL connection
    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = mock_cert

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_context = MagicMock()
    mock_context.wrap_socket.return_value.__enter__ = MagicMock(return_value=mock_ssock)
    mock_context.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)

    with patch('ssl.create_default_context', return_value=mock_context):
        with patch('socket.create_connection', return_value=mock_sock):
            result = await scanner.run("example.com")

            assert result["module"] == "ssl"
            assert result["hostname"] == "example.com"
            assert result["valid"] is True
            assert result["subject"] == "example.com"
            assert result["issuer"] == "DigiCert Inc"
            assert result["expired"] is False
            assert result["days_until_expiry"] >= 50


@pytest.mark.asyncio
async def test_ssl_scanner_cert_expiring_soon(scanner):
    """Test certificate that expires in less than 30 days (warning threshold)."""
    now = datetime.now(timezone.utc)
    not_before = (now - timedelta(days=300)).strftime("%b %d %H:%M:%S %Y GMT")
    not_after = (now + timedelta(days=15)).strftime("%b %d %H:%M:%S %Y GMT")

    mock_cert = {
        'subject': ((('commonName', 'example.com'),),),
        'issuer': ((('organizationName', 'Test CA'),),),
        'notBefore': not_before,
        'notAfter': not_after,
        'serialNumber': '123456789',
        'version': 3
    }

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = mock_cert

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_context = MagicMock()
    mock_context.wrap_socket.return_value.__enter__ = MagicMock(return_value=mock_ssock)
    mock_context.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)

    with patch('ssl.create_default_context', return_value=mock_context):
        with patch('socket.create_connection', return_value=mock_sock):
            result = await scanner.run("example.com")

            assert result["valid"] is True
            assert result["expired"] is False
            assert result["days_until_expiry"] <= 20
            # Should flag for renewal


# ──────────────────────────────────────────────────────────────
# Test: Expired certificate scenarios
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_run_expired_cert(scanner):
    """Test SSL scanner with an expired certificate."""
    now = datetime.now(timezone.utc)
    not_before = (now - timedelta(days=400)).strftime("%b %d %H:%M:%S %Y GMT")
    not_after = (now - timedelta(days=30)).strftime("%b %d %H:%M:%S %Y GMT")

    mock_cert = {
        'subject': ((('commonName', 'example.com'),),),
        'issuer': ((('organizationName', 'Test CA'),), (('commonName', 'Test CA'),)),
        'notBefore': not_before,
        'notAfter': not_after,
        'serialNumber': '123456789',
        'version': 3
    }

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = mock_cert

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_context = MagicMock()
    mock_context.wrap_socket.return_value.__enter__ = MagicMock(return_value=mock_ssock)
    mock_context.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)

    with patch('ssl.create_default_context', return_value=mock_context):
        with patch('socket.create_connection', return_value=mock_sock):
            result = await scanner.run("example.com")

            assert result["valid"] is False
            assert result["expired"] is True
            assert result["days_until_expiry"] < 0


# ──────────────────────────────────────────────────────────────
# Test: Error handling
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_handles_connection_error(scanner):
    """Test SSL scanner handles connection errors gracefully."""
    with patch('socket.create_connection', side_effect=ConnectionRefusedError):
        result = await scanner.run("example.com")

        assert "error" in result
        assert result["module"] == "ssl"
        assert result["hostname"] == "example.com"


@pytest.mark.asyncio
async def test_ssl_scanner_handles_hostname_resolution_error(scanner):
    """Test SSL scanner handles DNS resolution errors."""
    import socket
    with patch('socket.create_connection', side_effect=socket.gaierror):
        result = await scanner.run("nonexistent.example.com")

        assert "error" in result
        assert "Could not resolve hostname" in result["error"]


@pytest.mark.asyncio
async def test_ssl_scanner_handles_ssl_error(scanner):
    """Test SSL scanner handles SSL/TLS handshake errors."""
    import ssl

    with patch('socket.create_connection') as mock_sock:
        with patch('ssl.create_default_context') as mock_context:
            mock_context.return_value.wrap_socket.side_effect = ssl.SSLError("Handshake failed")

            result = await scanner.run("example.com")

            assert "error" in result


@pytest.mark.asyncio
async def test_ssl_scanner_handles_timeout(scanner):
    """Test SSL scanner handles connection timeout."""
    import socket

    with patch('socket.create_connection', side_effect=socket.timeout):
        result = await scanner.run("example.com")

        assert "error" in result


# ──────────────────────────────────────────────────────────────
# Test: Certificate details extraction
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ssl_scanner_extracts_wildcard_cert(scanner):
    """Test extraction of wildcard certificate common name."""
    now = datetime.now(timezone.utc)
    not_before = (now - timedelta(days=30)).strftime("%b %d %H:%M:%S %Y GMT")
    not_after = (now + timedelta(days=60)).strftime("%b %d %H:%M:%S %Y GMT")

    mock_cert = {
        'subject': ((('commonName', '*.example.com'),),),
        'issuer': ((('organizationName', 'Let\'s Encrypt'),),),
        'notBefore': not_before,
        'notAfter': not_after,
        'serialNumber': '123456789',
        'version': 3
    }

    mock_ssock = MagicMock()
    mock_ssock.getpeercert.return_value = mock_cert

    mock_sock = MagicMock()
    mock_sock.__enter__ = MagicMock(return_value=mock_sock)
    mock_sock.__exit__ = MagicMock(return_value=False)

    mock_context = MagicMock()
    mock_context.wrap_socket.return_value.__enter__ = MagicMock(return_value=mock_ssock)
    mock_context.wrap_socket.return_value.__exit__ = MagicMock(return_value=False)

    with patch('ssl.create_default_context', return_value=mock_context):
        with patch('socket.create_connection', return_value=mock_sock):
            result = await scanner.run("example.com")

            assert result["subject"] == "*.example.com"
            assert result["issuer"] == "Let's Encrypt"
