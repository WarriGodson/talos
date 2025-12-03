"""
SSL/TLS utilities.

Helper functions for SSL certificate parsing and validation.
"""

import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, Any, Optional


def get_certificate(hostname: str, port: int = 443, timeout: int = 5) -> Optional[Dict[str, Any]]:
    """
    Retrieve SSL certificate from a host.

    Args:
        hostname: Target hostname
        port: Port number (default: 443)
        timeout: Connection timeout in seconds

    Returns:
        Certificate dictionary or None if retrieval fails
    """
    try:
        context = ssl.create_default_context()

        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                return ssock.getpeercert()
    except Exception:
        return None


def parse_certificate_date(date_str: str) -> datetime:
    """
    Parse certificate date string to datetime object.

    Args:
        date_str: Date string from certificate (e.g., 'Jan 15 00:00:00 2024 GMT')

    Returns:
        datetime object in UTC timezone
    """
    return datetime.strptime(date_str, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)


def is_certificate_valid(cert: Dict[str, Any]) -> bool:
    """
    Check if a certificate is currently valid (not expired, not future-dated).

    Args:
        cert: Certificate dictionary from getpeercert()

    Returns:
        True if certificate is valid, False otherwise
    """
    try:
        not_before = parse_certificate_date(cert['notBefore'])
        not_after = parse_certificate_date(cert['notAfter'])
        now = datetime.now(timezone.utc)

        return not_before <= now <= not_after
    except (KeyError, ValueError):
        return False


def get_certificate_expiry_days(cert: Dict[str, Any]) -> Optional[int]:
    """
    Calculate days until certificate expiration.

    Args:
        cert: Certificate dictionary from getpeercert()

    Returns:
        Number of days until expiry (negative if expired), or None on error
    """
    try:
        not_after = parse_certificate_date(cert['notAfter'])
        now = datetime.now(timezone.utc)

        delta = not_after - now
        return delta.days
    except (KeyError, ValueError):
        return None
