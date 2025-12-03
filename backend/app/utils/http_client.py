"""
HTTP client utilities.

Provides a preconfigured httpx AsyncClient for making HTTP requests.
"""

import httpx
from app.config import settings


def get_http_client() -> httpx.AsyncClient:
    """
    Create and return a configured httpx AsyncClient.

    Returns:
        httpx.AsyncClient with timeout and headers configured
    """
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.request_timeout),
        headers={
            "User-Agent": "ReconCraft/1.0 (Authorized Security Scanner)",
            "Accept": "*/*"
        },
        follow_redirects=True,
        verify=True  # Verify SSL certificates
    )
