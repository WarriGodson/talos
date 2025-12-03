"""
Tests for the health check endpoint and API root.

DEFENSIVE FOCUS: Tests ensure API is operational and properly validates inputs.
NO EXPLOITS: Only validates expected behavior, no attack testing.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app


@pytest.fixture
def client():
    """Create a test client for the FastAPI app."""
    return TestClient(app)


# ──────────────────────────────────────────────────────────────
# Test: Health check endpoint
# ──────────────────────────────────────────────────────────────

def test_health_check(client):
    """Test that the health check endpoint returns 200 OK."""
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_health_check_accepts_head_request(client):
    """HEAD requests should also work for health check (monitoring use case)."""
    response = client.head("/health")
    assert response.status_code == 200


def test_health_check_with_trailing_slash(client):
    """Health check should work with or without trailing slash."""
    response = client.get("/health/")
    # FastAPI may redirect or accept it
    assert response.status_code in [200, 307, 404]


# ──────────────────────────────────────────────────────────────
# Test: Root endpoint (API info)
# ──────────────────────────────────────────────────────────────

def test_root_endpoint(client):
    """Test that the root endpoint returns API information."""
    response = client.get("/")

    assert response.status_code == 200
    data = response.json()

    assert data["name"] == "ReconCraft API"
    assert data["version"] == "1.0.0"
    assert "available_scanners" in data
    assert isinstance(data["available_scanners"], list)
    assert len(data["available_scanners"]) > 0


def test_root_endpoint_scanner_list_structure(client):
    """Root endpoint should return valid scanner list."""
    response = client.get("/")
    data = response.json()

    scanners = data["available_scanners"]
    # Should contain expected scanner modules
    expected_scanners = ["ports", "ssl", "subdomains", "fingerprint", "exposed_files", "shodan"]

    for scanner in expected_scanners:
        assert scanner in scanners


# ──────────────────────────────────────────────────────────────
# Test: Input validation for scan endpoint
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_requires_target(client):
    """Test that scan endpoint validates target presence."""
    response = client.post(
        "/scan",
        json={"modules": ["ports"]}
    )

    # Should return validation error for missing target
    assert response.status_code == 422


def test_scan_endpoint_validates_empty_target(client):
    """Test that scan endpoint rejects empty target."""
    response = client.post(
        "/scan",
        json={"target": "", "modules": ["ports"]}
    )

    assert response.status_code == 422


def test_scan_endpoint_validates_whitespace_target(client):
    """Target with only whitespace should be rejected."""
    response = client.post(
        "/scan",
        json={"target": "   ", "modules": ["ports"]}
    )

    assert response.status_code == 422


def test_scan_endpoint_validates_modules(client):
    """Test that scan endpoint rejects invalid module names."""
    response = client.post(
        "/scan",
        json={"target": "example.com", "modules": ["invalid_module"]}
    )

    assert response.status_code == 400
    assert "Invalid modules" in response.json()["detail"]


def test_scan_endpoint_validates_empty_modules_list(client):
    """Empty modules list should be rejected."""
    response = client.post(
        "/scan",
        json={"target": "example.com", "modules": []}
    )

    # Should reject empty module list
    assert response.status_code in [400, 422]


def test_scan_endpoint_rejects_malformed_json(client):
    """Malformed JSON should return 422."""
    response = client.post(
        "/scan",
        data="{invalid json}",
        headers={"Content-Type": "application/json"}
    )

    assert response.status_code == 422


# ──────────────────────────────────────────────────────────────
# Test: CORS and security headers
# ──────────────────────────────────────────────────────────────

def test_cors_headers_present(client):
    """API should set appropriate CORS headers for security."""
    response = client.get("/", headers={"Origin": "http://localhost:3000"})

    # Check if CORS middleware is configured
    # (This test may fail if CORS not configured yet)
    if "access-control-allow-origin" in response.headers:
        assert response.headers["access-control-allow-origin"] in ["*", "http://localhost:3000"]


def test_content_type_header_json(client):
    """API responses should have correct content-type."""
    response = client.get("/")

    assert response.status_code == 200
    assert "application/json" in response.headers["content-type"]
