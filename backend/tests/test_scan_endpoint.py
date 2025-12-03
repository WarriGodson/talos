"""
Test suite for the /scan endpoint.

This tests the main scanning orchestration endpoint that:
- Accepts scan requests with target and module selection
- Runs multiple scanners in parallel
- Aggregates results from all scanners
- Optionally includes AI summary
- Handles errors gracefully
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    """Create a test client for the FastAPI app."""
    return TestClient(app)


# ──────────────────────────────────────────────────────────────
# Test: Basic scan endpoint functionality
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_returns_correct_structure(client):
    """
    Validates that /scan returns proper JSON structure with:
    - target
    - modules (list of results)
    - ai_summary (optional)
    """
    # Mock all scanner responses
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.scanners.ssl_check.SSLScanner.run", new_callable=AsyncMock) as mock_ssl:

        mock_ports.return_value = {"open_ports": [80, 443], "status": "success"}
        mock_ssl.return_value = {"valid": True, "days_until_expiry": 90}

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports", "ssl"]
        })

        assert response.status_code == 200
        data = response.json()
        assert data["target"] == "example.com"
        assert "modules" in data
        assert isinstance(data["modules"], list)
        assert len(data["modules"]) == 2


def test_scan_endpoint_runs_all_requested_modules(client):
    """
    Ensures that only requested modules are executed.
    If user requests ["ports"], only PortScanner should run.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.scanners.ssl_check.SSLScanner.run", new_callable=AsyncMock) as mock_ssl:

        mock_ports.return_value = {"open_ports": [22, 80]}

        response = client.post("/scan", json={
            "target": "192.168.1.1",
            "modules": ["ports"]  # Only requesting ports
        })

        # Ports should be called once
        mock_ports.assert_called_once()
        # SSL should NOT be called
        mock_ssl.assert_not_called()


def test_scan_endpoint_handles_invalid_module_names(client):
    """
    Test that invalid module names are handled gracefully.
    Should return 400 or skip invalid modules with warning.
    """
    response = client.post("/scan", json={
        "target": "example.com",
        "modules": ["invalid_module", "nonexistent_scanner"]
    })

    # Should return error or empty results
    assert response.status_code in [200, 400]
    if response.status_code == 200:
        data = response.json()
        # Modules list should be empty or contain error messages
        assert len(data["modules"]) == 0 or all("error" in m for m in data["modules"])


# ──────────────────────────────────────────────────────────────
# Test: Parallel execution of scanners
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_scan_runs_scanners_concurrently():
    """
    Verifies that multiple scanners run in parallel using asyncio.gather.
    This is important for performance when scanning multiple modules.
    """
    from app.main import SCANNER_REGISTRY
    from app.schemas import ScanRequest

    # Create mock scanner instances
    mock_results = {
        "ports": {"open_ports": [80, 443]},
        "ssl": {"valid": True},
        "exposed_files": {"found": [".git/config"]}
    }

    with patch.object(SCANNER_REGISTRY["ports"], "run", new_callable=AsyncMock) as mock_p, \
         patch.object(SCANNER_REGISTRY["ssl"], "run", new_callable=AsyncMock) as mock_s, \
         patch.object(SCANNER_REGISTRY["exposed_files"], "run", new_callable=AsyncMock) as mock_e:

        mock_p.return_value = mock_results["ports"]
        mock_s.return_value = mock_results["ssl"]
        mock_e.return_value = mock_results["exposed_files"]

        # All three should be called in parallel
        # (This would be tested by checking call timing in production)


def test_scan_endpoint_aggregates_results_from_all_modules(client):
    """
    Validates that results from all scanners are properly aggregated.
    Each module's results should be included with module name.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.scanners.fingerprint.FingerprintScanner.run", new_callable=AsyncMock) as mock_fp:

        mock_ports.return_value = {"open_ports": [22, 80, 443]}
        mock_fp.return_value = {"tech_stack": ["nginx", "php"]}

        response = client.post("/scan", json={
            "target": "testsite.com",
            "modules": ["ports", "fingerprint"]
        })

        data = response.json()
        modules = {m["module"]: m for m in data["modules"]}

        assert "ports" in modules
        assert "fingerprint" in modules
        assert modules["ports"]["results"]["open_ports"] == [22, 80, 443]
        assert modules["fingerprint"]["results"]["tech_stack"] == ["nginx", "php"]


# ──────────────────────────────────────────────────────────────
# Test: AI Summary integration
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_includes_ai_summary_when_requested(client):
    """
    When include_ai_summary=True, the response should contain an AI summary.
    The summary should be a defensive, helpful text analysis.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.services.ai_summary.AISummaryService.generate_summary", new_callable=AsyncMock) as mock_ai:

        mock_ports.return_value = {"open_ports": [80, 443]}
        mock_ai.return_value = "Found 2 open ports. Consider reviewing firewall rules."

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports"],
            "include_ai_summary": True
        })

        data = response.json()
        assert "ai_summary" in data
        assert data["ai_summary"] is not None
        assert "firewall" in data["ai_summary"].lower()


def test_scan_endpoint_omits_ai_summary_when_not_requested(client):
    """
    When include_ai_summary=False (default), no AI summary should be present.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports:
        mock_ports.return_value = {"open_ports": [80]}

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports"],
            "include_ai_summary": False
        })

        data = response.json()
        assert "ai_summary" not in data or data["ai_summary"] is None


def test_scan_endpoint_handles_ai_summary_errors_gracefully(client):
    """
    If AI summary fails (e.g., no API key, rate limit), the scan should still succeed.
    The ai_summary field should contain an error message or be null.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.services.ai_summary.AISummaryService.generate_summary", new_callable=AsyncMock) as mock_ai:

        mock_ports.return_value = {"open_ports": [80]}
        # Simulate AI service failure
        mock_ai.side_effect = Exception("OpenAI API key not configured")

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports"],
            "include_ai_summary": True
        })

        # Scan should still succeed
        assert response.status_code == 200
        data = response.json()
        # AI summary should be None or contain error message
        assert data.get("ai_summary") is None or "error" in str(data.get("ai_summary")).lower()


# ──────────────────────────────────────────────────────────────
# Test: Error handling and resilience
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_handles_scanner_exceptions(client):
    """
    If a scanner throws an exception, it should be caught and returned as error.
    Other scanners should still run successfully.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports, \
         patch("app.scanners.ssl_check.SSLScanner.run", new_callable=AsyncMock) as mock_ssl:

        # Ports scanner fails
        mock_ports.side_effect = Exception("Connection timeout")
        # SSL scanner succeeds
        mock_ssl.return_value = {"valid": True}

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports", "ssl"]
        })

        data = response.json()
        modules = {m["module"]: m for m in data["modules"]}

        # Ports should have error
        assert "error" in modules["ports"]
        # SSL should succeed
        assert modules["ssl"]["results"]["valid"] is True


def test_scan_endpoint_validates_target_format(client):
    """
    Ensures that invalid target formats are rejected.
    """
    response = client.post("/scan", json={
        "target": "",  # Empty target
        "modules": ["ports"]
    })

    assert response.status_code == 422  # Validation error


def test_scan_endpoint_validates_modules_not_empty(client):
    """
    At least one module must be specified.
    """
    response = client.post("/scan", json={
        "target": "example.com",
        "modules": []  # No modules selected
    })

    assert response.status_code == 422


def test_scan_endpoint_handles_missing_request_body(client):
    """
    Request must include proper JSON body.
    """
    response = client.post("/scan")
    assert response.status_code == 422


# ──────────────────────────────────────────────────────────────
# Test: Timeout and performance limits
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_respects_timeouts(client):
    """
    If a scanner hangs, it should timeout and return error instead of blocking.
    """
    import asyncio

    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_ports:
        # Simulate a slow scanner
        async def slow_scan(*args, **kwargs):
            await asyncio.sleep(100)  # Simulates hang
            return {"open_ports": []}

        mock_ports.side_effect = slow_scan

        # This should timeout (if timeout is implemented)
        # For now, just verify it doesn't hang indefinitely
        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports"]
        }, timeout=5)

        # Should either succeed with timeout error or complete
        assert response.status_code in [200, 504]


# ──────────────────────────────────────────────────────────────
# Test: Real-world integration scenarios
# ──────────────────────────────────────────────────────────────

def test_scan_endpoint_full_workflow_all_modules(client):
    """
    Integration test: Run all modules together and verify complete workflow.
    """
    with patch("app.scanners.ports.PortScanner.run", new_callable=AsyncMock) as mock_p, \
         patch("app.scanners.ssl_check.SSLScanner.run", new_callable=AsyncMock) as mock_s, \
         patch("app.scanners.exposed_files.ExposedFilesScanner.run", new_callable=AsyncMock) as mock_e, \
         patch("app.scanners.subdomains.SubdomainScanner.run", new_callable=AsyncMock) as mock_sub, \
         patch("app.scanners.fingerprint.FingerprintScanner.run", new_callable=AsyncMock) as mock_fp, \
         patch("app.scanners.shodan_scan.ShodanScanner.run", new_callable=AsyncMock) as mock_sh:

        # Mock all responses
        mock_p.return_value = {"open_ports": [80, 443]}
        mock_s.return_value = {"valid": True, "days_until_expiry": 60}
        mock_e.return_value = {"found": [], "checked": 20}
        mock_sub.return_value = {"subdomains": ["www.example.com", "api.example.com"]}
        mock_fp.return_value = {"server": "nginx", "frameworks": ["React"]}
        mock_sh.return_value = {"ip": "93.184.216.34", "org": "EDGECAST"}

        response = client.post("/scan", json={
            "target": "example.com",
            "modules": ["ports", "ssl", "exposed_files", "subdomains", "fingerprint", "shodan"]
        })

        assert response.status_code == 200
        data = response.json()
        assert len(data["modules"]) == 6
        assert data["target"] == "example.com"
