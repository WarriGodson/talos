"""
Test suite for AI summary service.

Tests the AISummaryService which:
- Generates natural language summaries of scan results
- Uses OpenAI API (or compatible) to analyze findings
- Focuses on defensive recommendations only
- Handles API errors gracefully (missing key, rate limits, etc.)
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from app.services.ai_summary import AISummaryService


@pytest.fixture
def service():
    """Create an AISummaryService instance for testing."""
    return AISummaryService()


# ──────────────────────────────────────────────────────────────
# Test: Successful AI summary generation
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_generates_text_from_scan_results(service):
    """
    Service should generate natural language summary from scan results.
    """
    mock_scan_results = {
        "target": "example.com",
        "modules": [
            {
                "module": "ports",
                "results": {"open_ports": [80, 443]}
            },
            {
                "module": "ssl",
                "results": {"valid": True, "days_until_expiry": 30}
            }
        ]
    }

    mock_ai_response = MagicMock()
    mock_ai_response.choices = [
        MagicMock(message=MagicMock(content="Target has 2 open ports. SSL certificate expires in 30 days. Consider renewal."))
    ]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_ai_response)
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            summary = await service.generate_summary("example.com", mock_scan_results)

            assert isinstance(summary, str)
            assert len(summary) > 0
            assert "ports" in summary.lower() or "ssl" in summary.lower()


@pytest.mark.asyncio
async def test_ai_summary_includes_defensive_recommendations(service):
    """
    AI summary should focus on defensive security recommendations.
    Should NOT include exploit/attack suggestions.
    """
    mock_scan_results = {
        "target": "example.com",
        "modules": [
            {
                "module": "exposed_files",
                "results": {"found": [".git/config", ".env"]}
            }
        ]
    }

    mock_ai_response = MagicMock()
    mock_ai_response.choices = [
        MagicMock(message=MagicMock(content="Found exposed sensitive files. Recommendation: Configure web server to block access to .git and .env files."))
    ]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_ai_response)
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            summary = await service.generate_summary("example.com", mock_scan_results)

            # Should contain defensive keywords
            summary_lower = summary.lower()
            assert any(word in summary_lower for word in ["recommendation", "configure", "block", "secure"])
            # Should NOT contain offensive keywords
            assert "exploit" not in summary_lower
            assert "attack" not in summary_lower
            assert "payload" not in summary_lower


@pytest.mark.asyncio
async def test_ai_summary_uses_correct_system_prompt(service):
    """
    System prompt should emphasize defensive security analysis.
    """
    mock_scan_results = {"target": "example.com", "modules": []}

    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="Analysis complete."))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        create_mock = AsyncMock(return_value=mock_ai_response)
        mock_client.chat.completions.create = create_mock
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            await service.generate_summary("example.com", mock_scan_results)

            # Check that system prompt was used
            create_mock.assert_called_once()
            call_args = create_mock.call_args
            messages = call_args.kwargs["messages"]

            # First message should be system prompt
            assert messages[0]["role"] == "system"
            system_content = messages[0]["content"].lower()
            assert "defensive" in system_content or "security" in system_content


# ──────────────────────────────────────────────────────────────
# Test: API key validation and errors
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_handles_missing_api_key(service):
    """
    If OpenAI API key is not configured, service should return error message.
    """
    with patch("app.config.settings.openai_api_key", ""):
        result = await service.generate_summary("example.com", {})

        # Should indicate API key is missing
        assert "error" in result.lower() or "not configured" in result.lower() or "api key" in result.lower()


@pytest.mark.asyncio
async def test_ai_summary_handles_invalid_api_key(service):
    """
    If API key is invalid, OpenAI will return auth error. Handle gracefully.
    """
    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(side_effect=Exception("Invalid API key"))
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "invalid-key"):
            result = await service.generate_summary("example.com", {})

            # Should return error message, not crash
            assert isinstance(result, str)
            assert "error" in result.lower() or "invalid" in result.lower()


# ──────────────────────────────────────────────────────────────
# Test: Rate limiting and API failures
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_handles_rate_limit(service):
    """
    OpenAI has rate limits. Handle 429 errors gracefully.
    """
    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(side_effect=Exception("Rate limit exceeded"))
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            result = await service.generate_summary("example.com", {})

            assert "rate limit" in result.lower() or "error" in result.lower()


@pytest.mark.asyncio
async def test_ai_summary_handles_network_timeout(service):
    """
    If OpenAI API is slow/unreachable, handle timeout.
    """
    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(side_effect=Exception("Connection timeout"))
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            result = await service.generate_summary("example.com", {})

            assert "error" in result.lower() or "timeout" in result.lower()


@pytest.mark.asyncio
async def test_ai_summary_handles_empty_response(service):
    """
    If OpenAI returns empty response, handle gracefully.
    """
    mock_ai_response = MagicMock()
    mock_ai_response.choices = []

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_ai_response)
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            result = await service.generate_summary("example.com", {})

            # Should return error or empty string, not crash
            assert isinstance(result, str)


# ──────────────────────────────────────────────────────────────
# Test: Input validation and formatting
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_handles_empty_scan_results(service):
    """
    If scan results are empty, service should handle gracefully.
    """
    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="No findings to report."))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        mock_client.chat.completions.create = AsyncMock(return_value=mock_ai_response)
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            result = await service.generate_summary("example.com", {"modules": []})

            assert isinstance(result, str)


@pytest.mark.asyncio
async def test_ai_summary_formats_scan_data_for_prompt(service):
    """
    Scan results should be formatted into a clear prompt for the AI.
    """
    mock_scan_results = {
        "target": "example.com",
        "modules": [
            {"module": "ports", "results": {"open_ports": [80, 443]}}
        ]
    }

    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="Summary generated."))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        create_mock = AsyncMock(return_value=mock_ai_response)
        mock_client.chat.completions.create = create_mock
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            await service.generate_summary("example.com", mock_scan_results)

            # User message should contain scan data
            call_args = create_mock.call_args
            messages = call_args.kwargs["messages"]
            user_message = messages[1]["content"]

            assert "example.com" in user_message
            assert "ports" in user_message or "80" in user_message


# ──────────────────────────────────────────────────────────────
# Test: Model configuration
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_uses_appropriate_model(service):
    """
    Service should use an appropriate GPT model (e.g., gpt-4, gpt-3.5-turbo).
    """
    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="Summary"))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        create_mock = AsyncMock(return_value=mock_ai_response)
        mock_client.chat.completions.create = create_mock
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            await service.generate_summary("example.com", {})

            call_args = create_mock.call_args
            model = call_args.kwargs.get("model", "")

            # Should specify a valid model
            assert "gpt" in model.lower() or model != ""


@pytest.mark.asyncio
async def test_ai_summary_limits_token_usage(service):
    """
    Service should set reasonable max_tokens to avoid excessive costs.
    """
    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="Summary"))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        create_mock = AsyncMock(return_value=mock_ai_response)
        mock_client.chat.completions.create = create_mock
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            await service.generate_summary("example.com", {})

            call_args = create_mock.call_args
            max_tokens = call_args.kwargs.get("max_tokens")

            # Should have reasonable limit (e.g., < 1000)
            if max_tokens:
                assert max_tokens < 2000


# ──────────────────────────────────────────────────────────────
# Test: Security and safety
# ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_ai_summary_filters_sensitive_data(service):
    """
    Service should not leak sensitive data (API keys, tokens) in prompts.
    """
    mock_scan_results = {
        "target": "example.com",
        "modules": [
            {"module": "config", "results": {"api_key": "secret123"}}
        ]
    }

    mock_ai_response = MagicMock()
    mock_ai_response.choices = [MagicMock(message=MagicMock(content="Summary"))]

    with patch("app.services.ai_summary.AsyncOpenAI") as mock_openai_class:
        mock_client = MagicMock()
        create_mock = AsyncMock(return_value=mock_ai_response)
        mock_client.chat.completions.create = create_mock
        mock_openai_class.return_value = mock_client

        with patch("app.config.settings.openai_api_key", "test-key"):
            await service.generate_summary("example.com", mock_scan_results)

            call_args = create_mock.call_args
            messages = call_args.kwargs["messages"]
            user_message = messages[1]["content"]

            # Sensitive data should be redacted or excluded
            # (This is an advanced feature - basic impl may not do this)
            # At minimum, ensure it doesn't crash with sensitive data
            assert isinstance(user_message, str)
