"""
AI-powered summary service.

Generates defensive security recommendations using OpenAI-compatible APIs.
"""

from typing import Dict, Any
import json

from app.config import settings


class AISummaryService:
    """Service for generating AI-powered security summaries."""

    @staticmethod
    async def summarize(target: str, results: Dict[str, Any]) -> str:
        """
        Generate an AI summary of scan results with defensive recommendations.

        Args:
            target: The scanned target
            results: Dictionary of scan results from all modules

        Returns:
            AI-generated summary string with security recommendations
        """
        # Check if OpenAI API key is configured
        if not settings.has_openai_key:
            return (
                "AI summary not available: OpenAI API key not configured. "
                "Add OPENAI_API_KEY to your .env file to enable AI-powered summaries."
            )

        try:
            from openai import AsyncOpenAI

            # Initialize OpenAI client
            client = AsyncOpenAI(
                api_key=settings.openai_api_key,
                base_url=settings.openai_api_base
            )

            # Prepare scan results summary
            results_summary = json.dumps(results, indent=2, default=str)

            # Create system prompt emphasizing defensive security
            system_prompt = """You are a defensive security assistant helping organizations
harden their systems. Your role is to:

1. Analyze security scan results objectively
2. Identify potential security concerns
3. Provide actionable mitigation recommendations
4. Focus on defense and hardening, never on exploitation
5. Be concise but thorough

IMPORTANT: Never describe how to exploit vulnerabilities. Only provide defensive guidance."""

            # Create user prompt with scan data
            user_prompt = f"""Analyze these security scan results for {target}:

{results_summary}

Provide a concise summary covering:
1. Key findings (vulnerabilities, exposures, misconfigurations)
2. Risk assessment (Low/Medium/High for each finding)
3. Specific mitigation steps to harden the system
4. Best practices recommendations

Keep the summary under 300 words and focus on actionable defensive measures."""

            # Call OpenAI API
            response = await client.chat.completions.create(
                model=settings.openai_model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt}
                ],
                max_tokens=500,
                temperature=0.7
            )

            # Extract and return the summary
            summary = response.choices[0].message.content.strip()
            return summary

        except ImportError:
            return (
                "AI summary not available: OpenAI library not installed. "
                "Run: pip install openai"
            )
        except Exception as e:
            return f"AI summary generation failed: {str(e)}"
