"""
Pydantic schemas for request and response validation.

This module defines the data models used for API requests and responses.
"""

from pydantic import BaseModel, Field, field_validator
from typing import List, Dict, Any, Optional


class ScanRequest(BaseModel):
    """Request model for the /scan endpoint."""

    target: str = Field(
        ...,
        description="Target domain, hostname, or IP address to scan",
        examples=["example.com", "192.168.1.1"]
    )

    modules: List[str] = Field(
        default=["ports", "ssl", "exposed_files"],
        description="List of scanner modules to run",
        examples=[["ports", "ssl"], ["all"]]
    )

    with_ai_summary: bool = Field(
        default=False,
        description="Whether to generate an AI-powered summary of findings"
    )

    @field_validator("target")
    @classmethod
    def validate_target(cls, v: str) -> str:
        """Validate that target is not empty."""
        if not v or not v.strip():
            raise ValueError("Target cannot be empty")
        return v.strip()

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, v: List[str]) -> List[str]:
        """Validate and normalize module names."""
        if not v:
            return ["ports", "ssl", "exposed_files"]
        return [m.strip().lower() for m in v]

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "target": "example.com",
                    "modules": ["ports", "ssl", "exposed_files"],
                    "with_ai_summary": False
                }
            ]
        }
    }


class ScanResponse(BaseModel):
    """Response model for the /scan endpoint."""

    target: str = Field(
        ...,
        description="The target that was scanned"
    )

    results: Dict[str, Any] = Field(
        ...,
        description="Dictionary of results from each scanner module"
    )

    ai_summary: Optional[str] = Field(
        default=None,
        description="AI-generated summary of findings and recommendations"
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {
                    "target": "example.com",
                    "results": {
                        "ports": {
                            "module": "ports",
                            "description": "Port scanning results",
                            "open_ports": [80, 443]
                        },
                        "ssl": {
                            "module": "ssl",
                            "description": "SSL certificate information",
                            "valid": True,
                            "issuer": "DigiCert Inc",
                            "not_after": "2026-01-15T00:00:00Z"
                        }
                    },
                    "ai_summary": "The target appears properly configured with SSL/TLS enabled..."
                }
            ]
        }
    }
