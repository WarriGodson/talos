"""
Configuration management for ReconCraft backend.

This module handles loading and managing environment variables and application settings.
"""

from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    # API Keys (optional)
    openai_api_key: str = ""
    shodan_api_key: str = ""

    # OpenAI Configuration
    openai_api_base: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-3.5-turbo"

    # Request Configuration
    request_timeout: int = 10

    # Port Scanner Configuration
    default_ports: str = "80,443,22,21,25,3306,5432,6379,8080,8443"

    # Subdomain Scanner Configuration
    subdomain_wordlist: str = "www,api,admin,dev,staging,test,mail,ftp,blog,shop"

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore"
    )

    @property
    def ports_list(self) -> List[int]:
        """Convert default_ports string to list of integers."""
        try:
            return [int(p.strip()) for p in self.default_ports.split(",")]
        except (ValueError, AttributeError):
            return [80, 443, 22, 21, 25, 3306, 5432, 6379, 8080, 8443]

    @property
    def subdomain_list(self) -> List[str]:
        """Convert subdomain_wordlist string to list of strings."""
        try:
            return [s.strip() for s in self.subdomain_wordlist.split(",")]
        except AttributeError:
            return ["www", "api", "admin", "dev", "staging", "test", "mail", "ftp"]

    @property
    def has_openai_key(self) -> bool:
        """Check if OpenAI API key is configured."""
        return bool(self.openai_api_key and self.openai_api_key != "your_openai_api_key_here")

    @property
    def has_shodan_key(self) -> bool:
        """Check if Shodan API key is configured."""
        return bool(self.shodan_api_key and self.shodan_api_key != "your_shodan_api_key_here")


# Global settings instance
settings = Settings()
