"""
Exposed files scanner module.

Checks for publicly accessible sensitive files that should not be exposed.
"""

import re
from typing import Dict, Any
from app.scanners.base import BaseScanner
from app.utils.http_client import get_http_client


class ExposedFilesScanner(BaseScanner):
    """Scanner for detecting exposed sensitive files."""

    name = "exposed_files"
    description = "Checks for publicly accessible sensitive files"

    # Sensitive paths to check
    SENSITIVE_PATHS = [
        "/.env",
        "/.env.local",
        "/.env.production",
        "/.git/config",
        "/.git/HEAD",
        "/backup.zip",
        "/backup.sql",
        "/db.sql",
        "/database.sql",
        "/dump.sql",
        "/.DS_Store",
        "/web.config",
        "/.htaccess",
        "/phpinfo.php",
        "/info.php",
        "/composer.json",
        "/package.json",
        "/yarn.lock",
        "/package-lock.json",
        "/.dockerenv",
        "/Dockerfile",
        "/.gitlab-ci.yml",
        "/.travis.yml",
    ]

    # Minimum content length to consider a finding (avoid false positives from error pages)
    MIN_CONTENT_LENGTH = 50

    @staticmethod
    def normalize_target(target: str) -> str:
        """
        Ensure target has proper protocol.

        Args:
            target: Raw target string

        Returns:
            Target with http:// or https:// protocol
        """
        target = target.strip()
        if not re.match(r'^https?://', target):
            # Default to https
            target = f"https://{target}"
        # Remove trailing slash
        return target.rstrip('/')

    async def check_path(self, client, base_url: str, path: str) -> Dict[str, Any]:
        """
        Check if a specific path is accessible.

        Args:
            client: HTTP client instance
            base_url: Base target URL
            path: Path to check

        Returns:
            Dictionary with check results or None if not found
        """
        url = f"{base_url}{path}"

        try:
            response = await client.get(url, follow_redirects=False)

            # Consider 200 OK as potentially exposed
            if response.status_code == 200:
                content_length = len(response.content)

                # Filter out error pages and small responses
                if content_length >= self.MIN_CONTENT_LENGTH:
                    return {
                        "path": path,
                        "url": url,
                        "status_code": response.status_code,
                        "content_length": content_length,
                        "content_type": response.headers.get("content-type", "unknown")
                    }

            return None

        except Exception:
            # Silently ignore errors (timeouts, connection errors, etc.)
            return None

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Scan target for exposed sensitive files.

        Args:
            target: Target domain or URL

        Returns:
            Dictionary containing list of exposed files found
        """
        base_url = self.normalize_target(target)

        try:
            async with get_http_client() as client:
                # Check all paths concurrently
                import asyncio
                tasks = [
                    self.check_path(client, base_url, path)
                    for path in self.SENSITIVE_PATHS
                ]
                results = await asyncio.gather(*tasks)

                # Filter out None results
                findings = [r for r in results if r is not None]

                return {
                    "module": self.name,
                    "description": self.description,
                    "target": base_url,
                    "paths_checked": len(self.SENSITIVE_PATHS),
                    "findings": findings,
                    "findings_count": len(findings),
                    "severity": "high" if findings else "none"
                }

        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Exposed files scan failed: {str(e)}",
                "target": base_url
            }
