"""
Shodan integration scanner module.

Queries the Shodan API for host intelligence and security information.
"""

from typing import Dict, Any
import re

from app.scanners.base import BaseScanner
from app.config import settings


class ShodanScanner(BaseScanner):
    """Scanner for Shodan API integration."""

    name = "shodan"
    description = "Queries Shodan for host intelligence"

    @staticmethod
    def extract_target(target: str) -> str:
        """
        Extract clean hostname or IP from target.

        Args:
            target: Raw target string

        Returns:
            Clean target (hostname or IP)
        """
        # Remove protocol
        target = re.sub(r'^https?://', '', target)
        # Remove path
        target = target.split('/')[0]
        # Remove port
        target = target.split(':')[0]
        return target.strip()

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Query Shodan API for target information.

        Args:
            target: Target IP address or hostname

        Returns:
            Dictionary containing Shodan intelligence data
        """
        clean_target = self.extract_target(target)

        # Check if API key is configured
        if not settings.has_shodan_key:
            return {
                "module": self.name,
                "description": self.description,
                "error": "Shodan API key not configured. Add SHODAN_API_KEY to .env file.",
                "target": clean_target,
                "note": "Get your API key from https://account.shodan.io/"
            }

        try:
            import shodan

            # Initialize Shodan API client
            api = shodan.Shodan(settings.shodan_api_key)

            # Query Shodan for host information
            host_info = api.host(clean_target)

            # Extract relevant information
            return {
                "module": self.name,
                "description": self.description,
                "target": clean_target,
                "ip": host_info.get('ip_str'),
                "organization": host_info.get('org', 'Unknown'),
                "operating_system": host_info.get('os', 'Unknown'),
                "ports": host_info.get('ports', []),
                "hostnames": host_info.get('hostnames', []),
                "domains": host_info.get('domains', []),
                "country": host_info.get('country_name', 'Unknown'),
                "city": host_info.get('city', 'Unknown'),
                "isp": host_info.get('isp', 'Unknown'),
                "asn": host_info.get('asn', 'Unknown'),
                "last_update": host_info.get('last_update'),
                "vulns": host_info.get('vulns', []),
                "tags": host_info.get('tags', []),
                "data": host_info  # Full raw data for advanced users
            }

        except shodan.APIError as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Shodan API error: {str(e)}",
                "target": clean_target
            }
        except ImportError:
            return {
                "module": self.name,
                "description": self.description,
                "error": "Shodan library not installed. Run: pip install shodan",
                "target": clean_target
            }
        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Shodan query failed: {str(e)}",
                "target": clean_target
            }
