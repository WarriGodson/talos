"""
SSL/TLS certificate scanner module.

Checks SSL certificate validity, expiration, and issuer information.
"""

import ssl
import socket
from datetime import datetime, timezone
from typing import Dict, Any
import re

from app.scanners.base import BaseScanner


class SSLScanner(BaseScanner):
    """Scanner for SSL/TLS certificate analysis."""

    name = "ssl"
    description = "Analyzes SSL/TLS certificates and checks validity"

    @staticmethod
    def clean_target(target: str) -> str:
        """
        Extract hostname from target URL.

        Args:
            target: Raw target string

        Returns:
            Clean hostname
        """
        # Remove protocol
        target = re.sub(r'^https?://', '', target)
        # Remove path
        target = target.split('/')[0]
        # Remove port if present
        target = target.split(':')[0]
        return target.strip()

    @staticmethod
    def parse_cert_date(date_str: str) -> datetime:
        """
        Parse certificate date string to datetime object.

        Args:
            date_str: Date string from certificate

        Returns:
            datetime object in UTC
        """
        # Certificate dates are typically in format: 'Jan 15 00:00:00 2024 GMT'
        return datetime.strptime(date_str, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Retrieve and analyze SSL certificate from target.

        Args:
            target: Target domain or hostname

        Returns:
            Dictionary containing certificate details and validity status
        """
        hostname = self.clean_target(target)

        try:
            # Create SSL context
            context = ssl.create_default_context()

            # Connect and get certificate
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()

            # Parse certificate information
            subject = dict(x[0] for x in cert.get('subject', []))
            issuer = dict(x[0] for x in cert.get('issuer', []))

            not_before = self.parse_cert_date(cert['notBefore'])
            not_after = self.parse_cert_date(cert['notAfter'])

            # Check validity
            now = datetime.now(timezone.utc)
            is_valid = not_before <= now <= not_after

            # Calculate days until expiration
            days_until_expiry = (not_after - now).days

            return {
                "module": self.name,
                "description": self.description,
                "hostname": hostname,
                "valid": is_valid,
                "subject": subject.get('commonName', 'Unknown'),
                "issuer": issuer.get('organizationName', 'Unknown'),
                "issuer_common_name": issuer.get('commonName', 'Unknown'),
                "not_before": not_before.isoformat(),
                "not_after": not_after.isoformat(),
                "days_until_expiry": days_until_expiry,
                "expired": days_until_expiry < 0,
                "expires_soon": 0 <= days_until_expiry <= 30,
                "serial_number": cert.get('serialNumber', 'Unknown'),
                "version": cert.get('version', 'Unknown')
            }

        except socket.gaierror:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Could not resolve hostname: {hostname}",
                "hostname": hostname
            }
        except socket.timeout:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Connection timeout while connecting to {hostname}:443",
                "hostname": hostname
            }
        except ssl.SSLError as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"SSL error: {str(e)}",
                "hostname": hostname
            }
        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"SSL check failed: {str(e)}",
                "hostname": hostname
            }
