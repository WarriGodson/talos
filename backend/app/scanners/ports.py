"""
Port scanner module.

Scans common ports on the target to identify open services.
Uses asyncio for concurrent port checking.
"""

import asyncio
import re
from typing import Dict, Any
from app.scanners.base import BaseScanner
from app.config import settings


class PortScanner(BaseScanner):
    """Scanner for detecting open ports on a target."""

    name = "ports"
    description = "Scans common ports to identify open services"

    def __init__(self):
        self.ports = settings.ports_list
        self.timeout = 2  # seconds per port

    @staticmethod
    def clean_target(target: str) -> str:
        """
        Remove protocol and path from target to get clean hostname/IP.

        Args:
            target: Raw target string (may include http://, https://, etc.)

        Returns:
            Clean hostname or IP address
        """
        # Remove protocol
        target = re.sub(r'^https?://', '', target)
        # Remove path
        target = target.split('/')[0]
        # Remove port if present
        target = target.split(':')[0]
        return target.strip()

    async def check_port(self, host: str, port: int) -> bool:
        """
        Check if a specific port is open on the target.

        Args:
            host: Target hostname or IP
            port: Port number to check

        Returns:
            True if port is open, False otherwise
        """
        try:
            # Attempt to open a connection
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (asyncio.TimeoutError, ConnectionRefusedError, OSError):
            return False
        except Exception:
            return False

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Scan all configured ports on the target.

        Args:
            target: Target domain or IP address

        Returns:
            Dictionary with scan results including list of open ports
        """
        host = self.clean_target(target)

        try:
            # Create tasks for all ports
            tasks = [self.check_port(host, port) for port in self.ports]

            # Run all port checks concurrently
            results = await asyncio.gather(*tasks)

            # Filter to only open ports
            open_ports = [
                port for port, is_open in zip(self.ports, results)
                if is_open
            ]

            return {
                "module": self.name,
                "description": self.description,
                "target": host,
                "ports_scanned": self.ports,
                "open_ports": open_ports,
                "open_count": len(open_ports),
                "closed_count": len(self.ports) - len(open_ports)
            }

        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Port scan failed: {str(e)}",
                "target": host
            }
