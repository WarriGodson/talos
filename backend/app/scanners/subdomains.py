"""
Subdomain enumeration scanner module.

Discovers subdomains using certificate transparency logs (crt.sh) and
optional lightweight DNS brute-forcing.
"""

import re
import socket
import asyncio
from typing import Dict, Any, Set
from app.scanners.base import BaseScanner
from app.utils.http_client import get_http_client
from app.config import settings


class SubdomainScanner(BaseScanner):
    """Scanner for subdomain enumeration."""

    name = "subdomains"
    description = "Enumerates subdomains using crt.sh and DNS queries"

    @staticmethod
    def extract_domain(target: str) -> str:
        """
        Extract base domain from target.

        Args:
            target: Raw target string

        Returns:
            Base domain name
        """
        # Remove protocol
        target = re.sub(r'^https?://', '', target)
        # Remove path
        target = target.split('/')[0]
        # Remove port
        target = target.split(':')[0]
        return target.strip()

    async def query_crtsh(self, domain: str) -> Set[str]:
        """
        Query crt.sh certificate transparency logs for subdomains.

        Args:
            domain: Base domain to search

        Returns:
            Set of discovered subdomains
        """
        subdomains = set()

        try:
            async with get_http_client() as client:
                # Query crt.sh API
                url = f"https://crt.sh/?q=%.{domain}&output=json"
                response = await client.get(url, timeout=10)

                if response.status_code == 200:
                    data = response.json()

                    # Extract subdomains from certificate names
                    for entry in data:
                        name_value = entry.get('name_value', '')

                        # Split by newlines (certificates can have multiple names)
                        for name in name_value.split('\n'):
                            name = name.strip().lower()

                            # Remove wildcards
                            name = name.replace('*.', '')

                            # Only include subdomains of our target domain
                            if name.endswith(domain) and name != domain:
                                subdomains.add(name)
                            elif name == domain:
                                subdomains.add(name)

        except Exception:
            # Silently fail if crt.sh is unavailable
            pass

        return subdomains

    async def check_dns(self, subdomain: str) -> bool:
        """
        Check if a subdomain resolves via DNS.

        Args:
            subdomain: Subdomain to check

        Returns:
            True if subdomain resolves, False otherwise
        """
        try:
            # Use asyncio to run DNS lookup without blocking
            loop = asyncio.get_event_loop()
            await loop.run_in_executor(None, socket.gethostbyname, subdomain)
            return True
        except (socket.gaierror, socket.timeout):
            return False
        except Exception:
            return False

    async def dns_bruteforce(self, domain: str) -> Set[str]:
        """
        Lightweight DNS brute-force using a small wordlist.

        Args:
            domain: Base domain

        Returns:
            Set of discovered subdomains
        """
        subdomains = set()
        wordlist = settings.subdomain_list

        # Create subdomain candidates
        candidates = [f"{word}.{domain}" for word in wordlist]

        # Check all candidates concurrently
        tasks = [self.check_dns(candidate) for candidate in candidates]
        results = await asyncio.gather(*tasks)

        # Collect successful resolutions
        for candidate, resolves in zip(candidates, results):
            if resolves:
                subdomains.add(candidate)

        return subdomains

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Enumerate subdomains for the target domain.

        Args:
            target: Target domain

        Returns:
            Dictionary containing discovered subdomains
        """
        domain = self.extract_domain(target)

        try:
            # Run both methods concurrently
            crtsh_task = self.query_crtsh(domain)
            dns_task = self.dns_bruteforce(domain)

            crtsh_results, dns_results = await asyncio.gather(crtsh_task, dns_task)

            # Combine and deduplicate results
            all_subdomains = crtsh_results.union(dns_results)

            # Sort for consistent output
            subdomains_list = sorted(list(all_subdomains))

            return {
                "module": self.name,
                "description": self.description,
                "domain": domain,
                "subdomains": subdomains_list,
                "count": len(subdomains_list),
                "sources": {
                    "crtsh": len(crtsh_results),
                    "dns_bruteforce": len(dns_results)
                }
            }

        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Subdomain enumeration failed: {str(e)}",
                "domain": domain
            }
