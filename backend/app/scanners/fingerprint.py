"""
Technology fingerprinting scanner module.

Identifies web server, frameworks, and technology stack based on HTTP headers
and response characteristics.
"""

import re
from typing import Dict, Any, List
from app.scanners.base import BaseScanner
from app.utils.http_client import get_http_client


class FingerprintScanner(BaseScanner):
    """Scanner for web technology fingerprinting."""

    name = "fingerprint"
    description = "Identifies web server and technology stack"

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
            target = f"https://{target}"
        return target.rstrip('/')

    @staticmethod
    def guess_stack(headers: Dict[str, str], cookies: List[str]) -> str:
        """
        Make an educated guess about the technology stack.

        Args:
            headers: HTTP response headers
            cookies: List of cookie names

        Returns:
            String describing likely tech stack
        """
        stack_indicators = []

        server = headers.get('server', '').lower()
        powered_by = headers.get('x-powered-by', '').lower()

        # Web server detection
        if 'nginx' in server:
            stack_indicators.append('nginx')
        elif 'apache' in server:
            stack_indicators.append('Apache')
        elif 'microsoft-iis' in server:
            stack_indicators.append('IIS')
        elif 'cloudflare' in server:
            stack_indicators.append('Cloudflare')

        # Backend technology detection
        if 'php' in powered_by:
            stack_indicators.append('PHP')
        elif 'asp.net' in powered_by:
            stack_indicators.append('ASP.NET')
        elif 'express' in powered_by:
            stack_indicators.append('Express.js')

        # Framework detection from headers
        if 'x-aspnet-version' in headers:
            stack_indicators.append('ASP.NET')
        if 'x-powered-by-plesk' in headers:
            stack_indicators.append('Plesk')

        # Cookie-based detection
        cookie_str = ' '.join(cookies).lower()
        if 'phpsessid' in cookie_str:
            if 'PHP' not in stack_indicators:
                stack_indicators.append('PHP')
        if 'jsessionid' in cookie_str:
            stack_indicators.append('Java/JSP')
        if 'asp.net_sessionid' in cookie_str:
            if 'ASP.NET' not in stack_indicators:
                stack_indicators.append('ASP.NET')
        if 'connect.sid' in cookie_str or '_session' in cookie_str:
            stack_indicators.append('Node.js/Express')

        # Additional header analysis
        if 'x-drupal-cache' in headers or 'x-generator' in headers and 'drupal' in headers.get('x-generator', '').lower():
            stack_indicators.append('Drupal')
        if 'x-wordpress' in headers or 'x-pingback' in headers:
            stack_indicators.append('WordPress')

        if stack_indicators:
            return ' + '.join(stack_indicators)
        else:
            return 'Unknown/Generic'

    async def run(self, target: str) -> Dict[str, Any]:
        """
        Fingerprint the target web application.

        Args:
            target: Target URL

        Returns:
            Dictionary containing technology fingerprint information
        """
        url = self.normalize_target(target)

        try:
            async with get_http_client() as client:
                response = await client.get(url, follow_redirects=True)

                # Extract relevant headers (lowercase keys for consistency)
                headers = {k.lower(): v for k, v in response.headers.items()}

                # Important headers to highlight
                important_headers = {
                    'server': headers.get('server', 'Not disclosed'),
                    'x-powered-by': headers.get('x-powered-by', 'Not disclosed'),
                    'x-aspnet-version': headers.get('x-aspnet-version', None),
                    'x-frame-options': headers.get('x-frame-options', None),
                    'x-content-type-options': headers.get('x-content-type-options', None),
                    'strict-transport-security': headers.get('strict-transport-security', None),
                    'content-security-policy': headers.get('content-security-policy', None),
                }

                # Remove None values
                important_headers = {k: v for k, v in important_headers.items() if v is not None}

                # Extract cookies
                cookies = []
                set_cookie_headers = response.headers.get_list('set-cookie')
                for cookie_header in set_cookie_headers:
                    # Extract cookie name (before the = sign)
                    cookie_name = cookie_header.split('=')[0].strip()
                    cookies.append(cookie_name)

                # Guess technology stack
                stack_guess = self.guess_stack(headers, cookies)

                # Security header analysis
                security_score = 0
                security_headers = ['x-frame-options', 'x-content-type-options',
                                  'strict-transport-security', 'content-security-policy']
                for header in security_headers:
                    if header in headers:
                        security_score += 1

                return {
                    "module": self.name,
                    "description": self.description,
                    "url": url,
                    "status_code": response.status_code,
                    "headers": important_headers,
                    "cookies": cookies,
                    "stack_guess": stack_guess,
                    "security_headers_present": security_score,
                    "security_headers_total": len(security_headers),
                    "redirected": len(response.history) > 0,
                    "final_url": str(response.url)
                }

        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": f"Fingerprinting failed: {str(e)}",
                "url": url
            }
