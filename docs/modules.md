# ReconCraft Scanner Modules

This document provides detailed information about each scanner module in ReconCraft.

## Table of Contents

1. [Port Scanner](#port-scanner)
2. [SSL Certificate Scanner](#ssl-certificate-scanner)
3. [Exposed Files Scanner](#exposed-files-scanner)
4. [Subdomain Scanner](#subdomain-scanner)
5. [Fingerprint Scanner](#fingerprint-scanner)
6. [Shodan Scanner](#shodan-scanner)

---

## Port Scanner

**Module Name:** `ports`

### Description

Scans common network ports on the target to identify open services. Uses asynchronous socket connections for fast, concurrent port checking.

### How It Works

1. Cleans the target (removes protocols, paths, ports from URL)
2. Attempts to establish TCP connections to each port
3. Uses `asyncio.open_connection` with a 2-second timeout
4. Collects all open ports concurrently

### Default Ports Scanned

- 80 (HTTP)
- 443 (HTTPS)
- 22 (SSH)
- 21 (FTP)
- 25 (SMTP)
- 3306 (MySQL)
- 5432 (PostgreSQL)
- 6379 (Redis)
- 8080 (HTTP Alt)
- 8443 (HTTPS Alt)

### Configuration

Configure via environment variable:
```env
DEFAULT_PORTS=80,443,22,21,25,3306,5432,6379,8080,8443
```

### Response Format

```json
{
  "module": "ports",
  "description": "Scans common ports to identify open services",
  "target": "example.com",
  "ports_scanned": [80, 443, 22, 21, 25, 3306, 5432, 6379, 8080, 8443],
  "open_ports": [80, 443],
  "open_count": 2,
  "closed_count": 8
}
```

### Security Considerations

- Only scans a predefined list of common ports (not full 65535 range)
- Uses short timeouts to avoid hanging
- Does not attempt to exploit or fingerprint services in depth
- Respects connection timeouts and errors

### Use Cases

- Identifying exposed services on your own servers
- Verifying firewall rules
- Security audits of internal systems
- DevOps health checks

---

## SSL Certificate Scanner

**Module Name:** `ssl`

### Description

Analyzes SSL/TLS certificates on HTTPS endpoints. Checks validity, expiration dates, and certificate details.

### How It Works

1. Extracts hostname from target
2. Connects to port 443 with SSL context
3. Retrieves peer certificate
4. Parses certificate fields (issuer, subject, dates)
5. Validates against current UTC time
6. Calculates days until expiration

### Response Format

```json
{
  "module": "ssl",
  "description": "Analyzes SSL/TLS certificates and checks validity",
  "hostname": "example.com",
  "valid": true,
  "subject": "example.com",
  "issuer": "DigiCert Inc",
  "issuer_common_name": "DigiCert TLS RSA SHA256 2020 CA1",
  "not_before": "2024-01-15T00:00:00+00:00",
  "not_after": "2025-01-15T23:59:59+00:00",
  "days_until_expiry": 245,
  "expired": false,
  "expires_soon": false,
  "serial_number": "0A1B2C3D4E5F",
  "version": 3
}
```

### Validation Logic

- **Valid**: Current date is between `not_before` and `not_after`
- **Expired**: Current date is after `not_after`
- **Expires Soon**: Less than 30 days until `not_after`

### Error Handling

Returns error messages for:
- Hostname resolution failures
- Connection timeouts
- SSL/TLS errors (invalid cert, self-signed, etc.)
- Generic exceptions

### Security Considerations

- Uses Python's `ssl.create_default_context()` for secure defaults
- Verifies certificates by default
- Does not bypass SSL verification
- Reports but does not exploit weak configurations

### Use Cases

- Certificate expiration monitoring
- Identifying self-signed certificates
- Validating certificate chains
- Compliance checks (ensuring valid TLS)

---

## Exposed Files Scanner

**Module Name:** `exposed_files`

### Description

Checks for publicly accessible sensitive files that should not be exposed on web servers.

### How It Works

1. Normalizes target to include protocol (defaults to HTTPS)
2. Generates full URLs for each sensitive path
3. Makes concurrent HTTP GET requests
4. Filters results by:
   - HTTP 200 status code
   - Content length > 50 bytes (avoid error pages)
5. Returns findings with URL, status, size, and content type

### Paths Checked

Configuration files:
- `/.env`
- `/.env.local`
- `/.env.production`
- `/web.config`
- `/.htaccess`

Version control:
- `/.git/config`
- `/.git/HEAD`

Backups:
- `/backup.zip`
- `/backup.sql`
- `/db.sql`
- `/database.sql`
- `/dump.sql`

Development files:
- `/composer.json`
- `/package.json`
- `/yarn.lock`
- `/package-lock.json`
- `/.dockerenv`
- `/Dockerfile`

CI/CD configs:
- `/.gitlab-ci.yml`
- `/.travis.yml`

Other:
- `/.DS_Store`
- `/phpinfo.php`
- `/info.php`

### Response Format

```json
{
  "module": "exposed_files",
  "description": "Checks for publicly accessible sensitive files",
  "target": "https://example.com",
  "paths_checked": 23,
  "findings": [
    {
      "path": "/.env",
      "url": "https://example.com/.env",
      "status_code": 200,
      "content_length": 1234,
      "content_type": "text/plain"
    }
  ],
  "findings_count": 1,
  "severity": "high"
}
```

### Severity Levels

- **high**: One or more exposed files found
- **none**: No exposed files found

### Security Considerations

- Does not download or parse file contents
- Only checks HTTP status and content length
- Uses HEAD or GET requests (non-invasive)
- Respects HTTP redirects
- Does not attempt to exploit findings

### Use Cases

- Security audits of web applications
- DevOps configuration validation
- Penetration testing (authorized)
- Continuous security monitoring

---

## Subdomain Scanner

**Module Name:** `subdomains`

### Description

Enumerates subdomains using certificate transparency logs and lightweight DNS brute-forcing.

### How It Works

#### 1. Certificate Transparency (crt.sh)
- Queries crt.sh API for `%.domain.com`
- Parses JSON response
- Extracts all certificate names
- Removes wildcards
- Filters to target domain

#### 2. DNS Brute-Force
- Uses small predefined wordlist
- Constructs subdomain candidates
- Performs async DNS lookups
- Collects resolvable subdomains

#### 3. Result Aggregation
- Combines both sources
- Deduplicates
- Sorts alphabetically

### Default Wordlist

```
www, api, admin, dev, staging, test, mail, ftp, blog, shop
```

### Configuration

Configure via environment variable:
```env
SUBDOMAIN_WORDLIST=www,api,admin,dev,staging,test,mail,ftp
```

### Response Format

```json
{
  "module": "subdomains",
  "description": "Enumerates subdomains using crt.sh and DNS queries",
  "domain": "example.com",
  "subdomains": [
    "admin.example.com",
    "api.example.com",
    "dev.example.com",
    "www.example.com"
  ],
  "count": 4,
  "sources": {
    "crtsh": 3,
    "dns_bruteforce": 1
  }
}
```

### Security Considerations

- Uses passive reconnaissance (crt.sh)
- Very limited active scanning (small wordlist)
- Does not perform intensive DNS queries
- Respects DNS rate limits
- Non-invasive technique

### Use Cases

- Asset discovery for bug bounty programs
- Attack surface mapping
- Infrastructure inventory
- Security posture assessment

---

## Fingerprint Scanner

**Module Name:** `fingerprint`

### Description

Identifies web server, frameworks, and technology stack based on HTTP headers and response characteristics.

### How It Works

1. Sends HTTP GET request to target
2. Analyzes response headers
3. Examines Set-Cookie headers
4. Applies heuristics to guess technology stack
5. Assesses security header presence

### Headers Analyzed

Key headers:
- `Server`
- `X-Powered-By`
- `X-AspNet-Version`
- `X-Frame-Options`
- `X-Content-Type-Options`
- `Strict-Transport-Security`
- `Content-Security-Policy`

Cookies analyzed:
- `PHPSESSID` → PHP
- `JSESSIONID` → Java/JSP
- `ASP.NET_SessionId` → ASP.NET
- `connect.sid` → Node.js/Express

### Technology Detection

#### Web Servers
- nginx
- Apache
- Microsoft IIS
- Cloudflare

#### Backend Frameworks
- PHP
- ASP.NET
- Express.js
- Node.js

#### CMS
- WordPress
- Drupal

### Response Format

```json
{
  "module": "fingerprint",
  "description": "Identifies web server and technology stack",
  "url": "https://example.com",
  "status_code": 200,
  "headers": {
    "server": "nginx",
    "x-powered-by": "PHP/7.4.3",
    "x-frame-options": "SAMEORIGIN",
    "strict-transport-security": "max-age=31536000"
  },
  "cookies": ["PHPSESSID", "session_token"],
  "stack_guess": "nginx + PHP",
  "security_headers_present": 3,
  "security_headers_total": 4,
  "redirected": false,
  "final_url": "https://example.com"
}
```

### Security Headers Scoring

Checks for 4 important security headers:
- `X-Frame-Options` (clickjacking protection)
- `X-Content-Type-Options` (MIME sniffing protection)
- `Strict-Transport-Security` (HSTS)
- `Content-Security-Policy` (XSS/injection protection)

Score: `present / total` (e.g., 3/4)

### Security Considerations

- Only uses HTTP headers (public information)
- Does not attempt fingerprint evasion bypass
- Non-invasive reconnaissance
- Respects robots.txt implicitly (just one request)

### Use Cases

- Technology stack identification
- Security header assessment
- Framework version discovery
- WAF/CDN detection

---

## Shodan Scanner

**Module Name:** `shodan`

### Description

Queries the Shodan search engine for host intelligence and security information.

### Prerequisites

Requires Shodan API key:
```env
SHODAN_API_KEY=your_shodan_api_key_here
```

Get your key from: https://account.shodan.io/

### How It Works

1. Checks if Shodan API key is configured
2. Initializes Shodan API client
3. Queries Shodan host information API
4. Parses and returns structured data

### Response Format

```json
{
  "module": "shodan",
  "description": "Queries Shodan for host intelligence",
  "target": "93.184.216.34",
  "ip": "93.184.216.34",
  "organization": "EDGECAST",
  "operating_system": "Unknown",
  "ports": [80, 443],
  "hostnames": ["example.com"],
  "domains": ["example.com"],
  "country": "United States",
  "city": "Los Angeles",
  "isp": "MCI Communications Services",
  "asn": "AS15133",
  "last_update": "2024-12-01T10:30:00",
  "vulns": ["CVE-2023-1234"],
  "tags": ["cloud", "http"],
  "data": { ... }
}
```

### Error Handling

Returns informative errors for:
- Missing API key
- Invalid API key
- API quota exceeded
- Host not found
- Network errors

### Security Considerations

- Uses official Shodan Python library
- Requires user's own API key (not shared)
- Respects Shodan's terms of service
- Does not perform active scanning (query only)

### Use Cases

- External attack surface visibility
- Identifying exposed services
- Vulnerability assessment
- Threat intelligence gathering
- Asset inventory

### Limitations

- Only works with IP addresses (or resolved hostnames)
- Requires paid or free Shodan account
- Rate limited by Shodan API
- Data may be outdated (depends on Shodan's last scan)

---

## Common Module Features

All scanner modules share these characteristics:

### Base Class

All inherit from `BaseScanner`:

```python
class BaseScanner(ABC):
    name: str
    description: str
    
    @abstractmethod
    async def run(self, target: str) -> Dict[str, Any]:
        pass
```

### Response Structure

All modules return a dictionary with at least:
```json
{
  "module": "module_name",
  "description": "What the scanner does"
}
```

Additional fields are module-specific.

### Error Handling

When errors occur, modules return:
```json
{
  "module": "module_name",
  "description": "...",
  "error": "Error message",
  "target": "..."
}
```

### Async Execution

All scanners are async (`async def run`) to enable:
- Concurrent execution
- Non-blocking I/O
- Better performance

### Timeout Protection

All network operations have timeouts:
- Port scanning: 2 seconds per port
- HTTP requests: 10 seconds (configurable)
- DNS lookups: System default with async wrapper
- SSL connections: 5 seconds

---

## Creating Custom Modules

### Step 1: Create Scanner File

Create `app/scanners/my_scanner.py`:

```python
from typing import Dict, Any
from app.scanners.base import BaseScanner

class MyScanner(BaseScanner):
    """My custom scanner description."""
    
    name = "my_scanner"
    description = "What this scanner does"
    
    async def run(self, target: str) -> Dict[str, Any]:
        """
        Execute the scan.
        
        Args:
            target: Target domain/IP
            
        Returns:
            Scan results dictionary
        """
        try:
            # Your scanning logic here
            result = await self.do_scan(target)
            
            return {
                "module": self.name,
                "description": self.description,
                "target": target,
                "result": result
            }
        except Exception as e:
            return {
                "module": self.name,
                "description": self.description,
                "error": str(e),
                "target": target
            }
    
    async def do_scan(self, target: str):
        """Custom scan logic."""
        # Implement your scanning logic
        return "scan results"
```

### Step 2: Register Scanner

In `app/main.py`, add to `SCANNER_REGISTRY`:

```python
from app.scanners.my_scanner import MyScanner

SCANNER_REGISTRY = {
    # ... existing scanners
    "my_scanner": MyScanner,
}
```

### Step 3: Add Tests

Create `tests/test_my_scanner.py`:

```python
import pytest
from app.scanners.my_scanner import MyScanner

@pytest.mark.asyncio
async def test_my_scanner():
    scanner = MyScanner()
    result = await scanner.run("example.com")
    
    assert result["module"] == "my_scanner"
    assert "error" not in result
```

### Step 4: Update CLI Display (Optional)

In `cli/src/index.js`, add display function:

```javascript
function displayMyModuleResults(data) {
  console.log(chalk.green('Result: ') + chalk.white(data.result));
}

// In displayModuleResults():
case 'my_scanner':
  displayMyModuleResults(data);
  break;
```

---

## Best Practices

1. **Always Use Async**
   - Use `async def run()` for all scanners
   - Use async HTTP clients (httpx)
   - Use `asyncio` for concurrent operations

2. **Handle Errors Gracefully**
   - Wrap scanning logic in try/except
   - Return errors in response dict, don't raise
   - Provide helpful error messages

3. **Respect Timeouts**
   - Set reasonable timeouts for all operations
   - Don't hang indefinitely
   - Use context managers for cleanup

4. **Follow Response Format**
   - Always include `module` and `description`
   - Include `target` for context
   - Add `error` field on failure

5. **Security First**
   - Never perform exploitation
   - Respect rate limits
   - Use safe defaults
   - Validate inputs

6. **Document Everything**
   - Add docstrings to classes and methods
   - Explain what the scanner does
   - Document response format
   - List use cases

---

## Module Comparison Matrix

| Module | Active | Passive | External API | Requires Auth | Invasiveness |
|--------|--------|---------|--------------|---------------|--------------|
| ports | ✓ | ✗ | ✗ | ✗ | Low |
| ssl | ✓ | ✗ | ✗ | ✗ | Low |
| exposed_files | ✓ | ✗ | ✗ | ✗ | Low |
| subdomains | Partial | ✓ | ✓ (crt.sh) | ✗ | Very Low |
| fingerprint | ✓ | ✗ | ✗ | ✗ | Very Low |
| shodan | ✗ | ✓ | ✓ (Shodan) | ✓ | None |

**Legend:**
- **Active**: Directly contacts the target
- **Passive**: Uses third-party data sources
- **External API**: Uses external services
- **Requires Auth**: Needs API key or credentials
- **Invasiveness**: How intrusive the scan is

---

## Performance Characteristics

| Module | Avg Time | Concurrency | Network Calls | CPU Intensive |
|--------|----------|-------------|---------------|---------------|
| ports | 2-5s | High | 10+ | Low |
| ssl | 1-2s | Low | 1 | Low |
| exposed_files | 3-8s | High | 20+ | Low |
| subdomains | 5-15s | Medium | Variable | Low |
| fingerprint | 1-2s | Low | 1 | Low |
| shodan | 1-3s | Low | 1 | Low |

*Times are approximate and depend on network conditions and target responsiveness.*

---

For questions or contributions related to scanner modules, please open an issue or pull request on GitHub.
