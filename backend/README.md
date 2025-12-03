# ReconCraft Backend

Python FastAPI backend for the ReconCraft security reconnaissance toolkit.

## Features

- **FastAPI** for high-performance async API
- **Modular Scanner Architecture** - Easy to extend with new scanners
- **6 Built-in Scanners**:
  - Port Scanner
  - SSL Certificate Analyzer
  - Exposed Files Detector
  - Subdomain Enumerator
  - Technology Fingerprinter
  - Shodan Integration
- **AI-Powered Summaries** via OpenAI-compatible APIs
- **Comprehensive Test Suite** with pytest

## Installation

### Requirements

- Python 3.9 or higher
- pip

### Setup

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   ```bash
   # Copy example env file
   cp ../.env.example ../.env
   
   # Edit .env and add your API keys (optional)
   ```

3. **Run the server:**
   ```bash
   uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
   ```

The API will be available at `http://localhost:8000`

## API Documentation

Once the server is running, visit:

- **Interactive API Docs (Swagger)**: http://localhost:8000/docs
- **Alternative Docs (ReDoc)**: http://localhost:8000/redoc

## API Endpoints

### `GET /health`

Health check endpoint.

**Response:**
```json
{
  "status": "ok"
}
```

### `POST /scan`

Main scanning endpoint.

**Request Body:**
```json
{
  "target": "example.com",
  "modules": ["ports", "ssl", "exposed_files"],
  "with_ai_summary": false
}
```

**Response:**
```json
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
      "valid": true,
      "issuer": "DigiCert Inc",
      "days_until_expiry": 245
    }
  },
  "ai_summary": null
}
```

## Available Scanner Modules

| Module | Description |
|--------|-------------|
| `ports` | Scans common ports (80, 443, 22, etc.) |
| `ssl` | Analyzes SSL/TLS certificates |
| `exposed_files` | Checks for exposed sensitive files (.env, .git, backups) |
| `subdomains` | Enumerates subdomains via crt.sh and DNS |
| `fingerprint` | Identifies web server and technology stack |
| `shodan` | Queries Shodan API for host intelligence |

## Testing

Run the test suite:

```bash
# Run all tests
pytest

# Run with coverage
pytest --cov=app --cov-report=html

# Run specific test file
pytest tests/test_health.py -v
```

## Configuration

Configuration is managed via environment variables or `.env` file:

```env
# Optional API Keys
OPENAI_API_KEY=your_key_here
SHODAN_API_KEY=your_key_here

# Request settings
REQUEST_TIMEOUT=10
DEFAULT_PORTS=80,443,22,21,25,3306,5432,6379,8080,8443

# Subdomain wordlist
SUBDOMAIN_WORDLIST=www,api,admin,dev,staging,test
```

## Project Structure

```
backend/
├── app/
│   ├── main.py              # FastAPI application
│   ├── config.py            # Configuration management
│   ├── schemas.py           # Pydantic models
│   ├── scanners/            # Scanner modules
│   │   ├── base.py          # Abstract base class
│   │   ├── ports.py         # Port scanner
│   │   ├── ssl_check.py     # SSL analyzer
│   │   ├── exposed_files.py # Exposed files detector
│   │   ├── subdomains.py    # Subdomain enumerator
│   │   ├── fingerprint.py   # Tech fingerprinter
│   │   └── shodan_scan.py   # Shodan integration
│   ├── services/
│   │   └── ai_summary.py    # AI summary service
│   └── utils/
│       ├── http_client.py   # HTTP client helper
│       └── ssl_utils.py     # SSL utilities
├── tests/                   # Test suite
├── requirements.txt         # Python dependencies
└── README.md               # This file
```

## Development

### Adding a New Scanner

1. Create a new file in `app/scanners/`
2. Inherit from `BaseScanner`
3. Implement the `run(target: str)` async method
4. Register in `app/main.py` SCANNER_REGISTRY

Example:

```python
from app.scanners.base import BaseScanner
from typing import Dict, Any

class MyScanner(BaseScanner):
    name = "my_scanner"
    description = "Description of what it does"
    
    async def run(self, target: str) -> Dict[str, Any]:
        return {
            "module": self.name,
            "description": self.description,
            "result": "scan data"
        }
```

## Docker

Build and run with Docker:

```bash
# Build image
docker build -t reconcraft-backend .

# Run container
docker run -p 8000:8000 --env-file ../.env reconcraft-backend
```

Or use docker-compose from the project root.

## Security Considerations

- All scanners include timeout mechanisms
- SSL certificate verification is enabled
- Rate limiting should be implemented for production use
- API keys are loaded from environment variables only
- Input validation via Pydantic schemas

## License

MIT License - See [LICENSE](../LICENSE) for details.

## Support

For issues, questions, or contributions, please use the GitHub repository.
