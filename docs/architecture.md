# ReconCraft Architecture

## Overview

ReconCraft is a modular security reconnaissance toolkit built with a client-server architecture. The system consists of a Python FastAPI backend that executes security scanners and a Node.js CLI that provides a user-friendly interface.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                         User Layer                          │
│                                                               │
│  ┌──────────────────┐              ┌──────────────────┐     │
│  │   CLI Client     │              │   HTTP Client    │     │
│  │   (Node.js)      │              │   (curl, etc.)   │     │
│  └────────┬─────────┘              └────────┬─────────┘     │
│           │                                 │                │
└───────────┼─────────────────────────────────┼────────────────┘
            │                                 │
            │         HTTP/REST API           │
            ▼                                 ▼
┌─────────────────────────────────────────────────────────────┐
│                      API Layer (FastAPI)                    │
│                                                               │
│  ┌─────────────────────────────────────────────────────┐    │
│  │              Endpoint Handlers                       │    │
│  │  • GET  /health                                      │    │
│  │  • POST /scan                                        │    │
│  │  • GET  /  (API info)                               │    │
│  └─────────────────────────────────────────────────────┘    │
│                          │                                   │
│                          ▼                                   │
│  ┌─────────────────────────────────────────────────────┐    │
│  │           Request Validation Layer                   │    │
│  │              (Pydantic Schemas)                      │    │
│  └─────────────────────────────────────────────────────┘    │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    Business Logic Layer                     │
│                                                               │
│  ┌──────────────────────────────────────────────────┐       │
│  │           Scanner Orchestrator                    │       │
│  │  • Module selection & validation                 │       │
│  │  • Concurrent scanner execution (asyncio)        │       │
│  │  • Result aggregation                            │       │
│  └──────────────────┬───────────────────────────────┘       │
│                     │                                        │
│                     ▼                                        │
│  ┌─────────────────────────────────────────────────┐        │
│  │             Scanner Registry                     │        │
│  │  • ports        → PortScanner                   │        │
│  │  • ssl          → SSLScanner                    │        │
│  │  • exposed_files → ExposedFilesScanner          │        │
│  │  • subdomains   → SubdomainScanner              │        │
│  │  • fingerprint  → FingerprintScanner            │        │
│  │  • shodan       → ShodanScanner                 │        │
│  └─────────────────────────────────────────────────┘        │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    Scanner Layer                            │
│                                                               │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │ PortScanner  │  │  SSLScanner  │  │ExposedFiles  │      │
│  │              │  │              │  │   Scanner    │      │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘      │
│         │                 │                  │               │
│  ┌──────▼───────┐  ┌──────▼───────┐  ┌──────▼───────┐      │
│  │  Subdomain   │  │ Fingerprint  │  │   Shodan     │      │
│  │   Scanner    │  │   Scanner    │  │   Scanner    │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│                                                               │
│  All inherit from BaseScanner abstract class                │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                   Service & Utility Layer                   │
│                                                               │
│  ┌──────────────────────────────────────────────────┐       │
│  │  AI Summary Service                              │       │
│  │  • OpenAI API integration                        │       │
│  │  • Defensive security analysis                   │       │
│  │  • Mitigation recommendations                    │       │
│  └──────────────────────────────────────────────────┘       │
│                                                               │
│  ┌──────────────────────────────────────────────────┐       │
│  │  Utility Services                                │       │
│  │  • HTTP Client (httpx)                           │       │
│  │  • SSL Utilities                                 │       │
│  │  • Configuration Manager                         │       │
│  └──────────────────────────────────────────────────┘       │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                   External Services                         │
│                                                               │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   crt.sh     │  │ Shodan API   │  │  OpenAI API  │      │
│  │ (Subdomains) │  │              │  │              │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│                                                               │
│  ┌──────────────────────────────────────────────────┐       │
│  │  Target Systems (DNS, HTTPS, etc.)               │       │
│  └──────────────────────────────────────────────────┘       │
└─────────────────────────────────────────────────────────────┘
```

## Component Details

### 1. User Layer

#### CLI Client (Node.js)
- Built with Commander.js for argument parsing
- Uses Axios for HTTP requests
- Ora for loading spinners
- Chalk for colored output
- Communicates with backend via REST API

#### HTTP Client
- Direct API access via curl, Postman, or any HTTP client
- Swagger UI available at `/docs`

### 2. API Layer (FastAPI)

#### Endpoints
- `GET /health` - Health check
- `POST /scan` - Main scanning endpoint
- `GET /` - API information

#### Request Flow
1. Request received by FastAPI
2. Pydantic schemas validate request body
3. Target validation (non-empty, proper format)
4. Module validation (valid module names)
5. Scanner orchestration
6. Response assembly

### 3. Business Logic Layer

#### Scanner Orchestrator
- Receives validated scan request
- Maps module names to scanner classes
- Executes scanners concurrently using `asyncio.gather`
- Handles scanner exceptions gracefully
- Aggregates results into unified response

#### Scanner Registry
- Dictionary mapping module names to scanner classes
- Enables dynamic scanner selection
- Easy to extend with new scanners

### 4. Scanner Layer

All scanners inherit from `BaseScanner` abstract class:

```python
class BaseScanner(ABC):
    name: str
    description: str
    
    @abstractmethod
    async def run(self, target: str) -> Dict[str, Any]:
        pass
```

#### PortScanner
- Uses asyncio.open_connection for async port checking
- Configurable port list
- Concurrent scanning of multiple ports

#### SSLScanner
- Python ssl and socket libraries
- Certificate retrieval and parsing
- Expiration validation

#### ExposedFilesScanner
- httpx AsyncClient for HTTP requests
- Checks common sensitive paths
- Content-length filtering to avoid false positives

#### SubdomainScanner
- Certificate transparency via crt.sh
- DNS brute-forcing with small wordlist
- Asynchronous DNS queries

#### FingerprintScanner
- HTTP header analysis
- Server and framework detection
- Security header assessment

#### ShodanScanner
- Shodan Python library
- Host intelligence gathering
- Vulnerability database queries

### 5. Service & Utility Layer

#### AI Summary Service
- OpenAI API integration
- Prompt engineering for defensive security
- Error handling for missing API keys

#### HTTP Client Utility
- Preconfigured httpx.AsyncClient
- Custom user agent
- Timeout management

#### Configuration Manager
- Pydantic Settings for env var management
- Type validation
- Default values

## Data Flow

### Typical Scan Request Flow

```
1. User executes CLI command:
   $ reconcraft scan --target example.com --modules ports,ssl

2. CLI constructs JSON payload:
   {
     "target": "example.com",
     "modules": ["ports", "ssl"],
     "with_ai_summary": false
   }

3. CLI sends POST request to backend:
   POST http://localhost:8000/scan

4. FastAPI validates request via Pydantic schemas

5. Main handler in app/main.py:
   - Validates target is not empty
   - Checks modules are valid
   - Creates scanner instances
   - Executes scanners concurrently

6. Scanners execute:
   - PortScanner checks ports 80, 443, etc.
   - SSLScanner retrieves certificate
   - Both return results dict

7. Results aggregated:
   {
     "ports": {...},
     "ssl": {...}
   }

8. If AI summary requested:
   - AISummaryService calls OpenAI
   - Generates defensive recommendations

9. Response sent back to CLI

10. CLI formats and displays results with colors
```

## Security Considerations

### Defense in Depth

1. **Input Validation**
   - Pydantic schemas enforce type safety
   - Target validation prevents empty/malformed input
   - Module whitelist prevents arbitrary code execution

2. **Timeout Protection**
   - All network operations have timeouts
   - Prevents hanging on unresponsive targets

3. **Error Handling**
   - Scanners catch exceptions individually
   - Single scanner failure doesn't crash entire scan
   - Errors returned in results for transparency

4. **API Key Security**
   - Keys loaded from environment only
   - Never hardcoded or logged
   - Validation checks for placeholder values

5. **Rate Limiting** (TODO)
   - Should be implemented for production
   - Prevents abuse of the API

## Scalability & Performance

### Async Architecture
- FastAPI with async/await
- Concurrent scanner execution
- Non-blocking I/O operations

### Horizontal Scaling
- Stateless API design
- Can run multiple backend instances
- Load balancer can distribute requests

### Optimization Opportunities
- Redis caching for repeated scans
- Background job queue for long scans
- WebSocket support for real-time updates

## Extensibility

### Adding a New Scanner

1. Create new scanner file in `app/scanners/`
2. Inherit from `BaseScanner`
3. Implement `run()` method
4. Register in `SCANNER_REGISTRY`

Example:

```python
# app/scanners/my_scanner.py
from app.scanners.base import BaseScanner

class MyScanner(BaseScanner):
    name = "my_scanner"
    description = "My custom scanner"
    
    async def run(self, target: str):
        return {
            "module": self.name,
            "description": self.description,
            "data": "scan results"
        }

# app/main.py
from app.scanners.my_scanner import MyScanner

SCANNER_REGISTRY = {
    # ... existing scanners
    "my_scanner": MyScanner,
}
```

### Adding a New API Endpoint

```python
@app.get("/new-endpoint")
async def new_endpoint():
    return {"message": "Hello"}
```

## Testing Strategy

### Backend Testing (pytest)
- Unit tests for individual scanners
- Integration tests for API endpoints
- Mocking external services
- Async test support with pytest-asyncio

### CLI Testing (Jest)
- Unit tests for display functions
- Mocked HTTP requests
- Output verification

### Test Coverage Goals
- Backend: >80%
- CLI: >70%

## Deployment

### Development
```bash
# Backend
cd backend
uvicorn app.main:app --reload

# CLI
cd cli
npm link
reconcraft scan --target example.com
```

### Production
```bash
# Docker Compose
docker-compose up -d

# Or manual
# Backend with Gunicorn
gunicorn app.main:app -w 4 -k uvicorn.workers.UvicornWorker

# CLI
npm install -g .
```

## Technology Stack

### Backend
- **FastAPI** - Modern async web framework
- **Pydantic** - Data validation
- **httpx** - Async HTTP client
- **python-dotenv** - Environment management
- **pytest** - Testing framework

### CLI
- **Commander.js** - CLI framework
- **Axios** - HTTP client
- **Chalk** - Terminal colors
- **Ora** - Spinners
- **Jest** - Testing framework

### External Services
- **crt.sh** - Certificate transparency
- **Shodan API** - Security intelligence
- **OpenAI API** - AI summaries

## Future Enhancements

1. **Web UI** - React dashboard
2. **Database** - PostgreSQL for scan history
3. **Scheduled Scans** - Cron-like scheduling
4. **Notifications** - Email/Slack alerts
5. **Export** - PDF/CSV reports
6. **Plugins** - Dynamic scanner loading
7. **API Authentication** - JWT tokens
8. **Rate Limiting** - Per-user limits
