# Testing Guide for ReconCraft

Comprehensive testing documentation for the ReconCraft OSINT toolkit.

## Table of Contents

- [Overview](#overview)
- [Backend Testing (Python)](#backend-testing-python)
- [CLI Testing (Node.js)](#cli-testing-nodejs)
- [Running Tests](#running-tests)
- [Coverage Reports](#coverage-reports)
- [CI/CD Integration](#cicd-integration)
- [Testing Philosophy](#testing-philosophy)

---

## Overview

ReconCraft follows a **defensive security testing approach**:

- ✅ **All tests are safe** - No actual network scanning or exploitation
- ✅ **Fully mocked** - All HTTP requests, sockets, and external APIs are mocked
- ✅ **Deterministic** - Tests produce consistent results without external dependencies
- ✅ **Fast execution** - No real network delays or timeouts
- ✅ **CI-ready** - Can run in any environment without configuration

### Test Coverage

| Component | Test Files | Test Count | Coverage Target |
|-----------|-----------|------------|-----------------|
| Backend API | 9 files | 120+ tests | >90% |
| CLI Tool | 3 files | 50+ tests | >85% |

---

## Backend Testing (Python)

The backend uses **pytest** with async support and HTTP mocking.

### Prerequisites

```bash
cd backend
pip install pytest pytest-asyncio respx pytest-cov
```

### Running Backend Tests

**Run all backend tests:**

```bash
cd backend
pytest
```

**Run with verbose output:**

```bash
pytest -v
```

**Run specific test file:**

```bash
pytest tests/test_scan_endpoint.py
```

**Run specific test function:**

```bash
pytest tests/test_ports.py::test_port_scanner_check_port_open
```

**Run tests in parallel (faster):**

```bash
pytest -n auto
```

### Backend Test Structure

```
backend/tests/
├── test_scan_endpoint.py      # Main /scan endpoint orchestration
├── test_subdomains.py          # Subdomain enumeration (crt.sh, DNS)
├── test_fingerprint.py         # Technology fingerprinting
├── test_shodan.py              # Shodan API integration
├── test_ai_summary.py          # OpenAI AI summary service
├── test_health.py              # Health check and API root
├── test_ports.py               # Port scanning
├── test_ssl.py                 # SSL certificate validation
└── test_exposed_files.py       # Exposed sensitive files scanner
```

### Test Categories

**Endpoint Tests** (`test_scan_endpoint.py`):
- Request validation
- Parallel module execution
- Error aggregation
- AI summary integration

**Scanner Tests** (`test_*.py`):
- Target parsing and cleaning
- Mock network operations (httpx, sockets, SSL)
- Success scenarios with realistic data
- Error handling (timeouts, DNS failures, invalid input)
- Edge cases (empty results, malformed data)

**Service Tests** (`test_ai_summary.py`):
- OpenAI API mocking
- API key validation
- Rate limiting
- Response parsing
- Security filtering (no exploits in summaries)

### Example: Running Port Scanner Tests

```bash
# Run all port scanner tests
pytest tests/test_ports.py -v

# Expected output:
# tests/test_ports.py::test_port_scanner_clean_target PASSED
# tests/test_ports.py::test_port_scanner_check_port_open PASSED
# tests/test_ports.py::test_port_scanner_check_port_closed PASSED
# tests/test_ports.py::test_port_scanner_run_success PASSED
# ... (15 tests total)
```

---

## CLI Testing (Node.js)

The CLI uses **Jest** with axios mocking and output validation.

### Prerequisites

```bash
cd cli
npm install --save-dev jest strip-ansi
```

### Running CLI Tests

**Run all CLI tests:**

```bash
cd cli
npm test
```

**Run with coverage:**

```bash
npm run test:coverage
```

**Run in watch mode (for development):**

```bash
npm run test:watch
```

**Run specific test file:**

```bash
npx jest tests/scan.test.js
```

### CLI Test Structure

```
cli/tests/
├── scan.test.js              # Core scanning command tests
├── help.test.js              # Help/version display tests
└── error-handling.test.js    # Error message and exit code tests
```

### Test Categories

**Scan Command Tests** (`scan.test.js`):
- API request construction
- Module parsing and trimming
- Response handling
- Output formatting for each module type
- AI summary display
- Network error handling

**Help Tests** (`help.test.js`):
- `--help` and `--version` flags
- Command descriptions
- Option documentation
- Default value display

**Error Handling Tests** (`error-handling.test.js`):
- Missing required arguments
- Invalid module names
- Backend connection failures
- API validation errors
- User-friendly error messages
- Exit codes

### Example: Running CLI Tests

```bash
# Run all CLI tests
npm test

# Expected output:
# PASS  tests/scan.test.js
#   runScan - Successful Scans
#     ✓ should make API request with correct parameters
#     ✓ should handle API response with multiple modules
#     ✓ should handle AI summary in response
#   ... (30+ tests)
#
# Test Suites: 3 passed, 3 total
# Tests:       50+ passed, 50+ total
```

---

## Coverage Reports

### Backend Coverage

**Generate coverage report:**

```bash
cd backend
pytest --cov=app --cov-report=html --cov-report=term
```

**View HTML coverage report:**

```bash
# Coverage report will be in backend/htmlcov/index.html
# Open in browser:
start htmlcov/index.html  # Windows
open htmlcov/index.html   # macOS
xdg-open htmlcov/index.html  # Linux
```

**Expected coverage:**

```
Name                                Stmts   Miss  Cover
-------------------------------------------------------
app/__init__.py                         0      0   100%
app/main.py                            45      2    96%
app/scanners/ports.py                  38      1    97%
app/scanners/ssl_check.py              52      3    94%
app/scanners/subdomains.py             64      4    94%
app/scanners/fingerprint.py            47      2    96%
app/scanners/shodan.py                 41      3    93%
app/scanners/exposed_files.py          56      4    93%
app/services/ai_summary.py             34      2    94%
-------------------------------------------------------
TOTAL                                 377     21    94%
```

### CLI Coverage

**Generate CLI coverage:**

```bash
cd cli
npm run test:coverage
```

**View HTML coverage:**

```bash
# Coverage report will be in cli/coverage/lcov-report/index.html
start coverage/lcov-report/index.html  # Windows
```

**Expected coverage:**

```
File                | % Stmts | % Branch | % Funcs | % Lines |
----------------|---------|----------|---------|---------|
src/index.js    |   92.5  |   85.3   |   94.1  |   93.2  |
```

---

## CI/CD Integration

### GitHub Actions Example

Create `.github/workflows/test.yml`:

```yaml
name: Test Suite

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  backend-tests:
    runs-on: ubuntu-latest
    
    steps:
    - uses: actions/checkout@v3
    
    - name: Set up Python 3.11
      uses: actions/setup-python@v4
      with:
        python-version: '3.11'
    
    - name: Install backend dependencies
      run: |
        cd backend
        pip install -r requirements.txt
        pip install pytest pytest-asyncio respx pytest-cov
    
    - name: Run backend tests with coverage
      run: |
        cd backend
        pytest --cov=app --cov-report=xml --cov-report=term
    
    - name: Upload coverage to Codecov
      uses: codecov/codecov-action@v3
      with:
        files: ./backend/coverage.xml
        flags: backend

  cli-tests:
    runs-on: ubuntu-latest
    
    steps:
    - uses: actions/checkout@v3
    
    - name: Set up Node.js
      uses: actions/setup-node@v3
      with:
        node-version: '18'
    
    - name: Install CLI dependencies
      run: |
        cd cli
        npm ci
    
    - name: Run CLI tests with coverage
      run: |
        cd cli
        npm run test:coverage
    
    - name: Upload coverage
      uses: codecov/codecov-action@v3
      with:
        files: ./cli/coverage/lcov.info
        flags: cli
```

### GitLab CI Example

Create `.gitlab-ci.yml`:

```yaml
stages:
  - test

backend-test:
  stage: test
  image: python:3.11-slim
  before_script:
    - cd backend
    - pip install -r requirements.txt
    - pip install pytest pytest-asyncio respx pytest-cov
  script:
    - pytest --cov=app --cov-report=term --cov-report=html
  coverage: '/TOTAL.*\s+(\d+%)$/'
  artifacts:
    paths:
      - backend/htmlcov/
    expire_in: 1 week

cli-test:
  stage: test
  image: node:18
  before_script:
    - cd cli
    - npm ci
  script:
    - npm run test:coverage
  coverage: '/All files[^|]*\|[^|]*\s+([\d\.]+)/'
  artifacts:
    paths:
      - cli/coverage/
    expire_in: 1 week
```

---

## Testing Philosophy

### Why Mock Everything?

ReconCraft is designed for **authorized security testing**, but tests themselves should:

1. **Never perform actual scans** - No real network traffic during tests
2. **Be runnable offline** - No external dependencies (crt.sh, Shodan, OpenAI, etc.)
3. **Execute fast** - No waiting for network timeouts or API rate limits
4. **Be deterministic** - Same input always produces same output
5. **Respect rate limits** - No hitting real APIs during development

### Mocking Strategies

**Backend (Python):**

```python
# Mock HTTP requests with respx
@respx.mock
async def test_subdomain_scanner():
    respx.get("https://crt.sh/...").mock(return_value=httpx.Response(200, json={...}))
    result = await scanner.run("example.com")

# Mock socket operations
with patch('socket.create_connection') as mock_socket:
    mock_socket.return_value = MagicMock()
    result = await ssl_scanner.run("example.com")

# Mock OpenAI API
with patch('app.services.ai_summary.AsyncOpenAI') as mock_openai:
    mock_client = MagicMock()
    mock_client.chat.completions.create = AsyncMock(return_value=...)
    mock_openai.return_value = mock_client
```

**CLI (JavaScript):**

```javascript
// Mock axios HTTP client
jest.mock('axios');
axios.post.mockResolvedValue({ data: { results: {...} } });

// Mock process.exit to prevent tests from terminating
const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});
mockExit.mockRestore();

// Capture and validate console output
console.log = jest.fn();
const output = console.log.mock.calls.map(call => call.join(' ')).join('\n');
expect(stripAnsi(output)).toContain('Scan completed');
```

### What We Test

✅ **Input validation** - Targets, module names, options  
✅ **Data parsing** - HTTP headers, JSON responses, certificate dates  
✅ **Error handling** - Network failures, timeouts, invalid data  
✅ **Edge cases** - Empty results, malformed input, missing fields  
✅ **Output formatting** - CLI color codes, JSON structure  
✅ **Security constraints** - No exploits in AI summaries, defensive-only recommendations

❌ **NOT tested:**
- Real network connectivity
- Actual vulnerability exploitation
- Live API key validation
- Third-party API uptime

---

## Troubleshooting

### Backend Test Issues

**Issue:** `ImportError: No module named 'app'`  
**Solution:** Run tests from the `backend/` directory

**Issue:** `asyncio.gather()` warnings  
**Solution:** Use `pytest-asyncio` plugin (already installed)

**Issue:** Tests hang indefinitely  
**Solution:** Check for unmocked `await` calls - all async operations must be mocked

### CLI Test Issues

**Issue:** `Cannot find module 'axios'`  
**Solution:** Run `npm install` in `cli/` directory

**Issue:** `strip-ansi not found`  
**Solution:** Install with `npm install --save-dev strip-ansi`

**Issue:** Tests fail with "process.exit called"  
**Solution:** Mock `process.exit` in tests that trigger error scenarios

---

## Quick Reference

| Command | Description |
|---------|-------------|
| `cd backend && pytest` | Run all backend tests |
| `cd backend && pytest -v` | Run backend tests with verbose output |
| `cd backend && pytest --cov=app` | Run backend tests with coverage |
| `cd cli && npm test` | Run all CLI tests |
| `cd cli && npm run test:coverage` | Run CLI tests with coverage |
| `cd cli && npm run test:watch` | Run CLI tests in watch mode |
| `pytest tests/test_scan_endpoint.py::test_scan_endpoint_success` | Run specific test |
| `npx jest tests/scan.test.js -t "should make API request"` | Run specific CLI test |

---

## Contributing

When adding new features:

1. **Write tests first** (TDD approach)
2. **Mock all external calls** (HTTP, sockets, APIs)
3. **Test success and failure paths**
4. **Add explanatory comments** explaining WHY each test matters
5. **Update this documentation** if adding new test categories

---

**Last Updated:** 2025-01-27  
**Test Framework Versions:** pytest 9.0.1, Jest 29.7.0  
**Maintained by:** ReconCraft Contributors
