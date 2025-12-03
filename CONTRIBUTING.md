# Contributing to ReconCraft

Thank you for your interest in contributing to ReconCraft! This document provides guidelines and instructions for contributing.

## Code of Conduct

- Be respectful and inclusive
- Use ReconCraft only for authorized security testing
- Do not submit exploit code or malicious functionality
- Focus on defensive security and hardening

## How to Contribute

### Reporting Bugs

1. Check if the bug is already reported in [Issues](https://github.com/yourusername/reconcraft/issues)
2. If not, create a new issue with:
   - Clear, descriptive title
   - Steps to reproduce
   - Expected vs actual behavior
   - Environment details (OS, Python version, Node version)
   - Logs or screenshots if applicable

### Suggesting Features

1. Check existing feature requests
2. Create a new issue with:
   - Clear description of the feature
   - Use cases and benefits
   - Potential implementation approach
   - Any security considerations

### Pull Requests

1. **Fork the repository**

2. **Create a feature branch**
   ```bash
   git checkout -b feature/amazing-scanner
   ```

3. **Make your changes**
   - Follow coding standards (see below)
   - Write tests for new functionality
   - Update documentation

4. **Test your changes**
   ```bash
   # Backend tests
   cd backend
   pytest -v
   
   # CLI tests
   cd cli
   npm test
   ```

5. **Commit with clear messages**
   ```bash
   git commit -m "Add XYZ scanner module"
   ```

6. **Push to your fork**
   ```bash
   git push origin feature/amazing-scanner
   ```

7. **Open a Pull Request**
   - Provide clear description of changes
   - Reference any related issues
   - Include test results

## Coding Standards

### Python (Backend)

- Follow [PEP 8](https://pep8.org/)
- Use type hints
- Write docstrings for classes and functions
- Use async/await for I/O operations

Example:
```python
async def scan_target(target: str) -> Dict[str, Any]:
    """
    Scan the target and return results.
    
    Args:
        target: The target domain or IP
        
    Returns:
        Dictionary containing scan results
    """
    # Implementation
    pass
```

### JavaScript (CLI)

- Use ES6+ features
- 2-space indentation
- Semicolons required
- Use async/await for promises

Example:
```javascript
async function runScan(options) {
  try {
    const response = await axios.post(url, data);
    return response.data;
  } catch (error) {
    console.error(error);
  }
}
```

## Testing Requirements

### Backend

All new scanners must include:
1. Unit tests for the scanner class
2. Tests for error handling
3. Tests for edge cases

Example test structure:
```python
@pytest.mark.asyncio
async def test_my_scanner():
    scanner = MyScanner()
    result = await scanner.run("example.com")
    assert result["module"] == "my_scanner"
    assert "error" not in result
```

### CLI

Tests should cover:
1. Display functions
2. API integration
3. Error handling

## Adding a New Scanner Module

1. **Create scanner file**: `backend/app/scanners/my_scanner.py`

2. **Inherit from BaseScanner**:
   ```python
   from app.scanners.base import BaseScanner
   
   class MyScanner(BaseScanner):
       name = "my_scanner"
       description = "What it does"
       
       async def run(self, target: str):
           return {"module": self.name, ...}
   ```

3. **Register in main.py**:
   ```python
   from app.scanners.my_scanner import MyScanner
   
   SCANNER_REGISTRY["my_scanner"] = MyScanner
   ```

4. **Write tests**: `backend/tests/test_my_scanner.py`

5. **Update CLI display** (optional): `cli/src/index.js`

6. **Update documentation**: `docs/modules.md`

## Documentation

Update relevant documentation when adding features:

- `README.md` - Main project overview
- `backend/README.md` - Backend-specific docs
- `cli/README.md` - CLI-specific docs
- `docs/architecture.md` - Architecture changes
- `docs/modules.md` - New scanner modules

## Security Guidelines

### What to Include

✅ Defensive security features
✅ Configuration validation tools
✅ Security assessment capabilities
✅ Hardening recommendations

### What NOT to Include

❌ Exploit code or payloads
❌ Vulnerability exploitation tools
❌ Password cracking utilities
❌ Traffic interception tools
❌ Malware or backdoors

## Review Process

1. **Automated checks** run on all PRs:
   - Tests must pass
   - Code style checks
   - Security scanning

2. **Maintainer review**:
   - Code quality
   - Security implications
   - Documentation completeness
   - Test coverage

3. **Feedback and iteration**:
   - Address review comments
   - Make requested changes
   - Re-request review

4. **Merge**:
   - Once approved, PR will be merged
   - Your contribution will be credited

## Development Setup

### Prerequisites

- Python 3.9+
- Node.js 18+
- Git

### Local Development

```bash
# Clone your fork
git clone https://github.com/yourusername/reconcraft.git
cd reconcraft

# Backend setup
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload

# CLI setup (new terminal)
cd cli
npm install
npm link

# Run tests
cd backend && pytest
cd cli && npm test
```

## Questions?

- Open a [Discussion](https://github.com/yourusername/reconcraft/discussions)
- Join our community chat (if available)
- Email maintainers (see README)

## License

By contributing, you agree that your contributions will be licensed under the MIT License.

---

Thank you for helping make ReconCraft better! 🛡️
