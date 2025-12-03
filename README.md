# 🛡️ Talos

> **Talos — Automated Recon & OSINT Toolkit for authorized security testing.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.9+-green.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.104+-teal.svg)](https://fastapi.tiangolo.com/)
[![Node.js](https://img.shields.io/badge/Node.js-18+-brightgreen.svg)](https://nodejs.org/)
[![Tests](https://img.shields.io/badge/tests-170%2B%20passing-brightgreen.svg)](TESTING.md)

---

## ⚠️ IMPORTANT LEGAL WARNING

**Talos is for AUTHORIZED, DEFENSIVE security testing only.**

- ✅ **DO**: Use on your own systems, with explicit written permission, for security hardening
- ❌ **DO NOT**: Scan systems you don't own or have authorization to test
- ❌ **DO NOT**: Use for malicious purposes, exploitation, or unauthorized access

**Unauthorized scanning is illegal.** By using this tool, you agree to comply with all applicable laws including the Computer Fraud and Abuse Act (CFAA) and similar regulations worldwide.

---

## 🚀 Features

- ✅ **Port Scanning** - Detect open ports on target systems
- ✅ **SSL/TLS Analysis** - Validate certificates and check expiry dates
- ✅ **Exposed Files Detection** - Find publicly accessible sensitive files
- ✅ **Subdomain Enumeration** - Discover subdomains via crt.sh and DNS
- ✅ **Technology Fingerprinting** - Identify web server and framework
- ✅ **Shodan Integration** - Query Shodan API for host intelligence
- ✅ **AI-Powered Summaries** - Get defensive recommendations via OpenAI
- ✅ **Modular Architecture** - Easy to extend with custom scanners
- ✅ **REST API** - FastAPI backend for integration
- ✅ **Beautiful CLI** - Node.js CLI with colored output and spinners

---

## 📐 Architecture

```
┌─────────────────┐
│   CLI (Node.js) │
│  Commander +    │
│  Chalk + Ora    │
└────────┬────────┘
         │ HTTP
         ▼
┌─────────────────────────────┐
│  FastAPI Backend (Python)   │
├─────────────────────────────┤
│  • Port Scanner             │
│  • SSL Checker              │
│  • Exposed Files Scanner    │
│  • Subdomain Enumerator     │
│  • Tech Fingerprinter       │
│  • Shodan Integration       │
│  • AI Summary Service       │
└─────────────────────────────┘
         │
         ▼
┌─────────────────────────────┐
│  External Services          │
│  • crt.sh (Subdomains)      │
│  • Shodan API               │
│  • OpenAI API               │
└─────────────────────────────┘
```

---

## 🛠️ Installation

### Prerequisites

- Python 3.9+
- Node.js 18+
- pip and npm

### Backend Setup

```bash
cd backend
pip install -r requirements.txt
```

### CLI Setup

```bash
cd cli
npm install
npm link  # Makes 'reconcraft' command available globally
```

### Environment Configuration

1. Copy `.env.example` to `.env`:
   ```bash
   cp .env.example .env
   ```

2. Edit `.env` and add your API keys (optional):
   ```env
   OPENAI_API_KEY=sk-your-key-here
   SHODAN_API_KEY=your-shodan-key-here
   ```

---

## 🎯 Quick Start

### Start the Backend

```bash
cd backend
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

The API will be available at `http://localhost:8000`

- API Docs: http://localhost:8000/docs
- Health Check: http://localhost:8000/health

### Using the CLI

**Basic scan:**
```bash
talos scan --target example.com
```

**Scan with specific modules:**
```bash
talos scan --target example.com --modules ports,ssl,exposed_files
```

**Scan with AI summary:**
```bash
talos scan --target example.com --ai-summary
```

**All available modules:**
- `ports` - Port scanning
- `ssl` - SSL/TLS certificate analysis
- `exposed_files` - Sensitive file detection
- `subdomains` - Subdomain enumeration
- `fingerprint` - Technology fingerprinting
- `shodan` - Shodan API integration

---

## 📊 Example Output

```bash
$ talos scan --target example.com --modules ports,ssl,fingerprint

🔍 Scanning example.com...

✅ Scan completed!

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📦 Module: ports
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Open Ports: 80, 443

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📦 Module: ssl
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Valid: true
Issuer: DigiCert Inc
Expires: 2026-01-15

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📦 Module: fingerprint
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Status: 200
Server: nginx
Stack Guess: nginx + reverse proxy
```

### API Response Example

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
      "subject": "example.com",
      "not_before": "2024-01-15T00:00:00Z",
      "not_after": "2026-01-15T23:59:59Z"
    }
  },
  "ai_summary": "The target appears well-configured with proper SSL/TLS..."
}
```

---

## 🐳 Docker Deployment

```bash
# Start services
docker-compose up -d

# View logs
docker-compose logs -f backend

# Stop services
docker-compose down
```

---

## 🧪 Testing

### Backend Tests

```bash
cd backend
pytest -v
```

### CLI Tests

```bash
cd cli
npm test
```

---

## 📖 Documentation

- [Architecture Overview](docs/architecture.md)
- [Module Documentation](docs/modules.md)
- [Backend API Reference](backend/README.md)
- [CLI Usage Guide](cli/README.md)

---

## 🤝 Contributing

Contributions are welcome! Please follow these guidelines:

1. **Fork** the repository
2. Create a **feature branch** (`git checkout -b feature/amazing-scanner`)
3. **Write tests** for new functionality
4. Ensure all tests pass (`pytest` and `npm test`)
5. **Commit** with clear messages (`git commit -m 'Add amazing scanner'`)
6. **Push** to your branch (`git push origin feature/amazing-scanner`)
7. Open a **Pull Request**

### Code Standards

- Python: Follow PEP 8, use type hints
- JavaScript: Use ES6+, 2-space indentation
- All PRs must include tests
- Update documentation for new features

---

## 🔒 Security & Responsible Use

Talos is designed to help security professionals and developers:

- **Audit their own infrastructure**
- **Identify misconfigurations before attackers do**
- **Learn about security reconnaissance techniques**
- **Harden systems against common attack vectors**

**We do not condone:**
- Unauthorized access to systems
- Exploitation of vulnerabilities
- Malicious use of reconnaissance data
- Violation of terms of service or laws

If you discover a security issue in Talos itself, please report it responsibly via GitHub Security Advisories.

---

## 📜 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

**Remember:** With great power comes great responsibility. Use this tool ethically and legally.

---

## 🙏 Acknowledgments

- Built with [FastAPI](https://fastapi.tiangolo.com/)
- CLI powered by [Commander.js](https://github.com/tj/commander.js/)
- Thanks to the open-source security community

---

**⭐ If you find Talos useful, please star the repository!**

Repository: [https://github.com/WarriGodson/talos](https://github.com/WarriGodson/talos)

Made with ❤️ for the security community
