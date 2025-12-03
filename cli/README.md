# ReconCraft CLI

Command-line interface for the ReconCraft security reconnaissance toolkit.

## Features

- 🎨 **Beautiful Output** with colors and spinners
- 🚀 **Fast & Async** powered by Node.js
- 📊 **Formatted Results** for easy reading
- 🤖 **Optional AI Summaries** with security recommendations
- ⚙️ **Configurable** module selection

## Installation

### Requirements

- Node.js 18 or higher
- npm

### Setup

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Link the CLI globally (optional):**
   ```bash
   npm link
   ```
   
   This makes the `reconcraft` command available globally on your system.

## Usage

### Basic Scan

Scan a target with default modules (ports, ssl, exposed_files):

```bash
reconcraft scan --target example.com
```

### Scan with Specific Modules

```bash
reconcraft scan --target example.com --modules ports,ssl,fingerprint
```

### Scan with AI Summary

```bash
reconcraft scan --target example.com --ai-summary
```

### Custom Backend URL

```bash
reconcraft scan --target example.com --api-url http://api.example.com:8000
```

## Available Modules

| Module | Description |
|--------|-------------|
| `ports` | Scans common ports |
| `ssl` | Analyzes SSL/TLS certificates |
| `exposed_files` | Checks for exposed sensitive files |
| `subdomains` | Enumerates subdomains |
| `fingerprint` | Identifies web server and tech stack |
| `shodan` | Queries Shodan API (requires API key) |

## Command Reference

### `scan`

Main command to scan a target.

**Options:**

- `-t, --target <target>` (required) - Target domain, hostname, or IP address
- `-m, --modules <modules>` - Comma-separated list of modules (default: `ports,ssl,exposed_files`)
- `--ai-summary` - Generate AI-powered summary (requires OpenAI API key in backend)
- `--api-url <url>` - Backend API URL (default: `http://localhost:8000`)

**Examples:**

```bash
# Basic scan
reconcraft scan -t example.com

# Multiple modules
reconcraft scan -t example.com -m ports,ssl,exposed_files,subdomains

# With AI summary
reconcraft scan -t example.com --ai-summary

# All options
reconcraft scan -t example.com -m ports,ssl,fingerprint --ai-summary --api-url http://localhost:8000
```

## Output Examples

### Successful Scan

```
🔍 ReconCraft Scanner

Target:  example.com
Modules: ports, ssl, exposed_files
AI:      Disabled

⚠️  Ensure you have authorization to scan this target!

✓ Scan completed!

✅ Scan Results

════════════════════════════════════════════════════════════

📦 Module: ports
════════════════════════════════════════════════════════════
✓ Open Ports: 80, 443
  Scanned: 10 | Open: 2 | Closed: 8

📦 Module: ssl
════════════════════════════════════════════════════════════
✓ Certificate Valid
  Issuer: DigiCert Inc
  Subject: example.com
  ✓ Expires in 245 days
  Valid Until: 2025-09-15

📦 Module: exposed_files
════════════════════════════════════════════════════════════
✓ No exposed sensitive files found
  Checked 23 common paths
```

### With Exposed Files Found

```
📦 Module: exposed_files
════════════════════════════════════════════════════════════
⚠ 2 exposed file(s) found!
  • /.env
    URL: https://example.com/.env
    Size: 1234 bytes | Type: text/plain
  • /backup.sql
    URL: https://example.com/backup.sql
    Size: 5678 bytes | Type: application/octet-stream
```

### With AI Summary

```
════════════════════════════════════════════════════════════

🤖 AI Security Summary

════════════════════════════════════════════════════════════
The scan revealed several security concerns requiring immediate attention:

HIGH RISK: Two sensitive files (.env and backup.sql) are publicly accessible. 
These files may contain credentials and database information.

MEDIUM RISK: SSL certificate expires in 28 days. Schedule renewal soon.

RECOMMENDATIONS:
1. Immediately remove public access to .env and backup.sql files
2. Review web server configuration to prevent directory listing
3. Renew SSL certificate before expiration
4. Enable security headers (X-Frame-Options, CSP)
5. Consider implementing rate limiting on open ports
```

## Testing

Run the test suite:

```bash
# Run all tests
npm test

# Run tests in watch mode
npm run test:watch

# Run tests with coverage
npm run test:coverage
```

## Development

### Project Structure

```
cli/
├── bin/
│   └── reconcraft.js      # Executable entry point
├── src/
│   └── index.js           # Main CLI logic
├── tests/
│   └── scan.test.js       # Test suite
├── package.json           # Dependencies and scripts
├── jest.config.js         # Jest configuration
└── README.md             # This file
```

### Adding New Display Handlers

To add custom output formatting for a new scanner module:

1. Add a new function in `src/index.js`:
   ```javascript
   function displayMyModuleResults(data) {
     console.log(chalk.green('Result: ') + chalk.white(data.result));
   }
   ```

2. Register it in `displayModuleResults`:
   ```javascript
   case 'my_module':
     displayMyModuleResults(data);
     break;
   ```

## Troubleshooting

### "Could not connect to backend API"

Make sure the backend is running:

```bash
cd backend
uvicorn app.main:app --reload
```

### "command not found: reconcraft"

If you haven't linked the CLI globally:

```bash
npm link
```

Or run directly with:

```bash
node bin/reconcraft.js scan --target example.com
```

### Permission Denied

Make sure the executable has proper permissions:

```bash
chmod +x bin/reconcraft.js
```

## License

MIT License - See [LICENSE](../LICENSE) for details.

## Support

For issues or questions, please use the GitHub repository.
