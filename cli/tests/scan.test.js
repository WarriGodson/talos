/**
 * Test suite for scan command.
 * 
 * Tests the core scanning functionality:
 * - API request construction
 * - Response handling
 * - Error scenarios
 * - Output formatting
 * 
 * DEFENSIVE FOCUS: Tests CLI correctly interfaces with backend API.
 * NO EXPLOITS: Only validates command parsing and API communication.
 * MOCKING: All axios HTTP calls are mocked, no real API requests.
 */

const axios = require('axios');
const { runScan, displayResults } = require('../src/index');
const stripAnsi = require('strip-ansi');

// Mock axios
jest.mock('axios');

// Mock console methods for output validation
let consoleOutput = [];
const originalLog = console.log;
const originalError = console.error;

beforeEach(() => {
  // Reset mocks
  jest.clearAllMocks();
  
  // Capture console output
  consoleOutput = [];
  console.log = jest.fn((...args) => {
    consoleOutput.push(args.join(' '));
  });
  console.error = jest.fn((...args) => {
    consoleOutput.push(args.join(' '));
  });
});

afterEach(() => {
  // Restore console
  console.log = originalLog;
  console.error = originalError;
});

// ──────────────────────────────────────────────────────────────
// Test: Successful scan execution
// ──────────────────────────────────────────────────────────────

describe('runScan - Successful Scans', () => {
  test('should make API request with correct parameters', async () => {
    // Mock successful API response
    axios.post.mockResolvedValue({
      data: {
        target: 'example.com',
        results: {
          ports: {
            open_ports: [80, 443],
            open_count: 2,
            closed_count: 98
          }
        }
      }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports,ssl',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    // Verify axios.post was called with correct args
    expect(axios.post).toHaveBeenCalledWith(
      'http://localhost:8000/scan',
      {
        target: 'example.com',
        modules: ['ports', 'ssl'],
        with_ai_summary: false
      },
      expect.objectContaining({
        timeout: 60000,
        headers: { 'Content-Type': 'application/json' }
      })
    );
  });

  test('should handle API response with multiple modules', async () => {
    axios.post.mockResolvedValue({
      data: {
        target: 'example.com',
        results: {
          ports: { open_ports: [80, 443], open_count: 2, closed_count: 98 },
          ssl: { valid: true, issuer: 'DigiCert', days_until_expiry: 60 }
        }
      }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports,ssl',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    // Check that scan completed (results are shown)
    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Scan Results');
  });

  test('should handle AI summary in response', async () => {
    axios.post.mockResolvedValue({
      data: {
        target: 'example.com',
        results: {
          ports: { open_ports: [80, 443], open_count: 2 }
        },
        ai_summary: 'Target has 2 open ports. Both are web services. Consider implementing firewall rules.'
      }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: true,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('AI Security Summary');
    expect(stripAnsi(output)).toContain('firewall rules');
  });

  test('should trim whitespace from module names', async () => {
    axios.post.mockResolvedValue({
      data: {
        target: 'example.com',
        results: { ports: { open_ports: [] } }
      }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports , ssl  , exposed_files',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    // Should send trimmed module names
    expect(axios.post).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        modules: ['ports', 'ssl', 'exposed_files']
      }),
      expect.any(Object)
    );
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Error handling
// ──────────────────────────────────────────────────────────────

describe('runScan - Error Handling', () => {
  test('should handle API error responses', async () => {
    // Mock API returning error
    axios.post.mockRejectedValue({
      response: {
        data: {
          detail: 'Invalid modules: invalid_module'
        }
      }
    });

    // Mock process.exit to prevent test from exiting
    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'invalid_module',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error from API');
    expect(stripAnsi(output)).toContain('Invalid modules');
    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });

  test('should handle network connection errors', async () => {
    // Mock connection failure (no response)
    axios.post.mockRejectedValue({
      request: {},
      message: 'Network Error'
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Could not connect to backend API');
    expect(stripAnsi(output)).toContain('Make sure the backend is running');
    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });

  test('should handle timeout errors', async () => {
    axios.post.mockRejectedValue({
      code: 'ECONNABORTED',
      message: 'timeout of 60000ms exceeded'
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error');
    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });

  test('should handle generic errors', async () => {
    axios.post.mockRejectedValue(new Error('Something went wrong'));

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error:');
    expect(stripAnsi(output)).toContain('Something went wrong');
    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Output formatting and display
// ──────────────────────────────────────────────────────────────

describe('displayResults - Output Formatting', () => {
  test('should display port scan results', () => {
    const data = {
      results: {
        ports: {
          open_ports: [80, 443, 8080],
          open_count: 3,
          closed_count: 97
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('ports');
    expect(stripAnsi(output)).toContain('80');
    expect(stripAnsi(output)).toContain('443');
    expect(stripAnsi(output)).toContain('8080');
  });

  test('should display SSL certificate results', () => {
    const data = {
      results: {
        ssl: {
          valid: true,
          issuer: 'DigiCert Inc',
          subject: 'example.com',
          days_until_expiry: 60,
          not_after: '2025-12-31T23:59:59Z'
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('ssl');
    expect(stripAnsi(output)).toContain('Certificate Valid');
    expect(stripAnsi(output)).toContain('DigiCert Inc');
    expect(stripAnsi(output)).toContain('60 days');
  });

  test('should display exposed files with severity warning', () => {
    const data = {
      results: {
        exposed_files: {
          findings: [
            {
              path: '/.env',
              url: 'https://example.com/.env',
              content_length: 512,
              content_type: 'text/plain'
            },
            {
              path: '/.git/config',
              url: 'https://example.com/.git/config',
              content_length: 256,
              content_type: 'text/plain'
            }
          ],
          findings_count: 2,
          paths_checked: 15
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('exposed_files');
    expect(stripAnsi(output)).toContain('.env');
    expect(stripAnsi(output)).toContain('.git/config');
    expect(stripAnsi(output)).toContain('2 exposed file');
  });

  test('should display module errors gracefully', () => {
    const data = {
      results: {
        ports: {
          error: 'Connection timeout'
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error');
    expect(stripAnsi(output)).toContain('Connection timeout');
  });

  test('should display subdomain enumeration results', () => {
    const data = {
      results: {
        subdomains: {
          subdomains: ['www.example.com', 'api.example.com', 'mail.example.com'],
          count: 3,
          sources: {
            crtsh: 2,
            dns_bruteforce: 1
          }
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('subdomains');
    expect(stripAnsi(output)).toContain('www.example.com');
    expect(stripAnsi(output)).toContain('Found 3 subdomain');
  });

  test('should truncate large subdomain lists', () => {
    // Create 20 subdomains
    const subdomains = Array.from({ length: 20 }, (_, i) => `sub${i}.example.com`);

    const data = {
      results: {
        subdomains: {
          subdomains: subdomains,
          count: 20
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('and 10 more');
  });

  test('should display fingerprint results', () => {
    const data = {
      results: {
        fingerprint: {
          status_code: 200,
          headers: {
            server: 'nginx/1.21.0',
            'x-powered-by': 'PHP/8.1'
          },
          stack_guess: 'LEMP (Linux, Nginx, MySQL, PHP)',
          security_headers_present: 2,
          security_headers_total: 5
        }
      }
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('fingerprint');
    expect(stripAnsi(output)).toContain('nginx');
    expect(stripAnsi(output)).toContain('PHP');
    expect(stripAnsi(output)).toContain('2/5');
  });

  test('should handle empty results gracefully', () => {
    const data = {
      results: {}
    };

    displayResults(data);

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Scan Results');
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Request configuration
// ──────────────────────────────────────────────────────────────

describe('runScan - Request Configuration', () => {
  test('should use custom API URL when provided', async () => {
    axios.post.mockResolvedValue({
      data: { results: {} }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'https://custom-api.example.com:9000'
    });

    expect(axios.post).toHaveBeenCalledWith(
      'https://custom-api.example.com:9000/scan',
      expect.any(Object),
      expect.any(Object)
    );
  });

  test('should set 60 second timeout', async () => {
    axios.post.mockResolvedValue({
      data: { results: {} }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    expect(axios.post).toHaveBeenCalledWith(
      expect.any(String),
      expect.any(Object),
      expect.objectContaining({
        timeout: 60000
      })
    );
  });

  test('should send with_ai_summary flag when enabled', async () => {
    axios.post.mockResolvedValue({
      data: { results: {} }
    });

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: true,
      apiUrl: 'http://localhost:8000'
    });

    expect(axios.post).toHaveBeenCalledWith(
      expect.any(String),
      expect.objectContaining({
        with_ai_summary: true
      }),
      expect.any(Object)
    );
  });
});
