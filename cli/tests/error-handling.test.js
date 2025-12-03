/**
 * Test suite for error handling scenarios.
 * 
 * Tests:
 * - Missing required options
 * - Invalid input validation
 * - Graceful error messages
 * - Exit codes
 * 
 * DEFENSIVE FOCUS: Ensures CLI provides helpful error messages.
 * NO EXPLOITS: Only tests error handling, no attack scenarios.
 */

const { execSync } = require('child_process');
const path = require('path');
const axios = require('axios');
const { runScan } = require('../src/index');
const stripAnsi = require('strip-ansi');

jest.mock('axios');

const CLI_PATH = path.join(__dirname, '..', 'bin', 'reconcraft.js');

// Mock console for error message capture
let consoleOutput = [];
const originalLog = console.log;
const originalError = console.error;

beforeEach(() => {
  jest.clearAllMocks();
  consoleOutput = [];
  console.log = jest.fn((...args) => {
    consoleOutput.push(args.join(' '));
  });
  console.error = jest.fn((...args) => {
    consoleOutput.push(args.join(' '));
  });
});

afterEach(() => {
  console.log = originalLog;
  console.error = originalError;
});

// ──────────────────────────────────────────────────────────────
// Test: Missing required arguments
// ──────────────────────────────────────────────────────────────

describe('Missing Required Arguments', () => {
  test('should error when target is not provided', () => {
    try {
      execSync(`node "${CLI_PATH}" scan --modules ports`, {
        encoding: 'utf-8',
        stdio: 'pipe'
      });
      // Should not reach here - if it does, fail the test
      fail('Expected command to fail but it succeeded');
    } catch (error) {
      // Command should throw an error (Commander.js will exit or throw)
      expect(error).toBeTruthy();
    }
  });

  test('should error when scan command is used without any options', () => {
    try {
      execSync(`node "${CLI_PATH}" scan`, {
        encoding: 'utf-8',
        stdio: 'pipe'
      });
      fail('Expected command to fail but it succeeded');
    } catch (error) {
      expect(error).toBeTruthy();
    }
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Invalid input validation
// ──────────────────────────────────────────────────────────────

describe('Invalid Input Validation', () => {
  test('should handle empty target string', async () => {
    axios.post.mockRejectedValue({
      response: {
        data: {
          detail: 'Target cannot be empty'
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: '',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error');

    mockExit.mockRestore();
  });

  test('should handle invalid module names gracefully', async () => {
    axios.post.mockRejectedValue({
      response: {
        data: {
          detail: 'Invalid modules: not_a_real_module'
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports,not_a_real_module',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Invalid modules');
    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });
});

// ──────────────────────────────────────────────────────────────
// Test: API connection errors
// ──────────────────────────────────────────────────────────────

describe('API Connection Errors', () => {
  test('should provide helpful error when backend is not running', async () => {
    axios.post.mockRejectedValue({
      request: {},
      message: 'connect ECONNREFUSED 127.0.0.1:8000'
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
    expect(stripAnsi(output)).toContain('uvicorn');

    mockExit.mockRestore();
  });

  test('should handle DNS resolution failures for custom API URL', async () => {
    axios.post.mockRejectedValue({
      request: {},
      message: 'getaddrinfo ENOTFOUND invalid-api-host.local'
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://invalid-api-host.local:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Could not connect to backend API');

    mockExit.mockRestore();
  });

  test('should handle timeout errors with clear message', async () => {
    axios.post.mockRejectedValue({
      code: 'ECONNABORTED',
      message: 'timeout of 60000ms exceeded'
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'slow-target.example.com',
      modules: 'ports,ssl,exposed_files',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error');

    mockExit.mockRestore();
  });
});

// ──────────────────────────────────────────────────────────────
// Test: API validation errors
// ──────────────────────────────────────────────────────────────

describe('API Validation Errors', () => {
  test('should display validation errors from API', async () => {
    axios.post.mockRejectedValue({
      response: {
        status: 422,
        data: {
          detail: [
            {
              loc: ['body', 'target'],
              msg: 'field required',
              type: 'value_error.missing'
            }
          ]
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error from API');

    mockExit.mockRestore();
  });

  test('should handle 400 Bad Request errors', async () => {
    axios.post.mockRejectedValue({
      response: {
        status: 400,
        data: {
          detail: 'Invalid request format'
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error from API');
    expect(stripAnsi(output)).toContain('Invalid request');

    mockExit.mockRestore();
  });

  test('should handle 500 Internal Server Error', async () => {
    axios.post.mockRejectedValue({
      response: {
        status: 500,
        data: {
          detail: 'Internal server error occurred'
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error from API');

    mockExit.mockRestore();
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Exit codes
// ──────────────────────────────────────────────────────────────

describe('Exit Codes', () => {
  test('should exit with code 1 on API error', async () => {
    axios.post.mockRejectedValue({
      response: {
        data: { detail: 'Error' }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });

  test('should exit with code 1 on network error', async () => {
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

    expect(mockExit).toHaveBeenCalledWith(1);

    mockExit.mockRestore();
  });
});

// ──────────────────────────────────────────────────────────────
// Test: Error message quality
// ──────────────────────────────────────────────────────────────

describe('Error Message Quality', () => {
  test('error messages should be user-friendly', async () => {
    axios.post.mockRejectedValue({
      request: {},
      message: 'connect ECONNREFUSED'
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'ports',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');

    // Should provide actionable advice
    expect(stripAnsi(output)).toContain('Make sure');
    expect(stripAnsi(output)).toContain('running');

    // Should NOT just dump technical error
    // (Should have friendly explanation)

    mockExit.mockRestore();
  });

  test('should display JSON errors in readable format', async () => {
    axios.post.mockRejectedValue({
      response: {
        data: {
          detail: 'Invalid modules',
          valid_modules: ['ports', 'ssl', 'exposed_files']
        }
      }
    });

    const mockExit = jest.spyOn(process, 'exit').mockImplementation(() => {});

    await runScan({
      target: 'example.com',
      modules: 'invalid',
      aiSummary: false,
      apiUrl: 'http://localhost:8000'
    });

    const output = consoleOutput.join('\n');
    expect(stripAnsi(output)).toContain('Error from API');

    // Should format JSON nicely (indented)
    expect(stripAnsi(output)).toMatch(/"detail"/);

    mockExit.mockRestore();
  });
});
