/**
 * Test suite for help command and program metadata.
 * 
 * Tests:
 * - Version display
 * - Help text formatting
 * - Command descriptions
 * - Option listings
 * 
 * DEFENSIVE FOCUS: Validates CLI documentation and usability.
 * NO EXPLOITS: Only tests help/version output, no actual scanning.
 */

const { execSync } = require('child_process');
const path = require('path');

// Path to the reconcraft executable
const CLI_PATH = path.join(__dirname, '..', 'bin', 'reconcraft.js');

describe('Help and Version Commands', () => {
  test('should display help when --help flag is used', () => {
    // Commander --help exits with code 0, outputting to stdout
    const result = execSync(`node "${CLI_PATH}" --help`, { encoding: 'utf-8' });

    // Should contain program name and description
    expect(result).toContain('talos');
    expect(result).toContain('Automated Recon & OSINT Toolkit');

    // Should list available commands
    expect(result).toContain('scan');
    expect(result).toContain('Options:');
  });

  test('should display version when --version flag is used', () => {
    const result = execSync(`node "${CLI_PATH}" --version`, { encoding: 'utf-8' });

    // Should contain version number
    expect(result).toMatch(/\d+\.\d+\.\d+/);
  });

  test('should display help when -h flag is used', () => {
    const result = execSync(`node "${CLI_PATH}" -h`, { encoding: 'utf-8' });

    expect(result).toContain('talos');
    expect(result).toContain('scan');
  });

  test('should display help when no command is provided', () => {
    // Running with no args shows help but exits with code 1
    try {
      execSync(`node "${CLI_PATH}"`, { encoding: 'utf-8', stdio: 'pipe' });
    } catch (error) {
      // Command exits with code 1, help may be in stdout or stderr
      const output = (error.stdout || error.stderr || '').toString();
      expect(output).toContain('talos');
      expect(output).toContain('Usage:');
      return;
    }
    // If it didn't throw, still pass if help was shown
    fail('Expected command to exit with code 1 when no command provided');
  });
});

describe('Scan Command Help', () => {
  test('should display scan command help with --help', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    // Should describe the scan command
    expect(result).toContain('scan');
    expect(result).toContain('target');

    // Should list options
    expect(result).toContain('--target');
    expect(result).toContain('--modules');
    expect(result).toContain('--ai-summary');
    expect(result).toContain('--api-url');
  });

  test('help should explain required options', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    // Target option should be documented
    expect(result).toMatch(/--target.*<target>/);
  });

  test('help should show default values for optional parameters', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    // Default modules
    expect(result).toContain('ports,ssl,exposed_files');

    // Default API URL
    expect(result).toContain('http://localhost:8000');
  });
});

describe('Command Descriptions', () => {
  test('should provide clear command descriptions', () => {
    const result = execSync(`node "${CLI_PATH}" --help`, { encoding: 'utf-8' });

    // Scan command should have a description
    expect(result).toContain('Scan a target');
    expect(result).toContain('security');
  });

  test('should display option aliases', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    // Short aliases should be shown
    expect(result).toContain('-t');
    expect(result).toContain('-m');
  });
});

describe('Authorization Warning', () => {
  test('program description should emphasize authorized testing', () => {
    const result = execSync(`node "${CLI_PATH}" --help`, { encoding: 'utf-8' });

    // Should mention authorization in description
    expect(result).toContain('Authorized');
  });
});

describe('Module Options Documentation', () => {
  test('help should list available modules', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    // Should mention that modules can be specified
    expect(result).toContain('modules');
    expect(result).toContain('Comma-separated');
  });

  test('should explain AI summary option', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    expect(result).toContain('ai-summary');
    expect(result).toContain('AI-powered');
  });

  test('should explain custom API URL option', () => {
    const result = execSync(`node "${CLI_PATH}" scan --help`, { encoding: 'utf-8' });

    expect(result).toContain('api-url');
    expect(result).toContain('Backend API');
  });
});
