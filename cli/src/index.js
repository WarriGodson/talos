/**
 * Talos CLI
 * 
 * Command-line interface for the Talos security reconnaissance toolkit.
 */

const { Command } = require('commander');
const axios = require('axios');
const chalk = require('chalk');
const ora = require('ora');

const program = new Command();

// CLI Configuration
program
  .name('talos')
  .description('Talos — Automated Recon & OSINT Toolkit for Authorized Security Testing')
  .version('1.0.0');

// Scan command
program
  .command('scan')
  .description('Scan a target for security information')
  .requiredOption('-t, --target <target>', 'Target domain, hostname, or IP address')
  .option('-m, --modules <modules>', 'Comma-separated list of modules to run', 'ports,ssl,exposed_files')
  .option('--ai-summary', 'Generate AI-powered summary of findings', false)
  .option('--api-url <url>', 'Backend API URL', 'http://localhost:8000')
  .action(async (options) => {
    await runScan(options);
  });

/**
 * Execute a scan against the target.
 * 
 * @param {Object} options - Command options
 */
async function runScan(options) {
  const { target, modules, aiSummary, apiUrl } = options;
  
  // Parse modules
  const moduleList = modules.split(',').map(m => m.trim());
  
  // Display scan information
  console.log(chalk.cyan.bold('\n🔍 ReconCraft Scanner\n'));
  console.log(chalk.gray('Target:  ') + chalk.white(target));
  console.log(chalk.gray('Modules: ') + chalk.white(moduleList.join(', ')));
  console.log(chalk.gray('AI:      ') + chalk.white(aiSummary ? 'Enabled' : 'Disabled'));
  console.log();
  
  // Warning message
  console.log(chalk.yellow('⚠️  Ensure you have authorization to scan this target!'));
  console.log();
  
  // Start spinner
  const spinner = ora('Scanning...').start();
  
  try {
    // Make API request
    const response = await axios.post(`${apiUrl}/scan`, {
      target: target,
      modules: moduleList,
      with_ai_summary: aiSummary
    }, {
      timeout: 60000, // 60 second timeout
      headers: {
        'Content-Type': 'application/json'
      }
    });
    
    spinner.succeed('Scan completed!');
    
    // Display results
    displayResults(response.data);
    
  } catch (error) {
    spinner.fail('Scan failed!');
    
    if (error.response) {
      // API returned an error
      console.log(chalk.red('\n❌ Error from API:\n'));
      console.log(chalk.red(JSON.stringify(error.response.data, null, 2)));
    } else if (error.request) {
      // No response received
      console.log(chalk.red('\n❌ Could not connect to backend API'));
      console.log(chalk.gray(`Make sure the backend is running at ${apiUrl}`));
      console.log(chalk.gray('Start it with: cd backend && uvicorn app.main:app --reload'));
    } else {
      // Other error
      console.log(chalk.red('\n❌ Error:'), error.message);
    }
    
    process.exit(1);
  }
}

/**
 * Display scan results in a formatted manner.
 * 
 * @param {Object} data - Scan response data
 */
function displayResults(data) {
  console.log();
  console.log(chalk.green.bold('✅ Scan Results\n'));
  console.log(chalk.cyan('═'.repeat(60)));
  
  // Iterate through each module's results
  for (const [moduleName, moduleData] of Object.entries(data.results)) {
    console.log(chalk.cyan('\n📦 Module: ') + chalk.white.bold(moduleName));
    console.log(chalk.cyan('═'.repeat(60)));
    
    // Check for errors
    if (moduleData.error) {
      console.log(chalk.red('❌ Error: ') + chalk.white(moduleData.error));
      continue;
    }
    
    // Display module-specific results
    displayModuleResults(moduleName, moduleData);
  }
  
  // Display AI summary if present
  if (data.ai_summary) {
    console.log(chalk.cyan('\n═'.repeat(60)));
    console.log(chalk.magenta.bold('\n🤖 AI Security Summary\n'));
    console.log(chalk.cyan('═'.repeat(60)));
    console.log(chalk.white(data.ai_summary));
  }
  
  console.log(chalk.cyan('\n═'.repeat(60)));
  console.log();
}

/**
 * Display results for a specific module.
 * 
 * @param {string} moduleName - Name of the module
 * @param {Object} data - Module result data
 */
function displayModuleResults(moduleName, data) {
  switch (moduleName) {
    case 'ports':
      displayPortResults(data);
      break;
    case 'ssl':
      displaySSLResults(data);
      break;
    case 'exposed_files':
      displayExposedFilesResults(data);
      break;
    case 'subdomains':
      displaySubdomainResults(data);
      break;
    case 'fingerprint':
      displayFingerprintResults(data);
      break;
    case 'shodan':
      displayShodanResults(data);
      break;
    default:
      console.log(chalk.gray(JSON.stringify(data, null, 2)));
  }
}

/**
 * Display port scan results.
 */
function displayPortResults(data) {
  if (data.open_ports && data.open_ports.length > 0) {
    console.log(chalk.green('✓ Open Ports: ') + chalk.white(data.open_ports.join(', ')));
  } else {
    console.log(chalk.yellow('⚠ No open ports found'));
  }
  
  if (data.open_count !== undefined) {
    console.log(chalk.gray(`  Scanned: ${data.ports_scanned?.length || 0} | Open: ${data.open_count} | Closed: ${data.closed_count}`));
  }
}

/**
 * Display SSL certificate results.
 */
function displaySSLResults(data) {
  if (data.valid) {
    console.log(chalk.green('✓ Certificate Valid'));
  } else {
    console.log(chalk.red('✗ Certificate Invalid or Expired'));
  }
  
  if (data.issuer) {
    console.log(chalk.gray('  Issuer: ') + chalk.white(data.issuer));
  }
  
  if (data.subject) {
    console.log(chalk.gray('  Subject: ') + chalk.white(data.subject));
  }
  
  if (data.days_until_expiry !== undefined) {
    const days = data.days_until_expiry;
    let expiryColor = chalk.green;
    
    if (days < 0) {
      expiryColor = chalk.red;
      console.log(expiryColor(`  ✗ Expired ${Math.abs(days)} days ago`));
    } else if (days <= 30) {
      expiryColor = chalk.yellow;
      console.log(expiryColor(`  ⚠ Expires in ${days} days`));
    } else {
      console.log(expiryColor(`  ✓ Expires in ${days} days`));
    }
  }
  
  if (data.not_after) {
    console.log(chalk.gray('  Valid Until: ') + chalk.white(data.not_after.split('T')[0]));
  }
}

/**
 * Display exposed files results.
 */
function displayExposedFilesResults(data) {
  if (data.findings && data.findings.length > 0) {
    console.log(chalk.red.bold(`⚠ ${data.findings_count} exposed file(s) found!`));
    
    data.findings.forEach(finding => {
      console.log(chalk.red('  • ') + chalk.white(finding.path));
      console.log(chalk.gray(`    URL: ${finding.url}`));
      console.log(chalk.gray(`    Size: ${finding.content_length} bytes | Type: ${finding.content_type}`));
    });
  } else {
    console.log(chalk.green('✓ No exposed sensitive files found'));
    console.log(chalk.gray(`  Checked ${data.paths_checked} common paths`));
  }
}

/**
 * Display subdomain enumeration results.
 */
function displaySubdomainResults(data) {
  if (data.subdomains && data.subdomains.length > 0) {
    console.log(chalk.green(`✓ Found ${data.count} subdomain(s):`));
    
    data.subdomains.slice(0, 10).forEach(subdomain => {
      console.log(chalk.white('  • ') + subdomain);
    });
    
    if (data.subdomains.length > 10) {
      console.log(chalk.gray(`  ... and ${data.subdomains.length - 10} more`));
    }
    
    if (data.sources) {
      console.log(chalk.gray(`  Sources: crt.sh (${data.sources.crtsh}) | DNS (${data.sources.dns_bruteforce})`));
    }
  } else {
    console.log(chalk.yellow('⚠ No subdomains found'));
  }
}

/**
 * Display technology fingerprint results.
 */
function displayFingerprintResults(data) {
  console.log(chalk.gray('  Status Code: ') + chalk.white(data.status_code));
  
  if (data.headers) {
    if (data.headers.server) {
      console.log(chalk.gray('  Server: ') + chalk.white(data.headers.server));
    }
    
    if (data.headers['x-powered-by']) {
      console.log(chalk.gray('  Powered By: ') + chalk.white(data.headers['x-powered-by']));
    }
  }
  
  if (data.stack_guess) {
    console.log(chalk.green('  Stack: ') + chalk.white(data.stack_guess));
  }
  
  if (data.security_headers_present !== undefined) {
    const ratio = `${data.security_headers_present}/${data.security_headers_total}`;
    const color = data.security_headers_present >= 3 ? chalk.green : chalk.yellow;
    console.log(chalk.gray('  Security Headers: ') + color(ratio));
  }
}

/**
 * Display Shodan results.
 */
function displayShodanResults(data) {
  if (data.ip) {
    console.log(chalk.gray('  IP: ') + chalk.white(data.ip));
  }
  
  if (data.organization) {
    console.log(chalk.gray('  Organization: ') + chalk.white(data.organization));
  }
  
  if (data.country) {
    console.log(chalk.gray('  Location: ') + chalk.white(`${data.city}, ${data.country}`));
  }
  
  if (data.ports && data.ports.length > 0) {
    console.log(chalk.gray('  Open Ports: ') + chalk.white(data.ports.join(', ')));
  }
  
  if (data.vulns && data.vulns.length > 0) {
    console.log(chalk.red(`  ⚠ Vulnerabilities: ${data.vulns.length}`));
    data.vulns.slice(0, 5).forEach(vuln => {
      console.log(chalk.red('    • ') + chalk.white(vuln));
    });
  }
}

module.exports = { runScan, displayResults, program };
