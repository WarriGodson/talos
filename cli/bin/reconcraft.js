#!/usr/bin/env node

/**
 * ReconCraft CLI Entry Point
 * 
 * This is the executable entry point for the ReconCraft command-line tool.
 */

const { program } = require('../src/index.js');

// Parse command line arguments
program.parse(process.argv);

// Show help if no command provided
if (!process.argv.slice(2).length) {
  program.outputHelp();
}
