#!/usr/bin/env node
import { runCli } from '../src/cli.js';

process.stdout.on('error', (err) => {
  if (err && err.code === 'EPIPE') {
    process.exit(0);
  }
});

const exitCode = await runCli(process.argv.slice(2));
process.exitCode = exitCode;
