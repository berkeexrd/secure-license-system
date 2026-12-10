#!/usr/bin/env node
'use strict';
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const target = path.join(__dirname, 'setup.mjs');
try {
  execFileSync(process.execPath, [target, ...process.argv.slice(2)], {
    stdio: 'inherit',
  });
} catch (err) {
  process.exit(typeof err.status === 'number' ? err.status : 1);
}
