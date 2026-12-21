#!/usr/bin/env node
import { defaultIo, run } from './cli.js';

run(process.argv.slice(2), defaultIo()).then(
  (code) => { process.exitCode = code; },
  () => { process.exitCode = 2; },
);
