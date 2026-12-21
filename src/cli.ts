#!/usr/bin/env node
import { text } from 'node:stream/consumers';
import { runCli } from './cli-runner.js';

const abortController = new AbortController();
process.once('SIGINT', () => {
  abortController.abort();
});

try {
  process.exitCode = await runCli(process.argv.slice(2), {
    writeOutput: (output) => process.stdout.write(output),
    writeError: (output) => process.stderr.write(output),
    readStandardInput: () => text(process.stdin),
    standardInputIsTerminal: process.stdin.isTTY,
    standardOutputIsTerminal: process.stdout.isTTY,
    environmentVariables: process.env,
    signal: abortController.signal,
  });
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
