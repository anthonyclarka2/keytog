#!/usr/bin/env node
// Independent `file-type` oracle for `tck-frame/v1` blobs.
//
// Reads newline-delimited hex blobs from stdin (one blob per line, empty
// lines skipped) and prints one line per blob that `fileTypeFromBuffer`
// recognises:
//
//   <line-number>\t<detected-ext>\t<detected-mime>\t<hex-prefix>
//
// Pass --fail-on-match to turn any match into exit code 3. Use that when
// sampling sealed blobs without the positive control. The Phase 2 upload
// gate, not this script, enforces MIME privacy in production.
//
// Exit codes:
//   0  analysis complete (matches or none; see stdout)
//   1  usage or input error (bad hex, unreadable lines)
//   2  FILE_TYPE_MODULE is unset or the module failed to load
//   3  --fail-on-match was set and at least one blob matched
//
// The `file-type` package is deliberately not a dependency of this
// repository. Resolve it through FILE_TYPE_MODULE, e.g.:
//
//   FILE_TYPE_MODULE=/tmp/keytog-file-type/node_modules/file-type/source/index.js \
//     node scripts/file_type_oracle.mjs < blobs.hex

import { readFileSync } from 'node:fs';
import process from 'node:process';

const modulePath = process.env.FILE_TYPE_MODULE;
if (!modulePath) {
  console.error('FILE_TYPE_MODULE is unset; point it at the file-type entry point');
  process.exit(2);
}

let fileTypeFromBuffer;
try {
  ({ fileTypeFromBuffer } = await import(modulePath));
} catch (error) {
  console.error(`failed to load file-type from ${modulePath}: ${error.message}`);
  process.exit(2);
}
if (typeof fileTypeFromBuffer !== 'function') {
  console.error(`${modulePath} does not export fileTypeFromBuffer`);
  process.exit(2);
}

const failOnMatch = process.argv.includes('--fail-on-match');
const input = readFileSync(0, 'utf8');
const lines = input.split('\n');

let lineNumber = 0;
let matches = 0;
for (const rawLine of lines) {
  const line = rawLine.trim();
  if (line === '') continue;
  lineNumber += 1;

  if (!/^[0-9a-fA-F]+$/.test(line) || line.length % 2 !== 0) {
    console.error(`line ${lineNumber}: invalid hex (${line.length} chars)`);
    process.exit(1);
  }

  const buffer = Buffer.from(line, 'hex');
  const detected = await fileTypeFromBuffer(buffer);
  if (detected) {
    matches += 1;
    const prefix = line.slice(0, Math.min(line.length, 32));
    console.log(`${lineNumber}\t${detected.ext}\t${detected.mime}\t${prefix}`);
  }
}

console.error(`scanned ${lineNumber} blobs, ${matches} matches`);
if (failOnMatch && matches > 0) {
  process.exit(3);
}
process.exit(0);
