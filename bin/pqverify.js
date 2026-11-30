#!/usr/bin/env node
// pqverify CLI.
//
// Exit codes:
//   0  signature valid / all vectors matched
//   1  signature invalid / at least one vector mismatched
//   2  usage error (bad flags, unreadable file, malformed hex)

import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { bytesToHex, hexToBytes, utf8Bytes } from '../src/encoding.js';
import { keygen, signHybrid } from '../src/sign.js';
import { SUITE_IDS } from '../src/suites.js';
import { verifyHybrid } from '../src/verify.js';
import { runVectorFile } from '../src/vectors.js';

const USAGE = `usage:
  pqverify verify --suite <id> --mode <pure|prehash> (--context <text> | --context-hex <hex>)
                  (--msg-file <path> | --msg-hex <hex>)
                  (--pk-file <path> | --pk-hex <hex>)
                  (--sig-file <path> | --sig-hex <hex>) [--json]
  pqverify vectors <file.json> [--json]
  pqverify keygen --suite <id> --seed-hex <64 hex chars>
  pqverify sign   --suite <id> --mode <pure|prehash> (--context <text> | --context-hex <hex>)
                  (--msg-file <path> | --msg-hex <hex>) --seed-hex <64 hex chars>
  pqverify suites

keygen and sign derive keys from a seed and exist for testing and vector work only.
Files given with --*-file are read as raw bytes.`;

class UsageError extends Error {}

function bytesFrom(values, name, { required = true } = {}) {
  const hex = values[`${name}-hex`];
  const file = values[`${name}-file`];
  if (hex !== undefined && file !== undefined) throw new UsageError(`give either --${name}-hex or --${name}-file, not both`);
  if (hex !== undefined) {
    try {
      return hexToBytes(hex);
    } catch {
      throw new UsageError(`--${name}-hex is not lowercase even-length hex`);
    }
  }
  if (file !== undefined) {
    try {
      return new Uint8Array(readFileSync(file));
    } catch (e) {
      throw new UsageError(`cannot read --${name}-file: ${e.code ?? e.message}`);
    }
  }
  if (required) throw new UsageError(`missing --${name}-hex or --${name}-file`);
  return undefined;
}

function contextFrom(values) {
  if (values.context !== undefined && values['context-hex'] !== undefined) {
    throw new UsageError('give either --context or --context-hex, not both');
  }
  if (values.context !== undefined) return utf8Bytes(values.context);
  if (values['context-hex'] !== undefined) {
    try {
      return hexToBytes(values['context-hex']);
    } catch {
      throw new UsageError('--context-hex is not lowercase even-length hex');
    }
  }
  throw new UsageError('missing --context or --context-hex (a context string is mandatory)');
}

function need(values, key) {
  if (values[key] === undefined) throw new UsageError(`missing --${key}`);
  return values[key];
}

const OPTIONS = {
  suite: { type: 'string' },
  mode: { type: 'string' },
  context: { type: 'string' },
  'context-hex': { type: 'string' },
  'msg-hex': { type: 'string' },
  'msg-file': { type: 'string' },
  'pk-hex': { type: 'string' },
  'pk-file': { type: 'string' },
  'sig-hex': { type: 'string' },
  'sig-file': { type: 'string' },
  'seed-hex': { type: 'string' },
  json: { type: 'boolean', default: false },
  help: { type: 'boolean', short: 'h', default: false },
};

function seedFrom(values) {
  const seed = bytesFrom(values, 'seed');
  if (seed.length !== 32) throw new UsageError('--seed-hex must be exactly 32 bytes');
  return seed;
}

function suiteFrom(values) {
  const suite = need(values, 'suite');
  if (!SUITE_IDS.includes(suite)) throw new UsageError(`unknown suite "${suite}" (see: pqverify suites)`);
  return suite;
}

function cmdVerify(values) {
  const result = verifyHybrid({
    suite: need(values, 'suite'),
    mode: need(values, 'mode'),
    context: contextFrom(values),
    message: bytesFrom(values, 'msg'),
    publicKey: bytesFrom(values, 'pk'),
    signature: bytesFrom(values, 'sig'),
  });
  if (values.json) console.log(JSON.stringify(result));
  else console.log(result.valid ? 'VALID' : `INVALID ${result.error}`);
  return result.valid ? 0 : 1;
}

function cmdVectors(values, positionals) {
  const path = positionals[0];
  if (!path) throw new UsageError('missing vector file path');
  let doc;
  try {
    doc = JSON.parse(readFileSync(path, 'utf8'));
  } catch (e) {
    throw new UsageError(`cannot load ${path}: ${e.code ?? e.message}`);
  }
  let report;
  try {
    report = runVectorFile(doc);
  } catch (e) {
    throw new UsageError(e.message);
  }
  if (values.json) {
    console.log(JSON.stringify({ total: report.total, passed: report.passed, failed: report.failed.map((f) => f.id) }));
  } else {
    for (const f of report.failed) {
      console.log(`FAIL ${f.id}: expected ${JSON.stringify(f.expected)}, got ${JSON.stringify({ valid: f.actual.valid, error: f.actual.error })}`);
    }
    console.log(`${report.passed}/${report.total} vectors passed`);
  }
  return report.failed.length === 0 ? 0 : 1;
}

function cmdKeygen(values) {
  const keys = keygen(suiteFrom(values), seedFrom(values));
  console.log(JSON.stringify({ suite: keys.suite.id, public_key_hex: bytesToHex(keys.publicKey) }));
  return 0;
}

function cmdSign(values) {
  const mode = need(values, 'mode');
  if (mode !== 'pure' && mode !== 'prehash') throw new UsageError('--mode must be "pure" or "prehash"');
  const context = contextFrom(values);
  if (context.length < 1 || context.length > 255) throw new UsageError('context must be 1..255 bytes');
  const keys = keygen(suiteFrom(values), seedFrom(values));
  const sig = signHybrid(keys, mode, context, bytesFrom(values, 'msg'));
  console.log(JSON.stringify({ suite: keys.suite.id, mode, public_key_hex: bytesToHex(keys.publicKey), signature_hex: bytesToHex(sig) }));
  return 0;
}

export function main(argv) {
  const [command, ...rest] = argv;
  let parsed;
  try {
    parsed = parseArgs({ args: rest, options: OPTIONS, allowPositionals: true, strict: true });
  } catch (e) {
    console.error(`error: ${e.message}\n\n${USAGE}`);
    return 2;
  }
  const { values, positionals } = parsed;
  if (!command || command === 'help' || values.help) {
    console.log(USAGE);
    return command ? 0 : 2;
  }
  try {
    switch (command) {
      case 'verify': return cmdVerify(values);
      case 'vectors': return cmdVectors(values, positionals);
      case 'keygen': return cmdKeygen(values);
      case 'sign': return cmdSign(values);
      case 'suites': console.log(SUITE_IDS.join('\n')); return 0;
      default: throw new UsageError(`unknown command "${command}"`);
    }
  } catch (e) {
    if (e instanceof UsageError) {
      console.error(`error: ${e.message}`);
      return 2;
    }
    throw e;
  }
}

process.exitCode = main(process.argv.slice(2));
