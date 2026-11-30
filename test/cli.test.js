import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const CLI = fileURLToPath(new URL('../bin/pqverify.js', import.meta.url));
const VECTORS = fileURLToPath(new URL('../vectors/pqverify-v1.json', import.meta.url));
const doc = JSON.parse(readFileSync(VECTORS, 'utf8'));
const byId = (id) => doc.vectors.find((v) => v.id === id);

function run(...args) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
  return { code: r.status, out: r.stdout.trim(), err: r.stderr.trim() };
}

function verifyArgs(v, overrides = {}) {
  const o = { ...v, ...overrides };
  return ['verify', '--suite', o.suite, '--mode', o.mode, '--context-hex', o.context_hex,
    '--msg-hex', o.message_hex, '--pk-hex', o.public_key_hex, '--sig-hex', o.signature_hex];
}

let dir;
before(() => { dir = mkdtempSync(join(tmpdir(), 'pqverify-cli-')); });
after(() => rmSync(dir, { recursive: true, force: true }));

describe('cli exit codes', () => {
  test('valid signature exits 0 and prints VALID', () => {
    const r = run(...verifyArgs(byId('ed25519+ml-dsa-65/valid-pure')));
    assert.equal(r.code, 0);
    assert.equal(r.out, 'VALID');
  });

  test('valid secp256k1 prehash signature exits 0', () => {
    assert.equal(run(...verifyArgs(byId('secp256k1+ml-dsa-87/valid-prehash'))).code, 0);
  });

  test('tampered payload exits 1 with the error code', () => {
    const r = run(...verifyArgs(byId('ed25519+ml-dsa-65/tampered-payload')));
    assert.equal(r.code, 1);
    assert.equal(r.out, 'INVALID E_BOTH_INVALID');
  });

  test('classical-only forgery exits 1', () => {
    const r = run(...verifyArgs(byId('secp256k1+ml-dsa-87/classical-forged')));
    assert.equal(r.code, 1);
    assert.equal(r.out, 'INVALID E_CLASSICAL_INVALID');
  });

  test('PQ-only forgery exits 1', () => {
    const r = run(...verifyArgs(byId('secp256k1+ml-dsa-87/pq-forged')));
    assert.equal(r.code, 1);
    assert.equal(r.out, 'INVALID E_PQ_INVALID');
  });

  test('--json prints the full result object', () => {
    const r = run(...verifyArgs(byId('ed25519+ml-dsa-65/pq-forged')), '--json');
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.out), { valid: false, error: 'E_PQ_INVALID', classical: true, pq: false });
  });

  test('missing context is a usage error (exit 2), not a silent default', () => {
    const args = verifyArgs(byId('ed25519+ml-dsa-65/valid-pure'));
    const i = args.indexOf('--context-hex');
    args.splice(i, 2);
    const r = run(...args);
    assert.equal(r.code, 2);
    assert.match(r.err, /context string is mandatory/);
  });

  test('malformed hex is a usage error', () => {
    const r = run(...verifyArgs(byId('ed25519+ml-dsa-65/valid-pure'), { signature_hex: 'XYZ' }));
    assert.equal(r.code, 2);
  });

  test('unknown flag and unknown command are usage errors', () => {
    assert.equal(run('verify', '--nope').code, 2);
    assert.equal(run('frobnicate').code, 2);
    assert.equal(run().code, 2);
  });

  test('both --pk-hex and --pk-file is a usage error', () => {
    const v = byId('ed25519+ml-dsa-65/valid-pure');
    assert.equal(run(...verifyArgs(v), '--pk-file', VECTORS).code, 2);
  });
});

describe('cli files and signing', () => {
  test('verify reads raw bytes from files', () => {
    const v = byId('secp256k1+ml-dsa-87/valid-pure');
    const files = {};
    for (const [k, hex] of [['msg', v.message_hex], ['pk', v.public_key_hex], ['sig', v.signature_hex]]) {
      files[k] = join(dir, `${k}.bin`);
      writeFileSync(files[k], Buffer.from(hex, 'hex'));
    }
    const r = run('verify', '--suite', v.suite, '--mode', v.mode, '--context-hex', v.context_hex,
      '--msg-file', files.msg, '--pk-file', files.pk, '--sig-file', files.sig);
    assert.equal(r.code, 0, r.err);
  });

  test('sign then verify through the CLI, with a text context', () => {
    const seed = '11'.repeat(32);
    const msgHex = Buffer.from('release 2.0').toString('hex');
    const s = run('sign', '--suite', 'pqverify-v1/ed25519+ml-dsa-65', '--mode', 'prehash',
      '--context', 'example.org/release/v1', '--msg-hex', msgHex, '--seed-hex', seed);
    assert.equal(s.code, 0, s.err);
    const out = JSON.parse(s.out);
    const ok = run('verify', '--suite', out.suite, '--mode', 'prehash', '--context', 'example.org/release/v1',
      '--msg-hex', msgHex, '--pk-hex', out.public_key_hex, '--sig-hex', out.signature_hex);
    assert.equal(ok.code, 0);
    const wrongCtx = run('verify', '--suite', out.suite, '--mode', 'prehash', '--context', 'example.org/release/v2',
      '--msg-hex', msgHex, '--pk-hex', out.public_key_hex, '--sig-hex', out.signature_hex);
    assert.equal(wrongCtx.code, 1);
  });

  test('keygen output matches the key embedded in sign output', () => {
    const seed = '22'.repeat(32);
    const k = JSON.parse(run('keygen', '--suite', 'pqverify-v1/secp256k1+ml-dsa-87', '--seed-hex', seed).out);
    const s = JSON.parse(run('sign', '--suite', 'pqverify-v1/secp256k1+ml-dsa-87', '--mode', 'pure',
      '--context', 'x', '--msg-hex', '', '--seed-hex', seed).out);
    assert.equal(k.public_key_hex, s.public_key_hex);
  });

  test('suites lists both suite ids', () => {
    assert.deepEqual(run('suites').out.split('\n'),
      ['pqverify-v1/ed25519+ml-dsa-65', 'pqverify-v1/secp256k1+ml-dsa-87']);
  });
});

describe('cli vectors command', () => {
  test('the committed vector file passes (exit 0)', () => {
    const r = run('vectors', VECTORS);
    assert.equal(r.code, 0);
    assert.equal(r.out, `${doc.vectors.length}/${doc.vectors.length} vectors passed`);
  });

  test('a vector with a flipped expectation is reported and exits 1', () => {
    const bad = structuredClone(doc);
    bad.vectors[0].expected = { valid: false, error: 'E_BOTH_INVALID' };
    const p = join(dir, 'bad.json');
    writeFileSync(p, JSON.stringify(bad));
    const r = run('vectors', p, '--json');
    assert.equal(r.code, 1);
    assert.deepEqual(JSON.parse(r.out).failed, [doc.vectors[0].id]);
  });

  test('a file that is not a vector file is a usage error', () => {
    const p = join(dir, 'other.json');
    writeFileSync(p, '{"format":"something-else"}');
    assert.equal(run('vectors', p).code, 2);
    assert.equal(run('vectors', join(dir, 'missing.json')).code, 2);
  });
});
