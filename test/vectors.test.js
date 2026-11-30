import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateVectors, serializeVectors } from '../src/generate.js';
import { checkVectorFile, runVector } from '../src/vectors.js';

const VECTOR_PATH = new URL('../vectors/pqverify-v1.json', import.meta.url);
const raw = readFileSync(VECTOR_PATH, 'utf8');
const doc = JSON.parse(raw);

describe('vector file', () => {
  test('is a well-formed v1 vector file with unique ids', () => {
    assert.doesNotThrow(() => checkVectorFile(doc));
  });

  test('regenerates byte-for-byte from the deterministic generator', () => {
    assert.equal(serializeVectors(generateVectors()), raw);
  });

  test('covers both suites, both modes, and every required negative category', () => {
    const ids = new Set(doc.vectors.map((v) => v.id));
    for (const suite of ['ed25519+ml-dsa-65', 'secp256k1+ml-dsa-87']) {
      for (const name of [
        'valid-pure', 'valid-prehash', 'tampered-payload', 'classical-forged', 'pq-forged',
        'swapped-context', 'pure-sig-as-prehash', 'prehash-sig-as-pure',
        'pubkey-truncated', 'sig-truncated', 'sig-extended',
      ]) {
        assert.ok(ids.has(`${suite}/${name}`), `missing ${suite}/${name}`);
      }
    }
  });

  test('every negative vector names a specific error code', () => {
    for (const v of doc.vectors) {
      if (v.expected.valid) assert.equal(v.expected.error, null, v.id);
      else assert.match(v.expected.error, /^E_[A-Z_]+$/, v.id);
    }
  });
});

describe('vectors', () => {
  for (const v of doc.vectors) {
    test(`${v.id} -> ${v.expected.valid ? 'valid' : v.expected.error}`, () => {
      const r = runVector(v);
      assert.equal(r.actual.valid, v.expected.valid);
      assert.equal(r.actual.error, v.expected.error);
    });
  }
});
