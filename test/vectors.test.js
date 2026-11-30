import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { generateVectors, serializeVectors } from '../src/generate.js';
import { checkVectorFile, runVector } from '../src/vectors.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { buildSignedMessage, bytesToHex, hexToBytes } from '../src/encoding.js';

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

  test('Ed25519 R encoding vectors are present and fail as encoding errors', () => {
    for (const name of ['ed25519-noncanonical-r', 'ed25519-off-curve-r', 'ed25519-small-order-r']) {
      const v = doc.vectors.find((x) => x.id === `ed25519+ml-dsa-65/${name}`);
      assert.ok(v, name);
      assert.equal(v.expected.error, 'E_CLASSICAL_SIG_ENCODING', name);
    }
  });

  test("every valid vector carries M' (and SHA-512(M') for prehash) matching the spec", () => {
    let pre = 0;
    for (const v of doc.vectors.filter((x) => x.expected.valid)) {
      const m = buildSignedMessage(v.suite, v.mode, hexToBytes(v.context_hex), hexToBytes(v.message_hex));
      assert.equal(v.signed_message_hex, bytesToHex(m), v.id);
      if (v.mode === 'prehash') {
        pre++;
        assert.equal(v.hashml_dsa_digest_hex, bytesToHex(sha512(m)), v.id);
      } else {
        assert.equal(v.hashml_dsa_digest_hex, undefined, v.id);
      }
    }
    assert.ok(pre >= 2);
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
