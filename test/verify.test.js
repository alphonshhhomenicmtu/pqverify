import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  buildSignedMessage, bytesToBigIntBE, bytesToBigIntLE, bytesToHex, concatBytes, hexToBytes, utf8Bytes,
} from '../src/encoding.js';
import { keygen, signComponents, signHybrid, signPqRaw } from '../src/sign.js';
import { SUITE_IDS, getSuite } from '../src/suites.js';
import { ERRORS, verifyHybrid } from '../src/verify.js';

const ED = 'pqverify-v1/ed25519+ml-dsa-65';
const K1 = 'pqverify-v1/secp256k1+ml-dsa-87';
const ctx = utf8Bytes('test/v1');
const msg = utf8Bytes('hello');
const seed = new Uint8Array(32).fill(0x42);
const keysBySuite = Object.fromEntries(SUITE_IDS.map((id) => [id, keygen(id, seed)]));

const input = (suite, mode, signature, extra = {}) => ({
  suite, mode, context: ctx, message: msg, publicKey: keysBySuite[suite].publicKey, signature, ...extra,
});

describe('round trip', () => {
  for (const suite of SUITE_IDS) {
    for (const mode of ['pure', 'prehash']) {
      test(`${suite} ${mode}: sign then verify`, () => {
        const sig = signHybrid(keysBySuite[suite], mode, ctx, msg);
        assert.equal(sig.length, getSuite(suite).signatureLength);
        assert.deepEqual(verifyHybrid(input(suite, mode, sig)), { valid: true, error: null, classical: true, pq: true });
      });
    }
  }

  test('signing is deterministic', () => {
    const a = signHybrid(keysBySuite[K1], 'pure', ctx, msg);
    const b = signHybrid(keysBySuite[K1], 'pure', ctx, msg);
    assert.equal(bytesToHex(a), bytesToHex(b));
  });

  test('suite lengths match FIPS 204 and the classical encodings', () => {
    assert.equal(getSuite(ED).publicKeyLength, 32 + 1952);
    assert.equal(getSuite(ED).signatureLength, 64 + 3309);
    assert.equal(getSuite(K1).publicKeyLength, 33 + 2592);
    assert.equal(getSuite(K1).signatureLength, 64 + 4627);
  });
});

describe('fail closed', () => {
  test('reports which component failed and never sets valid on a partial match', () => {
    const keys = keysBySuite[ED];
    const good = signComponents(keys, 'pure', ctx, msg);
    const other = signComponents(keygen(ED, new Uint8Array(32).fill(1)), 'pure', ctx, msg);
    const r1 = verifyHybrid(input(ED, 'pure', concatBytes(good.classical, other.pq)));
    assert.deepEqual(r1, { valid: false, error: ERRORS.PQ_INVALID, classical: true, pq: false });
    const r2 = verifyHybrid(input(ED, 'pure', concatBytes(other.classical, good.pq)));
    assert.deepEqual(r2, { valid: false, error: ERRORS.CLASSICAL_INVALID, classical: false, pq: true });
  });

  test('non-byte inputs are rejected instead of coerced', () => {
    const sig = signHybrid(keysBySuite[ED], 'pure', ctx, msg);
    assert.equal(verifyHybrid(input(ED, 'pure', bytesToHex(sig))).error, ERRORS.INPUT_TYPE);
    assert.equal(verifyHybrid(input(ED, 'pure', sig, { message: 'hello' })).error, ERRORS.INPUT_TYPE);
  });

  test('context: wrong type is E_INPUT_TYPE, missing or out of range is E_CONTEXT', () => {
    const sig = signHybrid(keysBySuite[ED], 'pure', ctx, msg);
    for (const bad of ['test/v1', [1, 2, 3], 42, {}]) {
      assert.equal(verifyHybrid(input(ED, 'pure', sig, { context: bad })).error, ERRORS.INPUT_TYPE, String(bad));
    }
    for (const missing of [undefined, null, new Uint8Array(0), new Uint8Array(256)]) {
      assert.equal(verifyHybrid(input(ED, 'pure', sig, { context: missing })).error, ERRORS.CONTEXT);
    }
  });

  test('an input that throws while being read yields E_INTERNAL, not an exception', () => {
    const sig = signHybrid(keysBySuite[ED], 'pure', ctx, msg);
    const hostile = input(ED, 'pure', sig);
    Object.defineProperty(hostile, 'message', { get() { throw new Error('boom'); } });
    assert.deepEqual(verifyHybrid(hostile), { valid: false, error: ERRORS.INTERNAL, classical: false, pq: false });
    const proxy = new Proxy({}, { get() { throw new Error('boom'); } });
    assert.equal(verifyHybrid(proxy).error, ERRORS.INTERNAL);
  });

  test('garbage input never throws', () => {
    for (const bad of [undefined, null, {}, { suite: ED }, { suite: '__proto__', mode: 'pure' }, { suite: 'toString' }]) {
      const r = verifyHybrid(bad);
      assert.equal(r.valid, false);
    }
    const len = getSuite(K1);
    const r = verifyHybrid(input(K1, 'pure', new Uint8Array(len.signatureLength).fill(0xff), {
      publicKey: new Uint8Array(len.publicKeyLength).fill(0xff),
    }));
    assert.equal(r.valid, false);
  });

  test('results are frozen', () => {
    const r = verifyHybrid(input(ED, 'pure', new Uint8Array(1)));
    assert.ok(Object.isFrozen(r));
  });
});

describe('encoding', () => {
  test("M' layout is exactly as specified", () => {
    const m = buildSignedMessage(ED, 'pure', ctx, msg);
    const expected = concatBytes(
      utf8Bytes('PQVERIFY-V1'), Uint8Array.of(0, ED.length), utf8Bytes(ED),
      Uint8Array.of(0, ctx.length), ctx, msg,
    );
    assert.equal(bytesToHex(m), bytesToHex(expected));
  });

  test("prehash M' carries SHA-512 of the payload and mode byte 0x01", () => {
    const m = buildSignedMessage(K1, 'prehash', ctx, msg);
    assert.equal(bytesToHex(m.subarray(-64)), bytesToHex(sha512(msg)));
    assert.equal(m[11 + 1 + 1 + K1.length], 0x01);
  });

  test("M' known answer, pure (hex written out for other implementations)", () => {
    // "PQVERIFY-V1" 00 | 1d "pqverify-v1/ed25519+ml-dsa-65" | 00 (pure) | 07 "test/v1" | "hello"
    assert.equal(bytesToHex(buildSignedMessage(ED, 'pure', ctx, msg)),
      '50515645524946592d5631' + '00' + '1d' + bytesToHex(utf8Bytes(ED)) + '00' + '07' + '746573742f7631' + '68656c6c6f');
    assert.equal(bytesToHex(buildSignedMessage(ED, 'pure', ctx, msg)),
      '50515645524946592d5631001d70717665726966792d76312f656432353531392b6d6c2d6473612d36350007746573742f763168656c6c6f');
  });

  test("M' known answer, prehash: body is SHA-512(message), HashML-DSA then hashes M' again", () => {
    const m = buildSignedMessage(K1, 'prehash', ctx, msg);
    assert.equal(bytesToHex(m),
      '50515645524946592d5631001f70717665726966792d76312f736563703235366b312b6d6c2d6473612d38370107746573742f7631'
      + '9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043');
    assert.equal(bytesToHex(sha512(m)),
      'f35d613d3e1f0959bd90bee1ba03c6823be16571c6bbf28c15e1fa7043c487c4b039440ba3cf2892608b387bb6cf2d165d5fd355e253e76f797079a620c3bcc5');
  });

  test("HashML-DSA signs SHA-512(M'), not SHA-512(message): checked against the FIPS 204 internal interface", () => {
    // FIPS 204 Algorithm 4: M'' = 0x01 || u8(len(ctx)) || ctx || OID(SHA-512) || SHA-512(M').
    const keys = keysBySuite[K1];
    const signed = buildSignedMessage(K1, 'prehash', ctx, msg);
    const { pq } = signComponents(keys, 'prehash', ctx, msg);
    const OID_SHA512 = hexToBytes('0609608648016503040203');
    const framed = (digest) => concatBytes(Uint8Array.of(0x01, ctx.length), ctx, OID_SHA512, digest);
    assert.equal(ml_dsa87.internal.verify(pq, framed(sha512(signed)), keys.pqPublic), true);
    assert.equal(ml_dsa87.internal.verify(pq, framed(sha512(msg)), keys.pqPublic), false);
  });

  test('hex decoding is strict', () => {
    assert.deepEqual(hexToBytes('00ff'), Uint8Array.of(0, 255));
    for (const bad of ['0', '0x00', 'FF', 'zz', ' 00', '00 ']) assert.throws(() => hexToBytes(bad), bad);
  });
});

describe('the negative vectors are real attacks, not just broken bytes', () => {
  test('Ed25519 S + L passes a lax verifier but not pqverify', () => {
    const keys = keysBySuite[ED];
    const signed = buildSignedMessage(ED, 'pure', ctx, msg);
    const { classical, pq } = signComponents(keys, 'pure', ctx, msg);
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    const s = bytesToBigIntLE(classical.subarray(32)) + L;
    const sBytes = new Uint8Array(32);
    for (let i = 0, n = s; i < 32; i++, n >>= 8n) sBytes[i] = Number(n & 0xffn);
    const mall = concatBytes(classical.subarray(0, 32), sBytes);
    // Recompute the group equation by hand: [S]B == R + [k]A still holds since S is only reduced mod L.
    const { Point } = ed25519;
    const R = Point.fromBytes(mall.subarray(0, 32));
    const A = Point.fromBytes(keys.classicalPublic);
    const k = bytesToBigIntLE(sha512(concatBytes(mall.subarray(0, 32), keys.classicalPublic, signed))) % L;
    assert.ok(Point.BASE.multiply(s % L).equals(R.add(A.multiply(k))));
    assert.equal(verifyHybrid(input(ED, 'pure', concatBytes(mall, pq))).error, ERRORS.CLASSICAL_SIG_ENCODING);
  });

  test('Ed25519 R must be canonical, on the curve and not small order', () => {
    const keys = keysBySuite[ED];
    const { classical, pq } = signComponents(keys, 'pure', ctx, msg);
    const S = classical.subarray(32);
    const le = (n) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++, n >>= 8n) b[i] = Number(n & 0xffn); return b; };
    const p = 2n ** 255n - 19n;
    const identity = le(1n);
    const cases = {
      'y = p + 1': le(p + 1n),
      'y = p (sign bit set)': (() => { const b = le(p); b[31] |= 0x80; return b; })(),
      'off curve y = 2': le(2n),
      identity,
      'order 4 (y = 0)': new Uint8Array(32),
    };
    assert.throws(() => ed25519.Point.fromBytes(le(2n), false), 'y = 2 should not decode');
    for (const [name, R] of Object.entries(cases)) {
      assert.equal(verifyHybrid(input(ED, 'pure', concatBytes(R, S, pq))).error, ERRORS.CLASSICAL_SIG_ENCODING, name);
    }
    // The honest R still passes the encoding check.
    assert.equal(verifyHybrid(input(ED, 'pure', concatBytes(classical, pq))).valid, true);
  });

  test('secp256k1 high-S passes with lowS disabled but not pqverify', () => {
    const keys = keysBySuite[K1];
    const signed = buildSignedMessage(K1, 'pure', ctx, msg);
    const { classical, pq } = signComponents(keys, 'pure', ctx, msg);
    const n = secp256k1.Point.CURVE().n;
    const s = bytesToBigIntBE(classical.subarray(32));
    const hi = new Uint8Array(32);
    for (let i = 31, v = n - s; i >= 0; i--, v >>= 8n) hi[i] = Number(v & 0xffn);
    const mall = concatBytes(classical.subarray(0, 32), hi);
    assert.equal(secp256k1.verify(mall, sha256(signed), keys.classicalPublic, { prehash: false, lowS: false }), true);
    assert.equal(verifyHybrid(input(K1, 'pure', concatBytes(mall, pq))).error, ERRORS.CLASSICAL_SIG_ENCODING);
  });

  test('a standalone ML-DSA signature over the raw payload is valid on its own but not as a hybrid component', () => {
    const keys = keysBySuite[ED];
    const suite = getSuite(ED);
    const stripped = signPqRaw(keys, 'pure', msg, ctx);
    assert.equal(suite.pq.verify('pure', stripped, msg, keys.pqPublic, ctx), true);
    const { classical } = signComponents(keys, 'pure', ctx, msg);
    assert.equal(verifyHybrid(input(ED, 'pure', concatBytes(classical, stripped))).error, ERRORS.PQ_INVALID);
  });

  test("the FIPS 204 context is bound on its own, even when M' is unchanged", () => {
    const keys = keysBySuite[K1];
    const signed = buildSignedMessage(K1, 'pure', ctx, msg);
    const { classical } = signComponents(keys, 'pure', ctx, msg);
    const wrongFipsCtx = signPqRaw(keys, 'pure', signed, utf8Bytes('other'));
    assert.equal(verifyHybrid(input(K1, 'pure', concatBytes(classical, wrongFipsCtx))).error, ERRORS.PQ_INVALID);
  });
});
