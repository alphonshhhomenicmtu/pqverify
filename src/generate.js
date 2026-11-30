// Reproducible generator for vectors/pqverify-v1.json.
//
// All three signing algorithms are deterministic here (Ed25519 by design,
// ECDSA via RFC 6979, ML-DSA with extraEntropy disabled), and all keys come
// from fixed seeds, so running the generator twice yields identical bytes.
// The test suite regenerates the file and diffs it against the committed copy.

import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { buildSignedMessage, bytesToBigIntBE, bytesToBigIntLE, bytesToHex, concatBytes, hexToBytes, utf8Bytes } from './encoding.js';
import { keygen, signClassicalRaw, signComponents, signPqRaw } from './sign.js';
import { SUITE_IDS } from './suites.js';
import { verifyHybrid } from './verify.js';
import { VECTOR_FORMAT, VECTOR_VERSION } from './vectors.js';

const seedFor = (label) => sha256(utf8Bytes(`pqverify-v1/vector-seed/${label}`));

const PAYLOAD = utf8Bytes('pqverify-1.0.0.tar.gz sha256=9f2b0c5a\n');
const CONTEXT = utf8Bytes('org.example.release-signing/v1');
const OTHER_CONTEXT = utf8Bytes('org.example.chat-message/v1');

function bigIntToBytes(n, len, littleEndian) {
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[littleEndian ? i : len - 1 - i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

function flipBit(bytes, index, bit = 0) {
  const out = Uint8Array.from(bytes);
  out[index] ^= 1 << bit;
  return out;
}

function offCurveX() {
  // Smallest x such that 0x02 || x does not decode to a secp256k1 point.
  for (let x = 1n; ; x++) {
    const pk = concatBytes(Uint8Array.of(0x02), bigIntToBytes(x, 32, false));
    try {
      secp256k1.Point.fromBytes(pk);
    } catch {
      return pk;
    }
  }
}

function edOffCurveY() {
  // Smallest canonical y (sign bit clear) that does not decode to an Ed25519 point.
  for (let y = 2n; ; y++) {
    const r = bigIntToBytes(y, 32, true);
    try {
      ed25519.Point.fromBytes(r, false);
    } catch {
      return r;
    }
  }
}

function suiteCases(suiteId) {
  const victim = keygen(suiteId, seedFor('victim'));
  const attacker = keygen(suiteId, seedFor('attacker'));
  const tag = suiteId.split('/')[1];
  const cases = [];
  const add = (name, fields, expectValid, comment) =>
    cases.push({ id: `${tag}/${name}`, suite: suiteId, expectValid, comment, ...fields });

  const base = { mode: 'pure', context: CONTEXT, message: PAYLOAD, publicKey: victim.publicKey };
  const sig = (keys, mode, ctx, msg) => {
    const c = signComponents(keys, mode, ctx, msg);
    return { c: c.classical, q: c.pq };
  };
  const pure = sig(victim, 'pure', CONTEXT, PAYLOAD);
  const pre = sig(victim, 'prehash', CONTEXT, PAYLOAD);

  // ---- positive ----
  add('valid-pure', { ...base, signature: concatBytes(pure.c, pure.q) }, true, 'Both components valid, pure mode.');
  add('valid-prehash', { ...base, mode: 'prehash', signature: concatBytes(pre.c, pre.q) }, true,
    'Both components valid, prehash mode (SHA-512 body, HashML-DSA-SHA512).');
  {
    const empty = new Uint8Array(0);
    const s = sig(victim, 'pure', CONTEXT, empty);
    add('valid-empty-message', { ...base, message: empty, signature: concatBytes(s.c, s.q) }, true, 'Zero-length payload is allowed.');
  }
  {
    const ctx = new Uint8Array(255).fill(0x61);
    const s = sig(victim, 'pure', ctx, PAYLOAD);
    add('valid-max-context', { ...base, context: ctx, signature: concatBytes(s.c, s.q) }, true, '255-byte context, the maximum.');
  }
  {
    const ctx = Uint8Array.of(0x00);
    const s = sig(victim, 'prehash', ctx, PAYLOAD);
    add('valid-min-context-prehash', { ...base, mode: 'prehash', context: ctx, signature: concatBytes(s.c, s.q) }, true,
      'One-byte context (0x00), prehash mode.');
  }

  // ---- negative: binding ----
  add('tampered-payload', { ...base, message: flipBit(PAYLOAD, 0), signature: concatBytes(pure.c, pure.q) }, false,
    'One bit of the payload flipped after signing.');
  add('tampered-payload-prehash', { ...base, mode: 'prehash', message: flipBit(PAYLOAD, PAYLOAD.length - 1, 7), signature: concatBytes(pre.c, pre.q) }, false,
    'Last payload byte changed after signing, prehash mode.');
  add('swapped-context', { ...base, context: OTHER_CONTEXT, signature: concatBytes(pure.c, pure.q) }, false,
    'Signed under one context, verified under another.');
  add('pure-sig-as-prehash', { ...base, mode: 'prehash', signature: concatBytes(pure.c, pure.q) }, false,
    'Pure-mode signature presented as prehash.');
  add('prehash-sig-as-pure', { ...base, signature: concatBytes(pre.c, pre.q) }, false,
    'Prehash-mode signature presented as pure.');
  {
    // Hybrid layer says prehash, but the PQ part was made with plain ML-DSA instead of HashML-DSA.
    const signed = buildSignedMessage(suiteId, 'prehash', CONTEXT, PAYLOAD);
    const q = signPqRaw(victim, 'pure', signed, CONTEXT);
    add('prehash-pq-uses-pure-mldsa', { ...base, mode: 'prehash', signature: concatBytes(pre.c, q) }, false,
      'Classical part correct for prehash; PQ part is pure ML-DSA over the same M\'. FIPS 204 domain separation must reject it.');
  }
  {
    const signed = buildSignedMessage(suiteId, 'pure', CONTEXT, PAYLOAD);
    const q = signPqRaw(victim, 'prehash', signed, CONTEXT);
    add('pure-pq-uses-hashmldsa', { ...base, signature: concatBytes(pure.c, q) }, false,
      'Classical part correct for pure; PQ part is HashML-DSA over the same M\'.');
  }

  // ---- negative: single-component forgeries ----
  {
    const forged = sig(attacker, 'pure', CONTEXT, PAYLOAD);
    add('classical-forged', { ...base, signature: concatBytes(forged.c, pure.q) }, false,
      'Valid PQ part; classical part made with an unrelated key.');
    add('pq-forged', { ...base, signature: concatBytes(pure.c, forged.q) }, false,
      'Valid classical part; PQ part made with an unrelated key.');
    add('both-forged', { ...base, signature: concatBytes(forged.c, forged.q) }, false,
      'Both parts made with an unrelated key pair.');
    add('wrong-public-key', { ...base, publicKey: attacker.publicKey, signature: concatBytes(pure.c, pure.q) }, false,
      'Correct signature, verified against a different hybrid key.');
    add('mixed-public-key', { ...base, publicKey: concatBytes(victim.classicalPublic, attacker.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Classical key correct, PQ key swapped for an unrelated one.');
  }
  add('classical-zeroed-r', { ...base, signature: concatBytes(new Uint8Array(32), pure.c.subarray(32), pure.q) }, false,
    'Classical part has R / r set to zero (for Ed25519, y = 0 is a point of order 4); PQ part valid.');
  add('pq-bitflip', { ...base, signature: concatBytes(pure.c, flipBit(pure.q, 100)) }, false,
    'One bit flipped inside the ML-DSA signature.');
  add('pq-hint-garbage', { ...base, signature: concatBytes(pure.c, pure.q.subarray(0, pure.q.length - 16), new Uint8Array(16).fill(0xff)) }, false,
    'Trailing hint bytes of the ML-DSA signature overwritten with 0xff (malformed hint encoding).');

  // ---- negative: domain stripping ----
  add('pq-domain-stripped', { ...base, signature: concatBytes(pure.c, signPqRaw(victim, 'pure', PAYLOAD, CONTEXT)) }, false,
    'PQ part is a standalone ML-DSA signature over the raw payload, without the pqverify framing.');
  add('classical-domain-stripped', { ...base, signature: concatBytes(signClassicalRaw(victim, PAYLOAD), pure.q) }, false,
    'Classical part signs the raw payload, without the pqverify framing.');

  // ---- negative: encoding and length ----
  add('pubkey-truncated', { ...base, publicKey: victim.publicKey.subarray(0, -1), signature: concatBytes(pure.c, pure.q) }, false, 'Public key one byte short.');
  add('pubkey-extended', { ...base, publicKey: concatBytes(victim.publicKey, Uint8Array.of(0)), signature: concatBytes(pure.c, pure.q) }, false, 'Public key with one trailing byte.');
  add('sig-truncated', { ...base, signature: concatBytes(pure.c, pure.q).subarray(0, -1) }, false, 'Signature one byte short.');
  add('sig-extended', { ...base, signature: concatBytes(pure.c, pure.q, Uint8Array.of(0)) }, false, 'Signature with one trailing byte.');
  add('sig-empty', { ...base, signature: new Uint8Array(0) }, false, 'Empty signature.');
  add('sig-classical-only', { ...base, signature: pure.c }, false, 'Only the classical component supplied.');
  add('sig-components-reversed', { ...base, signature: concatBytes(pure.q.subarray(0, pure.c.length), pure.c, pure.q.subarray(pure.c.length)) }, false,
    'Correct total length, but the classical slot holds PQ bytes.');
  add('context-empty', { ...base, context: new Uint8Array(0), signature: concatBytes(pure.c, pure.q) }, false, 'Empty context is not allowed.');
  add('context-too-long', { ...base, context: new Uint8Array(256).fill(0x61), signature: concatBytes(pure.c, pure.q) }, false, '256-byte context exceeds the limit.');
  add('mode-unknown', { ...base, mode: 'hashed', signature: concatBytes(pure.c, pure.q) }, false, 'Unknown mode string.');

  // ---- negative: classical canonicality (suite specific) ----
  if (victim.suite.classical.name === 'ed25519') {
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    const s = bytesToBigIntLE(pure.c.subarray(32));
    const highS = concatBytes(pure.c.subarray(0, 32), bigIntToBytes(s + L, 32, true));
    add('ed25519-noncanonical-s', { ...base, signature: concatBytes(highS, pure.q) }, false,
      'Ed25519 S replaced by S + L. Equation still holds mod L; strict verifiers must reject S >= L.');
    const identity = concatBytes(Uint8Array.of(1), new Uint8Array(31));
    add('ed25519-small-order-key', { ...base, publicKey: concatBytes(identity, victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Ed25519 key is the identity point (small order).');
    const p = 2n ** 255n - 19n;
    add('ed25519-noncanonical-key', { ...base, publicKey: concatBytes(bigIntToBytes(p + 1n, 32, true), victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Ed25519 key with y = p + 1 (non-canonical encoding of y = 1).');
    // y = 0 gives x^2 = -1, a point of order 4. Its encoding is canonical, so only the small-order check catches it.
    const order4 = concatBytes(new Uint8Array(31), Uint8Array.of(0x80));
    add('ed25519-small-order-key-y0', { ...base, publicKey: concatBytes(order4, victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Ed25519 key with y = 0 (a point of order 4).');
    // R encoding checks. S stays the honest value so only R is at fault.
    const withR = (r) => concatBytes(r, pure.c.subarray(32), pure.q);
    add('ed25519-noncanonical-r', { ...base, signature: withR(bigIntToBytes(p + 1n, 32, true)) }, false,
      'Ed25519 R with y = p + 1 (non-canonical encoding of y = 1). Rejected as an encoding error before the equation is checked.');
    add('ed25519-off-curve-r', { ...base, signature: withR(edOffCurveY()) }, false,
      'Ed25519 R with a canonical y that has no matching x on the curve.');
    add('ed25519-small-order-r', { ...base, signature: withR(identity) }, false,
      'Ed25519 R is the identity point (small order). pqverify refuses small-order R as an encoding error.');
  } else {
    const n = secp256k1.Point.CURVE().n;
    const s = bytesToBigIntBE(pure.c.subarray(32));
    const highS = concatBytes(pure.c.subarray(0, 32), bigIntToBytes(n - s, 32, false));
    add('secp256k1-high-s', { ...base, signature: concatBytes(highS, pure.q) }, false,
      'ECDSA s replaced by n - s. Mathematically valid, but rejected under the low-S rule.');
    add('secp256k1-s-zero', { ...base, signature: concatBytes(pure.c.subarray(0, 32), new Uint8Array(32), pure.q) }, false, 'ECDSA s = 0.');
    add('secp256k1-r-overflow', { ...base, signature: concatBytes(bigIntToBytes(n, 32, false), pure.c.subarray(32), pure.q) }, false, 'ECDSA r = n (out of range).');
    const badPrefix = Uint8Array.from(victim.classicalPublic);
    badPrefix[0] = 0x05;
    add('secp256k1-bad-key-prefix', { ...base, publicKey: concatBytes(badPrefix, victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Compressed key prefix 0x05 is not a valid SEC1 tag.');
    add('secp256k1-off-curve-key', { ...base, publicKey: concatBytes(offCurveX(), victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'x coordinate with no matching point on the curve.');
    const uncompressed = secp256k1.Point.fromBytes(victim.classicalPublic).toBytes(false);
    add('secp256k1-uncompressed-key', { ...base, publicKey: concatBytes(uncompressed, victim.pqPublic), signature: concatBytes(pure.c, pure.q) }, false,
      'Uncompressed 65-byte key; only compressed keys are accepted.');
  }

  return cases;
}

function toRecord(c) {
  const input = { suite: c.suite, mode: c.mode, context: c.context, message: c.message, publicKey: c.publicKey, signature: c.signature };
  const result = verifyHybrid(input);
  if (result.valid !== c.expectValid) {
    throw new Error(`generator self-check failed for ${c.id}: expected valid=${c.expectValid}, got ${JSON.stringify(result)}`);
  }
  const record = {
    id: c.id,
    suite: c.suite,
    mode: c.mode,
    context_hex: bytesToHex(c.context),
    message_hex: bytesToHex(c.message),
    public_key_hex: bytesToHex(c.publicKey),
    signature_hex: bytesToHex(c.signature),
  };
  // Intermediate values for debugging framing in other implementations.
  // Only on valid vectors, where M' is well defined and both halves sign it.
  if (result.valid) {
    const signed = buildSignedMessage(c.suite, c.mode, c.context, c.message);
    record.signed_message_hex = bytesToHex(signed);
    if (c.mode === 'prehash') record.hashml_dsa_digest_hex = bytesToHex(sha512(signed));
  }
  record.expected = { valid: result.valid, error: result.error };
  record.comment = c.comment;
  return record;
}

export function generateVectors() {
  const vectors = SUITE_IDS.flatMap(suiteCases).map(toRecord);
  // Cross-suite confusion: an Ed25519 suite signature checked under the secp256k1 suite.
  const ed = vectors.find((v) => v.id === 'ed25519+ml-dsa-65/valid-pure');
  vectors.push(toRecord({
    id: 'cross-suite/ed25519-sig-under-secp256k1-suite',
    suite: 'pqverify-v1/secp256k1+ml-dsa-87',
    mode: 'pure',
    context: CONTEXT,
    message: PAYLOAD,
    publicKey: hexToBytes(ed.public_key_hex),
    signature: hexToBytes(ed.signature_hex),
    expectValid: false,
    comment: 'A valid ed25519+ml-dsa-65 key and signature presented under the secp256k1+ml-dsa-87 suite.',
  }));
  vectors.push(toRecord({
    id: 'cross-suite/unknown-suite',
    suite: 'pqverify-v1/ed25519+ml-dsa-44',
    mode: 'pure',
    context: CONTEXT,
    message: PAYLOAD,
    publicKey: hexToBytes(ed.public_key_hex),
    signature: hexToBytes(ed.signature_hex),
    expectValid: false,
    comment: 'Suite id not defined by this specification.',
  }));
  return {
    format: VECTOR_FORMAT,
    version: VECTOR_VERSION,
    description: 'pqverify v1 hybrid signature test vectors. Regenerate with `npm run vectors`.',
    encoding: {
      hex: 'lowercase, no prefix',
      public_key: 'classical_pk || pq_pk',
      signature: 'classical_sig || pq_sig',
      expected: '{ valid, error } where error is null for valid vectors',
      signed_message_hex: "valid vectors only: M', the exact bytes both components sign (for prehash, the HashML-DSA input, not the raw message)",
      hashml_dsa_digest_hex: "valid prehash vectors only: SHA-512(M'), the digest HashML-DSA embeds after its OID",
    },
    vectors,
  };
}

export function serializeVectors(doc) {
  return JSON.stringify(doc, null, 2) + '\n';
}
