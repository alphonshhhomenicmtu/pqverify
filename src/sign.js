// Deterministic test signer. This exists to generate and regenerate the public
// test vectors and to support the test suite. It is NOT a key management tool:
// keys are derived from a 32-byte seed and nothing is stored.

import { sha256 } from '@noble/hashes/sha2.js';
import { buildSignedMessage, concatBytes, CONTEXT_MAX, CONTEXT_MIN, utf8Bytes } from './encoding.js';
import { getSuite, MODES } from './suites.js';

function deriveSeed(label, seed) {
  return sha256(concatBytes(utf8Bytes(`pqverify-v1/${label}`), seed));
}

/** Derive a hybrid key pair from a 32-byte seed. */
export function keygen(suiteId, seed) {
  const suite = getSuite(suiteId);
  if (!suite) throw new Error(`unknown suite: ${suiteId}`);
  if (!(seed instanceof Uint8Array) || seed.length !== 32) throw new Error('seed must be 32 bytes');
  const classicalSecret = deriveSeed('classical', seed);
  const pqKeys = suite.pq.keygen(deriveSeed('pq', seed));
  const classicalPublic = suite.classical.derivePublicKey(classicalSecret);
  return {
    suite,
    classicalSecret,
    classicalPublic,
    pqSecret: pqKeys.secretKey,
    pqPublic: pqKeys.publicKey,
    publicKey: concatBytes(classicalPublic, pqKeys.publicKey),
  };
}

/** Sign only the classical component over an arbitrary byte string. */
export function signClassicalRaw(keys, bytes) {
  return keys.suite.classical.sign(bytes, keys.classicalSecret);
}

/** Sign only the PQ component over an arbitrary byte string. */
export function signPqRaw(keys, mode, bytes, context) {
  return keys.suite.pq.sign(mode, bytes, keys.pqSecret, context);
}

/** Produce the two components of a hybrid signature. */
export function signComponents(keys, mode, context, message) {
  if (!MODES.includes(mode)) throw new Error(`unknown mode: ${mode}`);
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) throw new Error('context must be 1..255 bytes');
  const signed = buildSignedMessage(keys.suite.id, mode, context, message);
  return {
    classical: signClassicalRaw(keys, signed),
    pq: signPqRaw(keys, mode, signed, context),
  };
}

/** Produce a full hybrid signature: classical_sig || pq_sig. */
export function signHybrid(keys, mode, context, message) {
  const { classical, pq } = signComponents(keys, mode, context, message);
  return concatBytes(classical, pq);
}
