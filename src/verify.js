// Hybrid verification. The only rule that matters: a signature is valid iff
// the classical component AND the post-quantum component both verify over the
// same domain-separated message. Every other path returns invalid.

import { buildSignedMessage, CONTEXT_MAX, CONTEXT_MIN } from './encoding.js';
import { getSuite, MODES } from './suites.js';

export const ERRORS = Object.freeze({
  SUITE: 'E_SUITE',                         // unknown suite id
  MODE: 'E_MODE',                           // mode is not "pure" or "prehash"
  CONTEXT: 'E_CONTEXT',                     // context missing, empty or longer than 255 bytes
  INPUT_TYPE: 'E_INPUT_TYPE',               // context, message, publicKey or signature is present but not a Uint8Array
  PUBKEY_LENGTH: 'E_PUBKEY_LENGTH',         // hybrid public key has the wrong total length
  SIG_LENGTH: 'E_SIG_LENGTH',               // hybrid signature has the wrong total length
  CLASSICAL_PUBKEY: 'E_CLASSICAL_PUBKEY',   // classical key is non-canonical, off-curve or weak
  CLASSICAL_SIG_ENCODING: 'E_CLASSICAL_SIG_ENCODING', // non-canonical or malleable classical signature
  CLASSICAL_INVALID: 'E_CLASSICAL_INVALID', // PQ part verified, classical part did not
  PQ_INVALID: 'E_PQ_INVALID',               // classical part verified, PQ part did not
  BOTH_INVALID: 'E_BOTH_INVALID',           // neither part verified
  INTERNAL: 'E_INTERNAL',                   // a backend or the verifier itself threw; treated as invalid
});

function reject(error, classical = false, pq = false) {
  return Object.freeze({ valid: false, error, classical, pq });
}

function isBytes(x) {
  return x instanceof Uint8Array;
}

// Run a backend check. Returns true or false for a normal result, and null if
// the check threw, so the caller can report E_INTERNAL instead of a plain failure.
function safely(fn) {
  try {
    return fn() === true;
  } catch {
    return null;
  }
}

/**
 * Verify a hybrid signature.
 *
 * @param {object} input
 * @param {string} input.suite        suite id, e.g. "pqverify-v1/ed25519+ml-dsa-65"
 * @param {'pure'|'prehash'} input.mode
 * @param {Uint8Array} input.context  1..255 bytes, required
 * @param {Uint8Array} input.message  the payload (may be empty)
 * @param {Uint8Array} input.publicKey classical_pk || pq_pk
 * @param {Uint8Array} input.signature classical_sig || pq_sig
 * @returns {{valid: boolean, error: string|null, classical: boolean, pq: boolean}}
 */
export function verifyHybrid(input) {
  // The contract is that this function never throws. Every expected failure is
  // handled below; this outer guard covers anything unexpected (a getter on the
  // input object that throws, allocation failure while building M', and so on).
  try {
    return verifyUnguarded(input);
  } catch {
    return reject(ERRORS.INTERNAL);
  }
}

function verifyUnguarded(input) {
  const { suite: suiteId, mode, context, message, publicKey, signature } = input ?? {};

  const suite = typeof suiteId === 'string' ? getSuite(suiteId) : null;
  if (!suite) return reject(ERRORS.SUITE);
  if (!MODES.includes(mode)) return reject(ERRORS.MODE);
  // A missing context is a context error; a context of the wrong type is a type error.
  if (context === undefined || context === null) return reject(ERRORS.CONTEXT);
  if (!isBytes(context)) return reject(ERRORS.INPUT_TYPE);
  if (context.length < CONTEXT_MIN || context.length > CONTEXT_MAX) return reject(ERRORS.CONTEXT);
  if (!isBytes(message) || !isBytes(publicKey) || !isBytes(signature)) return reject(ERRORS.INPUT_TYPE);
  if (publicKey.length !== suite.publicKeyLength) return reject(ERRORS.PUBKEY_LENGTH);
  if (signature.length !== suite.signatureLength) return reject(ERRORS.SIG_LENGTH);

  const { classical, pq } = suite;
  const cPk = publicKey.subarray(0, classical.publicKeyLength);
  const qPk = publicKey.subarray(classical.publicKeyLength);
  const cSig = signature.subarray(0, classical.signatureLength);
  const qSig = signature.subarray(classical.signatureLength);

  if (safely(() => classical.checkPublicKey(cPk)) !== true) return reject(ERRORS.CLASSICAL_PUBKEY);
  if (safely(() => classical.checkSignature(cSig)) !== true) return reject(ERRORS.CLASSICAL_SIG_ENCODING);

  const signed = buildSignedMessage(suite.id, mode, context, message);

  // Both components are always evaluated. There is no early exit on the first
  // success, and no path where one component alone can produce `valid: true`.
  const cOk = safely(() => classical.verify(cSig, signed, cPk));
  const qOk = safely(() => pq.verify(mode, qSig, signed, qPk, context));

  if (cOk === null || qOk === null) return reject(ERRORS.INTERNAL, cOk === true, qOk === true);
  if (cOk && qOk) return Object.freeze({ valid: true, error: null, classical: true, pq: true });
  if (!cOk && !qOk) return reject(ERRORS.BOTH_INVALID);
  return cOk ? reject(ERRORS.PQ_INVALID, true, false) : reject(ERRORS.CLASSICAL_INVALID, false, true);
}
