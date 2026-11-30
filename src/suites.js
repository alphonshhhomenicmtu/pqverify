// Suite definitions: one classical scheme bound to one ML-DSA parameter set.
// Each classical scheme exposes strict encoding checks separately from the
// signature equation, so a malformed input is reported as such and never
// reaches the underlying library's more permissive paths.

import { ed25519 } from '@noble/curves/ed25519.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToBigIntBE, bytesToBigIntLE } from './encoding.js';

// ---- Ed25519 (RFC 8032, pure mode, strict / non-ZIP-215 rules) ----

const ED_P = 2n ** 255n - 19n;
const ED_L = 2n ** 252n + 27742317777372353535851937790883648493n;

const ed25519Scheme = Object.freeze({
  name: 'ed25519',
  publicKeyLength: 32,
  signatureLength: 64,
  checkPublicKey(pk) {
    // Reject non-canonical y (y >= p). Bit 255 is the sign of x and is not part of y.
    const y = bytesToBigIntLE(pk) & (2n ** 255n - 1n);
    if (y >= ED_P) return false;
    try {
      const point = ed25519.Point.fromBytes(pk, false);
      // Small-order keys make "valid" signatures for many messages; refuse them outright.
      if (point.isSmallOrder()) return false;
    } catch {
      return false;
    }
    return true;
  },
  checkSignature(sig) {
    // R must be a canonical encoding (y < p) of a point on the curve, and that
    // point must not have small order. An honest R = [r]B never has small order,
    // so this refuses nothing a real signer produces; it only makes the failure
    // a deterministic encoding error instead of an equation failure.
    const rBytes = sig.subarray(0, 32);
    const yR = bytesToBigIntLE(rBytes) & (2n ** 255n - 1n);
    if (yR >= ED_P) return false;
    try {
      const R = ed25519.Point.fromBytes(rBytes, false);
      if (R.isSmallOrder()) return false;
    } catch {
      return false;
    }
    // S must be fully reduced (S < L).
    const s = bytesToBigIntLE(sig.subarray(32, 64));
    return s < ED_L;
  },
  verify(sig, msg, pk) {
    return ed25519.verify(sig, msg, pk, { zip215: false });
  },
  derivePublicKey(sk) {
    return ed25519.getPublicKey(sk);
  },
  sign(msg, sk) {
    return ed25519.sign(msg, sk);
  },
});

// ---- secp256k1 ECDSA over SHA-256(M'), compact r||s, low-S only ----

const K1_N = secp256k1.Point.CURVE().n;
const K1_HALF_N = K1_N >> 1n;

const secp256k1Scheme = Object.freeze({
  name: 'secp256k1',
  publicKeyLength: 33,
  signatureLength: 64,
  checkPublicKey(pk) {
    // Compressed SEC1 only. Uncompressed and hybrid (0x06/0x07) encodings are refused.
    if (pk[0] !== 0x02 && pk[0] !== 0x03) return false;
    try {
      secp256k1.Point.fromBytes(pk).assertValidity();
    } catch {
      return false;
    }
    return true;
  },
  checkSignature(sig) {
    const r = bytesToBigIntBE(sig.subarray(0, 32));
    const s = bytesToBigIntBE(sig.subarray(32, 64));
    if (r < 1n || r >= K1_N) return false;
    if (s < 1n || s > K1_HALF_N) return false; // low-S rule removes (r, n - s) malleability
    return true;
  },
  verify(sig, msg, pk) {
    return secp256k1.verify(sig, sha256(msg), pk, { prehash: false, lowS: true, format: 'compact' });
  },
  derivePublicKey(sk) {
    return secp256k1.getPublicKey(sk, true);
  },
  sign(msg, sk) {
    // RFC 6979 deterministic nonces, low-S normalised.
    return secp256k1.sign(sha256(msg), sk, { prehash: false, lowS: true, format: 'compact' });
  },
});

// ---- ML-DSA (FIPS 204). Pure mode uses ML-DSA; prehash mode uses HashML-DSA with SHA-512. ----

function pqScheme(name, impl) {
  const hashed = impl.prehash(sha512);
  const pick = (mode) => (mode === 'prehash' ? hashed : impl);
  return Object.freeze({
    name,
    publicKeyLength: impl.lengths.publicKey,
    signatureLength: impl.lengths.signature,
    verify(mode, sig, msg, pk, context) {
      return pick(mode).verify(sig, msg, pk, { context });
    },
    keygen(seed) {
      return impl.keygen(seed);
    },
    sign(mode, msg, sk, context) {
      // extraEntropy: false gives the deterministic FIPS 204 variant, which keeps vectors reproducible.
      return pick(mode).sign(msg, sk, { context, extraEntropy: false });
    },
  });
}

const mlDsa65 = pqScheme('ml-dsa-65', ml_dsa65);
const mlDsa87 = pqScheme('ml-dsa-87', ml_dsa87);

function suite(id, classical, pq) {
  return Object.freeze({
    id,
    classical,
    pq,
    publicKeyLength: classical.publicKeyLength + pq.publicKeyLength,
    signatureLength: classical.signatureLength + pq.signatureLength,
  });
}

export const SUITES = Object.freeze({
  'pqverify-v1/ed25519+ml-dsa-65': suite('pqverify-v1/ed25519+ml-dsa-65', ed25519Scheme, mlDsa65),
  'pqverify-v1/secp256k1+ml-dsa-87': suite('pqverify-v1/secp256k1+ml-dsa-87', secp256k1Scheme, mlDsa87),
});

export const SUITE_IDS = Object.freeze(Object.keys(SUITES));
export const MODES = Object.freeze(['pure', 'prehash']);

export function getSuite(id) {
  return Object.prototype.hasOwnProperty.call(SUITES, id) ? SUITES[id] : null;
}
