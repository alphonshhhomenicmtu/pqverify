// Byte helpers and the pqverify v1 message encoding.
// Everything here is pure and side-effect free so it can be audited in isolation.

import { sha512 } from '@noble/hashes/sha2.js';

export const DOMAIN_TAG = 'PQVERIFY-V1';
export const MODE_BYTE = Object.freeze({ pure: 0x00, prehash: 0x01 });
export const CONTEXT_MIN = 1;
export const CONTEXT_MAX = 255; // FIPS 204 caps ctx at 255 bytes; we reuse the same bound.

const utf8 = new TextEncoder();

export function utf8Bytes(str) {
  return utf8.encode(str);
}

export function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

const HEX_RE = /^(?:[0-9a-f]{2})*$/;

// Strict hex: lowercase only, even length, no prefix, no whitespace.
// Vectors are machine-written, so anything else is a sign of a broken pipeline.
export function hexToBytes(hex) {
  if (typeof hex !== 'string' || !HEX_RE.test(hex)) {
    throw new TypeError('expected lowercase, even-length hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function bytesToHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function bytesToBigIntBE(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  return n;
}

export function bytesToBigIntLE(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

/**
 * Build the domain-separated message M' that both components sign.
 *
 *   M' = "PQVERIFY-V1" || 0x00
 *        || u8(len(suite_id)) || suite_id
 *        || u8(mode)                    0x00 = pure, 0x01 = prehash
 *        || u8(len(ctx)) || ctx
 *        || body                        payload (pure) or SHA-512(payload) (prehash)
 *
 * Callers must validate suite, mode and context first; this function assumes valid input.
 */
export function buildSignedMessage(suiteId, mode, context, payload) {
  const suite = utf8Bytes(suiteId);
  const body = mode === 'prehash' ? sha512(payload) : payload;
  return concatBytes(
    utf8Bytes(DOMAIN_TAG),
    Uint8Array.of(0x00, suite.length),
    suite,
    Uint8Array.of(MODE_BYTE[mode], context.length),
    context,
    body,
  );
}
