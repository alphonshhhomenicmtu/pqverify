// Loading and running pqverify test-vector files.

import { hexToBytes } from './encoding.js';
import { verifyHybrid } from './verify.js';

export const VECTOR_FORMAT = 'pqverify-test-vectors';
export const VECTOR_VERSION = 1;

const REQUIRED = ['id', 'suite', 'mode', 'context_hex', 'message_hex', 'public_key_hex', 'signature_hex', 'expected'];

export function decodeVector(v) {
  for (const key of REQUIRED) {
    if (!(key in v)) throw new Error(`vector ${v.id ?? '?'}: missing field "${key}"`);
  }
  return {
    suite: v.suite,
    mode: v.mode,
    context: hexToBytes(v.context_hex),
    message: hexToBytes(v.message_hex),
    publicKey: hexToBytes(v.public_key_hex),
    signature: hexToBytes(v.signature_hex),
  };
}

export function checkVectorFile(doc) {
  if (!doc || doc.format !== VECTOR_FORMAT) throw new Error(`not a ${VECTOR_FORMAT} file`);
  if (doc.version !== VECTOR_VERSION) throw new Error(`unsupported vector file version: ${doc.version}`);
  if (!Array.isArray(doc.vectors)) throw new Error('"vectors" must be an array');
  const ids = new Set();
  for (const v of doc.vectors) {
    if (ids.has(v.id)) throw new Error(`duplicate vector id: ${v.id}`);
    ids.add(v.id);
  }
}

/** Run one vector against an implementation (defaults to this library). */
export function runVector(v, verify = verifyHybrid) {
  const actual = verify(decodeVector(v));
  const pass = actual.valid === v.expected.valid && actual.error === v.expected.error;
  return { id: v.id, pass, expected: v.expected, actual };
}

export function runVectorFile(doc, verify = verifyHybrid) {
  checkVectorFile(doc);
  const results = doc.vectors.map((v) => runVector(v, verify));
  const failed = results.filter((r) => !r.pass);
  return { total: results.length, passed: results.length - failed.length, failed, results };
}
