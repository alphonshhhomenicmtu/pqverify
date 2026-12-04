# pqverify

Verification for hybrid signatures that pair a classical scheme with ML-DSA (FIPS 204), plus a public set of test vectors that any other implementation can run.

A hybrid signature is only useful if the verifier refuses it when either half is bad. In practice most bugs hide in the glue: which bytes each half signs, where the context string goes, whether "pre-hash" means the same thing on both sides, and how strictly key and signature encodings are parsed. pqverify pins those choices down in a short spec, implements a verifier that follows it, and ships 79 vectors (10 valid, 69 invalid) that exercise each failure path by name.

Status: proof of concept, v0.1.0. The spec and vector format may still change before 1.0. Not audited.

Interactive browser playground (runs the same `@noble` FIPS 204 ML-DSA + Ed25519/secp256k1 verifier and all 79 vectors client-side under `connect-src 'none'`): <https://alphonshhhomenicmtu.github.io/pqverify/>.

## Quick start

Requires Node.js 20.19 or newer. Tested on Node 24.14.0.

```sh
npm ci
npm test                 # unit, vector and CLI tests
npm run vectors:check    # run the committed vectors through the CLI
npm run vectors          # regenerate vectors/pqverify-v1.json (output is deterministic)
```

Expected output of the last two:

```
79/79 vectors passed
wrote 79 vectors (10 positive, 69 negative) to .../vectors/pqverify-v1.json
```

After `npm run vectors`, `git status` should show no change to the vector file. One of the tests checks exactly that.

## Suites

| Suite id | Classical | Post-quantum | Public key | Signature |
|---|---|---|---|---|
| `pqverify-v1/ed25519+ml-dsa-65` | Ed25519 (RFC 8032) | ML-DSA-65 | 32 + 1952 = 1984 B | 64 + 3309 = 3373 B |
| `pqverify-v1/secp256k1+ml-dsa-87` | ECDSA secp256k1, SHA-256 | ML-DSA-87 | 33 + 2592 = 2625 B | 64 + 4627 = 4691 B |

Wire format is plain concatenation with fixed lengths:

```
hybrid_public_key = classical_pk || pq_pk
hybrid_signature  = classical_sig || pq_sig
```

There is no length prefix and no algorithm identifier inside the blobs. The suite id is passed out of band and is bound into the signed message, so a blob is never reinterpreted under another suite.

## Specification (v1)

### Inputs

- `suite`: one of the ids above. Anything else is rejected.
- `mode`: `pure` or `prehash`. Anything else is rejected.
- `context`: 1 to 255 bytes. Required. An empty context is rejected, so callers cannot forget to set one.
- `message`: the payload, any length including zero.

### Signed message

Both components sign the same byte string `M'`:

```
M' = "PQVERIFY-V1" || 0x00
     || u8(len(suite_id)) || suite_id        suite id as UTF-8
     || u8(mode)                             0x00 = pure, 0x01 = prehash
     || u8(len(context)) || context
     || body

body = message              if mode = pure
body = SHA-512(message)     if mode = prehash
```

### Classical component

- Ed25519: pure Ed25519 over `M'`. Not Ed25519ph and not Ed25519ctx. The mode is already in `M'`.
- secp256k1: ECDSA over `SHA-256(M')`, RFC 6979 nonces when signing, 64-byte `r || s`.

### Post-quantum component

- `pure`: ML-DSA.Sign(sk, `M'`, ctx = `context`), FIPS 204 Algorithm 2.
- `prehash`: HashML-DSA.Sign(sk, `M'`, ctx = `context`, PH = SHA-512), FIPS 204 Algorithm 4.

The HashML-DSA input is `M'`, not the raw message. In prehash mode the message is therefore hashed twice: once to form the body of `M'`, and again by HashML-DSA over the whole of `M'`. This is intentional. It keeps the suite id, mode and context inside the bytes that get pre-hashed, and lets the classical half and the PQ half sign the same `M'`. Concretely, the string that ML-DSA's internal routine signs is:

```
M'' = 0x01 || u8(len(context)) || context
      || 06 09 60 86 48 01 65 03 04 02 03      DER OID of SHA-512
      || SHA-512(M')                           where M' already contains SHA-512(message)
```

An implementation whose HashML-DSA API takes a digest must pass `SHA-512(M')`. Passing `SHA-512(message)` is the most likely interop bug and fails every prehash vector. Each valid vector carries `signed_message_hex` (`M'`), and each valid prehash vector also carries `hashml_dsa_digest_hex` (`SHA-512(M')`), so a mismatch can be located without guessing. Known answer for suite `pqverify-v1/secp256k1+ml-dsa-87`, prehash, context `test/v1`, message `hello`:

```
M'          = 50515645524946592d5631 00 1f 70717665726966792d76312f736563703235366b312b6d6c2d6473612d3837
              01 07 746573742f7631
              9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca7
              2323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043
SHA-512(M') = f35d613d3e1f0959bd90bee1ba03c6823be16571c6bbf28c15e1fa7043c487c4
              b039440ba3cf2892608b387bb6cf2d165d5fd355e253e76f797079a620c3bcc5
```

(Spaces and line breaks are for reading only.) `test/verify.test.js` checks both values and also checks the signature against `M''` through the FIPS 204 internal interface.

The context goes in twice: inside `M'`, and as the FIPS 204 context argument. Mode is also separated twice: by the mode byte in `M'`, and by FIPS 204's own pure/pre-hash domain byte. Changing either one on its own still breaks the PQ half, as the `prehash-pq-uses-pure-mldsa` and `pure-pq-uses-hashmldsa` vectors check.

ML-DSA-87 uses SHA-512 for pre-hashing because FIPS 204 requires a pre-hash with at least the parameter set's security strength. SHA-256 is refused for ML-DSA-87.

### Verification order

1. Check suite, then mode, then context: missing (`undefined` or `null`) is `E_CONTEXT`, present but not a `Uint8Array` is `E_INPUT_TYPE`, length outside 1..255 is `E_CONTEXT`.
2. Check that message, key and signature are byte arrays, then the exact total lengths of key and signature.
3. Split key and signature at the fixed offsets.
4. Strict classical encoding checks (below).
5. Build `M'`, then verify **both** components. Neither result short-circuits the other.
6. Valid only if both verify. Any exception, from a backend or from the verifier itself, counts as invalid (`E_INTERNAL`).

### Strict encoding rules

Ed25519:
- Public key `y` must be canonical (`y < p`).
- Public key must not be a small-order point (identity, order 2, 4 or 8).
- Signature `R` must be canonical (`y < p`) and decode to a point on the curve.
- Signature `R` must not be a small-order point. RFC 8032 itself does not forbid this; pqverify does, like libsodium. An honest `R = [r]B` never has small order, so no real signature is affected, and the strict rule turns a family of edge cases into one deterministic error.
- `S` must be fully reduced (`S < L`). `S + L` satisfies the group equation and is refused.
- All `R` and `S` checks happen before the signature equation, so a malformed `R` is `E_CLASSICAL_SIG_ENCODING`, never `E_CLASSICAL_INVALID`.
- Verification uses RFC 8032 rules (cofactorless, no ZIP-215 relaxations).

secp256k1:
- Public key must be 33-byte compressed SEC1 (`0x02` or `0x03`) and decode to a point on the curve. Uncompressed keys are refused.
- `1 <= r < n` and `1 <= s <= n/2`. High-S signatures are refused, which removes the `(r, n - s)` malleability.

ML-DSA: keys and signatures must have the exact FIPS 204 length. Malformed hint encodings fail verification.

### Error codes

| Code | Meaning |
|---|---|
| `E_SUITE` | unknown suite id |
| `E_MODE` | mode is not `pure` or `prehash` |
| `E_CONTEXT` | context missing, empty, or longer than 255 bytes |
| `E_INPUT_TYPE` | context, message, key or signature is present but not a `Uint8Array` |
| `E_PUBKEY_LENGTH` | hybrid public key has the wrong length |
| `E_SIG_LENGTH` | hybrid signature has the wrong length |
| `E_CLASSICAL_PUBKEY` | classical key is non-canonical, off-curve or small-order |
| `E_CLASSICAL_SIG_ENCODING` | classical signature is non-canonical or malleable (Ed25519: bad or small-order `R`, `S >= L`; secp256k1: `r`/`s` out of range, high-S) |
| `E_CLASSICAL_INVALID` | PQ half verified, classical half did not |
| `E_PQ_INVALID` | classical half verified, PQ half did not |
| `E_BOTH_INVALID` | neither half verified |
| `E_INTERNAL` | a backend or the verifier threw; treated as invalid |

Checks run in the order listed in "Verification order", and the first failing check sets the code. Implementations that want to match the vectors exactly must use the same order. An implementation that only reports valid/invalid can ignore the codes and compare `expected.valid`.

## Threat model

In scope:

- An attacker who can break one of the two schemes (a future quantum attacker against Ed25519/secp256k1, or a cryptanalytic break of ML-DSA) must still fail. This is the reason for the AND rule.
- Stripping: taking a valid standalone ML-DSA or Ed25519 signature that some other protocol produced and presenting it as half of a hybrid. The `PQVERIFY-V1` framing prevents this.
- Cross-protocol and cross-application reuse: the context is mandatory and bound at two layers.
- Mode confusion: a pure signature must not pass as pre-hash, and the reverse.
- Suite confusion: a key or signature from one suite must not be read under another.
- Malleability: an attacker must not be able to produce a second valid encoding of an existing signature (Ed25519 `S + L`, ECDSA high-S). This matters for systems that use signature bytes as identifiers.
- Weak keys: small-order Ed25519 keys and off-curve secp256k1 keys are refused before any signature check.

Out of scope for v0.1:

- Side channels during signing. This is a verifier. The bundled signer is for vector generation and tests only; its keys come from a seed on the command line.
- Constant-time verification. Verification only touches public data, so timing leaks are not a secret-key concern here, but we have not measured it.
- Key distribution, revocation and trust. pqverify answers "does this signature match this key", nothing more.
- Bugs in the underlying primitives. pqverify relies on the `@noble` libraries for Ed25519, secp256k1 and ML-DSA. The vector suite is meant partly to catch disagreements between this stack and others.

## Test vectors

File: [`vectors/pqverify-v1.json`](vectors/pqverify-v1.json)

```json
{
  "format": "pqverify-test-vectors",
  "version": 1,
  "vectors": [
    {
      "id": "ed25519+ml-dsa-65/valid-pure",
      "suite": "pqverify-v1/ed25519+ml-dsa-65",
      "mode": "pure",
      "context_hex": "...",
      "message_hex": "...",
      "public_key_hex": "...",
      "signature_hex": "...",
      "signed_message_hex": "...",
      "expected": { "valid": true, "error": null },
      "comment": "Both components valid, pure mode."
    }
  ]
}
```

All hex is lowercase with no prefix. Each vector is self-contained: no vector depends on another. `signed_message_hex` and `hashml_dsa_digest_hex` are informational, present only on valid vectors, and not inputs to verification.

How the file is built (`src/generate.js`):

- Keys come from fixed seeds: `SHA-256("pqverify-v1/vector-seed/victim")` and `.../attacker`. Each suite derives its classical secret and ML-DSA seed from that with `SHA-256("pqverify-v1/classical" || seed)` and `SHA-256("pqverify-v1/pq" || seed)`.
- All signing is deterministic: Ed25519 by design, ECDSA via RFC 6979, ML-DSA with the hedging randomness disabled (FIPS 204 deterministic variant).
- The generator verifies every vector before writing it and stops if any negative vector verifies or any positive vector fails.

Coverage, per suite unless noted:

| Group | Vectors |
|---|---|
| Valid | pure, prehash, empty message, 255-byte context, 1-byte context in prehash |
| Binding | tampered payload (pure and prehash), swapped context, pure sig checked as prehash, prehash sig checked as pure, PQ half made with the wrong FIPS 204 variant (both directions) |
| One half forged | classical forged with another key, PQ forged with another key, both forged, wrong hybrid key, classical key right but PQ key swapped, classical R/r zeroed, PQ bit flip, PQ hint bytes overwritten |
| Stripping | PQ half is a bare ML-DSA signature over the raw payload; classical half signs the raw payload |
| Length and shape | key one byte short or long, signature one byte short or long, empty signature, classical half only, halves in the wrong slots, empty context, 256-byte context, unknown mode |
| Ed25519 only | `S + L`, identity key, non-canonical key `y = p + 1`, order-4 key `y = 0`, non-canonical `R` (`y = p + 1`), off-curve `R`, identity `R` |
| secp256k1 only | high-S, `s = 0`, `r = n`, bad prefix `0x05`, off-curve `x`, uncompressed key |
| Cross-suite (2) | Ed25519 suite key and signature under the secp256k1 suite id; unknown suite id |

To check another implementation, load the JSON, decode the hex fields, call your verifier, and compare against `expected`. `src/vectors.js` has a short reference runner.

## CLI

```sh
node bin/pqverify.js suites

node bin/pqverify.js verify \
  --suite pqverify-v1/ed25519+ml-dsa-65 --mode pure \
  --context org.example.release-signing/v1 \
  --msg-file pqverify-1.0.0.tar.gz \
  --pk-file release.pqpub \
  --sig-file pqverify-1.0.0.tar.gz.pqsig

node bin/pqverify.js vectors vectors/pqverify-v1.json [--json]
```

Every byte input takes `--<name>-hex <hex>` or `--<name>-file <path>` (raw bytes), for `msg`, `pk`, `sig`. The context takes `--context <utf-8 text>` or `--context-hex <hex>`. `--json` prints the full result, including which half failed.

Exit codes:

| Code | `verify` | `vectors` |
|---|---|---|
| 0 | signature valid | every vector matched |
| 1 | signature invalid | at least one vector did not match |
| 2 | usage error (missing flag, bad hex, unreadable file) | file missing or not a vector file |

For tests and vector work there are also `keygen` and `sign`, both taking `--seed-hex` (32 bytes). Do not use them for real keys.

## Library

```js
import { verifyHybrid } from 'pqverify';

const result = verifyHybrid({
  suite: 'pqverify-v1/secp256k1+ml-dsa-87',
  mode: 'prehash',
  context: new TextEncoder().encode('org.example.release-signing/v1'),
  message,     // Uint8Array
  publicKey,   // Uint8Array, classical_pk || pq_pk
  signature,   // Uint8Array, classical_sig || pq_sig
});
// { valid: boolean, error: string | null, classical: boolean, pq: boolean }
```

`verifyHybrid` never throws: its whole body runs inside a guard that maps any exception to `E_INTERNAL`. Strings are not accepted in place of bytes.

## Layout

```
bin/pqverify.js        CLI
src/index.js           public library entry point
src/encoding.js        hex, byte helpers, M' construction
src/suites.js          suite table and strict per-scheme checks
src/verify.js          verifyHybrid and error codes
src/sign.js            deterministic test signer
src/vectors.js         vector file loading and runner
src/generate.js        vector generator
scripts/gen-vectors.js writes vectors/pqverify-v1.json
test/                  node:test suites (vectors, verify, cli)
```

## Dependencies

Three direct dependencies, pinned to exact versions: `@noble/post-quantum` 0.7.1, `@noble/curves` 2.4.0, and `@noble/hashes` 2.4.0. `@noble/post-quantum` pulls in `@noble/ciphers` 2.4.0 transitively, giving 4 MIT-licensed `@noble/*` packages in total and no other third-party dependency tree. No build step.

## Known gaps

- Interop has only been checked against this stack. Running the vectors through liboqs, a Go implementation and a Rust implementation is the next step.
- No composite-signature OIDs or ASN.1 encoding yet. The IETF LAMPS composite drafts use a different message construction, so a pqverify signature will not verify under them, and that is intentional for now.
- `E_INTERNAL` has no vector because no well-formed JSON input triggers it. The unit tests reach it with an input object whose getter throws.

## Generative AI disclosure

The v0.1.0 proof-of-concept baseline (`f5f8939` through `9f391ae`) was built with generative AI assistance (recorded in commit `Co-Authored-By:` trailers) and checked against the deterministic test suite and vector corpus. Future milestones will be human-authored, restricting any generative AI tooling to read-only review and static issue discovery disclosed in commit logs.

## License

Apache-2.0. See [LICENSE](LICENSE).
