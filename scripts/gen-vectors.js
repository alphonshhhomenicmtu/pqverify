#!/usr/bin/env node
// Regenerate vectors/pqverify-v1.json. Output is deterministic; a clean run
// on any machine must produce a byte-identical file.

import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { generateVectors, serializeVectors } from '../src/generate.js';

const out = fileURLToPath(new URL('../vectors/pqverify-v1.json', import.meta.url));
const doc = generateVectors();
writeFileSync(out, serializeVectors(doc));
const positive = doc.vectors.filter((v) => v.expected.valid).length;
console.log(`wrote ${doc.vectors.length} vectors (${positive} positive, ${doc.vectors.length - positive} negative) to ${out}`);
