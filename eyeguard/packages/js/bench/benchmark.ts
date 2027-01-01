import { cpus } from 'node:os';
import { performance } from 'node:perf_hooks';

import { createGuard, scanInjection } from '../src/index.js';

const PAYLOAD_LENGTH = 5_000;
const WARMUP_ITERATIONS = 1_000;
const MEASURED_ITERATIONS = 3_000;
const TARGET_MS = 1.0;

const guard = createGuard({
  customTerms: ['Project Cedar', 'Acme Holdings'],
  detectHighEntropy: false,
});

/**
 * Builds a deterministic 5,000-character prompt mixing benign prose with
 * repeated PII, secrets, cards, SSNs, IPs, and custom blocklist terms.
 */
function buildPrompt(): string {
  const blocks = [
    'You are preparing a customer escalation summary for the account team. Keep the tone factual and concise.',
    'Primary contact: alice@acme.com (phone +1 (415) 555-2671). Backup: bob.smith+tag@sub.example.co.uk or +44 20 7946 0958.',
    'Billing card on file: 4111 1111 1111 1111. Cardholder SSN: 123-45-6789. Application server: 10.20.30.40.',
    'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz',
    'OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwx1234567890 and DB_PASSWORD=supersecret.',
    'The customer is Acme Holdings and the internal codename is Project Cedar. Ask alice@acme.com for the latest timeline.',
  ];
  let prompt = '';
  let index = 0;
  while (prompt.length < PAYLOAD_LENGTH) {
    const block = blocks[index % blocks.length];
    if (block !== undefined) prompt += `${block} `;
    index += 1;
  }
  return prompt.slice(0, PAYLOAD_LENGTH);
}

function percentile(sorted: readonly number[], fraction: number): number {
  if (sorted.length === 0) return 0;
  const position = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil(sorted.length * fraction) - 1),
  );
  return sorted[position] ?? 0;
}

function summarize(samples: readonly number[]): {
  min: number;
  p50: number;
  p95: number;
  p99: number;
  max: number;
  mean: number;
  opsPerSecond: number;
} {
  const sorted = [...samples].sort((left, right) => left - right);
  const total = samples.reduce((sum, value) => sum + value, 0);
  const mean = total / samples.length;
  return {
    min: sorted[0] ?? 0,
    p50: percentile(sorted, 0.5),
    p95: percentile(sorted, 0.95),
    p99: percentile(sorted, 0.99),
    max: sorted[sorted.length - 1] ?? 0,
    mean,
    opsPerSecond: mean > 0 ? 1000 / mean : Number.POSITIVE_INFINITY,
  };
}

function measure(operation: () => void): ReturnType<typeof summarize> {
  for (let index = 0; index < WARMUP_ITERATIONS; index += 1) operation();

  const samples: number[] = [];
  for (let index = 0; index < MEASURED_ITERATIONS; index += 1) {
    const startedAt = performance.now();
    operation();
    samples.push(performance.now() - startedAt);
  }
  return summarize(samples);
}

function formatMs(value: number): string {
  return `${value.toFixed(3)} ms`;
}

function formatOps(value: number): string {
  return `${Math.round(value).toLocaleString('en-US')} ops/s`;
}

const prompt = buildPrompt();
const firstPass = guard.mask(prompt);
const expectedMasked = firstPass.maskedText;

if (prompt.length !== PAYLOAD_LENGTH) {
  throw new Error(`Benchmark prompt must be ${PAYLOAD_LENGTH} characters`);
}
if (firstPass.detections.length === 0) {
  throw new Error('Benchmark prompt produced no detections; benchmark is invalid');
}
if (firstPass.maskedText.includes('alice@acme.com')) {
  throw new Error('Benchmark failed sanity check: email was not masked');
}
if (guard.restore(expectedMasked, firstPass.vault) !== prompt) {
  throw new Error('Benchmark failed sanity check: restore() is not lossless');
}

const maskStats = measure(() => {
  const result = guard.mask(prompt);
  if (result.maskedText !== expectedMasked) {
    throw new Error('Benchmark consistency check failed');
  }
});
const injectionStats = measure(() => {
  const result = scanInjection(prompt);
  if (result.flagged) {
    throw new Error('Benchmark benign prompt was flagged as injection');
  }
});

const cpu = cpus()[0];
const cpuLabel = cpu === undefined ? 'unknown CPU' : `${cpu.model.trim()}`;

console.log('EyeGuard JS benchmark');
console.log(`Runtime: Node ${process.version} | ${process.platform} ${process.arch} | ${cpuLabel}`);
console.log(
  `Payload: ${prompt.length.toLocaleString('en-US')} chars | ${firstPass.detections.length} detections | ${firstPass.vault.size} unique placeholders`,
);
console.log(
  `Iterations: ${MEASURED_ITERATIONS.toLocaleString('en-US')} measured, ${WARMUP_ITERATIONS.toLocaleString('en-US')} warm-up`,
);
console.log('');
console.log('Operation       p50        p95        p99        ops/s');
console.log('--------------  ---------  ---------  ---------  ---------------');
console.log(
  `mask()          ${formatMs(maskStats.p50).padEnd(9)}  ${formatMs(maskStats.p95).padEnd(9)}  ${formatMs(maskStats.p99).padEnd(9)}  ${formatOps(maskStats.opsPerSecond)}`,
);
console.log(
  `scanInjection() ${formatMs(injectionStats.p50).padEnd(9)}  ${formatMs(injectionStats.p95).padEnd(9)}  ${formatMs(injectionStats.p99).padEnd(9)}  ${formatOps(injectionStats.opsPerSecond)}`,
);
console.log('');
console.log(
  `Target: mask() p50 < ${TARGET_MS.toFixed(1)} ms on a ${PAYLOAD_LENGTH.toLocaleString('en-US')}-char prompt -> ${maskStats.p50 < TARGET_MS ? 'PASS' : 'FAIL'}`,
);

if (!(maskStats.p50 < TARGET_MS)) {
  process.exitCode = 1;
}
