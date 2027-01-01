import { MaskVault } from './vault.js';
import type { Detection, MaskResult, RestoreOptions } from './vault.js';

/** A sync or async LLM call that receives only the masked prompt. */
export type LLMFunction = (maskedPrompt: string) => string | Promise<string>;

export interface ProtectCallOptions {
  /**
   * Optional vault to use for this call. It is always cleared before
   * protectCall resolves or rejects, including when the LLM throws.
   */
  sessionVault?: MaskVault;
}

export interface ProtectCallResult {
  /** Restored model output, safe to show to the original requester. */
  output: string;
  /** Exact text that was sent to the LLM. */
  maskedPrompt: string;
  detections: Detection[];
  /** Wall-clock duration of masking, the LLM call, and restoration. */
  latencyMs: number;
}

/** Minimal guard surface needed by protectCall and guardLLM. */
export interface MaskingGuard {
  mask(text: string, sessionVault?: MaskVault): MaskResult;
  restore(text: string, vault: MaskVault, options?: RestoreOptions | boolean): string;
}

function monotonicNow(): number {
  if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
    return performance.now();
  }
  return Date.now();
}

function isMaskingGuard(value: unknown): value is MaskingGuard {
  if (value === null || typeof value !== 'object') return false;
  if (!('mask' in value) || !('restore' in value)) return false;
  return typeof value.mask === 'function' && typeof value.restore === 'function';
}

/**
 * One-shot privacy middleware for any LLM:
 *
 *   prompt -> mask -> llmFn(maskedPrompt) -> restore -> clear vault
 *
 * The LLM never receives raw PII or secrets. The vault is cleared in a finally
 * block, so even a thrown LLM error cannot leave mappings in memory.
 */
export async function protectCall(
  guard: MaskingGuard,
  prompt: string,
  llmFn: LLMFunction,
  options: ProtectCallOptions = {},
): Promise<ProtectCallResult> {
  if (!isMaskingGuard(guard)) {
    throw new TypeError('guard must provide mask() and restore()');
  }
  if (typeof prompt !== 'string') {
    throw new TypeError('prompt must be a string');
  }
  if (typeof llmFn !== 'function') {
    throw new TypeError('llmFn must be a function');
  }
  if (options === null || typeof options !== 'object') {
    throw new TypeError('options must be an object');
  }

  const existingVault = options.sessionVault;
  if (existingVault !== undefined && !(existingVault instanceof MaskVault)) {
    throw new TypeError('options.sessionVault must be a MaskVault');
  }

  const vault = existingVault ?? new MaskVault();
  const startedAt = monotonicNow();

  try {
    const masked = guard.mask(prompt, vault);
    const raw = await llmFn(masked.maskedText);
    if (typeof raw !== 'string') {
      throw new TypeError('llmFn must resolve to a string');
    }
    const output = vault.restore(raw);
    const latencyMs = monotonicNow() - startedAt;

    return {
      output,
      maskedPrompt: masked.maskedText,
      detections: masked.detections,
      latencyMs,
    };
  } finally {
    vault.clear();
  }
}

/**
 * Wraps an LLM function into a reusable guarded function. Each invocation gets
 * a fresh ephemeral vault (unless options.sessionVault is supplied, in which
 * case that vault is used and cleared after each call).
 */
export function guardLLM(
  guard: MaskingGuard,
  llmFn: LLMFunction,
  options: ProtectCallOptions = {},
): (prompt: string) => Promise<ProtectCallResult> {
  if (typeof llmFn !== 'function') {
    throw new TypeError('llmFn must be a function');
  }
  return (prompt: string): Promise<ProtectCallResult> =>
    protectCall(guard, prompt, llmFn, options);
}
