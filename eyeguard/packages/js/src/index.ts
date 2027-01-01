import {
  detectCandidates,
  normalizeCustomTerms,
  resolveOverlaps,
  scanInjection,
} from './patterns.js';
import type { DetectionOptions, InjectionScanResult } from './patterns.js';
import { MaskVault } from './vault.js';
import type {
  Detection,
  MaskResult,
  RestoreOptions,
} from './vault.js';
import { protectCall as runProtectCall } from './middleware.js';
import type {
  LLMFunction,
  MaskingGuard,
  ProtectCallOptions,
  ProtectCallResult,
} from './middleware.js';

export interface EyeGuardOptions {
  /**
   * Case-insensitive, word-boundary-aware confidential terms. They become
   * [CLIENT_1], [CLIENT_2], ... and are never sent to an LLM.
   */
  customTerms?: readonly string[];
  /**
   * Enables the optional Shannon-entropy detector (>= 4.2 bits/symbol, at
   * least 20 characters, at least two character classes). Default: false.
   */
  detectHighEntropy?: boolean;
  /**
   * Default for guard.restore(): wipe the vault immediately after restoring.
   * protectCall() always clears its vault regardless of this setting.
   */
  clearAfterRestore?: boolean;
}

export interface ResolvedEyeGuardOptions {
  readonly customTerms: readonly string[];
  readonly detectHighEntropy: boolean;
  readonly clearAfterRestore: boolean;
}

/**
 * Privacy guard for AI prompts.
 *
 * EyeGuard performs deterministic, local masking and restoration. It never
 * makes network calls and never stores mappings outside the MaskVault objects
 * you pass in or receive.
 */
export class EyeGuard implements MaskingGuard {
  #customTerms: readonly string[];
  #detectHighEntropy: boolean;
  #clearAfterRestore: boolean;

  constructor(options: EyeGuardOptions = {}) {
    if (options === null || typeof options !== 'object') {
      throw new TypeError('options must be an object');
    }
    if (
      options.detectHighEntropy !== undefined &&
      typeof options.detectHighEntropy !== 'boolean'
    ) {
      throw new TypeError('detectHighEntropy must be a boolean');
    }
    if (
      options.clearAfterRestore !== undefined &&
      typeof options.clearAfterRestore !== 'boolean'
    ) {
      throw new TypeError('clearAfterRestore must be a boolean');
    }

    this.#customTerms = Object.freeze([
      ...normalizeCustomTerms(options.customTerms),
    ]);
    this.#detectHighEntropy = options.detectHighEntropy ?? false;
    this.#clearAfterRestore = options.clearAfterRestore ?? false;
  }

  /** Returns a copy of the resolved options; mutating it cannot change the guard. */
  get options(): ResolvedEyeGuardOptions {
    return Object.freeze({
      customTerms: Object.freeze([...this.#customTerms]),
      detectHighEntropy: this.#detectHighEntropy,
      clearAfterRestore: this.#clearAfterRestore,
    });
  }

  /**
   * Masks sensitive values in text and returns the masked prompt, per-call
   * detections and counts, and the vault holding the reversible mappings.
   *
   * Pass the same sessionVault across calls to keep identical values mapped to
   * the same placeholder and to continue category numbering (e.g. [EMAIL_2]).
   */
  mask(text: string, sessionVault: MaskVault = new MaskVault()): MaskResult {
    if (typeof text !== 'string') {
      throw new TypeError('text must be a string');
    }
    if (!(sessionVault instanceof MaskVault)) {
      throw new TypeError('sessionVault must be a MaskVault');
    }

    const detectionOptions: DetectionOptions = {
      customTerms: this.#customTerms,
      detectHighEntropy: this.#detectHighEntropy,
    };
    const selected = resolveOverlaps(detectCandidates(text, detectionOptions));

    const detections: Detection[] = [];
    const counts: Record<string, number> = {};
    const chunks: string[] = [];
    let cursor = 0;

    for (const candidate of selected) {
      const value = text.slice(candidate.start, candidate.end);
      const placeholder = sessionVault.mask(value, candidate.type);

      detections.push({
        type: candidate.type,
        value,
        placeholder,
        start: candidate.start,
        end: candidate.end,
        rule: candidate.rule,
      });
      counts[candidate.type] = (counts[candidate.type] ?? 0) + 1;

      chunks.push(text.slice(cursor, candidate.start), placeholder);
      cursor = candidate.end;
    }
    chunks.push(text.slice(cursor));

    return {
      maskedText: chunks.join(''),
      detections,
      counts,
      vault: sessionVault,
    };
  }

  /**
   * Restores placeholders in an AI response using the supplied vault.
   *
   * The third argument may be a boolean or { clearAfterRestore }. If omitted,
   * the guard-level clearAfterRestore option applies (default: false).
   */
  restore(
    text: string,
    vault: MaskVault,
    options: RestoreOptions | boolean = {},
  ): string {
    if (typeof text !== 'string') {
      throw new TypeError('text must be a string');
    }
    if (!(vault instanceof MaskVault)) {
      throw new TypeError('vault must be a MaskVault');
    }

    let shouldClear = this.#clearAfterRestore;
    if (typeof options === 'boolean') {
      shouldClear = options;
    } else if (options !== null && typeof options === 'object') {
      if (options.clearAfterRestore !== undefined) {
        if (typeof options.clearAfterRestore !== 'boolean') {
          throw new TypeError('clearAfterRestore must be a boolean');
        }
        shouldClear = options.clearAfterRestore;
      }
    } else {
      throw new TypeError('options must be an object or boolean');
    }

    try {
      return vault.restore(text);
    } finally {
      if (shouldClear) vault.clear();
    }
  }

  /**
   * Masks prompt -> calls llmFn(maskedPrompt) -> restores output -> wipes vault.
   * The vault is cleared even when llmFn throws or returns a non-string.
   */
  protectCall(
    prompt: string,
    llmFn: LLMFunction,
    options: ProtectCallOptions = {},
  ): Promise<ProtectCallResult> {
    return runProtectCall(this, prompt, llmFn, options);
  }

  /** Deterministic prompt-injection / jailbreak pre-filter. */
  scanInjection(text: string): InjectionScanResult {
    return scanInjection(text);
  }
}

/** Factory equivalent to `new EyeGuard(options)`. */
export function createGuard(options: EyeGuardOptions = {}): EyeGuard {
  return new EyeGuard(options);
}

export { MaskVault } from './vault.js';
export { luhnCheck, scanInjection, shannonEntropy } from './patterns.js';
export { guardLLM, protectCall } from './middleware.js';

export type { DetectionType, InjectionScanResult } from './patterns.js';
export type {
  Detection,
  MaskResult,
  RestoreOptions,
  VaultEntry,
  VaultInspection,
} from './vault.js';
export type {
  LLMFunction,
  MaskingGuard,
  ProtectCallOptions,
  ProtectCallResult,
} from './middleware.js';
