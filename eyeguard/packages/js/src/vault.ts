import type { DetectionType } from './patterns.js';

const PLACEHOLDER_TYPES: readonly DetectionType[] = [
  'API_KEY',
  'EMAIL',
  'PHONE',
  'CARD',
  'SSN',
  'IP',
  'CLIENT',
];

const PLACEHOLDER_RE = /\[(?:API_KEY|EMAIL|PHONE|CARD|SSN|IP|CLIENT)_\d+\]/g;

export interface Detection {
  /** Category used in the placeholder, e.g. EMAIL -> [EMAIL_1]. */
  type: DetectionType;
  /** Original value found in the input. Ephemeral; never send this to a model. */
  value: string;
  /** Deterministic placeholder assigned by the vault. */
  placeholder: string;
  /** Inclusive start offset in the original input. */
  start: number;
  /** Exclusive end offset in the original input. */
  end: number;
  /** Name of the detector rule that matched. */
  rule: string;
}

export interface MaskResult {
  maskedText: string;
  detections: Detection[];
  /** Number of masked occurrences per category for this call. */
  counts: Record<string, number>;
  vault: MaskVault;
}

export interface VaultEntry {
  placeholder: string;
  value: string;
  type: DetectionType;
}

export interface VaultInspection {
  size: number;
  entries: VaultEntry[];
  /** Number of unique placeholders per category. */
  counts: Record<string, number>;
}

export interface RestoreOptions {
  /**
   * Wipe the vault immediately after restoration. Defaults to the guard's
   * clearAfterRestore setting (false unless configured).
   */
  clearAfterRestore?: boolean;
}

function isDetectionType(value: unknown): value is DetectionType {
  return PLACEHOLDER_TYPES.some((type) => type === value);
}

function validateVaultType(value: string, type: DetectionType): void {
  if (typeof value !== 'string') {
    throw new TypeError('value must be a string');
  }
  if (!isDetectionType(type)) {
    throw new TypeError(`Unknown detection type: ${String(type)}`);
  }
}

/**
 * Reversible, in-memory placeholder vault.
 *
 * - Repeated values map to the same placeholder within a vault.
 * - Custom terms are matched case-insensitively; their first-seen spelling is
 *   the value restored.
 * - Nothing is persisted, serialized, or sent over the network.
 * - Native private fields keep secrets out of casual console.log(output) and
 *   JSON.stringify(vault) calls. Use inspect() intentionally.
 */
export class MaskVault {
  #byPlaceholder = new Map<string, VaultEntry>();
  #byValue = new Map<string, string>();
  #counters = new Map<DetectionType, number>();

  /** Number of unique placeholders currently held in memory. */
  get size(): number {
    return this.#byPlaceholder.size;
  }

  /**
   * Registers a value and returns its deterministic placeholder.
   * Example: vault.mask('alice@acme.com', 'EMAIL') -> '[EMAIL_1]'.
   */
  mask(value: string, type: DetectionType): string {
    validateVaultType(value, type);

    const normalized = type === 'CLIENT' ? value.toLowerCase() : value;
    const lookupKey = `${type}\u0000${normalized}`;
    const existing = this.#byValue.get(lookupKey);
    if (existing !== undefined) return existing;

    const nextIndex = (this.#counters.get(type) ?? 0) + 1;
    this.#counters.set(type, nextIndex);

    const placeholder = `[${type}_${nextIndex}]`;
    const entry: VaultEntry = { placeholder, value, type };
    this.#byValue.set(lookupKey, placeholder);
    this.#byPlaceholder.set(placeholder, entry);
    return placeholder;
  }

  /**
   * Replaces every known placeholder in text with its original value.
   * Unknown placeholders are left untouched.
   */
  restore(text: string): string {
    if (typeof text !== 'string') {
      throw new TypeError('text must be a string');
    }
    if (this.#byPlaceholder.size === 0) return text;

    return text.replace(PLACEHOLDER_RE, (placeholder: string) => {
      const entry = this.#byPlaceholder.get(placeholder);
      return entry === undefined ? placeholder : entry.value;
    });
  }

  /**
   * Returns a point-in-time snapshot of the mappings. The returned entries are
   * copies; clearing or changing the vault does not mutate an earlier snapshot.
   */
  inspect(): VaultInspection {
    const entries: VaultEntry[] = [];
    const counts: Record<string, number> = {};
    for (const entry of this.#byPlaceholder.values()) {
      entries.push({
        placeholder: entry.placeholder,
        value: entry.value,
        type: entry.type,
      });
      counts[entry.type] = (counts[entry.type] ?? 0) + 1;
    }
    return { size: entries.length, entries, counts };
  }

  /** Permanently removes every mapping from this vault. */
  clear(): void {
    this.#byPlaceholder.clear();
    this.#byValue.clear();
    this.#counters.clear();
  }
}
