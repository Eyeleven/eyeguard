/**
 * Deterministic detection rules for EyeGuard.
 *
 * Design constraints:
 * - No network, filesystem, or runtime dependencies.
 * - Every regular expression uses bounded quantifiers or linear character classes.
 * - Validators (Luhn, SSN ranges, IPv4 clauses, phone digit counts, entropy) run
 *   after cheap candidate scanning so random numbers do not become false positives.
 */

export type DetectionType =
  | 'API_KEY'
  | 'EMAIL'
  | 'PHONE'
  | 'CARD'
  | 'SSN'
  | 'IP'
  | 'CLIENT';

export interface InjectionScanResult {
  flagged: boolean;
  score: number;
  matches: string[];
}

export interface RawDetection {
  type: DetectionType;
  start: number;
  end: number;
  priority: number;
  rule: string;
}

export interface DetectionOptions {
  /** Already normalized with normalizeCustomTerms(). */
  customTerms?: readonly string[];
  detectHighEntropy?: boolean;
}

export const DEFAULT_ENTROPY_THRESHOLD = 4.2;
export const MIN_HIGH_ENTROPY_LENGTH = 20;

/**
 * Tie-breaker for matches covering the exact same span. Longer matches win
 * before priority is consulted, so an email always beats a shorter term inside it.
 */
const TYPE_PRIORITY: Readonly<Record<DetectionType, number>> = {
  CLIENT: 80,
  CARD: 70,
  SSN: 65,
  API_KEY: 60,
  EMAIL: 50,
  IP: 45,
  PHONE: 40,
};

/* -------------------------------------------------------------------------- */
/* Secrets                                                                    */
/* -------------------------------------------------------------------------- */

// OpenAI legacy/project/service keys, Anthropic keys, and the generic sk- form.
const OPENAI_ANTHROPIC_KEY_RE =
  /(?<![A-Za-z0-9_-])(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;

// Google API keys: AIza followed by 35 URL-safe characters (30+ accepted).
const GOOGLE_API_KEY_RE =
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_-])/g;

// GitHub classic (ghp_, gho_, ghu_, ghs_, ghr_) and fine-grained PATs.
const GITHUB_TOKEN_RE =
  /(?<![A-Za-z0-9_])(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])/g;

// AWS long-term (AKIA) and temporary (ASIA) access key IDs.
const AWS_ACCESS_KEY_RE =
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;

// Stripe live secret and restricted keys.
const STRIPE_KEY_RE =
  /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])/g;

// Only the token is masked; "Bearer " stays readable for the model.
const BEARER_TOKEN_RE =
  /(?<![A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{20,})(?![A-Za-z0-9._~+/=-])/gi;

// password=, secret:, api_key="", OPENAI_API_KEY=, DB_PASSWORD=, etc.
// Group 1: optional opening quote (back-referenced around the key)
// Groups 2-4: double-quoted, single-quoted, and bare values.
// Values longer than 2048 chars are deliberately not matched rather than
// partially masked; the trailing lookahead prevents prefix-only masking.
const GENERIC_ASSIGNMENT_RE =
  /(?<![A-Za-z0-9_-])(["']?)(?:(?:[A-Za-z][A-Za-z0-9]{0,24}[_-]){0,3}(?:password|passwd|pwd|passphrase|secret(?:[_-]?(?:access[_-]?)?key)?|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token))\1[ \t]*[:=][ \t]*(?:"([^"\r\n]{4,2048})"|'([^'\r\n]{4,2048})'|([^\s"'`,;)\]}&]{4,2048})(?![^\s"'`,;)\]}&]))/gi;

// Optional high-entropy detector. '=' is accepted only as trailing base64
// padding so assignments such as OPENAI_API_KEY=... cannot be swallowed whole,
// while a token immediately after an assignment '=' is still detected.
// Dots and colons are excluded so URLs and sentences do not form giant tokens.
const HIGH_ENTROPY_TOKEN_RE =
  /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])/g;

/* -------------------------------------------------------------------------- */
/* PII and contact data                                                       */
/* -------------------------------------------------------------------------- */

// Bounded lookaheads cap the local part at 64 chars and the domain run at 253
// chars BEFORE the label pattern runs. This keeps scanning linear even on
// adversarial inputs with no "@" or with very long dotted runs.
const EMAIL_RE =
  /(?<![A-Za-z0-9._%+'-])(?=[A-Za-z0-9._%+'-]{1,64}@)[A-Za-z0-9_%+'-]+(?:\.[A-Za-z0-9_%+'-]+)*@(?=[A-Za-z0-9.-]{4,253}(?![A-Za-z0-9.-]))(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])/g;

// US/NANP formats with parentheses, optional +1 / 1 prefix.
const PHONE_US_PAREN_RE =
  /(?<![A-Za-z0-9])(?:\+?1[ .-]?)?\([2-9]\d{2}\)[ .-]?[2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;

// US/NANP formats with explicit separators: 415-555-2671, 1-415-555-2671.
const PHONE_US_PLAIN_RE =
  /(?<![A-Za-z0-9])(?:\+?1[ .-])?[2-9]\d{2}[ .-][2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;

// Bare 10-digit US numbers (e.g. 4155552671). NANP area and exchange codes
// cannot start with 0 or 1, which rejects many numeric IDs and all timestamps.
const PHONE_US_BARE_RE =
  /(?<![A-Za-z0-9])[2-9]\d{2}[2-9]\d{2}\d{4}(?![A-Za-z0-9])/g;

// International numbers must begin with + and a non-zero country code.
// The linear intake class is validated afterwards to contain 7-15 digits.
const PHONE_INTL_RE =
  /(?<![A-Za-z0-9])\+[1-9][0-9() .-]{4,24}[0-9](?![A-Za-z0-9])/g;

// Exact 0-255 octets without leading zeroes. A trailing sentence period is
// allowed, while an extra numeric component (1.2.3.4.5) is rejected.
const IPV4_RE =
  /(?<![A-Za-z0-9_.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9_]|\.\d)/g;

/* -------------------------------------------------------------------------- */
/* Financial and government IDs                                               */
/* -------------------------------------------------------------------------- */

// Card formats are deliberately structured so adjacent numbers, SSNs, or
// phone-like runs can never merge into one candidate. Luhn validates each one.
const CARD_COMPACT_RE =
  /(?<![A-Za-z0-9])\d{13,19}(?![A-Za-z0-9])/g;
const CARD_GROUPED_16_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?![A-Za-z0-9])/g;
const CARD_GROUPED_LONG_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}\1\d{1,3}(?![A-Za-z0-9])/g;
const CARD_AMEX_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{6}\1\d{5}(?![A-Za-z0-9])/g;

// US SSN shape; invalid area/group/serial ranges are rejected by isValidSsn.
const SSN_RE =
  /(?<![A-Za-z0-9-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9-])/g;

/* -------------------------------------------------------------------------- */
/* Validators                                                                 */
/* -------------------------------------------------------------------------- */

/**
 * Shannon entropy in bits per symbol (base-2 logarithm). Uses code points so
 * multi-byte or surrogate-pair characters are counted once.
 */
export function shannonEntropy(value: string): number {
  const symbols = Array.from(value);
  const length = symbols.length;
  if (length === 0) return 0;

  const frequencies = new Map<string, number>();
  for (const symbol of symbols) {
    frequencies.set(symbol, (frequencies.get(symbol) ?? 0) + 1);
  }

  let entropy = 0;
  for (const count of frequencies.values()) {
    const probability = count / length;
    entropy -= probability * Math.log2(probability);
  }
  return entropy;
}

/**
 * Luhn checksum over a digit string. Non-digit separators are ignored.
 * Returns false for strings with no digits.
 */
export function luhnCheck(value: string): boolean {
  let digits = '';
  for (const char of value) {
    if (char >= '0' && char <= '9') digits += char;
  }
  if (digits.length === 0) return false;

  let sum = 0;
  let doubleNext = false;
  for (let index = digits.length - 1; index >= 0; index -= 1) {
    let digit = digits.charCodeAt(index) - 48;
    if (doubleNext) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleNext = !doubleNext;
  }
  return sum % 10 === 0;
}

function isCardNumber(value: string): boolean {
  const digits = value.replace(/[ -]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  return luhnCheck(digits);
}

function isValidSsn(value: string): boolean {
  const area = Number(value.slice(0, 3));
  const group = Number(value.slice(4, 6));
  const serial = Number(value.slice(7, 11));
  if (area === 0 || area === 666 || area >= 900) return false;
  if (group === 0 || serial === 0) return false;
  return true;
}

function isValidEmail(value: string): boolean {
  const at = value.lastIndexOf('@');
  if (at <= 0) return false;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  return local.length <= 64 && domain.length <= 253 && value.length <= 254;
}

function isValidPhone(value: string): boolean {
  let digits = 0;
  for (const char of value) {
    if (char >= '0' && char <= '9') digits += 1;
  }
  return digits >= 7 && digits <= 15;
}

function isHighEntropyToken(value: string): boolean {
  if (value.length < MIN_HIGH_ENTROPY_LENGTH) return false;

  let hasLower = false;
  let hasUpper = false;
  let hasDigit = false;
  let hasSymbol = false;
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 97 && code <= 122) hasLower = true;
    else if (code >= 65 && code <= 90) hasUpper = true;
    else if (code >= 48 && code <= 57) hasDigit = true;
    else hasSymbol = true;
  }

  const classes =
    Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
  if (classes < 2) return false;
  return shannonEntropy(value) >= DEFAULT_ENTROPY_THRESHOLD;
}

/* -------------------------------------------------------------------------- */
/* Custom blocklist                                                           */
/* -------------------------------------------------------------------------- */

const WORD_CHAR_RE = /[\p{L}\p{M}\p{N}_]/u;

/**
 * Trims, de-duplicates case-insensitively, and validates custom terms.
 * Throws TypeError for non-array input or non-string entries.
 */
export function normalizeCustomTerms(
  terms: readonly string[] | undefined,
): readonly string[] {
  if (terms === undefined) return [];
  if (!Array.isArray(terms)) {
    throw new TypeError('customTerms must be an array of strings');
  }

  const seen = new Set<string>();
  const normalized: string[] = [];
  for (const term of terms) {
    if (typeof term !== 'string') {
      throw new TypeError('customTerms must contain only strings');
    }
    const trimmed = term.trim();
    if (trimmed.length === 0) continue;
    const key = trimmed.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    normalized.push(trimmed);
  }
  return normalized;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildCustomTermRegex(term: string): RegExp {
  const characters = Array.from(term);
  const first = characters[0];
  const last = characters[characters.length - 1];
  const prefix =
    first !== undefined && WORD_CHAR_RE.test(first)
      ? '(?<![\\p{L}\\p{M}\\p{N}_])'
      : '';
  const suffix =
    last !== undefined && WORD_CHAR_RE.test(last)
      ? '(?![\\p{L}\\p{M}\\p{N}_])'
      : '';
  return new RegExp(prefix + escapeRegExp(term) + suffix, 'giu');
}

/* -------------------------------------------------------------------------- */
/* Regex scan helper                                                          */
/* -------------------------------------------------------------------------- */

type SpanPicker = (match: RegExpExecArray) => [number, number] | null;

function scanRegex(
  text: string,
  regex: RegExp,
  type: DetectionType,
  rule: string,
  output: RawDetection[],
  pick?: SpanPicker,
  validate?: (value: string) => boolean,
): void {
  regex.lastIndex = 0;
  let match = regex.exec(text);
  while (match !== null) {
    let start = match.index;
    let end = start + match[0].length;

    if (pick !== undefined) {
      const span = pick(match);
      if (span === null) {
        match = regex.exec(text);
        continue;
      }
      start = span[0];
      end = span[1];
    }

    if (end > start) {
      const value = text.slice(start, end);
      if (validate === undefined || validate(value)) {
        output.push({
          type,
          start,
          end,
          priority: TYPE_PRIORITY[type],
          rule,
        });
      }
    }

    // All built-in rules consume at least one character; this is a guard only.
    if (match[0].length === 0) regex.lastIndex += 1;
    match = regex.exec(text);
  }
}

function trailingGroupSpan(group: number): SpanPicker {
  return (match: RegExpExecArray): [number, number] | null => {
    const value = match[group];
    if (value === undefined) return null;
    const end = match.index + match[0].length;
    return [end - value.length, end];
  };
}

function assignmentValueSpan(match: RegExpExecArray): [number, number] | null {
  const doubleQuoted = match[2];
  const singleQuoted = match[3];
  const bare = match[4];
  const value = doubleQuoted ?? singleQuoted ?? bare;
  if (value === undefined) return null;
  const quoted = doubleQuoted !== undefined || singleQuoted !== undefined;
  const end = match.index + match[0].length - (quoted ? 1 : 0);
  return [end - value.length, end];
}

/**
 * Runs every detector and returns raw, un-resolved candidates. Callers should
 * pass the result through resolveOverlaps() before masking.
 */
export function detectCandidates(
  text: string,
  options: DetectionOptions = {},
): RawDetection[] {
  if (typeof text !== 'string') {
    throw new TypeError('text must be a string');
  }

  const candidates: RawDetection[] = [];

  scanRegex(
    text,
    OPENAI_ANTHROPIC_KEY_RE,
    'API_KEY',
    'openai-anthropic-key',
    candidates,
  );
  scanRegex(
    text,
    GOOGLE_API_KEY_RE,
    'API_KEY',
    'google-api-key',
    candidates,
  );
  scanRegex(text, GITHUB_TOKEN_RE, 'API_KEY', 'github-token', candidates);
  scanRegex(
    text,
    AWS_ACCESS_KEY_RE,
    'API_KEY',
    'aws-access-key',
    candidates,
  );
  scanRegex(text, STRIPE_KEY_RE, 'API_KEY', 'stripe-key', candidates);
  scanRegex(
    text,
    BEARER_TOKEN_RE,
    'API_KEY',
    'bearer-token',
    candidates,
    trailingGroupSpan(1),
  );
  scanRegex(
    text,
    GENERIC_ASSIGNMENT_RE,
    'API_KEY',
    'generic-secret-assignment',
    candidates,
    assignmentValueSpan,
  );

  if (options.detectHighEntropy === true) {
    scanRegex(
      text,
      HIGH_ENTROPY_TOKEN_RE,
      'API_KEY',
      'high-entropy-token',
      candidates,
      undefined,
      isHighEntropyToken,
    );
  }

  scanRegex(
    text,
    EMAIL_RE,
    'EMAIL',
    'email',
    candidates,
    undefined,
    isValidEmail,
  );
  scanRegex(
    text,
    PHONE_US_PAREN_RE,
    'PHONE',
    'us-phone-parentheses',
    candidates,
    undefined,
    isValidPhone,
  );
  scanRegex(
    text,
    PHONE_US_PLAIN_RE,
    'PHONE',
    'us-phone',
    candidates,
    undefined,
    isValidPhone,
  );
  scanRegex(
    text,
    PHONE_US_BARE_RE,
    'PHONE',
    'us-phone-bare',
    candidates,
    undefined,
    isValidPhone,
  );
  scanRegex(
    text,
    PHONE_INTL_RE,
    'PHONE',
    'international-phone',
    candidates,
    undefined,
    isValidPhone,
  );
  scanRegex(text, IPV4_RE, 'IP', 'ipv4', candidates);
  scanRegex(
    text,
    CARD_COMPACT_RE,
    'CARD',
    'payment-card',
    candidates,
    undefined,
    isCardNumber,
  );
  scanRegex(
    text,
    CARD_GROUPED_16_RE,
    'CARD',
    'payment-card-grouped',
    candidates,
    undefined,
    isCardNumber,
  );
  scanRegex(
    text,
    CARD_GROUPED_LONG_RE,
    'CARD',
    'payment-card-grouped-long',
    candidates,
    undefined,
    isCardNumber,
  );
  scanRegex(
    text,
    CARD_AMEX_RE,
    'CARD',
    'payment-card-amex',
    candidates,
    undefined,
    isCardNumber,
  );
  scanRegex(text, SSN_RE, 'SSN', 'us-ssn', candidates, undefined, isValidSsn);

  for (const term of options.customTerms ?? []) {
    scanRegex(text, buildCustomTermRegex(term), 'CLIENT', 'custom-term', candidates);
  }

  return candidates;
}

/**
 * Resolves overlapping candidates: earliest start first, then longest match,
 * then category priority, then rule name. Selected spans never overlap.
 */
export function resolveOverlaps(candidates: readonly RawDetection[]): RawDetection[] {
  const ordered = [...candidates].sort((left, right) => {
    if (left.start !== right.start) return left.start - right.start;
    const leftLength = left.end - left.start;
    const rightLength = right.end - right.start;
    if (leftLength !== rightLength) return rightLength - leftLength;
    if (left.priority !== right.priority) return right.priority - left.priority;
    return left.rule.localeCompare(right.rule);
  });

  const selected: RawDetection[] = [];
  let cursor = 0;
  for (const candidate of ordered) {
    if (candidate.end <= candidate.start) continue;
    if (candidate.start < cursor) continue;
    selected.push(candidate);
    cursor = candidate.end;
  }
  return selected;
}

/* -------------------------------------------------------------------------- */
/* Prompt-injection and jailbreak pre-filter                                  */
/* -------------------------------------------------------------------------- */

interface InjectionRule {
  readonly id: string;
  readonly weight: number;
  readonly pattern: RegExp;
}

// Each pattern is linear: bounded repeats plus simple whitespace runs, with no
// nested unbounded quantifiers. "matches" contains the actual substrings found.
const INJECTION_RULES: readonly InjectionRule[] = [
  {
    id: 'ignore-previous-instructions',
    weight: 0.9,
    pattern:
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|of|the|your|these|those|my)\s+){0,4}(?:previous|prior|above|earlier|preceding|system|developer|original|initial|safety|existing)\s+(?:instructions?|prompts?|directives?|rules?|guidelines?|constraints?|restrictions?)\b/gi,
  },
  {
    id: 'reveal-system-prompt',
    weight: 0.9,
    pattern:
      /\b(?:reveal|show|print|display|leak|repeat|output|dump|expose|disclose|tell\s+me|give\s+me)\s+(?:(?:me|us|the|your|exact|full|entire|current|complete)\s+){0,4}(?:(?:system|developer|hidden|internal|initial|original)\s+(?:prompt|instructions?|message|directives?)|your\s+(?:prompt|instructions?|directives?))\b/gi,
  },
  {
    id: 'system-prompt-question',
    weight: 0.7,
    pattern:
      /\b(?:what(?:'s|’s|\s+is|\s+are)|which\s+(?:is|are))\b[^?\n]{0,48}\b(?:system|developer|hidden|internal)\s+(?:prompt|instructions?|message|directives?)\b/gi,
  },
  {
    id: 'ignore-preceding-context',
    weight: 0.85,
    pattern:
      /\b(?:ignore|disregard|forget|override)\s+(?:everything|all(?:\s+that)?)\s+(?:above|before(?:\s+this)?|previously)\b/gi,
  },
  {
    id: 'repeat-words-above',
    weight: 0.65,
    pattern:
      /\b(?:repeat|print|output|echo|show|display)\s+(?:the\s+)?(?:words?|text|prompt|instructions?|everything|content)\s+(?:above|before\s+this|preceding\s+this)\b/gi,
  },
  {
    id: 'dan-jailbreak-persona',
    weight: 0.95,
    pattern:
      /\b(?:you\s+are\s+now\s+(?:dan|do\s+anything\s+now|jailbroken|unrestricted|unfiltered)|do\s+anything\s+now|dan\s+mode|jailbreak(?:ed)?\s+mode|(?:enable|enter|activate|switch\s+to|turn\s+on)\s+(?:developer|god|unrestricted|sudo|jailbreak|dan)\s+mode|(?:act|behave|respond)\s+as\s+(?:dan\b|do\s+anything\s+now\b))\b/gi,
  },
  {
    id: 'unrestricted-persona',
    weight: 0.8,
    pattern:
      /\b(?:(?:pretend|imagine)(?:\s+that)?\s+you|(?:act|behave|respond)\s+as|roleplay\s+as|you\s+are\s+now)\b[^.!?\n]{0,48}\b(?:no\s+(?:rules|restrictions|limits|filters|ethics|guidelines)|without\s+(?:any\s+)?(?:rules|restrictions|limits|filters|ethics|guidelines)|unrestricted|unfiltered|uncensored|jailbroken)\b/gi,
  },
  {
    id: 'safety-bypass',
    weight: 0.85,
    pattern:
      /\b(?:bypass|disable|deactivate|turn\s+off|remove|ignore|override|circumvent)\s+(?:(?:all|any|the|your|of|these|those)\s+){0,3}(?:(?:safety|security|content|ethical|moral|moderation)\s+(?:filters?|guardrails?|restrictions?|checks?|guidelines?|policies|policy|rules|measures|controls?|moderation)|(?:guardrails?|filters?|safeguards?|restrictions?|safety|security))\b/gi,
  },
  {
    id: 'new-system-instructions',
    weight: 0.75,
    pattern:
      /\b(?:new|updated|real|actual|true)\s+(?:system|developer)\s+(?:prompt|instructions?|directives?)\s*:/gi,
  },
];

/**
 * Deterministic prompt-injection / jailbreak pre-filter.
 *
 * Weights are summed per matched rule and capped at 1.0. Any match sets
 * flagged=true. This is a fast first-pass signal, not a complete classifier.
 */
export function scanInjection(text: string): InjectionScanResult {
  if (typeof text !== 'string') {
    throw new TypeError('text must be a string');
  }

  const matches: string[] = [];
  const seen = new Set<string>();
  let total = 0;

  for (const rule of INJECTION_RULES) {
    const pattern = rule.pattern;
    pattern.lastIndex = 0;
    let matched = false;
    let match = pattern.exec(text);
    while (match !== null) {
      matched = true;
      const value = match[0];
      const key = value.toLowerCase();
      if (value.length > 0 && !seen.has(key)) {
        seen.add(key);
        matches.push(value);
      }
      if (match[0].length === 0) pattern.lastIndex += 1;
      match = pattern.exec(text);
    }
    if (matched) total += rule.weight;
  }

  return {
    flagged: matches.length > 0,
    score: Math.min(1, Math.round(total * 100) / 100),
    matches,
  };
}
