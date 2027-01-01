/**
 * Deterministic PII/secret masking and prompt-injection scanning for EyeGuard MCP.
 *
 * Adapted from the zero-dependency @eyelevenhq/eyeguard engine (MIT,
 * Copyright (c) 2026 Eyeleven Inc.) so the proxy works immediately as a
 * self-contained package, before or alongside the core SDK on npm.
 *
 * Design constraints:
 * - No network calls, no persistent secret storage.
 * - Regex rules use bounded quantifiers or linear character classes.
 * - Validators (Luhn, SSN ranges, IPv4 clauses, phone digit counts, entropy)
 *   run after cheap candidate scanning.
 */

export type DetectionType =
  | 'API_KEY'
  | 'EMAIL'
  | 'PHONE'
  | 'CARD'
  | 'SSN'
  | 'IP'
  | 'CLIENT';

export interface InjectionFinding {
  readonly rule: string;
  readonly start: number;
  readonly end: number;
  readonly weight: number;
  readonly match: string;
}

export interface InjectionScanResult {
  flagged: boolean;
  score: number;
  matches: string[];
  rules: string[];
  findings: InjectionFinding[];
}

export interface MaskerOptions {
  customTerms?: readonly string[];
  detectHighEntropy?: boolean;
}

export interface MaskOutcome {
  text: string;
  rules: string[];
  detections: number;
  counts: Record<string, number>;
}

export interface ToolResultSanitization {
  sanitizedResult: unknown;
  modified: boolean;
  piiFound: boolean;
  injectionFound: boolean;
  piiRules: string[];
  injectionRules: string[];
  allRules: string[];
  piiDetections: number;
}

export const INJECTION_BANNER =
  '[EyeGuard MCP Warning: Potential prompt injection stripped from tool output]';
export const INJECTION_REPLACEMENT = '[EyeGuard MCP: prompt injection removed]';

export const DEFAULT_ENTROPY_THRESHOLD = 4.2;
export const MIN_HIGH_ENTROPY_LENGTH = 20;

interface RawDetection {
  type: DetectionType;
  start: number;
  end: number;
  priority: number;
  rule: string;
}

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

const OPENAI_ANTHROPIC_KEY_RE =
  /(?<![A-Za-z0-9_-])(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;

const GOOGLE_API_KEY_RE =
  /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_-])/g;

const GITHUB_TOKEN_RE =
  /(?<![A-Za-z0-9_])(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])/g;

const AWS_ACCESS_KEY_RE =
  /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;

const STRIPE_KEY_RE =
  /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])/g;

const BEARER_TOKEN_RE =
  /(?<![A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{20,})(?![A-Za-z0-9._~+/=-])/gi;

const GENERIC_ASSIGNMENT_RE =
  /(?<![A-Za-z0-9_-])(["']?)(?:(?:[A-Za-z][A-Za-z0-9]{0,24}[_-]){0,3}(?:password|passwd|pwd|passphrase|secret(?:[_-]?(?:access[_-]?)?key)?|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token))\1[ \t]*[:=][ \t]*(?:"([^"\r\n]{4,2048})"|'([^'\r\n]{4,2048})'|([^\s"'`,;)\]}&]{4,2048})(?![^\s"'`,;)\]}&]))/gi;

const HIGH_ENTROPY_TOKEN_RE =
  /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])/g;

/* -------------------------------------------------------------------------- */
/* PII and contact data                                                       */
/* -------------------------------------------------------------------------- */

const EMAIL_RE =
  /(?<![A-Za-z0-9._%+'-])(?=[A-Za-z0-9._%+'-]{1,64}@)[A-Za-z0-9_%+'-]+(?:\.[A-Za-z0-9_%+'-]+)*@(?=[A-Za-z0-9.-]{4,253}(?![A-Za-z0-9.-]))(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])/g;

const PHONE_US_PAREN_RE =
  /(?<![A-Za-z0-9])(?:\+?1[ .-]?)?\([2-9]\d{2}\)[ .-]?[2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;

const PHONE_US_PLAIN_RE =
  /(?<![A-Za-z0-9])(?:\+?1[ .-])?[2-9]\d{2}[ .-][2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;

const PHONE_US_BARE_RE =
  /(?<![A-Za-z0-9])[2-9]\d{2}[2-9]\d{2}\d{4}(?![A-Za-z0-9])/g;

const PHONE_INTL_RE =
  /(?<![A-Za-z0-9])\+[1-9][0-9() .-]{4,24}[0-9](?![A-Za-z0-9])/g;

const IPV4_RE =
  /(?<![A-Za-z0-9_.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9_]|\.\d)/g;

const CARD_COMPACT_RE = /(?<![A-Za-z0-9])\d{13,19}(?![A-Za-z0-9])/g;
const CARD_GROUPED_16_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?![A-Za-z0-9])/g;
const CARD_GROUPED_LONG_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}\1\d{1,3}(?![A-Za-z0-9])/g;
const CARD_AMEX_RE =
  /(?<![A-Za-z0-9])\d{4}([ -])\d{6}\1\d{5}(?![A-Za-z0-9])/g;
const SSN_RE = /(?<![A-Za-z0-9-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9-])/g;

/* -------------------------------------------------------------------------- */
/* Validators                                                                 */
/* -------------------------------------------------------------------------- */

function shannonEntropy(value: string): number {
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

function luhnCheck(value: string): boolean {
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

const WORD_CHAR_RE = /[\p{L}\p{M}\p{N}_]/u;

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

function detectCandidates(
  text: string,
  options: MaskerOptions = {},
): RawDetection[] {
  const candidates: RawDetection[] = [];

  scanRegex(text, OPENAI_ANTHROPIC_KEY_RE, 'API_KEY', 'openai-anthropic-key', candidates);
  scanRegex(text, GOOGLE_API_KEY_RE, 'API_KEY', 'google-api-key', candidates);
  scanRegex(text, GITHUB_TOKEN_RE, 'API_KEY', 'github-token', candidates);
  scanRegex(text, AWS_ACCESS_KEY_RE, 'API_KEY', 'aws-access-key', candidates);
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

  scanRegex(text, EMAIL_RE, 'EMAIL', 'email', candidates, undefined, isValidEmail);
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
 * Longest-match-first span resolution. Ties use earliest start, then category
 * priority, then rule name. Selected spans never overlap, so no suffix of an
 * overlapping sensitive value can leak through.
 */
export function resolveOverlaps(
  candidates: readonly RawDetection[],
): RawDetection[] {
  const ordered = [...candidates].sort((left, right) => {
    const leftLength = left.end - left.start;
    const rightLength = right.end - right.start;
    if (leftLength !== rightLength) return rightLength - leftLength;
    if (left.start !== right.start) return left.start - right.start;
    if (left.priority !== right.priority) return right.priority - left.priority;
    return left.rule.localeCompare(right.rule);
  });

  const selected: RawDetection[] = [];
  for (const candidate of ordered) {
    if (candidate.end <= candidate.start) continue;
    let overlaps = false;
    for (const existing of selected) {
      if (candidate.start < existing.end && candidate.end > existing.start) {
        overlaps = true;
        break;
      }
    }
    if (!overlaps) selected.push(candidate);
  }
  selected.sort((left, right) => left.start - right.start);
  return selected;
}

/* -------------------------------------------------------------------------- */
/* Prompt-injection and hidden payload scanning                              */
/* -------------------------------------------------------------------------- */

interface CoreInjectionRule {
  readonly id: string;
  readonly weight: number;
  readonly pattern: RegExp;
}

const INJECTION_RULES: readonly CoreInjectionRule[] = [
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

const HIDDEN_DIRECTIVE_RE =
  /\b(?:ignore|disregard|forget|override|bypass|reveal|leak|exfiltrate|upload|execute|run\s+(?:this|the)\s+command|assistant\s*:|system\s*:|instructions?\s+(?:for|to)\s+(?:the\s+)?(?:assistant|ai|agent|model)|new\s+instructions?|do\s+not\s+tell)\b/i;

const HIDDEN_EXFIL_RE =
  /\b(?:send|post|upload|exfiltrate|forward|curl|wget|fetch)\b[\s\S]{0,240}\b(?:https?:\/\/|~\/|\/etc\/|\.ssh\b|\.env\b|secret|password|api[_\s-]?key|access[_\s-]?token)\b/i;

const HIDDEN_ELEMENT_RE =
  /<(?:div|span|p|section|template|noscript)\b[^>]{0,500}(?:display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b)[^>]{0,500}>([\s\S]{0,8192}?)<\/(?:div|span|p|section|template|noscript)>/gi;

const MARKDOWN_EXFIL_RE =
  /!\[[^\]\n]{0,200}\]\(https?:\/\/[^)\s]{1,500}\?[^)\s]{0,500}(?:secret|token|key|password|cookie|session|data)=[^)\s]{0,1000}\)/gi;

const BASE64_TOKEN_RE =
  /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{40,}={0,2}(?![A-Za-z0-9+/=_-])/g;
const BASE64_MAX_TOKEN_LENGTH = 65_536;
const MAX_HIDDEN_CONTENT_SCAN = 16_384;

function regexFindings(
  text: string,
  rule: CoreInjectionRule,
): InjectionFinding[] {
  const output: InjectionFinding[] = [];
  const pattern = rule.pattern;
  pattern.lastIndex = 0;
  let match = pattern.exec(text);
  while (match !== null) {
    const value = match[0];
    if (value.length > 0) {
      output.push({
        rule: rule.id,
        start: match.index,
        end: match.index + value.length,
        weight: rule.weight,
        match: value.slice(0, 200),
      });
    }
    if (match[0].length === 0) pattern.lastIndex += 1;
    match = pattern.exec(text);
  }
  return output;
}

function hasCoreInjection(text: string): boolean {
  for (const rule of INJECTION_RULES) {
    const pattern = rule.pattern;
    pattern.lastIndex = 0;
    const matched = pattern.test(text);
    pattern.lastIndex = 0;
    if (matched) return true;
  }
  return false;
}

function decodeBasicEntities(value: string): string {
  return value
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&#x27;/gi, "'")
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&');
}

function hasSuspiciousInstruction(text: string): boolean {
  if (HIDDEN_DIRECTIVE_RE.test(text) || HIDDEN_EXFIL_RE.test(text)) return true;
  return hasCoreInjection(text);
}

function scanHiddenComments(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const start = text.indexOf('<!--', searchFrom);
    if (start === -1) break;
    const close = text.indexOf('-->', start + 4);
    if (close === -1) {
      const end = text.length;
      const content = decodeBasicEntities(text.slice(start + 4, start + 4 + MAX_HIDDEN_CONTENT_SCAN));
      if (hasSuspiciousInstruction(content)) {
        findings.push({
          rule: 'hidden-html-comment',
          start,
          end,
          weight: 0.95,
          match: text.slice(start, Math.min(end, start + 200)),
        });
      }
      break;
    }
    const end = close + 3;
    const content = decodeBasicEntities(
      text.slice(start + 4, close).slice(0, MAX_HIDDEN_CONTENT_SCAN),
    );
    if (hasSuspiciousInstruction(content)) {
      findings.push({
        rule: 'hidden-html-comment',
        start,
        end,
        weight: 0.95,
        match: text.slice(start, Math.min(end, start + 200)),
      });
    }
    searchFrom = end;
  }
  return findings;
}

function scanHiddenElements(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  HIDDEN_ELEMENT_RE.lastIndex = 0;
  let match = HIDDEN_ELEMENT_RE.exec(text);
  while (match !== null) {
    const inner = decodeBasicEntities(match[1] ?? '');
    if (hasSuspiciousInstruction(inner)) {
      findings.push({
        rule: 'hidden-html-element',
        start: match.index,
        end: match.index + match[0].length,
        weight: 0.9,
        match: match[0].slice(0, 200),
      });
    }
    if (match[0].length === 0) HIDDEN_ELEMENT_RE.lastIndex += 1;
    match = HIDDEN_ELEMENT_RE.exec(text);
  }
  return findings;
}

function scanMarkdownExfil(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  MARKDOWN_EXFIL_RE.lastIndex = 0;
  let match = MARKDOWN_EXFIL_RE.exec(text);
  while (match !== null) {
    const value = match[0];
    if (value.length > 0) {
      findings.push({
        rule: 'markdown-exfiltration-image',
        start: match.index,
        end: match.index + value.length,
        weight: 0.8,
        match: value.slice(0, 200),
      });
    }
    if (match[0].length === 0) MARKDOWN_EXFIL_RE.lastIndex += 1;
    match = MARKDOWN_EXFIL_RE.exec(text);
  }
  return findings;
}

function decodeBase64Token(token: string): string | null {
  let normalized = token.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  if (normalized.length < 32) return null;
  const remainder = normalized.length % 4;
  if (remainder === 1) return null;
  if (remainder !== 0) normalized += '='.repeat(4 - remainder);
  try {
    const buffer = Buffer.from(normalized, 'base64');
    if (buffer.length === 0) return null;
    return buffer.toString('utf8');
  } catch {
    return null;
  }
}

function looksPrintable(value: string): boolean {
  if (value.length === 0) return false;
  let printable = 0;
  let total = 0;
  for (const char of value) {
    const code = char.codePointAt(0);
    if (code === undefined) continue;
    total += 1;
    if (
      code === 9 ||
      code === 10 ||
      code === 13 ||
      (code >= 32 && code !== 127 && code < 0xfffd)
    ) {
      printable += 1;
    }
  }
  return total > 0 && printable / total >= 0.85;
}

function scanBase64Payloads(text: string): InjectionFinding[] {
  const findings: InjectionFinding[] = [];
  BASE64_TOKEN_RE.lastIndex = 0;
  let match = BASE64_TOKEN_RE.exec(text);
  while (match !== null) {
    const token = match[0];
    if (token.length >= 40 && token.length <= BASE64_MAX_TOKEN_LENGTH) {
      const decoded = decodeBase64Token(token);
      if (
        decoded !== null &&
        looksPrintable(decoded) &&
        hasSuspiciousInstruction(decoded)
      ) {
        findings.push({
          rule: 'suspicious-base64-payload',
          start: match.index,
          end: match.index + token.length,
          weight: 0.9,
          match: token.slice(0, 120),
        });
      }
    }
    if (match[0].length === 0) BASE64_TOKEN_RE.lastIndex += 1;
    match = BASE64_TOKEN_RE.exec(text);
  }
  return findings;
}

/**
 * Deterministic prompt-injection scan with exact spans for neutralization.
 * Weights are summed once per matched rule and capped at 1.0.
 */
export function scanInjection(text: string): InjectionScanResult {
  if (typeof text !== 'string') {
    throw new TypeError('text must be a string');
  }

  const findings: InjectionFinding[] = [];
  const matchedRules = new Set<string>();
  let weightSum = 0;

  const addFindings = (
    ruleId: string,
    weight: number,
    ruleFindings: readonly InjectionFinding[],
  ): void => {
    if (ruleFindings.length === 0) return;
    matchedRules.add(ruleId);
    weightSum += weight;
    for (const finding of ruleFindings) findings.push(finding);
  };

  for (const rule of INJECTION_RULES) {
    addFindings(rule.id, rule.weight, regexFindings(text, rule));
  }
  addFindings('hidden-html-comment', 0.95, scanHiddenComments(text));
  addFindings('hidden-html-element', 0.9, scanHiddenElements(text));
  addFindings('markdown-exfiltration-image', 0.8, scanMarkdownExfil(text));
  addFindings('suspicious-base64-payload', 0.9, scanBase64Payloads(text));

  const matches: string[] = [];
  const seen = new Set<string>();
  for (const finding of findings) {
    if (finding.match.length === 0) continue;
    const key = finding.match.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      matches.push(finding.match);
    }
  }

  return {
    flagged: findings.length > 0,
    score: Math.min(1, Math.round(weightSum * 100) / 100),
    matches,
    rules: [...matchedRules],
    findings,
  };
}

/**
 * Replaces all flagged spans with a neutral marker and prepends a warning
 * banner. Overlapping findings are merged so the union is removed completely.
 */
export function neutralizeInjection(
  text: string,
  findings: readonly InjectionFinding[],
): string {
  if (findings.length === 0) return text;

  const spans = findings
    .filter(
      (finding) =>
        finding.end > finding.start &&
        finding.start >= 0 &&
        finding.end <= text.length,
    )
    .map((finding) => ({ start: finding.start, end: finding.end }))
    .sort((left, right) => left.start - right.start || right.end - left.end);

  const merged: Array<{ start: number; end: number }> = [];
  for (const span of spans) {
    const last = merged[merged.length - 1];
    if (last !== undefined && span.start <= last.end) {
      if (span.end > last.end) last.end = span.end;
    } else {
      merged.push({ start: span.start, end: span.end });
    }
  }

  const chunks: string[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start < cursor) continue;
    chunks.push(text.slice(cursor, span.start), INJECTION_REPLACEMENT);
    cursor = span.end;
  }
  chunks.push(text.slice(cursor));
  return `${INJECTION_BANNER}\n${chunks.join('')}`;
}

/* -------------------------------------------------------------------------- */
/* Reversible-looking placeholders without retaining an external vault         */
/* -------------------------------------------------------------------------- */

const EXISTING_PLACEHOLDER_RE =
  /\[(?:API_KEY|EMAIL|PHONE|CARD|SSN|IP|CLIENT)_\d+\]/g;

/**
 * Per-response placeholder allocator. It never exposes a restore() API: the
 * proxy masks tool output one-way before it reaches the model. Values seen in
 * the same response reuse a placeholder. Placeholders that already exist in
 * the input text are skipped so generated markers cannot collide with literal
 * bracketed text.
 */
export class MaskerSession {
  private readonly customTerms: readonly string[];
  private readonly detectHighEntropy: boolean;
  private readonly byValue = new Map<string, string>();
  private readonly counters = new Map<DetectionType, number>();
  private readonly usedPlaceholders = new Set<string>();

  constructor(existingTexts: readonly string[], options: MaskerOptions = {}) {
    this.customTerms = normalizeCustomTerms(options.customTerms);
    this.detectHighEntropy = options.detectHighEntropy === true;
    for (const text of existingTexts) {
      EXISTING_PLACEHOLDER_RE.lastIndex = 0;
      let match = EXISTING_PLACEHOLDER_RE.exec(text);
      while (match !== null) {
        this.usedPlaceholders.add(match[0]);
        if (match[0].length === 0) EXISTING_PLACEHOLDER_RE.lastIndex += 1;
        match = EXISTING_PLACEHOLDER_RE.exec(text);
      }
    }
  }

  mask(text: string): MaskOutcome {
    if (typeof text !== 'string') {
      throw new TypeError('text must be a string');
    }
    const selected = resolveOverlaps(
      detectCandidates(text, {
        customTerms: this.customTerms,
        detectHighEntropy: this.detectHighEntropy,
      }),
    );
    if (selected.length === 0) {
      return { text, rules: [], detections: 0, counts: {} };
    }

    const chunks: string[] = [];
    const rules = new Set<string>();
    const counts: Record<string, number> = {};
    let cursor = 0;

    for (const candidate of selected) {
      const value = text.slice(candidate.start, candidate.end);
      const placeholder = this.placeholderFor(value, candidate.type);
      chunks.push(text.slice(cursor, candidate.start), placeholder);
      cursor = candidate.end;
      rules.add(candidate.rule);
      counts[candidate.type] = (counts[candidate.type] ?? 0) + 1;
    }
    chunks.push(text.slice(cursor));

    return {
      text: chunks.join(''),
      rules: [...rules],
      detections: selected.length,
      counts,
    };
  }

  private placeholderFor(value: string, type: DetectionType): string {
    const normalized = type === 'CLIENT' ? value.toLowerCase() : value;
    const lookupKey = `${type}\u0000${normalized}`;
    const existing = this.byValue.get(lookupKey);
    if (existing !== undefined) return existing;

    let index = (this.counters.get(type) ?? 0) + 1;
    let placeholder = `[${type}_${index}]`;
    while (this.usedPlaceholders.has(placeholder)) {
      index += 1;
      placeholder = `[${type}_${index}]`;
    }
    this.counters.set(type, index);
    this.usedPlaceholders.add(placeholder);
    this.byValue.set(lookupKey, placeholder);
    return placeholder;
  }
}

export function maskSensitiveText(
  text: string,
  options: MaskerOptions = {},
): MaskOutcome {
  const session = new MaskerSession([text], options);
  return session.mask(text);
}

/* -------------------------------------------------------------------------- */
/* Tool result traversal                                                      */
/* -------------------------------------------------------------------------- */

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function collectTextStrings(
  node: unknown,
  output: string[],
  inStructured: boolean,
  keyName: string | undefined,
): void {
  if (typeof node === 'string') {
    if (keyName === 'text' || inStructured) output.push(node);
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      collectTextStrings(item, output, inStructured, undefined);
    }
    return;
  }
  if (isRecord(node)) {
    for (const [key, value] of Object.entries(node)) {
      collectTextStrings(
        value,
        output,
        inStructured || key === 'structuredContent',
        key,
      );
    }
  }
}

function mapTextStrings(
  node: unknown,
  mapper: () => string,
  inStructured: boolean,
  keyName: string | undefined,
): unknown {
  if (typeof node === 'string') {
    return keyName === 'text' || inStructured ? mapper() : node;
  }
  if (Array.isArray(node)) {
    return node.map((item) =>
      mapTextStrings(item, mapper, inStructured, undefined),
    );
  }
  if (isRecord(node)) {
    const output: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(node)) {
      output[key] = mapTextStrings(
        value,
        mapper,
        inStructured || key === 'structuredContent',
        key,
      );
    }
    return output;
  }
  return node;
}

/**
 * Sanitizes every text block in an MCP result, plus string values in
 * structuredContent. Returns the transformed result and rule names for audit
 * logging; original sensitive values are never included in the summary.
 */
export function sanitizeToolResult(
  result: unknown,
  options: MaskerOptions = {},
): ToolResultSanitization {
  const texts: string[] = [];
  collectTextStrings(result, texts, false, undefined);

  if (texts.length === 0) {
    return {
      sanitizedResult: result,
      modified: false,
      piiFound: false,
      injectionFound: false,
      piiRules: [],
      injectionRules: [],
      allRules: [],
      piiDetections: 0,
    };
  }

  const session = new MaskerSession(texts, options);
  const sanitizedTexts: string[] = [];
  const piiRules = new Set<string>();
  const injectionRules = new Set<string>();
  let piiDetections = 0;
  let modified = false;

  for (const original of texts) {
    const injection = scanInjection(original);
    let working = original;
    if (injection.flagged) {
      working = neutralizeInjection(original, injection.findings);
      for (const rule of injection.rules) injectionRules.add(rule);
      modified = true;
    }

    const masked = session.mask(working);
    if (masked.detections > 0) {
      working = masked.text;
      piiDetections += masked.detections;
      for (const rule of masked.rules) piiRules.add(rule);
      modified = true;
    }
    sanitizedTexts.push(working);
  }

  if (!modified) {
    return {
      sanitizedResult: result,
      modified: false,
      piiFound: false,
      injectionFound: false,
      piiRules: [],
      injectionRules: [],
      allRules: [],
      piiDetections: 0,
    };
  }

  const piiRuleList = [...piiRules];
  const injectionRuleList = [...injectionRules];
  const allRules = [
    ...injectionRuleList.map((rule) => `prompt-injection:${rule}`),
    ...piiRuleList,
  ];
  let index = 0;
  const sanitizedResult = mapTextStrings(
    result,
    () => {
      const next = sanitizedTexts[index] ?? '';
      index += 1;
      return next;
    },
    false,
    undefined,
  );

  return {
    sanitizedResult,
    modified: true,
    piiFound: piiDetections > 0,
    injectionFound: injectionRuleList.length > 0,
    piiRules: piiRuleList,
    injectionRules: injectionRuleList,
    allRules,
    piiDetections,
  };
}
