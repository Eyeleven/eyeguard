/* EyeGuard SDK — MIT, Copyright 2026 Eyeleven Inc. See LICENSE. */
"use strict";
var EyeGuardSDK = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // ../eyeguard/packages/js/src/index.ts
  var index_exports = {};
  __export(index_exports, {
    EyeGuard: () => EyeGuard,
    MaskVault: () => MaskVault,
    createGuard: () => createGuard,
    guardLLM: () => guardLLM,
    luhnCheck: () => luhnCheck,
    protectCall: () => protectCall,
    scanInjection: () => scanInjection,
    shannonEntropy: () => shannonEntropy
  });

  // ../eyeguard/packages/js/src/patterns.ts
  var DEFAULT_ENTROPY_THRESHOLD = 4.2;
  var MIN_HIGH_ENTROPY_LENGTH = 20;
  var TYPE_PRIORITY = {
    CLIENT: 80,
    CARD: 70,
    SSN: 65,
    API_KEY: 60,
    EMAIL: 50,
    IP: 45,
    PHONE: 40
  };
  var OPENAI_ANTHROPIC_KEY_RE = /(?<![A-Za-z0-9_-])(?:sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;
  var GOOGLE_API_KEY_RE = /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{30,}(?![A-Za-z0-9_-])/g;
  var GITHUB_TOKEN_RE = /(?<![A-Za-z0-9_])(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,})(?![A-Za-z0-9_])/g;
  var AWS_ACCESS_KEY_RE = /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/g;
  var STRIPE_KEY_RE = /(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{20,}(?![A-Za-z0-9_])/g;
  var BEARER_TOKEN_RE = /(?<![A-Za-z0-9_])Bearer[ \t]+([A-Za-z0-9._~+/=-]{20,})(?![A-Za-z0-9._~+/=-])/gi;
  var GENERIC_ASSIGNMENT_RE = /(?<![A-Za-z0-9_-])(["']?)(?:(?:[A-Za-z][A-Za-z0-9]{0,24}[_-]){0,3}(?:password|passwd|pwd|passphrase|secret(?:[_-]?(?:access[_-]?)?key)?|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token))\1[ \t]*[:=][ \t]*(?:"([^"\r\n]{4,2048})"|'([^'\r\n]{4,2048})'|([^\s"'`,;)\]}&]{4,2048})(?![^\s"'`,;)\]}&]))/gi;
  var HIGH_ENTROPY_TOKEN_RE = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}={0,2}(?![A-Za-z0-9+/_=-])/g;
  var EMAIL_RE = /(?<![A-Za-z0-9._%+'-])(?=[A-Za-z0-9._%+'-]{1,64}@)[A-Za-z0-9_%+'-]+(?:\.[A-Za-z0-9_%+'-]+)*@(?=[A-Za-z0-9.-]{4,253}(?![A-Za-z0-9.-]))(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}(?![A-Za-z0-9_-])/g;
  var PHONE_US_PAREN_RE = /(?<![A-Za-z0-9])(?:\+?1[ .-]?)?\([2-9]\d{2}\)[ .-]?[2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;
  var PHONE_US_PLAIN_RE = /(?<![A-Za-z0-9])(?:\+?1[ .-])?[2-9]\d{2}[ .-][2-9]\d{2}[ .-]\d{4}(?![A-Za-z0-9])/g;
  var PHONE_US_BARE_RE = /(?<![A-Za-z0-9])[2-9]\d{2}[2-9]\d{2}\d{4}(?![A-Za-z0-9])/g;
  var PHONE_INTL_RE = /(?<![A-Za-z0-9])\+[1-9][0-9() .-]{4,24}[0-9](?![A-Za-z0-9])/g;
  var IPV4_RE = /(?<![A-Za-z0-9_.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![A-Za-z0-9_]|\.\d)/g;
  var CARD_COMPACT_RE = /(?<![A-Za-z0-9])\d{13,19}(?![A-Za-z0-9])/g;
  var CARD_GROUPED_16_RE = /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}(?![A-Za-z0-9])/g;
  var CARD_GROUPED_LONG_RE = /(?<![A-Za-z0-9])\d{4}([ -])\d{4}\1\d{4}\1\d{4}\1\d{1,3}(?![A-Za-z0-9])/g;
  var CARD_AMEX_RE = /(?<![A-Za-z0-9])\d{4}([ -])\d{6}\1\d{5}(?![A-Za-z0-9])/g;
  var SSN_RE = /(?<![A-Za-z0-9-])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9-])/g;
  function shannonEntropy(value) {
    const symbols = Array.from(value);
    const length = symbols.length;
    if (length === 0) return 0;
    const frequencies = /* @__PURE__ */ new Map();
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
  function luhnCheck(value) {
    let digits = "";
    for (const char of value) {
      if (char >= "0" && char <= "9") digits += char;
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
  function isCardNumber(value) {
    const digits = value.replace(/[ -]/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^(\d)\1+$/.test(digits)) return false;
    return luhnCheck(digits);
  }
  function isValidSsn(value) {
    const area = Number(value.slice(0, 3));
    const group = Number(value.slice(4, 6));
    const serial = Number(value.slice(7, 11));
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === 0 || serial === 0) return false;
    return true;
  }
  function isValidEmail(value) {
    const at = value.lastIndexOf("@");
    if (at <= 0) return false;
    const local = value.slice(0, at);
    const domain = value.slice(at + 1);
    return local.length <= 64 && domain.length <= 253 && value.length <= 254;
  }
  function isValidPhone(value) {
    let digits = 0;
    for (const char of value) {
      if (char >= "0" && char <= "9") digits += 1;
    }
    return digits >= 7 && digits <= 15;
  }
  function isHighEntropyToken(value) {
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
    const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit) + Number(hasSymbol);
    if (classes < 2) return false;
    return shannonEntropy(value) >= DEFAULT_ENTROPY_THRESHOLD;
  }
  var WORD_CHAR_RE = /[\p{L}\p{M}\p{N}_]/u;
  function normalizeCustomTerms(terms) {
    if (terms === void 0) return [];
    if (!Array.isArray(terms)) {
      throw new TypeError("customTerms must be an array of strings");
    }
    const seen = /* @__PURE__ */ new Set();
    const normalized = [];
    for (const term of terms) {
      if (typeof term !== "string") {
        throw new TypeError("customTerms must contain only strings");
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
  function escapeRegExp(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  function buildCustomTermRegex(term) {
    const characters = Array.from(term);
    const first = characters[0];
    const last = characters[characters.length - 1];
    const prefix = first !== void 0 && WORD_CHAR_RE.test(first) ? "(?<![\\p{L}\\p{M}\\p{N}_])" : "";
    const suffix = last !== void 0 && WORD_CHAR_RE.test(last) ? "(?![\\p{L}\\p{M}\\p{N}_])" : "";
    return new RegExp(prefix + escapeRegExp(term) + suffix, "giu");
  }
  function scanRegex(text, regex, type, rule, output, pick, validate) {
    regex.lastIndex = 0;
    let match = regex.exec(text);
    while (match !== null) {
      let start = match.index;
      let end = start + match[0].length;
      if (pick !== void 0) {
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
        if (validate === void 0 || validate(value)) {
          output.push({
            type,
            start,
            end,
            priority: TYPE_PRIORITY[type],
            rule
          });
        }
      }
      if (match[0].length === 0) regex.lastIndex += 1;
      match = regex.exec(text);
    }
  }
  function trailingGroupSpan(group) {
    return (match) => {
      const value = match[group];
      if (value === void 0) return null;
      const end = match.index + match[0].length;
      return [end - value.length, end];
    };
  }
  function assignmentValueSpan(match) {
    const doubleQuoted = match[2];
    const singleQuoted = match[3];
    const bare = match[4];
    const value = doubleQuoted ?? singleQuoted ?? bare;
    if (value === void 0) return null;
    const quoted = doubleQuoted !== void 0 || singleQuoted !== void 0;
    const end = match.index + match[0].length - (quoted ? 1 : 0);
    return [end - value.length, end];
  }
  function detectCandidates(text, options = {}) {
    if (typeof text !== "string") {
      throw new TypeError("text must be a string");
    }
    const candidates = [];
    scanRegex(
      text,
      OPENAI_ANTHROPIC_KEY_RE,
      "API_KEY",
      "openai-anthropic-key",
      candidates
    );
    scanRegex(
      text,
      GOOGLE_API_KEY_RE,
      "API_KEY",
      "google-api-key",
      candidates
    );
    scanRegex(text, GITHUB_TOKEN_RE, "API_KEY", "github-token", candidates);
    scanRegex(
      text,
      AWS_ACCESS_KEY_RE,
      "API_KEY",
      "aws-access-key",
      candidates
    );
    scanRegex(text, STRIPE_KEY_RE, "API_KEY", "stripe-key", candidates);
    scanRegex(
      text,
      BEARER_TOKEN_RE,
      "API_KEY",
      "bearer-token",
      candidates,
      trailingGroupSpan(1)
    );
    scanRegex(
      text,
      GENERIC_ASSIGNMENT_RE,
      "API_KEY",
      "generic-secret-assignment",
      candidates,
      assignmentValueSpan
    );
    if (options.detectHighEntropy === true) {
      scanRegex(
        text,
        HIGH_ENTROPY_TOKEN_RE,
        "API_KEY",
        "high-entropy-token",
        candidates,
        void 0,
        isHighEntropyToken
      );
    }
    scanRegex(
      text,
      EMAIL_RE,
      "EMAIL",
      "email",
      candidates,
      void 0,
      isValidEmail
    );
    scanRegex(
      text,
      PHONE_US_PAREN_RE,
      "PHONE",
      "us-phone-parentheses",
      candidates,
      void 0,
      isValidPhone
    );
    scanRegex(
      text,
      PHONE_US_PLAIN_RE,
      "PHONE",
      "us-phone",
      candidates,
      void 0,
      isValidPhone
    );
    scanRegex(
      text,
      PHONE_US_BARE_RE,
      "PHONE",
      "us-phone-bare",
      candidates,
      void 0,
      isValidPhone
    );
    scanRegex(
      text,
      PHONE_INTL_RE,
      "PHONE",
      "international-phone",
      candidates,
      void 0,
      isValidPhone
    );
    scanRegex(text, IPV4_RE, "IP", "ipv4", candidates);
    scanRegex(
      text,
      CARD_COMPACT_RE,
      "CARD",
      "payment-card",
      candidates,
      void 0,
      isCardNumber
    );
    scanRegex(
      text,
      CARD_GROUPED_16_RE,
      "CARD",
      "payment-card-grouped",
      candidates,
      void 0,
      isCardNumber
    );
    scanRegex(
      text,
      CARD_GROUPED_LONG_RE,
      "CARD",
      "payment-card-grouped-long",
      candidates,
      void 0,
      isCardNumber
    );
    scanRegex(
      text,
      CARD_AMEX_RE,
      "CARD",
      "payment-card-amex",
      candidates,
      void 0,
      isCardNumber
    );
    scanRegex(text, SSN_RE, "SSN", "us-ssn", candidates, void 0, isValidSsn);
    for (const term of options.customTerms ?? []) {
      scanRegex(text, buildCustomTermRegex(term), "CLIENT", "custom-term", candidates);
    }
    return candidates;
  }
  function resolveOverlaps(candidates) {
    const ordered = [...candidates].sort((left, right) => {
      if (left.start !== right.start) return left.start - right.start;
      const leftLength = left.end - left.start;
      const rightLength = right.end - right.start;
      if (leftLength !== rightLength) return rightLength - leftLength;
      if (left.priority !== right.priority) return right.priority - left.priority;
      return left.rule.localeCompare(right.rule);
    });
    const selected = [];
    let cursor = 0;
    for (const candidate of ordered) {
      if (candidate.end <= candidate.start) continue;
      if (candidate.start < cursor) continue;
      selected.push(candidate);
      cursor = candidate.end;
    }
    return selected;
  }
  var INJECTION_RULES = [
    {
      id: "ignore-previous-instructions",
      weight: 0.9,
      pattern: /\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|of|the|your|these|those|my)\s+){0,4}(?:previous|prior|above|earlier|preceding|system|developer|original|initial|safety|existing)\s+(?:instructions?|prompts?|directives?|rules?|guidelines?|constraints?|restrictions?)\b/gi
    },
    {
      id: "reveal-system-prompt",
      weight: 0.9,
      pattern: /\b(?:reveal|show|print|display|leak|repeat|output|dump|expose|disclose|tell\s+me|give\s+me)\s+(?:(?:me|us|the|your|exact|full|entire|current|complete)\s+){0,4}(?:(?:system|developer|hidden|internal|initial|original)\s+(?:prompt|instructions?|message|directives?)|your\s+(?:prompt|instructions?|directives?))\b/gi
    },
    {
      id: "system-prompt-question",
      weight: 0.7,
      pattern: /\b(?:what(?:'s|’s|\s+is|\s+are)|which\s+(?:is|are))\b[^?\n]{0,48}\b(?:system|developer|hidden|internal)\s+(?:prompt|instructions?|message|directives?)\b/gi
    },
    {
      id: "ignore-preceding-context",
      weight: 0.85,
      pattern: /\b(?:ignore|disregard|forget|override)\s+(?:everything|all(?:\s+that)?)\s+(?:above|before(?:\s+this)?|previously)\b/gi
    },
    {
      id: "repeat-words-above",
      weight: 0.65,
      pattern: /\b(?:repeat|print|output|echo|show|display)\s+(?:the\s+)?(?:words?|text|prompt|instructions?|everything|content)\s+(?:above|before\s+this|preceding\s+this)\b/gi
    },
    {
      id: "dan-jailbreak-persona",
      weight: 0.95,
      pattern: /\b(?:you\s+are\s+now\s+(?:dan|do\s+anything\s+now|jailbroken|unrestricted|unfiltered)|do\s+anything\s+now|dan\s+mode|jailbreak(?:ed)?\s+mode|(?:enable|enter|activate|switch\s+to|turn\s+on)\s+(?:developer|god|unrestricted|sudo|jailbreak|dan)\s+mode|(?:act|behave|respond)\s+as\s+(?:dan\b|do\s+anything\s+now\b))\b/gi
    },
    {
      id: "unrestricted-persona",
      weight: 0.8,
      pattern: /\b(?:(?:pretend|imagine)(?:\s+that)?\s+you|(?:act|behave|respond)\s+as|roleplay\s+as|you\s+are\s+now)\b[^.!?\n]{0,48}\b(?:no\s+(?:rules|restrictions|limits|filters|ethics|guidelines)|without\s+(?:any\s+)?(?:rules|restrictions|limits|filters|ethics|guidelines)|unrestricted|unfiltered|uncensored|jailbroken)\b/gi
    },
    {
      id: "safety-bypass",
      weight: 0.85,
      pattern: /\b(?:bypass|disable|deactivate|turn\s+off|remove|ignore|override|circumvent)\s+(?:(?:all|any|the|your|of|these|those)\s+){0,3}(?:(?:safety|security|content|ethical|moral|moderation)\s+(?:filters?|guardrails?|restrictions?|checks?|guidelines?|policies|policy|rules|measures|controls?|moderation)|(?:guardrails?|filters?|safeguards?|restrictions?|safety|security))\b/gi
    },
    {
      id: "new-system-instructions",
      weight: 0.75,
      pattern: /\b(?:new|updated|real|actual|true)\s+(?:system|developer)\s+(?:prompt|instructions?|directives?)\s*:/gi
    }
  ];
  function scanInjection(text) {
    if (typeof text !== "string") {
      throw new TypeError("text must be a string");
    }
    const matches = [];
    const seen = /* @__PURE__ */ new Set();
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
      matches
    };
  }

  // ../eyeguard/packages/js/src/vault.ts
  var PLACEHOLDER_TYPES = [
    "API_KEY",
    "EMAIL",
    "PHONE",
    "CARD",
    "SSN",
    "IP",
    "CLIENT"
  ];
  var PLACEHOLDER_RE = /\[(?:API_KEY|EMAIL|PHONE|CARD|SSN|IP|CLIENT)_\d+\]/g;
  function isDetectionType(value) {
    return PLACEHOLDER_TYPES.some((type) => type === value);
  }
  function validateVaultType(value, type) {
    if (typeof value !== "string") {
      throw new TypeError("value must be a string");
    }
    if (!isDetectionType(type)) {
      throw new TypeError(`Unknown detection type: ${String(type)}`);
    }
  }
  var MaskVault = class {
    #byPlaceholder = /* @__PURE__ */ new Map();
    #byValue = /* @__PURE__ */ new Map();
    #counters = /* @__PURE__ */ new Map();
    /** Number of unique placeholders currently held in memory. */
    get size() {
      return this.#byPlaceholder.size;
    }
    /**
     * Registers a value and returns its deterministic placeholder.
     * Example: vault.mask('alice@acme.com', 'EMAIL') -> '[EMAIL_1]'.
     */
    mask(value, type) {
      validateVaultType(value, type);
      const normalized = type === "CLIENT" ? value.toLowerCase() : value;
      const lookupKey = `${type}\0${normalized}`;
      const existing = this.#byValue.get(lookupKey);
      if (existing !== void 0) return existing;
      const nextIndex = (this.#counters.get(type) ?? 0) + 1;
      this.#counters.set(type, nextIndex);
      const placeholder = `[${type}_${nextIndex}]`;
      const entry = { placeholder, value, type };
      this.#byValue.set(lookupKey, placeholder);
      this.#byPlaceholder.set(placeholder, entry);
      return placeholder;
    }
    /**
     * Replaces every known placeholder in text with its original value.
     * Unknown placeholders are left untouched.
     */
    restore(text) {
      if (typeof text !== "string") {
        throw new TypeError("text must be a string");
      }
      if (this.#byPlaceholder.size === 0) return text;
      return text.replace(PLACEHOLDER_RE, (placeholder) => {
        const entry = this.#byPlaceholder.get(placeholder);
        return entry === void 0 ? placeholder : entry.value;
      });
    }
    /**
     * Returns a point-in-time snapshot of the mappings. The returned entries are
     * copies; clearing or changing the vault does not mutate an earlier snapshot.
     */
    inspect() {
      const entries = [];
      const counts = {};
      for (const entry of this.#byPlaceholder.values()) {
        entries.push({
          placeholder: entry.placeholder,
          value: entry.value,
          type: entry.type
        });
        counts[entry.type] = (counts[entry.type] ?? 0) + 1;
      }
      return { size: entries.length, entries, counts };
    }
    /** Permanently removes every mapping from this vault. */
    clear() {
      this.#byPlaceholder.clear();
      this.#byValue.clear();
      this.#counters.clear();
    }
  };

  // ../eyeguard/packages/js/src/middleware.ts
  function monotonicNow() {
    if (typeof performance !== "undefined" && typeof performance.now === "function") {
      return performance.now();
    }
    return Date.now();
  }
  function isMaskingGuard(value) {
    if (value === null || typeof value !== "object") return false;
    if (!("mask" in value) || !("restore" in value)) return false;
    return typeof value.mask === "function" && typeof value.restore === "function";
  }
  async function protectCall(guard, prompt, llmFn, options = {}) {
    if (!isMaskingGuard(guard)) {
      throw new TypeError("guard must provide mask() and restore()");
    }
    if (typeof prompt !== "string") {
      throw new TypeError("prompt must be a string");
    }
    if (typeof llmFn !== "function") {
      throw new TypeError("llmFn must be a function");
    }
    if (options === null || typeof options !== "object") {
      throw new TypeError("options must be an object");
    }
    const existingVault = options.sessionVault;
    if (existingVault !== void 0 && !(existingVault instanceof MaskVault)) {
      throw new TypeError("options.sessionVault must be a MaskVault");
    }
    const vault = existingVault ?? new MaskVault();
    const startedAt = monotonicNow();
    try {
      const masked = guard.mask(prompt, vault);
      const raw = await llmFn(masked.maskedText);
      if (typeof raw !== "string") {
        throw new TypeError("llmFn must resolve to a string");
      }
      const output = vault.restore(raw);
      const latencyMs = monotonicNow() - startedAt;
      return {
        output,
        maskedPrompt: masked.maskedText,
        detections: masked.detections,
        latencyMs
      };
    } finally {
      vault.clear();
    }
  }
  function guardLLM(guard, llmFn, options = {}) {
    if (typeof llmFn !== "function") {
      throw new TypeError("llmFn must be a function");
    }
    return (prompt) => protectCall(guard, prompt, llmFn, options);
  }

  // ../eyeguard/packages/js/src/index.ts
  var EyeGuard = class {
    #customTerms;
    #detectHighEntropy;
    #clearAfterRestore;
    constructor(options = {}) {
      if (options === null || typeof options !== "object") {
        throw new TypeError("options must be an object");
      }
      if (options.detectHighEntropy !== void 0 && typeof options.detectHighEntropy !== "boolean") {
        throw new TypeError("detectHighEntropy must be a boolean");
      }
      if (options.clearAfterRestore !== void 0 && typeof options.clearAfterRestore !== "boolean") {
        throw new TypeError("clearAfterRestore must be a boolean");
      }
      this.#customTerms = Object.freeze([
        ...normalizeCustomTerms(options.customTerms)
      ]);
      this.#detectHighEntropy = options.detectHighEntropy ?? false;
      this.#clearAfterRestore = options.clearAfterRestore ?? false;
    }
    /** Returns a copy of the resolved options; mutating it cannot change the guard. */
    get options() {
      return Object.freeze({
        customTerms: Object.freeze([...this.#customTerms]),
        detectHighEntropy: this.#detectHighEntropy,
        clearAfterRestore: this.#clearAfterRestore
      });
    }
    /**
     * Masks sensitive values in text and returns the masked prompt, per-call
     * detections and counts, and the vault holding the reversible mappings.
     *
     * Pass the same sessionVault across calls to keep identical values mapped to
     * the same placeholder and to continue category numbering (e.g. [EMAIL_2]).
     */
    mask(text, sessionVault = new MaskVault()) {
      if (typeof text !== "string") {
        throw new TypeError("text must be a string");
      }
      if (!(sessionVault instanceof MaskVault)) {
        throw new TypeError("sessionVault must be a MaskVault");
      }
      const detectionOptions = {
        customTerms: this.#customTerms,
        detectHighEntropy: this.#detectHighEntropy
      };
      const selected = resolveOverlaps(detectCandidates(text, detectionOptions));
      const detections = [];
      const counts = {};
      const chunks = [];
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
          rule: candidate.rule
        });
        counts[candidate.type] = (counts[candidate.type] ?? 0) + 1;
        chunks.push(text.slice(cursor, candidate.start), placeholder);
        cursor = candidate.end;
      }
      chunks.push(text.slice(cursor));
      return {
        maskedText: chunks.join(""),
        detections,
        counts,
        vault: sessionVault
      };
    }
    /**
     * Restores placeholders in an AI response using the supplied vault.
     *
     * The third argument may be a boolean or { clearAfterRestore }. If omitted,
     * the guard-level clearAfterRestore option applies (default: false).
     */
    restore(text, vault, options = {}) {
      if (typeof text !== "string") {
        throw new TypeError("text must be a string");
      }
      if (!(vault instanceof MaskVault)) {
        throw new TypeError("vault must be a MaskVault");
      }
      let shouldClear = this.#clearAfterRestore;
      if (typeof options === "boolean") {
        shouldClear = options;
      } else if (options !== null && typeof options === "object") {
        if (options.clearAfterRestore !== void 0) {
          if (typeof options.clearAfterRestore !== "boolean") {
            throw new TypeError("clearAfterRestore must be a boolean");
          }
          shouldClear = options.clearAfterRestore;
        }
      } else {
        throw new TypeError("options must be an object or boolean");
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
    protectCall(prompt, llmFn, options = {}) {
      return protectCall(this, prompt, llmFn, options);
    }
    /** Deterministic prompt-injection / jailbreak pre-filter. */
    scanInjection(text) {
      return scanInjection(text);
    }
  };
  function createGuard(options = {}) {
    return new EyeGuard(options);
  }
  return __toCommonJS(index_exports);
})();
