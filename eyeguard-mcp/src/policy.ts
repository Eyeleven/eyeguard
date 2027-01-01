import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { resolve } from 'node:path';

import { normalizeCustomTerms } from './sanitizer.js';

export type ProxyMode = 'mask' | 'block' | 'warn';

export interface PolicyCommandRule {
  readonly id: string;
  readonly pattern: string;
}

export interface PolicyConfig {
  readonly mode: ProxyMode;
  readonly blockedPaths: readonly string[];
  readonly blockedCommands: readonly PolicyCommandRule[];
  readonly allowedTools: readonly string[];
  readonly customTerms: readonly string[];
  readonly detectHighEntropy: boolean;
}

export interface CompiledPathRule {
  readonly pattern: string;
  readonly label: string;
  readonly regex: RegExp;
}

export interface CompiledCommandRule {
  readonly id: string;
  readonly label: string;
  readonly regex: RegExp;
}

export interface LoadedPolicy {
  readonly config: PolicyConfig;
  readonly blockedPathRules: readonly CompiledPathRule[];
  readonly blockedCommandRules: readonly CompiledCommandRule[];
  readonly allowedTools: ReadonlySet<string>;
}

export interface UpstreamEvaluation {
  readonly method: string;
  readonly toolName: string;
  readonly findings: boolean;
  readonly rules: string[];
  readonly reason: string;
}

export const DEFAULT_BLOCKED_PATHS: readonly string[] = Object.freeze([
  '**/.env',
  '**/.env.*',
  '**/.ssh/**',
  '**/.aws/**',
  '**/.gnupg/**',
  '**/*.pem',
  '**/*.key',
  '**/id_rsa*',
  '**/id_ed25519*',
  '**/.npmrc',
  '**/.pypirc',
  '**/credentials.json',
]);

export const DEFAULT_BLOCKED_COMMANDS: readonly PolicyCommandRule[] =
  Object.freeze([
    {
      id: 'dangerous-rm',
      pattern:
        '\\brm\\s+(?:-[A-Za-z]*[rRfF][A-Za-z]*\\s+)+(?:--no-preserve-root\\s+)?(?:/\\*?|~|\\$HOME)(?:\\s|$)',
    },
    {
      id: 'fork-bomb',
      pattern: ':\\(\\)\\s*\\{\\s*:\\s*\\|\\s*:\\s*&\\s*\\}\\s*;\\s*:',
    },
    {
      id: 'disk-wipe',
      pattern: '\\b(?:mkfs(?:\\.[a-z0-9]+)?|fdisk|parted)\\b',
    },
    {
      id: 'raw-device-write',
      pattern: '\\bdd\\b[^\\n]*\\bof=/dev/',
    },
    {
      id: 'pipe-to-shell',
      pattern:
        '\\b(?:curl|wget)\\b[^|\\n]*\\|\\s*(?:sudo\\s+)?(?:ba|z|da)?sh\\b',
    },
    {
      id: 'system-power',
      pattern: '\\b(?:shutdown|reboot|poweroff)\\b',
    },
    {
      id: 'chmod-root',
      pattern: '\\bchmod\\s+-R\\s+777\\s+/(?:\\s|$)',
    },
  ]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isProxyMode(value: unknown): value is ProxyMode {
  return value === 'mask' || value === 'block' || value === 'warn';
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function pathRuleLabel(pattern: string): string {
  let label = pattern.trim();
  if (label.startsWith('**/')) label = label.slice(3);
  if (label.endsWith('/**')) label = label.slice(0, -3);
  return label.length > 0 ? label : pattern.trim();
}

/**
 * Converts a glob-like path pattern into an anchored, case-insensitive regex
 * source. `**\/` matches zero or more directories, a trailing `/**` matches the
 * directory itself and everything beneath it, `*` stays within one segment.
 */
export function globToRegExpSource(glob: string): string {
  let pattern = glob.trim().replace(/\\/g, '/');
  const directorySuffix = pattern.endsWith('/**');
  if (directorySuffix) pattern = pattern.slice(0, -3);

  let source = '';
  for (let index = 0; index < pattern.length; index += 1) {
    const char = pattern[index];
    if (char === undefined) continue;
    if (char === '*') {
      const next = pattern[index + 1];
      if (next === '*') {
        if (pattern[index + 2] === '/') {
          source += '(?:.*/)?';
          index += 2;
        } else {
          source += '.*';
          index += 1;
        }
      } else {
        source += '[^/]*';
      }
    } else if (char === '?') {
      source += '[^/]';
    } else {
      source += escapeRegExp(char);
    }
  }
  if (directorySuffix) source += '(?:/.*)?';
  return `^${source}$`;
}

export function compilePathPattern(
  pattern: string,
  label?: string,
): CompiledPathRule {
  const trimmed = pattern.trim();
  if (trimmed.length === 0) {
    throw new Error('blockedPaths entries must be non-empty strings');
  }
  return {
    pattern: trimmed,
    label: label ?? pathRuleLabel(trimmed),
    regex: new RegExp(globToRegExpSource(trimmed), 'i'),
  };
}

function compileCommandRule(rule: PolicyCommandRule): CompiledCommandRule {
  if (typeof rule.id !== 'string' || rule.id.trim().length === 0) {
    throw new Error('blockedCommands rule id must be a non-empty string');
  }
  if (typeof rule.pattern !== 'string' || rule.pattern.trim().length === 0) {
    throw new Error(`blockedCommands rule "${rule.id}" must have a pattern`);
  }
  try {
    return {
      id: rule.id.trim(),
      label: rule.id.trim(),
      regex: new RegExp(rule.pattern, 'i'),
    };
  } catch (error) {
    const message =
      error instanceof Error ? error.message : 'invalid regular expression';
    throw new Error(
      `Invalid blockedCommands regular expression for "${rule.id}": ${message}`,
    );
  }
}

function readStringArray(value: unknown, field: string): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new Error(`${field} must be an array of strings`);
  }
  const output: string[] = [];
  for (const entry of value) {
    if (typeof entry !== 'string') {
      throw new Error(`${field} must contain only strings`);
    }
    output.push(entry);
  }
  return output;
}

function parseCommandEntries(value: unknown): PolicyCommandRule[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) {
    throw new Error('blockedCommands must be an array');
  }
  const output: PolicyCommandRule[] = [];
  value.forEach((entry, index) => {
    if (typeof entry === 'string' && entry.trim().length > 0) {
      output.push({
        id: `custom-command-${index + 1}`,
        pattern: entry,
      });
      return;
    }
    if (
      isRecord(entry) &&
      typeof entry['pattern'] === 'string' &&
      entry['pattern'].trim().length > 0
    ) {
      const rawId = entry['id'];
      const id =
        typeof rawId === 'string' && rawId.trim().length > 0
          ? rawId.trim()
          : `custom-command-${index + 1}`;
      output.push({ id, pattern: entry['pattern'] });
      return;
    }
    throw new Error(
      'blockedCommands must contain strings or { id, pattern } objects',
    );
  });
  return output;
}

function readPolicySource(policyPath: string): unknown {
  const source = readFileSync(policyPath, 'utf8');
  const lower = policyPath.toLowerCase();
  if (lower.endsWith('.json')) {
    const parsed: unknown = JSON.parse(source);
    return parsed;
  }
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    return parseSimpleYamlPolicy(source);
  }
  try {
    const parsed: unknown = JSON.parse(source);
    return parsed;
  } catch {
    return parseSimpleYamlPolicy(source);
  }
}

function parseYamlScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === 'true') return true;
  if (trimmed === 'false') return false;
  if (trimmed === 'null' || trimmed === '~') return null;
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    return splitInlineYamlList(trimmed.slice(1, -1)).map((item) =>
      parseYamlScalar(item),
    );
  }
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    const inner = trimmed.slice(1, -1);
    if (trimmed.startsWith('"')) {
      return inner.replace(/\\"/g, '"').replace(/\\\\/g, '\\');
    }
    return inner.replace(/''/g, "'");
  }
  return trimmed;
}

function splitInlineYamlList(body: string): string[] {
  const items: string[] = [];
  let current = '';
  let quote: string | null = null;
  for (let index = 0; index < body.length; index += 1) {
    const char = body[index];
    if (char === undefined) continue;
    if (quote !== null) {
      current += char;
      if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      current += char;
      continue;
    }
    if (char === ',') {
      items.push(current.trim());
      current = '';
      continue;
    }
    current += char;
  }
  if (current.trim().length > 0) items.push(current.trim());
  return items;
}

function stripYamlComment(line: string): string {
  let quote: string | null = null;
  for (let index = 0; index < line.length; index += 1) {
    const char = line[index];
    if (char === undefined) continue;
    if (quote !== null) {
      if (char === quote) quote = null;
      continue;
    }
    if (char === '"' || char === "'") {
      quote = char;
      continue;
    }
    if (char === '#') return line.slice(0, index);
  }
  return line;
}

/**
 * Minimal YAML subset parser for EyeGuard MCP policy files: top-level scalar
 * keys, block lists of scalars, and inline arrays of scalars. Nested mappings
 * are intentionally unsupported because the policy schema has none.
 */
export function parseSimpleYamlPolicy(source: string): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  let listKey: string | null = null;
  let list: unknown[] | null = null;
  const lines = source.split(/\r?\n/);

  for (const rawLine of lines) {
    const uncommented = stripYamlComment(rawLine);
    if (uncommented.trim().length === 0) continue;
    const indent = uncommented.match(/^\s*/)?.[0].length ?? 0;
    const trimmed = uncommented.trim();

    if (trimmed.startsWith('- ')) {
      if (listKey === null) {
        throw new Error('Invalid YAML policy: list item without a key');
      }
      if (list === null) {
        list = [];
        result[listKey] = list;
      }
      list.push(parseYamlScalar(trimmed.slice(2).trim()));
      continue;
    }

    if (indent !== 0) {
      throw new Error(
        'Invalid YAML policy: nested mappings are not supported',
      );
    }
    const colon = trimmed.indexOf(':');
    if (colon <= 0) {
      throw new Error('Invalid YAML policy: expected "key: value"');
    }
    if (listKey !== null && list === null) result[listKey] = null;
    const key = trimmed
      .slice(0, colon)
      .trim()
      .replace(/^["']|["']$/g, '');
    const rest = trimmed.slice(colon + 1).trim();
    if (rest.length === 0) {
      listKey = key;
      list = null;
    } else {
      result[key] = parseYamlScalar(rest);
      listKey = null;
      list = null;
    }
  }
  if (listKey !== null && list === null) result[listKey] = null;
  return result;
}

function expandHome(pathValue: string): string {
  if (pathValue === '~') return homedir();
  if (pathValue.startsWith('~/')) return resolve(homedir(), pathValue.slice(2));
  return pathValue;
}

/**
 * Loads a JSON or YAML policy file, merges extra blocked paths and commands
 * with tiered defaults, and applies an optional CLI mode override.
 */
export function loadPolicy(
  policyPath?: string,
  modeOverride?: ProxyMode,
): LoadedPolicy {
  let raw: unknown = {};
  if (policyPath !== undefined) {
    raw = readPolicySource(expandHome(policyPath));
  }
  if (!isRecord(raw)) {
    throw new Error('Policy file must contain a top-level object or mapping');
  }

  const rawMode = raw['mode'];
  if (rawMode !== undefined && !isProxyMode(rawMode)) {
    throw new Error('mode must be "mask", "block", or "warn"');
  }
  const mode: ProxyMode = modeOverride ?? (rawMode ?? 'mask');

  const extraPaths = [
    ...readStringArray(raw['blockedPaths'], 'blockedPaths'),
    ...readStringArray(raw['extraBlockedPaths'], 'extraBlockedPaths'),
  ];
  const mergedPaths: string[] = [];
  const seenPaths = new Set<string>();
  for (const pattern of [...DEFAULT_BLOCKED_PATHS, ...extraPaths]) {
    const normalized = pattern.trim();
    if (normalized.length === 0 || seenPaths.has(normalized)) continue;
    seenPaths.add(normalized);
    mergedPaths.push(normalized);
  }
  const blockedPathRules = mergedPaths.map((pattern) =>
    compilePathPattern(pattern),
  );

  const rawCommands = raw['blockedCommands'];
  let customCommands: PolicyCommandRule[] = [];
  if (rawCommands !== undefined && rawCommands !== null) {
    if (!Array.isArray(rawCommands)) {
      throw new Error('blockedCommands must be an array');
    }
    customCommands = parseCommandEntries(rawCommands);
  }
  const mergedCommands: PolicyCommandRule[] = [];
  const seenCommands = new Set<string>();
  for (const rule of [...DEFAULT_BLOCKED_COMMANDS, ...customCommands]) {
    const key = `${rule.id}\u0000${rule.pattern}`;
    if (seenCommands.has(key)) continue;
    seenCommands.add(key);
    mergedCommands.push(rule);
  }
  const blockedCommandRules = mergedCommands.map((rule) =>
    compileCommandRule(rule),
  );

  const allowedTools = readStringArray(raw['allowedTools'], 'allowedTools')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const customTerms = normalizeCustomTerms(
    readStringArray(raw['customTerms'], 'customTerms'),
  );

  const rawHighEntropy = raw['detectHighEntropy'];
  if (rawHighEntropy !== undefined && typeof rawHighEntropy !== 'boolean') {
    throw new Error('detectHighEntropy must be a boolean');
  }
  const detectHighEntropy = rawHighEntropy === true;

  const config: PolicyConfig = {
    mode,
    blockedPaths: mergedPaths,
    blockedCommands: mergedCommands,
    allowedTools,
    customTerms,
    detectHighEntropy,
  };
  return {
    config,
    blockedPathRules,
    blockedCommandRules,
    allowedTools: new Set(allowedTools),
  };
}

function addPathCandidate(output: Set<string>, raw: string): void {
  let value = raw.trim();
  if (value.length === 0) return;
  value = value.replace(/^[([{<]+/, '').replace(/[.,;:!?)\]}<>]+$/, '');
  if (value.length === 0) return;

  const variants = new Set<string>();
  variants.add(value);
  if (value.includes('\\')) variants.add(value.replace(/\\/g, '/'));
  for (const candidate of variants) {
    output.add(candidate);
    if (candidate.toLowerCase().startsWith('file://')) {
      const stripped = candidate.slice(7);
      if (stripped.length > 0) output.add(stripped);
    }
    const equals = candidate.indexOf('=');
    if (equals !== -1 && equals < candidate.length - 1) {
      const rightSide = candidate
        .slice(equals + 1)
        .replace(/^["']|["']$/g, '');
      if (rightSide.length > 0) output.add(rightSide);
    }
    const lastColon = candidate.lastIndexOf(':');
    if (lastColon > 0 && lastColon < candidate.length - 1) {
      const suffix = candidate.slice(lastColon + 1);
      if (suffix.length > 0) output.add(suffix);
    }
    try {
      const decoded = decodeURIComponent(candidate);
      if (decoded !== candidate && decoded.length > 0) output.add(decoded);
    } catch {
      // Ignore malformed percent-escapes in untrusted tool arguments.
    }
  }
}

function extractPathCandidates(text: string): string[] {
  const output = new Set<string>();
  const normalized = text.replace(/\\/g, '/');
  const rawTokens = normalized.split(/[\s;|&<>()`"']+/);
  for (const raw of rawTokens) {
    if (raw.length === 0) continue;
    addPathCandidate(output, raw);
  }
  return [...output];
}

export function findBlockedPath(
  text: string,
  policy: LoadedPolicy,
): CompiledPathRule | null {
  for (const candidate of extractPathCandidates(text)) {
    for (const rule of policy.blockedPathRules) {
      if (rule.regex.test(candidate)) return rule;
    }
  }
  return null;
}

export function findBlockedCommand(
  text: string,
  policy: LoadedPolicy,
): CompiledCommandRule | null {
  for (const rule of policy.blockedCommandRules) {
    if (rule.regex.test(text)) return rule;
  }
  return null;
}

function collectArgumentStrings(
  value: unknown,
  output: string[],
  visited: Set<object> = new Set<object>(),
): void {
  if (typeof value === 'string') {
    output.push(value);
    return;
  }
  if (Array.isArray(value)) {
    if (visited.has(value)) return;
    visited.add(value);
    for (const item of value) collectArgumentStrings(item, output, visited);
    return;
  }
  if (isRecord(value)) {
    if (visited.has(value)) return;
    visited.add(value);
    for (const item of Object.values(value)) {
      collectArgumentStrings(item, output, visited);
    }
  }
}

function safeToolName(value: string): string {
  let output = '';
  for (const char of value) {
    const code = char.codePointAt(0);
    if (code === undefined) continue;
    if (code >= 32 && code !== 127) output += char;
    if (output.length >= 80) break;
  }
  return output.length > 0 ? output : 'unknown';
}

export function evaluateUpstreamRequest(
  method: string,
  params: unknown,
  policy: LoadedPolicy,
): UpstreamEvaluation {
  const paramsRecord = isRecord(params) ? params : {};
  const rawName = paramsRecord['name'];
  const toolName =
    method === 'tools/call'
      ? safeToolName(typeof rawName === 'string' ? rawName : 'unknown')
      : method;

  const rules: string[] = [];
  let reason = '';
  const addFinding = (rule: string, message: string): void => {
    if (!rules.includes(rule)) rules.push(rule);
    if (reason.length === 0) reason = message;
  };

  if (
    method === 'tools/call' &&
    policy.allowedTools.size > 0 &&
    !policy.allowedTools.has(toolName)
  ) {
    addFinding(
      'tool-not-allowed',
      `Blocked tool not allowed by policy: ${toolName}`,
    );
  }

  const strings: string[] = [];
  if (method === 'tools/call') {
    collectArgumentStrings(paramsRecord['arguments'], strings);
  } else {
    const uri = paramsRecord['uri'];
    if (typeof uri === 'string') strings.push(uri);
    collectArgumentStrings(paramsRecord['arguments'], strings);
  }

  for (const value of strings) {
    const pathRule = findBlockedPath(value, policy);
    if (pathRule !== null) {
      addFinding(
        `blocked-path:${pathRule.label}`,
        `Blocked access to sensitive path matching rule: ${pathRule.label}`,
      );
    }
    const commandRule = findBlockedCommand(value, policy);
    if (commandRule !== null) {
      addFinding(
        `blocked-command:${commandRule.label}`,
        `Blocked dangerous command matching rule: ${commandRule.label}`,
      );
    }
  }

  return {
    method,
    toolName,
    findings: rules.length > 0,
    rules,
    reason,
  };
}
