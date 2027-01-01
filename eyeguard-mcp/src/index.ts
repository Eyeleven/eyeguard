export { AuditLogger, resolveAuditPath } from './audit.js';
export type {
  AuditAction,
  AuditEvent,
  StoredAuditEvent,
} from './audit.js';

export {
  DEFAULT_BLOCKED_COMMANDS,
  DEFAULT_BLOCKED_PATHS,
  compilePathPattern,
  evaluateUpstreamRequest,
  findBlockedCommand,
  findBlockedPath,
  globToRegExpSource,
  loadPolicy,
  parseSimpleYamlPolicy,
  pathRuleLabel,
} from './policy.js';
export type {
  CompiledCommandRule,
  CompiledPathRule,
  LoadedPolicy,
  PolicyCommandRule,
  PolicyConfig,
  ProxyMode,
  UpstreamEvaluation,
} from './policy.js';

export { LineSplitter, ProxyCore } from './proxy.js';
export type { ProxyCoreOptions } from './proxy.js';

export {
  DEFAULT_ENTROPY_THRESHOLD,
  INJECTION_BANNER,
  INJECTION_REPLACEMENT,
  MIN_HIGH_ENTROPY_LENGTH,
  MaskerSession,
  maskSensitiveText,
  neutralizeInjection,
  normalizeCustomTerms,
  resolveOverlaps,
  sanitizeToolResult,
  scanInjection,
} from './sanitizer.js';
export type {
  DetectionType,
  InjectionFinding,
  InjectionScanResult,
  MaskOutcome,
  MaskerOptions,
  ToolResultSanitization,
} from './sanitizer.js';
