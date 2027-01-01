import { appendFileSync, mkdirSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, resolve } from 'node:path';

import { maskSensitiveText } from './sanitizer.js';

export type AuditAction = 'BLOCKED' | 'MASKED' | 'WARNED';

export interface AuditEvent {
  readonly toolName: string;
  readonly action: AuditAction;
  readonly ruleMatched: readonly string[];
}

export interface StoredAuditEvent {
  timestamp: string;
  toolName: string;
  action: AuditAction;
  ruleMatched: string[];
}

export function resolveAuditPath(input: string): string {
  const trimmed = input.trim();
  if (trimmed === '~') return homedir();
  if (trimmed.startsWith('~/')) return resolve(homedir(), trimmed.slice(2));
  return resolve(trimmed);
}

function sanitizeAuditField(value: string): string {
  let output = '';
  for (const char of value) {
    const code = char.codePointAt(0);
    if (code === undefined) continue;
    if (code >= 32 && code !== 127) output += char;
    if (output.length >= 160) break;
  }
  return output;
}

/**
 * Local-only, redacted JSONL audit logger.
 *
 * Events contain only timestamp, toolName, action, and rule names. Original
 * arguments, matched values, custom terms, and raw prompts are never passed to
 * this class and cannot appear in the log through its API.
 */
export class AuditLogger {
  private readonly filePath: string | null;
  private readonly onError: (error: Error) => void;

  constructor(
    auditPath?: string,
    onError?: (error: Error) => void,
  ) {
    this.filePath =
      auditPath !== undefined && auditPath.trim().length > 0
        ? resolveAuditPath(auditPath)
        : null;
    this.onError = onError ?? (() => undefined);
  }

  get enabled(): boolean {
    return this.filePath !== null;
  }

  get path(): string | null {
    return this.filePath;
  }

  log(event: AuditEvent): void {
    if (this.filePath === null) return;

    const record: StoredAuditEvent = {
      timestamp: new Date().toISOString(),
      toolName: sanitizeAuditField(maskSensitiveText(event.toolName).text),
      action: event.action,
      ruleMatched: event.ruleMatched
        .slice(0, 32)
        .map((rule) => sanitizeAuditField(maskSensitiveText(rule).text))
        .filter((rule) => rule.length > 0),
    };

    try {
      mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
      appendFileSync(this.filePath, `${JSON.stringify(record)}\n`, {
        encoding: 'utf8',
        mode: 0o600,
      });
    } catch (error) {
      this.onError(
        error instanceof Error
          ? error
          : new Error('unknown audit log write failure'),
      );
    }
  }
}
