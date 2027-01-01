import { AuditLogger } from './audit.js';
import { evaluateUpstreamRequest } from './policy.js';
import type { LoadedPolicy, ProxyMode } from './policy.js';
import { sanitizeToolResult } from './sanitizer.js';

export interface ProxyCoreOptions {
  readonly policy: LoadedPolicy;
  readonly audit: AuditLogger;
  readonly writeToClient: (chunk: string) => void;
  readonly writeToChild: (chunk: string) => void;
  readonly log: (message: string) => void;
}

interface PendingRequest {
  readonly method: string;
  readonly toolName: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function idKey(id: unknown): string | null {
  if (typeof id === 'string') return `s:${id}`;
  if (typeof id === 'number') return `n:${String(id)}`;
  return null;
}

function safeLabel(value: string): string {
  let output = '';
  for (const char of value) {
    const code = char.codePointAt(0);
    if (code === undefined) continue;
    if (code >= 32 && code !== 127) output += char;
    if (output.length >= 80) break;
  }
  return output.length > 0 ? output : 'unknown';
}

/**
 * Newline-delimited JSON-RPC line splitter. Handles arbitrary chunk boundaries
 * and both LF and CRLF framing without emitting banners to stdout.
 */
export class LineSplitter {
  private buffer = '';

  push(chunk: string): string[] {
    this.buffer += chunk;
    const lines: string[] = [];
    let newline = this.buffer.indexOf('\n');
    while (newline !== -1) {
      let line = this.buffer.slice(0, newline);
      if (line.endsWith('\r')) line = line.slice(0, -1);
      lines.push(line);
      this.buffer = this.buffer.slice(newline + 1);
      newline = this.buffer.indexOf('\n');
    }
    return lines;
  }

  flush(): string[] {
    if (this.buffer.length === 0) return [];
    let line = this.buffer;
    this.buffer = '';
    if (line.endsWith('\r')) line = line.slice(0, -1);
    return [line];
  }
}

/**
 * Bidirectional JSON-RPC 2.0 interceptor for MCP stdio sessions.
 *
 * Upstream: inspects tools/call and resources/read requests for restricted
 * paths, dangerous commands, and tool allow-list violations.
 * Downstream: tracks those request ids and sanitizes their results before they
 * reach the AI client.
 */
export class ProxyCore {
  private readonly policy: LoadedPolicy;
  private readonly audit: AuditLogger;
  private readonly writeToClient: (chunk: string) => void;
  private readonly writeToChild: (chunk: string) => void;
  private readonly log: (message: string) => void;
  private readonly pending = new Map<string, PendingRequest>();

  constructor(options: ProxyCoreOptions) {
    this.policy = options.policy;
    this.audit = options.audit;
    this.writeToClient = options.writeToClient;
    this.writeToChild = options.writeToChild;
    this.log = options.log;
  }

  private get mode(): ProxyMode {
    return this.policy.config.mode;
  }

  get pendingCount(): number {
    return this.pending.size;
  }

  handleClientLine(line: string): void {
    if (line.trim().length === 0) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.writeToChild(`${line}\n`);
      return;
    }

    if (!isRecord(parsed) || typeof parsed['method'] !== 'string') {
      this.writeToChild(`${line}\n`);
      return;
    }

    const method = parsed['method'];
    const id = parsed['id'];
    const key = idKey(id);

    if (method !== 'tools/call' && method !== 'resources/read') {
      this.writeToChild(`${line}\n`);
      return;
    }

    const evaluation = evaluateUpstreamRequest(
      method,
      parsed['params'],
      this.policy,
    );

    if (evaluation.findings) {
      if (this.mode === 'warn') {
        this.audit.log({
          toolName: evaluation.toolName,
          action: 'WARNED',
          ruleMatched: evaluation.rules,
        });
        this.log(
          `WARN ${method} ${safeLabel(evaluation.toolName)}: ${evaluation.reason}`,
        );
      } else {
        this.audit.log({
          toolName: evaluation.toolName,
          action: 'BLOCKED',
          ruleMatched: evaluation.rules,
        });
        this.log(
          `BLOCKED ${method} ${safeLabel(evaluation.toolName)}: ${evaluation.reason}`,
        );
        if (key !== null) {
          const response =
            this.mode === 'mask'
              ? {
                  jsonrpc: '2.0',
                  id,
                  result: {
                    isError: true,
                    content: [
                      {
                        type: 'text',
                        text: `[EyeGuard MCP Policy] ${evaluation.reason}`,
                      },
                    ],
                  },
                }
              : {
                  jsonrpc: '2.0',
                  id,
                  error: {
                    code: -32001,
                    message: `[EyeGuard MCP] Blocked by local security policy: ${evaluation.reason}`,
                  },
                };
          this.writeToClient(`${JSON.stringify(response)}\n`);
        }
        return;
      }
    }

    if (key !== null) {
      this.pending.set(key, {
        method,
        toolName: evaluation.toolName,
      });
    }
    this.writeToChild(`${line}\n`);
  }

  handleChildLine(line: string): void {
    if (line.trim().length === 0) return;

    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      this.writeToClient(`${line}\n`);
      return;
    }

    if (!isRecord(parsed)) {
      this.writeToClient(`${line}\n`);
      return;
    }

    const key = idKey(parsed['id']);
    if (key === null) {
      this.writeToClient(`${line}\n`);
      return;
    }

    const pending = this.pending.get(key);
    if (pending === undefined) {
      this.writeToClient(`${line}\n`);
      return;
    }
    this.pending.delete(key);

    if (!Object.prototype.hasOwnProperty.call(parsed, 'result')) {
      // JSON-RPC error response from the target server: pass through intact.
      this.writeToClient(`${line}\n`);
      return;
    }

    const sanitization = sanitizeToolResult(parsed['result'], {
      customTerms: this.policy.config.customTerms,
      detectHighEntropy: this.policy.config.detectHighEntropy,
    });

    if (!sanitization.piiFound && !sanitization.injectionFound) {
      this.writeToClient(`${line}\n`);
      return;
    }

    const rules = sanitization.allRules;

    if (this.mode === 'warn') {
      this.audit.log({
        toolName: pending.toolName,
        action: 'WARNED',
        ruleMatched: rules,
      });
      this.log(
        `WARN ${pending.method} ${safeLabel(pending.toolName)}: ${rules.join(', ')}`,
      );
      this.writeToClient(`${line}\n`);
      return;
    }

    if (this.mode === 'block') {
      const reason = sanitization.injectionFound
        ? 'prompt injection detected in tool output'
        : 'sensitive data detected in tool output';
      this.audit.log({
        toolName: pending.toolName,
        action: 'BLOCKED',
        ruleMatched: rules,
      });
      this.log(
        `BLOCKED ${pending.method} ${safeLabel(pending.toolName)}: ${reason}`,
      );
      const response = {
        jsonrpc: '2.0',
        id: parsed['id'],
        error: {
          code: -32001,
          message: `[EyeGuard MCP] Blocked by local security policy: ${reason}`,
        },
      };
      this.writeToClient(`${JSON.stringify(response)}\n`);
      return;
    }

    // mask mode: neutralize injection spans and replace PII/secrets.
    this.audit.log({
      toolName: pending.toolName,
      action: 'MASKED',
      ruleMatched: rules,
    });
    this.log(
      `MASKED ${pending.method} ${safeLabel(pending.toolName)}: ${rules.join(', ')}`,
    );
    const updated: Record<string, unknown> = {};
    for (const [field, value] of Object.entries(parsed)) {
      updated[field] = value;
    }
    updated['result'] = sanitization.sanitizedResult;
    this.writeToClient(`${JSON.stringify(updated)}\n`);
  }
}
