#!/usr/bin/env node
import { spawn } from 'node:child_process';
import process from 'node:process';

import { AuditLogger } from './audit.js';
import { loadPolicy } from './policy.js';
import type { ProxyMode } from './policy.js';
import { LineSplitter, ProxyCore } from './proxy.js';

const VERSION = '1.0.0';

interface CliOptions {
  mode?: ProxyMode;
  policyPath?: string;
  auditPath?: string;
  command: string[];
}

type ParseResult =
  | { kind: 'run'; options: CliOptions }
  | { kind: 'help' }
  | { kind: 'version' }
  | { kind: 'error'; message: string };

const USAGE = `Usage: eyeguard-mcp [options] -- <command> [args...]

Transparent local security proxy for Model Context Protocol (MCP) stdio servers.

Options:
  --mode <mask|block|warn>  Response handling mode (default: mask)
  --policy <path>           JSON or YAML policy file (extra paths, commands,
                            customTerms, allowedTools)
  --audit <path>            Enable local redacted JSONL audit logging (off by default)
  -h, --help                Show this help
  -v, --version             Show version

Examples:
  node /absolute/path/to/eyeguard-mcp/dist/cli.js -- npx -y @modelcontextprotocol/server-filesystem /path/to/projects
  node /absolute/path/to/eyeguard-mcp/dist/cli.js --mode block --audit ~/.eyeguard/mcp-audit.jsonl -- <command> [args...]
`;

function isProxyMode(value: string): value is ProxyMode {
  return value === 'mask' || value === 'block' || value === 'warn';
}

function parseArgs(argv: readonly string[]): ParseResult {
  const options: CliOptions = { command: [] };
  let index = 0;

  while (index < argv.length) {
    const arg = argv[index];
    if (arg === undefined) break;

    if (arg === '--') {
      options.command = argv.slice(index + 1);
      break;
    }
    if (arg === '--help' || arg === '-h') return { kind: 'help' };
    if (arg === '--version' || arg === '-v') return { kind: 'version' };

    if (arg.startsWith('--mode=')) {
      const value = arg.slice('--mode='.length);
      if (!isProxyMode(value)) {
        return {
          kind: 'error',
          message: `Invalid --mode value "${value}". Use mask, block, or warn.`,
        };
      }
      options.mode = value;
      index += 1;
      continue;
    }
    if (arg === '--mode') {
      const value = argv[index + 1];
      if (value === undefined) {
        return { kind: 'error', message: '--mode requires a value.' };
      }
      if (!isProxyMode(value)) {
        return {
          kind: 'error',
          message: `Invalid --mode value "${value}". Use mask, block, or warn.`,
        };
      }
      options.mode = value;
      index += 2;
      continue;
    }

    if (arg.startsWith('--policy=')) {
      const value = arg.slice('--policy='.length);
      if (value.length === 0) {
        return { kind: 'error', message: '--policy requires a path.' };
      }
      options.policyPath = value;
      index += 1;
      continue;
    }
    if (arg === '--policy') {
      const value = argv[index + 1];
      if (value === undefined || value.length === 0) {
        return { kind: 'error', message: '--policy requires a path.' };
      }
      options.policyPath = value;
      index += 2;
      continue;
    }

    if (arg.startsWith('--audit=')) {
      const value = arg.slice('--audit='.length);
      if (value.length === 0) {
        return { kind: 'error', message: '--audit requires a path.' };
      }
      options.auditPath = value;
      index += 1;
      continue;
    }
    if (arg === '--audit') {
      const value = argv[index + 1];
      if (value === undefined || value.length === 0) {
        return { kind: 'error', message: '--audit requires a path.' };
      }
      options.auditPath = value;
      index += 2;
      continue;
    }

    if (arg.startsWith('-')) {
      return { kind: 'error', message: `Unknown option: ${arg}` };
    }

    // First positional argument starts the target command; all following
    // arguments belong to that command unchanged.
    options.command = argv.slice(index);
    break;
  }

  if (options.command.length === 0) {
    return {
      kind: 'error',
      message: 'Missing target MCP server command. Use: eyeguard-mcp [options] -- <command> [args...]',
    };
  }
  return { kind: 'run', options };
}

function runProxy(options: CliOptions): void {
  const log = (message: string): void => {
    process.stderr.write(`[eyeguard-mcp] ${message}\n`);
  };

  let policy;
  try {
    policy = loadPolicy(options.policyPath, options.mode);
  } catch (error) {
    log(
      `Failed to load policy: ${error instanceof Error ? error.message : 'unknown error'}`,
    );
    process.exitCode = 1;
    return;
  }

  const audit = new AuditLogger(options.auditPath, (error) => {
    log(`Audit log write failed: ${error.message}`);
  });

  const targetCommand = options.command[0];
  if (targetCommand === undefined) {
    log('Missing target MCP server command.');
    process.exitCode = 2;
    return;
  }
  const targetArgs = options.command.slice(1);

  let child;
  try {
    child = spawn(targetCommand, targetArgs, {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: process.env,
    });
  } catch (error) {
    log(
      `Failed to start target MCP server: ${error instanceof Error ? error.message : 'unknown error'}`,
    );
    process.exitCode = 1;
    return;
  }

  let spawnErrorReported = false;
  child.on('error', (error) => {
    if (spawnErrorReported) return;
    spawnErrorReported = true;
    log(`Failed to start target MCP server: ${error.message}`);
    process.exit(1);
  });

  child.stdin.on('error', () => {
    // EPIPE after the child exits is expected during shutdown.
  });

  if (child.stderr !== null) {
    child.stderr.pipe(process.stderr);
  }

  process.stdout.on('error', () => {
    process.exitCode = 1;
  });

  const core = new ProxyCore({
    policy,
    audit,
    writeToClient: (chunk) => {
      process.stdout.write(chunk);
    },
    writeToChild: (chunk) => {
      if (!child.stdin.destroyed) child.stdin.write(chunk);
    },
    log,
  });

  process.stdin.setEncoding('utf8');
  const inputSplitter = new LineSplitter();
  process.stdin.on('data', (chunk: string) => {
    for (const line of inputSplitter.push(chunk)) core.handleClientLine(line);
  });
  process.stdin.on('end', () => {
    for (const line of inputSplitter.flush()) core.handleClientLine(line);
    if (!child.stdin.destroyed) child.stdin.end();
  });
  process.stdin.on('error', () => {
    // Client closed its end of the pipe; let the child exit handle teardown.
  });

  child.stdout.setEncoding('utf8');
  const outputSplitter = new LineSplitter();
  child.stdout.on('data', (chunk: string) => {
    for (const line of outputSplitter.push(chunk)) core.handleChildLine(line);
  });

  let exiting = false;
  child.on('exit', (code, signal) => {
    if (exiting) return;
    exiting = true;
    for (const line of outputSplitter.flush()) core.handleChildLine(line);
    if (signal !== null) {
      log(`Target MCP server terminated by signal ${signal}`);
    }
    const exitCode = code !== null ? code : 1;
    process.exitCode = exitCode;
    process.stdin.destroy();
    let finished = false;
    const finish = (): void => {
      if (finished) return;
      finished = true;
      process.exit(exitCode);
    };
    process.stdout.write('', finish);
    const fallback = setTimeout(finish, 200);
    fallback.unref();
  });

  let forceSignalSent = false;
  const forwardSignal = (signal: NodeJS.Signals): void => {
    if (!child.killed) {
      child.kill(signal);
      return;
    }
    if (!forceSignalSent) {
      forceSignalSent = true;
      child.kill('SIGKILL');
    }
  };
  process.on('SIGINT', () => forwardSignal('SIGINT'));
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));
}

const parsed = parseArgs(process.argv.slice(2));
switch (parsed.kind) {
  case 'help':
    process.stdout.write(USAGE);
    break;
  case 'version':
    process.stdout.write(`@eyelevenhq/eyeguard-mcp ${VERSION}\n`);
    break;
  case 'error':
    process.stderr.write(`eyeguard-mcp: ${parsed.message}\n\n${USAGE}`);
    process.exitCode = 2;
    break;
  case 'run':
    runProxy(parsed.options);
    break;
}
