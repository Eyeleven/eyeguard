# Security Policy

EyeGuard MCP is a local, zero-telemetry security proxy for Model Context Protocol (MCP) stdio servers. We take reports about the proxy, its masking engine, and its audit handling seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | ✅ Security fixes and detector updates |
| < 1.0 | ❌ |

## Reporting a vulnerability

Please **do not open a public GitHub issue** for security vulnerabilities or for reports containing real secrets or personal data.

- **Email:** [security@eyeleven.com](mailto:security@eyeleven.com) with the subject `EyeGuard MCP Security Report`.

Include the affected package and version (`@eyelevenhq/eyeguard-mcp`), Node.js version, runtime/OS, target MCP server type, a minimal reproduction using **synthetic** data, and the impact you believe is possible. Never send real credentials, personal data, production prompts, or production audit logs.

### What to expect

1. Acknowledgement within **2 business days**.
2. An initial assessment and severity within **5 business days**.
3. Coordinated disclosure: we aim to ship a fix or mitigation within **90 days** of confirmation, sooner for high-severity issues. We will credit reporters who wish to be named.

Please give us a reasonable opportunity to fix the issue before publishing details. We will not pursue legal action against good-faith security research that avoids privacy violations, data destruction, and service disruption.

## Security guarantees

These properties are intentional and tested:

- **Zero runtime dependencies.** `package.json` declares `"dependencies": {}`. Runtime code uses only Node.js built-ins and local source files. `typescript` and `@types/node` are dev-only build/test tools.
- **Zero telemetry and zero network calls.** The proxy does not import HTTP, HTTPS, fetch, TLS, DNS, UDP, or socket modules and does not send analytics or call home. Only your child MCP server (started by your command) and your AI client communicate.
- **Strict stdout framing.** In proxy mode, stdout receives only newline-delimited JSON-RPC 2.0 messages. Diagnostics, warnings, blocks, and child stderr go to stderr; no startup banner or log is written to stdout.
- **Default-on upstream blocking for restricted paths.** In `mask` and `block` modes, `tools/call` and `resources/read` requests matching restricted path rules are not forwarded to the child MCP server. In `mask` mode the client receives a valid MCP tool error result; in `block` mode it receives JSON-RPC error `-32001`.
- **Downstream sanitization before the client sees tool output.** In `mask` mode, text content blocks, `resources/read` text contents, and string values in `structuredContent` are scanned for prompt injection and PII/secrets; flagged spans are removed or masked before serialization to the client. In `block` mode, flagged responses are replaced with JSON-RPC error `-32001`. JSON-RPC errors from the child pass through unchanged.
- **Deterministic, unreversible-for-the-model placeholders.** Per-response placeholders such as `[API_KEY_1]`, `[EMAIL_1]`, and `[CLIENT_1]` use stable counters and repeated values reuse a placeholder. Existing bracketed placeholder-like tokens in the input are reserved so generated markers skip them. There is no restore API exposed to the LLM.
- **Redacted local audit logging.** Audit logging is off by default. When enabled with `--audit <path>`, events contain only `timestamp`, `toolName`, `action`, and `ruleMatched` rule names — never raw arguments, matched values, secrets, custom terms, or injection text. Newly created audit directories/files use `0700`/`0600` permission bits subject to OS/filesystem policy.
- **Bounded, validator-gated detection.** Regex detectors use bounded quantifiers or linear character classes; Luhn, SSN range, IPv4 octet, phone digit-count, and Shannon-entropy validators run only after candidate matches. Overlapping detections resolve longest-match-first and selected spans never overlap.

## Threat model and known limitations

EyeGuard MCP reduces accidental disclosure of recognizable sensitive values and common prompt-injection payloads in MCP tool output. It is **not** a sandbox, a complete DLP system, or a guarantee that an agent or MCP server is safe.

- **The proxy is optional unless enforced.** An AI client configured to connect directly to the child MCP server, or a process that bypasses the proxy, gets no protection. Secure your client configuration and restrict which MCP servers users can launch.
- **Only `tools/call` and `resources/read` are inspected.** `tools/list` descriptions, prompts, sampling/elicitation requests, logging notifications, and other MCP methods pass through untouched. A malicious server could hide instructions or data in tool descriptions, image/audio content, blobs, or its own network requests.
- **Path matching is lexical, not filesystem-canonical.** The policy normalizes slashes, URL escapes, `file://` prefixes, key-value forms, and shell tokenization, and checks case-insensitively. It does not resolve symlinks, mounts, environment variables, shell expansions, or a tool server's own internal path resolution. Obfuscated paths or commands can evade matching.
- **Command guardrails are pattern-based.** Only a small set of dangerous command shapes (for example root-level `rm -rf`, fork bombs, disk wipe tools, raw device writes, pipe-to-shell downloads, power commands, and custom regexes) is checked. The proxy does not sandbox child processes or restrict syscalls; a shell MCP server can execute anything its own permissions allow if it passes the guardrails.
- **Detection is heuristic.** Pattern rules can miss novel credential formats, private keys, names, addresses, unstructured secrets, encoded/compressed data, and multi-turn or non-English injections. They can also produce false positives: generic assignment values longer than 2,048 characters are skipped rather than partially masked, Luhn-valid numbers or phone-like strings may be masked, mentions of sensitive filenames in natural-language tool arguments may be blocked, and hidden HTML comments containing directive-like words may be stripped. High-entropy detection is off by default.
- **Prompt-injection stripping is a first-pass defense.** The scanner catches common override/extraction/jailbreak phrases, hidden HTML comments/elements, markdown exfiltration images, and base64 text payloads that decode to suspicious instructions. Paraphrased, fragmented, encrypted, image-embedded, or otherwise obfuscated attacks can bypass it. Quarantined text keeps the remaining benign content plus a warning banner; it does not make the remaining content trustworthy.
- **Downstream blocking happens after the child runs.** For `block` mode, sensitive path/tool calls are denied before the child executes, but secret- or injection-bearing tool responses can only be blocked after the child returns them. The child already performed its work and may have made network calls; the proxy prevents the response from reaching the model.
- **Masked output is one-way for the model.** Placeholders are not restorable through the proxy by design, so the LLM never receives a vault. If a tool's output is also consumed by a non-LLM component, that component receives the masked output too.
- **Literal placeholder-like tokens can affect semantics.** Generated placeholders avoid collisions with existing bracketed tokens such as `[EMAIL_1]`, but the proxy cannot stop a model from reasoning about literal placeholder text already present in a tool response.
- **`warn` mode does not protect data.** It forwards requests and responses unmodified and only logs detections to stderr and the optional audit file.
- **stdout framing depends on the child and client.** The proxy never writes logs to stdout, but a child MCP server that prints banners/debug output to stdout can corrupt JSON-RPC framing. Diagnostics from the child's stderr are forwarded to stderr.
- **Policy files and audit paths are trusted local inputs.** The proxy reads the policy file you pass; protect it from untrusted modification. Use absolute or tightly permissioned paths for audit logs and rotate them as appropriate. Audit events are redacted by API design, but rule ids or tool names controlled by your configuration are logged as labels — do not put secrets in them.
- **No sub-millisecond guarantee under all workloads.** The `<2 ms` target applies to warm steady-state safe pass-through; masking and injection scanning cost scales with response text and matches. Cold Node startup and target server latency are not included in the proxy overhead measurement.
- **YAML policy support is a deliberate subset.** Top-level scalar keys, block lists of scalars, and inline scalar arrays are supported. Nested YAML mappings are rejected; use JSON for structured `blockedCommands` entries with custom ids.

## Dependency and supply-chain posture

- Runtime dependencies: **none**.
- Development-only tools: `typescript` and `@types/node`; none are shipped in `dist`.
- The published package includes compiled `dist`, `README.md`, `SECURITY.md`, and `LICENSE` only.
- CI runs on Node 18, 20, and 22: build, integration suite (including upstream blocking, downstream masking, injection stripping, block/warn modes, audit redaction, JSON-RPC framing, and `<2 ms` overhead assertion), and `npm pack --dry-run`.
- The sanitizer is adapted from the MIT-licensed `@eyelevenhq/eyeguard` deterministic engine and is kept self-contained so the proxy can build and test before npm propagation.

Review this policy and pinned lockfile before publishing forks or derivatives.
