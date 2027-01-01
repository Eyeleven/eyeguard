# Security Policy

EyeGuard is a local, deterministic privacy filter for AI prompts. We take the security of the SDK and the privacy of the data it handles seriously.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | ✅ Security fixes and detector updates |
| < 1.0 | ❌ |

## Reporting a vulnerability

Please **do not open a public GitHub issue** for security vulnerabilities or for reports that include real secrets or personal data.

- **Email:** [security@eyeleven.com](mailto:security@eyeleven.com) with the subject `EyeGuard Security Report`.

Include the affected package and version (`@eyelevenhq/eyeguard` or `eyeleven-eyeguard`), runtime and version, a minimal reproduction using **synthetic** data, and the impact you believe is possible. Never send real credentials, personal data, or production prompts.

### What to expect

1. Acknowledgement within **2 business days**.
2. An initial assessment and severity within **5 business days**.
3. Coordinated disclosure: we aim to ship a fix or mitigation within **90 days** of confirmation, sooner for high-severity issues. We will credit reporters who wish to be named.

Please give us a reasonable opportunity to fix the issue before publishing details. We will not pursue legal action against good-faith security research that avoids privacy violations, data destruction, and service disruption.

## Security guarantees

These properties are intentional and tested:

- **Zero runtime dependencies.** Both packages declare no runtime dependencies (`"dependencies": {}` for npm, `dependencies = []` for Python). All runtime code uses language and standard-library primitives only.
- **Zero network calls.** The SDK does not import or invoke HTTP, fetch, socket, or provider APIs. Only your `llmFn` performs network I/O.
- **Ephemeral memory only.** Original values live only in `MaskVault` objects created for your calls. There is no filesystem, cookie, `localStorage`, `sessionStorage`, or database persistence.
- **Automatic cleanup in middleware.** `protectCall` / `protect_call` / `protect_call_async` clear their vault in a `finally` block, including when the model call throws, times out, or returns an invalid value.
- **Redacted by default.** JavaScript vaults use native private fields so `JSON.stringify(vault)` is `"{}"` and casual console logging does not expose mappings. Python `repr(vault)` is `MaskVault(size=N)` with no entries, and Python vaults refuse pickle/copy operations.
- **ReDoS-conscious rules.** Patterns use bounded quantifiers or linear character classes. Expensive checks (Luhn, SSN ranges, entropy) run only after candidate matches. CI runs a 5,000-character benchmark.
- **Checksum and range validation.** Card candidates are Luhn-validated and repeated-digit values are rejected. SSNs validate area/group/serial ranges. IPv4 octets must be 0–255 without leading zeroes.

## Threat model and known limitations

EyeGuard reduces accidental disclosure of recognizable sensitive values to an LLM. It is **not** a complete data-loss-prevention system and does not claim that a prompt is safe.

- **Detection is heuristic.** Pattern matching can miss names, addresses, private keys, novel token formats, encoded data, and context-specific secrets. It can also flag harmless numbers or text. Review `detectHighEntropy` false positives before enabling it in production.
- **The vault is reversible by design.** Anyone with access to the returned `vault`, `detections`, or `vault.inspect()` output can read the originals. Do not log, serialize, or send those objects to third parties. Keep vault scope to one request or trust domain.
- **Placeholder collisions are possible in adversarial prompts.** Placeholders such as `[EMAIL_1]` are deterministic. A prompt that already contains a literal placeholder may affect restoration, and a model that can be induced to echo placeholders can cause originals from the same vault to appear in its output. Always use a fresh vault per request in multi-tenant systems; do not reuse a vault across users.
- **Injection scanning is a pre-filter.** `scanInjection` matches a small set of common override, extraction, and jailbreak phrases. Paraphrased, encoded, multilingual, or multi-turn attacks can bypass it. It is an additional signal, not an authorization boundary.
- **Masked content is still untrusted.** EyeGuard does not sandbox the model, validate tool calls, or prevent prompt injection that does not use matched phrases. Combine it with least-privilege tools, output validation, rate limits, and human review where appropriate.
- **No guarantee of sub-millisecond latency.** The benchmark target applies to warm, steady-state calls on supported runtimes; cold starts, very large custom blocklists, and adversarial inputs can take longer.
- **Custom terms stay in memory as configured.** `customTerms` may themselves be confidential. The guard stores them in memory to perform matching; avoid logging the options object and treat process memory as sensitive.

## Dependency and supply-chain posture

- Runtime dependencies: **none** in either package.
- Development-only tools: `typescript` and `@types/node` for building and testing the JS package; setuptools for building the Python distribution. None are shipped in the runtime bundles.
- CI runs tests on Node 18, 20, and 22 and Python 3.9 through 3.14, plus the 5,000-character latency benchmark on Node 22.
- Review `SECURITY.md` and pinned lockfiles before publishing forks or derivatives.
