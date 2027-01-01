<p align="center">
  <picture>
    <source media="(prefers-reduced-motion: no-preference)" srcset="docs/eyeguard-mask.gif" />
    <img src="docs/eyeguard-flow.svg" width="100%" alt="EyeGuard by Eyeleven. Local masking replaces alex@example.com with [EMAIL_1] and Project Cedar with [CLIENT_1]. The app keeps the original values in a local vault." />
  </picture>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@eyelevenhq/eyeguard"><img alt="EyeGuard JavaScript SDK version on npm" src="https://img.shields.io/npm/v/@eyelevenhq/eyeguard?logo=npm&amp;logoColor=white&amp;color=CB3837" /></a>
</p>

```sh
npm install @eyelevenhq/eyeguard
```

<p align="center">
  <a href="https://eyeguard.dev/">Try the demo</a> ·
  <a href="docs/eyeguard-flow.svg">Static diagram</a> ·
  <a href="https://chromewebstore.google.com/detail/eyeguard-ai-data-leak-blo/lihcedkdmgcjbijcignhknhbnejhfnfg">Add to Chrome</a> ·
  <a href="#mask-and-restore-text-in-nodejs">Node.js example</a> ·
  <a href="https://eyeleven.com/legal/eyeguard/extension-privacy">Extension privacy</a> ·
  <a href="https://eyeleven.com/legal/eyeguard">All policies</a> ·
  <a href="https://eyeleven.org/">Eyeleven Open Source</a>
</p>

# EyeGuard

**Mask sensitive details before sharing text with AI.** EyeGuard replaces recognized values with numbered placeholders. In the SDK example above, an email address appears as `[EMAIL_1]`, so a model can refer to it without needing the address.

| Where you work | What EyeGuard does | Get started |
| :--- | :--- | :--- |
| **In a chat** | Masks a draft on request. Review the changes and decide when to send. | [Chrome extension](eyeguard-extension/) |
| **In your app** | Masks input locally and returns a vault your app can use to restore a reply. | [TypeScript, JavaScript and Python](eyeguard/) |
| **In an AI agent** | Checks requests to a local MCP server and filters supported results before they reach the client. | [MCP proxy](eyeguard-mcp/) |

> [!IMPORTANT]
> A chat website can read a draft as you type, before you click **Mask Now**. If the site must never see the original, mask it in your own app first. Patterns can miss values. Review the result and keep vaults out of prompts and logs.

## Try it in a chat

1. Install the [extension](https://chromewebstore.google.com/detail/eyeguard-ai-data-leak-blo/lihcedkdmgcjbijcignhknhbnejhfnfg) and add `Project Cedar` to the blocklist.
2. In a supported chat, type the fictional draft `Email alex@example.com about Project Cedar.`
3. Click **Mask Now** or press **Alt+M** (**Option+M** on Mac). Check that both values were replaced. The extension adds a random suffix to the labels shown in the diagram, for example `[EMAIL_1_79be53ac912af040]` and `[CLIENT_1_79be53ac912af040]`. The extension leaves sending to you.

Use **Reveal draft** to check the original privately. **Restore reply** shows the values behind placeholders in a response. See [supported sites and installation from source](eyeguard-extension/README.md).

![EyeGuard dashboard with two masked items and a private preview of a fictional reply](docs/eyeguard-dashboard.png)

## Mask and restore text in Node.js

Install the [JavaScript and TypeScript SDK](https://www.npmjs.com/package/@eyelevenhq/eyeguard) in your project. It includes TypeScript declarations and has no runtime dependencies.

```sh
npm install @eyelevenhq/eyeguard
```

Run this example in the same directory with Node.js 18 or newer. It uses a fictional reply and makes no model request.

```sh
node --input-type=module <<'JS'
import { createGuard } from '@eyelevenhq/eyeguard';

const guard = createGuard({ customTerms: ['Project Cedar'] });
const { maskedText, vault } = guard.mask('Email alex@example.com about Project Cedar.');
console.log(maskedText);
// Email [EMAIL_1] about [CLIENT_1].

const reply = 'Update for [EMAIL_1]: [CLIENT_1] is ready.';
console.log(guard.restore(reply, vault, { clearAfterRestore: true }));
// Update for alex@example.com: Project Cedar is ready.
JS
```

For CommonJS, use `const { createGuard } = require('@eyelevenhq/eyeguard');`.

For Python 3.9+, activate a virtual environment and run `python3 -m pip install ./eyeguard/packages/python` from the repository root. See the [SDK guide](eyeguard/README.md) for Python examples, custom patterns and vault handling.

## Connect a local MCP server

```mermaid
sequenceDiagram
    participant C as AI client
    participant G as EyeGuard
    participant S as Local MCP server
    C->>G: Tool call or resource read
    alt Request violates policy
        G-->>C: Blocked before execution
    else Request allowed
        G->>S: Forward request over stdio
        S-->>G: Tool result or resource contents
        G-->>C: Filtered response
    end
```

Build the proxy from the repository root:

```sh
npm ci --ignore-scripts --prefix eyeguard-mcp
npm run build --prefix eyeguard-mcp
node eyeguard-mcp/dist/cli.js --help
```

In Claude Desktop or Cursor, adapt this entry for an existing Node.js MCP server. Replace both paths. Everything after `--` is the command you already use to start that server.

```json
{
  "mcpServers": {
    "guarded-tools": {
      "command": "node",
      "args": [
        "/absolute/path/to/eyeguard/eyeguard-mcp/dist/cli.js",
        "--",
        "node",
        "/absolute/path/to/your-server.js"
      ]
    }
  }
}
```

Remove the direct entry if you want all calls to that server to pass through the proxy. The child process retains its own file and network permissions. Limit them separately. See [client setup, policy and limitations](eyeguard-mcp/README.md) and the [deployment notice](https://eyeleven.com/legal/eyeguard/mcp).

## Explore and verify

[Download the v1.2.1 source archives](https://github.com/Eyeleven/eyeguard/releases/tag/v1.2.1) for the extension, SDKs and MCP proxy. Compare each ZIP’s SHA-256 checksum with its entry in `SHA256SUMS.txt` on the release page.

| Directory | Contents |
| --- | --- |
| [eyeguard-extension](eyeguard-extension/) | Manifest V3 extension 1.2.2, dashboard and privacy details |
| [eyeguard/packages](eyeguard/packages/) | SDK implementations, tests, benchmarks and [integration notice](https://eyeleven.com/legal/eyeguard/sdk) |
| [eyeguard-mcp](eyeguard-mcp/) | Proxy, policy configuration and tests |
| [eyeguard-pages](eyeguard-pages/) | Standalone playground and build instructions |
| [sites/eyeguard.dev](sites/eyeguard.dev/) | Website export with links to the public domains |

To test the source with Node.js 22 and Python 3.9+, clone the repository and install the development dependencies:

```sh
git clone https://github.com/Eyeleven/eyeguard.git
cd eyeguard
npm ci --ignore-scripts --prefix eyeguard/packages/js
npm ci --ignore-scripts --prefix eyeguard-mcp
node --test test/*.test.cjs
npm test --prefix eyeguard/packages/js
npm test --prefix eyeguard-mcp
(cd eyeguard/packages/python && python3 -m unittest discover -s tests)
```

To run the standalone [playground](http://127.0.0.1:4186/) with fictional data:

```sh
python3 -m http.server 4186 --bind 127.0.0.1 --directory eyeguard-pages/public
```

## License and attribution

**Source code and documentation.** The [MIT License](LICENSE) covers Eyeleven’s original code and documentation in this repository, including the [browser extension source](eyeguard-extension/LICENSE), SDKs and MCP proxy. You may use, modify and distribute that code, including commercially. Keep the copyright and permission notices in all copies or substantial portions.

**Extension agreement.** The [EyeGuard extension agreement](https://eyeleven.com/legal/eyeguard/extension-license) refers to a “proprietary extension.” Section 1 states that separate open-source licenses govern the code they cover. The agreement adds no restrictions to the MIT-licensed source in this repository.

**Branding and third-party assets.** The MIT License grants no trademark rights. Eyeleven reserves the Eyeleven and EyeGuard names, logos and brand artwork. Third-party fonts, icons and other assets retain their respective licenses and notices in the asset directories.

See [security reporting](SECURITY.md) and [contributing](CONTRIBUTING.md).

<p align="center">
  <a href="https://eyeleven.studio/"><img src="docs/eyeleven-studio.png" width="300" alt="Built by Eyeleven Studio. Powered by Eyeleven." /></a>
</p>
