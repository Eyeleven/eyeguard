# EyeGuard

EyeGuard helps you replace sensitive values with placeholders before sharing prompts or tool output with AI services. Choose a browser extension, an SDK for your app, or a local MCP proxy.

[Project site](https://eyeleven.org/) · [Interactive demos](https://eyeguard.dev/) · [Chrome Web Store](https://chromewebstore.google.com/detail/eyeguard-ai-data-leak-blo/lihcedkdmgcjbijcignhknhbnejhfnfg) · [Privacy](https://ext.eyeleven.com/eyeguard/privacy)

The extension masks drafts on request. A website may see text as you type. Review results before sending, and test with fictional examples. Pattern matching can miss sensitive values.

## Install from source

Use Node.js 22 and Python 3.9+ in a virtual environment. Run these commands from the repository root. This release distributes source directly through GitHub.

```sh
git clone https://github.com/Eyeleven/eyeguard.git
cd eyeguard
npm ci --prefix eyeguard/packages/js
npm test --prefix eyeguard/packages/js
python3 -m pip install ./eyeguard/packages/python
npm ci --prefix eyeguard-mcp
npm test --prefix eyeguard-mcp
node eyeguard-mcp/dist/cli.js --help
```

For the browser extension, use the store link above or load `eyeguard-extension` unpacked from `chrome://extensions` in developer mode.

## Source map

| Project | Contents |
| --- | --- |
| [Browser extension](eyeguard-extension/) | Manifest V3 extension 1.2.1, installation instructions and privacy details |
| [SDK](eyeguard/) | TypeScript, JavaScript and Python packages, with tests and benchmarks |
| [MCP proxy](eyeguard-mcp/) | Local proxy, policy configuration and tests |
| [Website](sites/eyeguard.dev/) | The `eyeguard.dev` export from Eyeleven Studio 1.1.2 |
| [Local playground](eyeguard-pages/) | Standalone preview, source and build instructions |

## Run the local preview

From the repository root:

```sh
python3 -m http.server 4186 --bind 127.0.0.1 --directory eyeguard-pages/public
```

Open [the playground](http://127.0.0.1:4186/) and use fictional examples. The website export contains links to the public domains. The standalone preview and the website export are separate builds.

## Run the extension checks

```sh
node --test test/*.test.cjs
```

Run `python3 -m unittest discover -s tests` inside `eyeguard/packages/python` to test the Python package. The playground ZIPs contain the corresponding package directories.

## License and attribution

Eyeleven’s original source code and documentation, including the browser extension, are available under the [MIT License](LICENSE). The license grants no trademark rights. Eyeleven and EyeGuard names, logos and brand artwork are reserved. Third-party fonts, icons and other assets retain their respective licenses and notices in the asset directories. See [security reporting](SECURITY.md) and [contributing](CONTRIBUTING.md).
