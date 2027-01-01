# EyeGuard landing pages

The four static pages are in `public/`. Serve only that directory on loopback:

```sh
python3 -m http.server 4186 --bind 127.0.0.1 --directory public
```

- [EyeGuard](http://127.0.0.1:4186/) links the three products and hosts a shared playground. Switching products resets the sample.
- [MCP](http://127.0.0.1:4186/mcp.html) uses sample inputs and responses captured from `ProxyCore` during the build.
- [SDK](http://127.0.0.1:4186/sdk.html) runs the bundled JavaScript SDK in the browser.
- [Extension](http://127.0.0.1:4186/extension.html) uses the local `eyeguard-extension/rules.js` scanner with a demo draft. Installation, privacy, and videos link to the public store, Eyeleven site, and YouTube.

The mint switch on the homepage is a demo. Tap it, drag the thumb, or use Space or Enter to switch a fictional address between `sam@example.com` and `[EMAIL_1]`. This only affects the sample on this page. The extension and any installed software are unaffected.

The header matches EyeTools. Use the sun/moon button to change themes. Each preview remembers its own choice in `localStorage` and updates other tabs on the same origin. Move the pointer over the hero artwork or focus a product card to see the layers move. The pause button remembers the choice for this tab in `sessionStorage`. The site respects the system’s reduced-motion setting and pauses hero animation when it leaves the viewport.

In the playground, select a category under **Highlight** to follow its matches from input to output. Select it again to show all matches. This changes only the highlighting. **Mask Now** still replaces every detected value in the Extension example. The connector stops at the shield for blocked requests. Try the MCP **Warn** mode to see the difference.

Editing the pages: `build.cjs` contains shared markup, product copy, and the example generator. `public/style.css` and `public/site.js` are shared and can be edited directly. Keep `public/header.css` and `public/theme.js` identical in both product exports. Fonts, logos, and rendered illustrations are local. The terminal snippets use a POSIX shell. All pages use `noindex,nofollow` for local preview. They load local assets only. External links open the real destinations when selected.

To refresh the pages, run `node build.cjs` with `esbuild` available and the sibling `eyeguard-mcp` project built. The script archives only the `eyeguard` and `eyeguard-mcp` directories from the latest commit, bundles the SDK source, copies the scanner from `../eyeguard-extension`, and reads the compiled proxy. Rebuild from a clean checkout. No build is required for viewing. With the local server running and Puppeteer available, run `node check.cjs` for browser checks. The check writes preview screenshots in `.claude/`. The tested tooling was Node 22.22.2, esbuild 0.28.2 and Puppeteer 25.18.1.

The Aegis marks and web icons are from `../../../EyeGuard-Brand-Kit`. The rendered WebP files are included. To regenerate the switch in the original workspace, run `python3 switch.py` with Pillow, NumPy, OpenCV and both the EyeGuard and Eyeleven brand kits available. `python3 render.py` exports the product illustrations with three layers (base, core, lid). After editing `public/assets/orbit.svg` or `public/assets/traces.svg`, run the build again to inline the circuit paths.

The EyeGuard mark and fonts come from the workspace brand assets. Compatibility marks are from Lobe Icons and Simple Icons. Each product name and mark belongs to its respective owner. License notices are in `public/assets/`.
