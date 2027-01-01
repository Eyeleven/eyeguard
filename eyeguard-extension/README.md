# EyeGuard | AI Data Leak Blocker & PII Masker

A Manifest V3 extension by Eyeleven Inc. Version 1.2.2. No build step, account, server or remote code.

[Privacy](https://eyeleven.com/legal/eyeguard/extension-privacy) · [Data deletion](https://eyeleven.com/legal/eyeguard/deletion) · [Extension terms](https://eyeleven.com/legal/eyeguard/extension-license)

The [MIT license](LICENSE) governs the source code in this directory. EyeGuard artwork and marks are reserved by Eyeleven. The bundled [Inter](icons/inter-OFL.txt) and [Geist Mono](icons/geistmono-OFL.txt) fonts retain their SIL Open Font Licenses.

## Install and use

1. Open `chrome://extensions` (or `brave://extensions`), turn on **Developer mode**, and choose **Load unpacked**. Select this folder, the one containing `manifest.json`.
2. Open a supported AI chat route listed below and reload it if it was already open. Type a fictional example such as `Contact demo@example.test about Project Cedar`. To mask the project name, first add `Project Cedar` to the popup’s blocklist.
3. Click **Mask Now** on the side badge or in EyeGuard, or press **Alt+M** (**Option+M** on Mac) in the prompt editor. Review the masked draft, then use the site’s own Send button if you want to submit it. The extension never submits it.
4. Before sending, use **Reveal draft** in the popup or dashboard to see the original draft privately. After sending, use **Restore reply** if the assistant echoed a placeholder. Neither action puts originals back into the AI page. **Clear saved values → Forget originals** removes the mappings but leaves the chat text and audit counts intact.
5. **Export audit (.txt)** downloads a timestamp and aggregate counts. Each masking action counts a repeated value once. Totals measure draft replacements and cannot prove a disclosure was prevented.

Choose **Full size** from the toolbar popup for a dashboard in its own tab. **Choose chat** connects a supported tab; **Return to chat** switches back to it. The connection row counts originals still in memory in that tab. **Hide** dismisses the preview without erasing those originals. Previews hide after 60 seconds.

**Protection settings → Chat badge** offers Right edge, Left edge and Hidden. EyeGuard checks for space along the chosen edge, shrinks to a compact button if needed and hides it when the available positions are occupied. On pages with no free space, use the popup or the keyboard shortcut. Focus the prompt first so EyeGuard knows which draft to mask.

When updating, finish any private previews you still need first. Reloading the extension or chat discards the temporary mappings. Use the reload icon in `brave://extensions` or `chrome://extensions` and then refresh your AI tabs.

## Supported targets and routes

Version 1.2.0 adds seven targets to the eight from 1.1.0, for 15 targets across 17 exact HTTPS hostnames:

| Target | Hostname(s) | Active routes only |
| --- | --- | --- |
| ChatGPT | `chatgpt.com` | All host routes |
| Claude | `claude.ai` | All host routes |
| Gemini | `gemini.google.com` | All host routes |
| Perplexity | `www.perplexity.ai` | All host routes |
| DeepSeek | `chat.deepseek.com` | All host routes |
| Grok | `grok.com` | All host routes |
| Le Chat | `chat.mistral.ai` | All host routes |
| Copilot | `copilot.microsoft.com` | All host routes |
| Google AI Studio | `aistudio.google.com` | `/prompts`, `/prompts/...`, `/app/prompts...`, `/u/<n>/prompts...`; not `/welcome`, `/library` or account settings |
| Google Search AI Mode | `www.google.com` | `/aimode` or `/search` with a single `udm=50`; not ordinary Google Search, account pages or other Google routes |
| NotebookLM | `notebooklm.google.com`, `notebook.google.com` | `/notebook/<id>` routes, including `/u/<n>/notebook/...`; not `/trynow`, sign-in or marketing pages |
| Qwen Chat | `chat.qwen.ai` | `/`, `/c/<id>` and `/chat...`; not login, download or account routes |
| Poe | `poe.com` | Chat and bot routes; not login, signup, settings, explore, create, history, account or marketing routes |
| OpenRouter Chat | `openrouter.ai` | `/chat` and `/chat/...`; not models, settings, API or marketing routes |
| EyeNigma | `app.eyenigma.app`, `eyenigma.app` | App `/`, `/app`, `/workspace`; landing root and `es`, `fr`, `it`, `pt-BR`, `de-CH` locales; not sign-in, `/ext`, privacy or terms |

On other routes the content script performs only a local route check. It attaches no editor or storage listeners, observers, badges or restoration, and it activates or deactivates when in-page navigation enters or leaves a chat route.

The extension requests only `storage` and HTTPS host access limited to those 17 hostnames. It does not request `<all_urls>`, broad subdomain wildcards, tabs, clipboard or webRequest permissions and does not run on third-party embeds.

## What to expect

Masking is a manual action. A chat site may read text before EyeGuard has a chance to mask it. Prefer sanitizing sensitive text before it enters a website. The detector recognizes formats, not all secrets or personal data. Use the blocklist for terms that do not follow a recognizable format. Generic assignments are matched conservatively, including passwords that do not look random. Prompts over 50,000 characters are flagged for splitting. Rich-text embeds may be refused, and editable formatting can be flattened. Undo and review if a site does not handle an edit as expected.

Mappings are scoped to the loaded tab, retained up to 30 minutes and never stored with the blocklist or counts. Placeholders include a random tab suffix to reduce accidental matches across tabs. An AI must echo a complete placeholder for a reply to be restored. Restoration is limited to recent recognized assistant replies. Site editors and routes change independently of the extension; some new targets require sign-in, run dynamic editors and were verified against synthetic fixtures and public DOM evidence rather than an authenticated live session. Review each target with synthetic data before relying on it. See [Privacy](PRIVACY.md).

## Release verification and Chrome Web Store submission

- Verify each supported site and route with synthetic data: focus a prompt, mask with the badge and keyboard, check multiline text and undo, check the draft remains unsent, and verify reply handling wherever the site echoes placeholders. Check that unrelated routes stay inactive, including ordinary Google Search and account pages. Check CTA behavior, blocked permissions, toggles, list removal, reload/expiration, and that the audit contains no originals.
- Inspect the popup and site frames with Chrome DevTools. The extension should not initiate network requests. EyeNigma, Eyeleven and GitHub links open only when clicked. Check that originals are absent from extension storage and restored text never appears in the host DOM.
- Before submitting, confirm listing title availability and current Chrome Web Store requirements. Verify the [extension privacy notice](https://eyeleven.com/legal/eyeguard/extension-privacy) and use its URL in the listing. Supply screenshots with synthetic data and explain the `storage` permission, the exact 17-host scope, route gating and persistent blocklist terms. Disclose on-device processing accurately. Do not claim automatic blocking or a guaranteed absence of leaks.
- ZIP the contents of this folder with `manifest.json` at the archive root. Upload through the Chrome Web Store Developer Dashboard after review. This project does not upload or submit the package automatically.
