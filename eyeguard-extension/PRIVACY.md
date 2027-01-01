# EyeGuard privacy policy

[Extension privacy notice](https://eyeleven.com/legal/eyeguard/extension-privacy) · [Data deletion](https://eyeleven.com/legal/eyeguard/deletion)

EyeGuard | AI Data Leak Blocker & PII Masker (version 1.2.2) is offered by Eyeleven Inc. It has no account, telemetry, remote code, third-party ads, or automatic network requests. It runs only on the supported AI chat routes and exact hostnames listed below, after a local route check. Ordinary Google Search, account pages and unrelated routes stay inactive. Links to EyeNigma, Eyeleven and GitHub open only when clicked. EyeGuard does not attach any draft, reply, or audit data to the links.

## Supported hosts and routes

- ChatGPT (`chatgpt.com`), Claude (`claude.ai`), Gemini (`gemini.google.com`), Perplexity (`www.perplexity.ai`), DeepSeek (`chat.deepseek.com`), Grok (`grok.com`), Le Chat (`chat.mistral.ai`) and Copilot (`copilot.microsoft.com`).
- Google AI Studio (`aistudio.google.com`) on `/prompts` routes only, not `/welcome`, `/library` or account settings.
- Google Search AI Mode (`www.google.com`) only on `/aimode` or `/search` with a single `udm=50`, never ordinary Google Search or other Google pages.
- NotebookLM (`notebooklm.google.com` and `notebook.google.com`) on `/notebook/<id>` routes only, not `/trynow`, sign-in or marketing pages.
- Qwen Chat (`chat.qwen.ai`) on chat routes only, not login, download or account routes.
- Poe (`poe.com`) on chat and bot routes only, not login, signup, settings, explore, account or marketing routes.
- OpenRouter Chat (`openrouter.ai`) on `/chat` routes only, not models, settings, API or marketing routes.
- EyeNigma (`app.eyenigma.app` on `/`, `/app` and `/workspace`; `eyenigma.app` on the root and `es`, `fr`, `it`, `pt-BR`, `de-CH` locales), not sign-in, `/ext`, privacy or terms pages.

On all other routes, EyeGuard only checks the current address locally and waits for navigation into a supported chat route. It does not attach editors, storage listeners, observers, badges or restoration there.

## Data handled on this device

- EyeGuard scans text in supported prompt editors. It does not submit prompts or read the clipboard. An AI site can already read what you type or paste into its own editor, before you mask it. For confidential work, sanitize the text before placing it on an AI site.
- EyeGuard keeps masked originals and their placeholders in the isolated content script’s memory. It can look for matching placeholders in the active draft or recent assistant replies. Unmasked previews appear only in EyeGuard’s popup or full-size dashboard, never in the AI page. Closing or reloading the chat tab discards mappings. Mappings expire after 30 minutes and can be cleared sooner. EyeGuard does not persist restored content.
- Chrome’s local extension storage holds settings (including badge placement), custom blocklist terms, and aggregate masking counts. Blocklist terms are stored as entered. Do not save passwords or keys as terms. Delete terms individually or remove the extension to clear its local storage. This storage is not a separate encrypted vault.
- **Choose chat** lists supported open AI tabs by hostname and number. The dashboard uses a numeric browser tab ID in its extension URL to reach the selected tab. No chat text or website address is placed in that URL.
- The optional audit export contains only a timestamp and counts. Chrome saves the file where you choose or in your downloads folder. EyeGuard does not send these files or record where they are shared.

EyeGuard uses pattern matching. It may miss sensitive data or flag harmless text. An item counted as masked is a draft replacement, not proof that a data leak was prevented.
