const test = require("node:test")
const assert = require("node:assert/strict")
const fs = require("node:fs")
const path = require("node:path")
require("../eyeguard-extension/platforms.js")

const {get} = globalThis.EyeGuardSites
const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, "../eyeguard-extension/manifest.json"), "utf8"))
const ok = (url) => assert.ok(get(url), `should accept ${url}`)
const no = (url) => assert.equal(get(url), undefined, `should reject ${url}`)

test("extension metadata and host scopes match EyeGuard 1.2.1", () => {
  assert.equal(manifest.manifest_version, 3)
  assert.equal(manifest.name, "EyeGuard | AI Data Leak Blocker & PII Masker")
  assert.equal(manifest.short_name, "EyeGuard")
  assert.equal(manifest.version, "1.2.1")
  assert.deepEqual(manifest.permissions, ["storage"])
  const hosts = manifest.host_permissions.map(pattern => new URL(pattern.replace(/\*$/, "")).hostname)
  assert.deepEqual([...new Set(hosts)].sort(), [
    "aistudio.google.com", "app.eyenigma.app", "chat.deepseek.com", "chat.mistral.ai", "chat.qwen.ai",
    "chatgpt.com", "claude.ai", "copilot.microsoft.com", "eyenigma.app", "gemini.google.com",
    "grok.com", "notebook.google.com", "notebooklm.google.com", "openrouter.ai", "poe.com",
    "www.google.com", "www.perplexity.ai",
  ])
  assert.equal(manifest.content_scripts.length, 1)
  assert.deepEqual(manifest.content_scripts[0].js, ["rules.js", "platforms.js", "content.js"])
  const matches = manifest.content_scripts[0].matches
  assert.ok(matches.every(match => hosts.includes(new URL(match.replace(/\*$/, "")).hostname)))
  assert.ok(!matches.includes("https://www.google.com/*"))
  assert.ok(matches.includes("https://www.google.com/search*") && matches.includes("https://www.google.com/aimode*"))
  assert.ok(matches.includes("https://notebook.google.com/*") && matches.includes("https://notebooklm.google.com/*"))
  assert.ok(matches.includes("https://openrouter.ai/*"))
  assert.match(manifest.content_security_policy.extension_pages, /connect-src 'none'/)
})

test("recognized chat routes activate and unrelated routes stay off", () => {
  for (const url of [
    "https://chatgpt.com/", "https://chatgpt.com/c/abc", "https://claude.ai/chat/abc",
    "https://gemini.google.com/app", "https://www.perplexity.ai/search/abc", "https://chat.deepseek.com/a/chat/s/abc",
    "https://grok.com/c/abc", "https://chat.mistral.ai/chat/abc", "https://copilot.microsoft.com/chats/abc",
    "https://aistudio.google.com/prompts/new_chat", "https://aistudio.google.com/prompts/abc?temporary=true",
    "https://aistudio.google.com/app/prompts/new_chat", "https://aistudio.google.com/u/2/prompts/abc",
    "https://www.google.com/aimode", "https://www.google.com/aimode/", "https://www.google.com/aimode?hl=en",
    "https://www.google.com/search?udm=50", "https://www.google.com/search?udm=50&aep=11",
    "https://www.google.com/search?q=test&udm=50", "https://www.google.com/search/?udm=50",
    "https://notebooklm.google.com/notebook/abc", "https://notebooklm.google.com/u/1/notebook/abc/edit",
    "https://notebook.google.com/notebook/abc", "https://notebook.google.com/u/0/notebook/abc",
    "https://chat.qwen.ai/", "https://chat.qwen.ai/c/abc123", "https://chat.qwen.ai/chat", "https://chat.qwen.ai/chat/abc",
    "https://poe.com/", "https://poe.com/ChatGPT", "https://poe.com/Claude-3-5-Sonnet", "https://poe.com/chat/abc",
    "https://poe.com/MyBot/abc", "https://openrouter.ai/chat", "https://openrouter.ai/chat/abc",
    "https://app.eyenigma.app/", "https://app.eyenigma.app/app", "https://app.eyenigma.app/workspace",
    "https://eyenigma.app/", "https://eyenigma.app/es", "https://eyenigma.app/fr/", "https://eyenigma.app/it",
    "https://eyenigma.app/pt-BR", "https://eyenigma.app/de-CH",
  ]) ok(url)

  for (const url of [
    "https://aistudio.google.com/", "https://aistudio.google.com/welcome", "https://aistudio.google.com/library",
    "https://aistudio.google.com/api-key", "https://aistudio.google.com/settings",
    "https://www.google.com/", "https://www.google.com/search", "https://www.google.com/search?q=test",
    "https://www.google.com/search?udm=5", "https://www.google.com/search?udm=500",
    "https://www.google.com/search?udm=50&udm=50", "https://www.google.com/search?q=x&udm=5&udm=50",
    "https://www.google.com/search?udm=51", "https://www.google.com/aimode/abc", "https://www.google.com/maps",
    "https://www.google.com/account", "https://notebooklm.google.com/", "https://notebooklm.google.com/trynow",
    "https://notebook.google.com/", "https://notebook.google.com/trynow", "https://notebook.google.com/login",
    "https://notebook.google.com/notebook", "https://notebook.google.com/notebook/", "https://notebook.google.com/notebooks/abc",
    "https://chat.qwen.ai/login", "https://chat.qwen.ai/download", "https://chat.qwen.ai/auth", "https://chat.qwen.ai/c/",
    "https://chat.qwen.ai/settings", "https://poe.com/login", "https://poe.com/signup", "https://poe.com/sign-up",
    "https://poe.com/settings", "https://poe.com/create", "https://poe.com/explore", "https://poe.com/api_key",
    "https://poe.com/about", "https://poe.com/privacy", "https://poe.com/terms", "https://poe.com/pricing",
    "https://poe.com/chats", "https://poe.com/history", "https://poe.com/manage", "https://poe.com/account",
    "https://openrouter.ai/", "https://openrouter.ai/models", "https://openrouter.ai/settings",
    "https://openrouter.ai/api/v1", "https://openrouter.ai/chat-models",
    "https://app.eyenigma.app/sign-in", "https://app.eyenigma.app/pair", "https://app.eyenigma.app/privacy",
    "https://app.eyenigma.app/workspace/extra",
    "https://eyenigma.app/app", "https://eyenigma.app/workspace", "https://eyenigma.app/ext",
    "https://eyenigma.app/privacy", "https://eyenigma.app/terms", "https://eyenigma.app/en", "https://eyenigma.app/es/pricing",
  ]) no(url)
})

test("only exact HTTPS hosts and ports are recognized", () => {
  for (const value of [undefined, null, "", "chatgpt.com", "not a url", "chrome://extensions/", "file:///tmp/test",
    "http://chatgpt.com/", "https://chatgpt.com:8443/", "https://www.chatgpt.com/",
    "https://chatgpt.com.example.test/", "https://notebook.google.com.example.test/notebook/a",
    "https://www.google.com.example.test/search?udm=50", "https://eyenigma.app.example.test/",
    "https://notebook.google.com./notebook/abc", "https://mail.google.com/"]) no(value)
})
