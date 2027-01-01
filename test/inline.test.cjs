const test = require("node:test")
const assert = require("node:assert/strict")
require("../eyeguard-extension/rules.js")
const {scan, normalize, limit} = globalThis.EyeGuard
const detect = (text, settings) => scan(text, normalize(settings)).map(({start, end, kind}) => [kind, text.slice(start, end)])

test("recognizes fake credentials, contact data, and validated financial IDs", () => {
  const entries = [
    ["API_KEY", "sk-ant-fake_0123456789abcdef"], ["API_KEY", "ghp_1234567890abcdefghijk"],
    ["API_KEY", "AKIA1234567890ABCDEF"], ["API_KEY", "sk_live_1234567890abcdef"],
    ["API_KEY", "opaque.test.test"], ["API_KEY", "Synthetic7!"],
    ["EMAIL", "someone@example.test"], ["PHONE", "+41 79 123 45 67"],
    ["IP", "192.0.2.18"], ["CARD", "4111 1111 1111 1111"], ["SSN", "123-45-6789"]
  ]
  const input = entries.map(([, val], i) => i === 4 ? `Bearer ${val}` : i === 5 ? `password=${val}` : val).join("\n")
  assert.deepEqual(detect(input), entries)
})

test("rejects invalid cards, IPv4 and calendar dates and respects category toggles", () => {
  assert.deepEqual(detect("4111 1111 1111 1112\n999.0.0.1\n2026-12-23"), [])
  assert.deepEqual(detect("a@example.test\n123-45-6789\nBearer abc12345678", {contact:false, finance:false, secrets:false}), [])
})

test("literal terms are case-insensitive and overlap without partial masking", () => {
  assert.deepEqual(detect("CedarX / CEDAR Inc. / Project A+B / somebody@example.test",
    {terms:["Cedar Inc.", "Project A+B", "example"]}),
    [["CLIENT","CEDAR Inc."],["CLIENT","Project A+B"],["EMAIL","somebody@example.test"]])
})

test("placeholders are skipped and prompt size limits apply", () => {
  assert.deepEqual(detect("api_key=[API_KEY_1_0123456789abcdef] then demo@example.test"), [["EMAIL","demo@example.test"]])
  assert.equal(scan("x".repeat(limit+1),normalize()), null)
  assert.deepEqual(detect(("a".repeat(180) + "@" + "z".repeat(80) + "  ").repeat(180)), [])
})
