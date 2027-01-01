const assert = require("node:assert/strict")
const { readFileSync } = require("node:fs")
const { join } = require("node:path")
const test = require("node:test")

const read = file => readFileSync(join(__dirname, "..", file), "utf8")
const legal = "https://eyeleven.com/legal/eyeguard"
const repo = "https://github.com/Eyeleven/eyeguard"

test("extension links to its own published notices", () => {
  const popup = read("eyeguard-extension/popup.html")
  for (const page of ["extension-privacy", "extension-license", "deletion"]) {
    assert.ok(popup.includes(`href="${legal}/${page}"`), page)
  }
  assert.ok(read("README.md").includes(`${legal}/extension-privacy`))
})

for (const dir of ["sites/eyeguard.dev", "eyeguard-pages/public"]) {
  test(`${dir} points visitors to the source and the relevant policies`, () => {
    for (const page of ["index", "extension", "mcp", "sdk"]) {
      const html = read(`${dir}/${page}.html`)
      const notice = {index: "website-privacy", extension: "extension-privacy"}[page] || page
      assert.ok(html.includes(`href="${legal}/${notice}"`), page)
      assert.ok(html.includes(`href="${repo}"`), page)
      assert.doesNotMatch(html, /source downloads are not available/i)
    }
  })
}
