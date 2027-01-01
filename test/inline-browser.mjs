// Synthetic HTTPS fixtures intercepted inside Chromium; no requests reach the AI hosts.
import assert from "node:assert/strict"
import {fileURLToPath} from "node:url"
import puppeteer from "puppeteer"

const fixtures = [
  {url: "https://chatgpt.com/fixture", markup: '<div class="ProseMirror" role="textbox" aria-label="Ask ChatGPT" contenteditable="true"></div>', editor: ".ProseMirror", reply: '<div id="reply" data-message-author-role="assistant"></div>'},
  {url: "https://chatgpt.com/fixture", markup: '<div id="prompt-textarea" contenteditable="true"></div>', editor: "#prompt-textarea", reply: '<div id="reply" data-message-author-role="assistant"></div>'},
  {url: "https://claude.ai/fixture", markup: '<div class="ProseMirror" contenteditable="true"></div>', editor: ".ProseMirror", reply: '<div id="reply" class="font-claude-response"></div>'},
  {url: "https://gemini.google.com/fixture", markup: '<rich-textarea><div class="ql-editor" contenteditable="true"></div></rich-textarea>', editor: ".ql-editor", reply: '<model-response id="reply"></model-response>'},
  {url: "https://www.perplexity.ai/fixture", markup: '<textarea id="ask-input"></textarea>', editor: "#ask-input", reply: '<div id="reply" data-testid="answer"></div>'},
  {url: "https://chat.deepseek.com/fixture", markup: '<textarea id="chat-input"></textarea>', editor: "#chat-input", reply: '<div id="reply" class="ds-markdown"></div>'},
  {url: "https://grok.com/fixture", markup: '<textarea placeholder="Ask"></textarea>', editor: "textarea", reply: '<div id="reply" class="response-content-markdown"></div>'},
  {url: "https://chat.mistral.ai/fixture", markup: '<div class="tiptap" contenteditable="true"></div>', editor: ".tiptap", reply: '<div id="reply" data-testid="assistant-message"></div>'},
  {url: "https://copilot.microsoft.com/fixture", markup: '<textarea id="userInput"></textarea>', editor: "#userInput", reply: '<div id="reply" data-content="ai-message"></div>'},
  {
    url: "https://aistudio.google.com/prompts/fixture",
    markup: '<ms-prompt-input-wrapper><textarea class="textarea" aria-label="Enter a prompt"></textarea></ms-prompt-input-wrapper>',
    editor: "ms-prompt-input-wrapper textarea",
    reply: '<ms-chat-turn id="reply" data-role="model"></ms-chat-turn>',
    unrelated: '<ms-system-instructions><textarea id="unrelated" class="textarea" aria-label="Enter a prompt"></textarea></ms-system-instructions>',
  },
  {
    url: "https://www.google.com/search?udm=50&aep=11",
    markup: '<textarea class="ITIRGe" placeholder="Ask anything"></textarea>',
    editor: "textarea.ITIRGe",
    reply: '<div id="reply" data-ai-response></div>',
    unrelated: '<textarea id="unrelated" name="q" class="gLFyf" placeholder="Ask Google"></textarea>',
    layout: ({unrelated, form, reply}) => `${unrelated}<div role="search">${form}</div>${reply}`,
  },
  {
    url: "https://notebook.google.com/notebook/fixture",
    markup: '<query-box><textarea class="query-box-input" placeholder="Ask about sources"></textarea></query-box>',
    editor: "textarea.query-box-input",
    reply: '<chat-message-pair><div id="reply" class="to-user-container"></div></chat-message-pair>',
  },
  {
    url: "https://notebooklm.google.com/notebook/fixture",
    markup: '<query-box><textarea class="query-box-input" placeholder="Ask about sources"></textarea></query-box>',
    editor: "textarea.query-box-input",
    reply: '<chat-message-pair><div id="reply" class="to-user-container"></div></chat-message-pair>',
  },
  {
    url: "https://chat.qwen.ai/",
    markup: '<textarea class="message-input-textarea" placeholder="Ask Qwen"></textarea>',
    editor: "textarea.message-input-textarea",
    reply: '<div id="reply" class="qwen-chat-message qwen-chat-message-assistant"></div>',
  },
  {
    url: "https://poe.com/ChatGPT",
    markup: '<div class="ChatMessageInputContainer_textArea"><textarea class="GrowingTextArea_textArea" placeholder="Talk to ChatGPT"></textarea></div>',
    editor: "textarea.GrowingTextArea_textArea",
    reply: '<div id="reply" class="ChatMessage_chatMessageLeft__abc"></div>',
  },
  {
    url: "https://openrouter.ai/chat",
    markup: '<textarea data-testid="composer-input" placeholder="Ask anything…"></textarea>',
    editor: 'textarea[data-testid="composer-input"]',
    reply: '<div id="reply" data-testid="assistant-message"></div>',
  },
  {
    url: "https://app.eyenigma.app/",
    markup: '<textarea id="chat-input" aria-label="Ask EyeNigma"></textarea>',
    editor: "textarea#chat-input",
    reply: '<div id="reply" class="text-left"></div>',
    layout: ({unrelated, form, reply}) => `<div class="eye-workspace"><div class="chat-stream"><div role="log"><div class="items-start">${reply}</div></div></div>${unrelated}${form}</div>`,
  },
  {
    url: "https://eyenigma.app/es",
    markup: '<textarea aria-describedby="draft-hint" placeholder="Write your own thought…"></textarea>',
    editor: 'textarea[aria-describedby~="draft-hint"]',
    reply: '<span id="reply" class="orbit-reply"></span>',
    layout: ({unrelated, form, reply}) => `<div class="orbit-demo"><div class="orbit-exchange"><p>${reply}</p></div>${form}<p id="draft-hint">Opens as a draft.</p></div>${unrelated}`,
  },
]

const gating = [
  ["AI Studio", "https://aistudio.google.com/welcome", 9],
  ["Google AI Mode", "https://www.google.com/search?udm=5", 10],
  ["NotebookLM", "https://notebook.google.com/trynow", 11],
  ["Qwen Chat", "https://chat.qwen.ai/download", 13],
  ["Poe", "https://poe.com/login", 14],
  ["OpenRouter Chat", "https://openrouter.ai/models", 15],
  ["EyeNigma app", "https://app.eyenigma.app/sign-in", 16],
  ["EyeNigma landing", "https://eyenigma.app/privacy", 17],
]

function pageHtml(fixture) {
  const unrelated = fixture.unrelated ?? '<input id="unrelated">'
  const form = `<form id="composer"><button type="button" id="tools">Attachments</button>${fixture.markup}<button id="send">Send</button></form>`
  const body = fixture.layout ? fixture.layout({unrelated, form, reply: fixture.reply}) : `${unrelated}${form}${fixture.reply}`
  return `<!doctype html><meta charset="utf-8"><style>
    #composer{position:fixed;bottom:24px;left:16%;width:68%;background:#eee}
    #tools{position:absolute;bottom:100%;height:48px;width:100%}
    ${fixture.editor}{display:block;min-height:50px;box-sizing:border-box;width:100%}</style>
    ${body}
    <script>window.submits=0; composer.onsubmit=e=>{e.preventDefault();window.submits++};
    document.addEventListener('input',e=>window.model=e.target.value??e.target.innerText)</script>`
}

async function openSynthetic(browser, url, html, errors, external) {
  const page = await browser.newPage()
  await page.setRequestInterception(true)
  page.on("pageerror", e => errors.push(e.message))
  page.on("request", req => {
    if (req.url() === url) return req.respond({status: 200, contentType: "text/html", body: html})
    if (!req.url().endsWith("/favicon.ico")) external.push(req.url())
    return req.abort()
  })
  await page.goto(url, {waitUntil: "domcontentloaded"})
  return page
}

const browser = await puppeteer.launch({
  pipe: true, enableExtensions: true, executablePath: process.argv[2], protocolTimeout: 20_000,
  args: ["--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND"],
})
const original = "fiction@example.test"
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
try {
  const root = process.env.EYEGUARD_ROOT || fileURLToPath(new URL("../eyeguard-extension/", import.meta.url))
  const id = await browser.installExtension(root)
  console.log("Unpacked extension installed")
  const popup = await browser.newPage()
  const errors = []
  const external = []
  popup.on("request", req => {
    if (/^https?:/.test(req.url())) external.push(req.url())
  })
  popup.on("pageerror", e => errors.push(e.message))
  await popup.goto(`chrome-extension://${id}/popup.html`, {waitUntil: "domcontentloaded"})
  await popup.waitForSelector('[data-setting="contact"]:enabled')
  await popup.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("Open EyeGuard from"))
  await popup.setViewport({width: 400, height: 600})
  assert.ok(await popup.evaluate(() => document.body.scrollHeight <= 600 && document.body.scrollWidth <= 400))
  if (process.env.EYEGUARD_QA_POPUP) await popup.screenshot({path: process.env.EYEGUARD_QA_POPUP,clip: {x:0,y:0,width:400,height:await popup.evaluate(() => document.body.scrollHeight)}})
  await popup.click(".preferences-panel summary")
  await popup.type("#term", "Project Cedar")
  await popup.click("#add-term button")
  await popup.waitForSelector("#terms li")
  console.log("Popup and blocklist ready")
  let total = 0
  for (const fixture of fixtures) {
    const {url, editor, reply} = fixture
    const host = new URL(url).hostname
    const page = await openSynthetic(browser, url, pageHtml(fixture), errors, external)
    await page.type(fixture.unrelated ? "#unrelated" : "#unrelated", original)
    assert.equal(await page.$(".eyeguard-pill:not([hidden])"), null)
    // Simulate the SPA replacing its composer after the content script starts.
    await page.$eval(editor, el => el.replaceWith(el.cloneNode(true)))
    await page.type(editor, `${original} and Project Cedar`)
    await page.keyboard.press("Enter")
    await page.type(editor, `Again: ${original}`)
    await page.waitForSelector('.eyeguard-pill[data-alert="true"]:not([hidden])')
    const overlaps = () => page.evaluate(() => {
      const pill = document.querySelector(".eyeguard-pill").getBoundingClientRect()
      return [...document.querySelectorAll("#tools, #composer, #send, #native")].filter(el => {
        const r = el.getBoundingClientRect()
        return pill.left < r.right && pill.right > r.left && pill.top < r.bottom && pill.bottom > r.top
      }).map(el => el.id)
    })
    assert.deepEqual(await overlaps(), [], "EyeGuard must leave the entire composer and attachment controls free")
    if (total === 0) {
      await page.evaluate(() => {
        const native = document.createElement("button")
        native.id = "native"
        native.textContent = "Tools"
        native.style.cssText = "position:fixed;right:0;top:45%;width:150px;height:10%"
        document.body.append(native)
      })
      await page.waitForFunction(() => document.querySelector(".eyeguard-pill").getBoundingClientRect().bottom < innerHeight * .45)
      assert.deepEqual(await overlaps(), [])
      await popup.select("#badge-side", "left")
      await page.waitForFunction(() => document.querySelector(".eyeguard-pill").getBoundingClientRect().left === 12)
      await page.click(".eyeguard-pill")
      await popup.select("#badge-side", "right")
    } else if (total === 2) {
      await page.evaluate(() => {
        const native = document.createElement("button")
        native.id = "native"
        native.style.cssText = "position:fixed;right:0;top:0;width:135px;height:100%"
        document.body.append(native)
      })
      await page.waitForSelector(".eyeguard-pill[hidden]")
      await page.evaluate(() => document.querySelector("#native").remove())
      await page.waitForSelector(".eyeguard-pill:not([hidden])")
      await popup.select("#badge-side", "off")
      await page.waitForSelector(".eyeguard-pill[hidden]")
      await popup.bringToFront()
      await popup.evaluate(() => { chrome.tabs.query = window.realQuery })
      await popup.click("#choose-chat")
      await popup.waitForSelector("#connect-chat:enabled")
      await popup.click("#connect-chat")
      await popup.waitForFunction(() => document.querySelector("#connection-status").textContent.includes("chatgpt.com"))
      await popup.click("#mask")
      await popup.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("Masked 2"))
      await popup.select("#badge-side", "right")
      console.log("Collision avoidance, left/right/hidden settings and masking from the popup passed")
    }
    else {
      await page.keyboard.down("Alt")
      await page.keyboard.press("KeyM")
      await page.keyboard.up("Alt")
    }
    const masked = await page.$eval(editor, el => el.value ?? el.innerText)
    const placeholders = masked.match(/\[(?:CLIENT|EMAIL)_\d+_[a-f0-9]{16}\]/g)
    assert.equal(placeholders?.length, 3, host)
    assert.equal(placeholders[0], placeholders[2])
    assert.match(masked, /\nAgain: /)
    assert.equal(await page.evaluate(() => window.model), masked)
    assert.equal(await page.evaluate(() => window.submits), 0)
    assert.equal(await page.$eval(editor, el => document.activeElement === el), true)
    assert.equal(await page.evaluate(() => window.__eyeguardMap), undefined)
    total += 2
    await popup.bringToFront()
    await popup.waitForFunction(n => Number(document.querySelector("#total").value) === n, {}, total)
    if (total === 4) {
      await popup.reload()
      await popup.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("Open EyeGuard from"))
    }
    await popup.evaluate(async target => {
      window.realQuery ??= chrome.tabs.query.bind(chrome.tabs)
      const tab = (await window.realQuery({})).find(tab => tab.url === target)
      chrome.tabs.query = async () => [tab]
    }, url)
    if (total === 2) {
      await popup.$eval("#preview", button => button.click())
      await popup.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("No matching placeholder"))
      await popup.$eval("#draft-preview", button => button.click())
      await popup.waitForFunction(val => document.querySelector("#restored").textContent.includes(val), {}, original)
      assert.match(await popup.$eval("#preview-title", el => el.textContent), /Unmasked draft/)
      assert.equal(await page.$eval(editor, el => el.value ?? el.innerText), masked)
    }
    await page.$eval("#reply", (el, text) => { el.textContent = `Echo ${text}` }, masked)
    await popup.$eval("#preview", button => button.click())
    await popup.waitForFunction(val => document.querySelector("#restored").textContent.includes(val), {}, original)
    assert.ok(!(await page.$eval("#reply", el => el.textContent)).includes(original))
    assert.ok(!(await popup.evaluate(async () => JSON.stringify(await chrome.storage.local.get(null)))).includes(original))
    if (total === 2) {
      const opening = browser.waitForTarget(target => target.url().startsWith(`chrome-extension://${id}/popup.html?dashboard=1`))
      await popup.$eval("#expand", button => button.click())
      const dashboard = await (await opening).page()
      dashboard.on("pageerror", e => errors.push(e.message))
      await dashboard.setViewport({width: 1200, height: 850})
      await dashboard.waitForSelector("body.dashboard")
      assert.ok(await dashboard.$eval("main", grid => grid.getBoundingClientRect().width > 850))
      assert.ok(await dashboard.$eval("#restore-status", status => {
        const actions = status.previousElementSibling.getBoundingClientRect()
        return Math.abs(status.getBoundingClientRect().top - actions.bottom) < 16
      }))
      await dashboard.waitForFunction(val => document.querySelector("#restored").textContent.includes(val), {}, original)
      await dashboard.click("#hide")
      assert.equal(await dashboard.$eval("#restored", el => el.textContent), "")
      await dashboard.click("#draft-preview")
      await dashboard.waitForSelector(".eyeguard-restored")
      assert.deepEqual(await dashboard.$$eval("#counts b", els => els.map(el => el.textContent)), ["0", "1", "0", "1"])
      for (const width of [320,375,768,850,1024,1440,1200]) {
        await dashboard.setViewport({width,height:850})
        assert.ok(await dashboard.evaluate(() => document.documentElement.scrollWidth <= innerWidth), `Overflow at ${width}`)
      }
      await dashboard.goto(`chrome-extension://${id}/popup.html?dashboard=1`)
      await dashboard.waitForFunction(() => document.querySelector("#connection-status").textContent === "No AI chat connected")
      await dashboard.click("#mask")
      await dashboard.waitForSelector("#connect-chat:enabled")
      await dashboard.click("#connect-chat")
      await dashboard.waitForFunction(() => document.querySelector("#connection-status").textContent === "chatgpt.com · 2 saved")
      await dashboard.click("#preview")
      await dashboard.waitForFunction(val => document.querySelector("#restored").textContent.includes(val), {}, original)
      assert.ok(await dashboard.$eval("#counts", el => el.offsetHeight > 0))
      if (process.env.EYEGUARD_QA_SCREENSHOT) await dashboard.screenshot({path: process.env.EYEGUARD_QA_SCREENSHOT, fullPage: true})
      assert.equal(await dashboard.$eval(".product-promo a", el => el.href), "https://eyenigma.app/")
      await dashboard.click("#clear")
      await dashboard.waitForSelector("#clear-confirm:not([hidden])")
      await dashboard.click("#cancel-clear")
      assert.ok(await dashboard.$(".eyeguard-restored"))
      await dashboard.$eval("#clear", button => button.click())
      await dashboard.$eval("#confirm-clear", button => button.click())
      await dashboard.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("Cleared 2"))
      assert.ok(await dashboard.$eval("#restored", panel => !panel.textContent))
      await dashboard.close()
      await popup.bringToFront()
    }
    await popup.$eval("#clear", button => button.click())
    await popup.$eval("#confirm-clear", button => button.click())
    await popup.waitForFunction(() => !document.querySelector("#restored").textContent)
    await popup.waitForFunction(() => /^(Cleared|Restore memory is already empty)/.test(document.querySelector("#restore-status").textContent))
    await popup.$eval("#preview", button => button.click())
    await popup.waitForFunction(() => document.querySelector("#restore-status").textContent.startsWith("No saved values"))
    assert.equal(await page.$eval("#reply", el => el.textContent), `Echo ${masked}`)
    console.log(`${host} ${editor}: scoped editor, mask, input event, no send, popup-only restore and clear passed`)
    await page.close()
  }
  const audit = await popup.evaluate(async () => {
    const create = URL.createObjectURL
    const click = HTMLAnchorElement.prototype.click
    try {
      const data = new Promise(resolve => { URL.createObjectURL = blob => { resolve(blob.text()); return "blob:test" } })
      HTMLAnchorElement.prototype.click = () => {}
      document.querySelector("#export").click()
      return await data
    } finally {
      URL.createObjectURL = create
      HTMLAnchorElement.prototype.click = click
    }
  })
  assert.ok(audit.includes(`Total items masked: ${fixtures.length * 2}\n`))
  assert.doesNotMatch(audit, /fiction@example\.test|Project Cedar|EMAIL_\d/)
  // A chat route reached from a non-chat route on the same host activates via SPA navigation.
  for (const [label, fromUrl, index] of gating) {
    const fixture = fixtures[index]
    const toUrl = new URL(fixture.url)
    const page = await openSynthetic(browser, fromUrl, pageHtml(fixture), errors, external)
    await page.type(fixture.editor, original)
    await wait(320)
    assert.equal(await page.$(".eyeguard-pill"), null, `${label}: no badge before entering a chat route`)
    assert.equal(await page.evaluate(() => window.model), original)
    await page.evaluate(path => history.pushState(null, "", path), `${toUrl.pathname}${toUrl.search}`)
    await page.waitForSelector('.eyeguard-pill[data-alert="true"][data-count="1"]:not([hidden])', {timeout: 5000})
    await page.evaluate(path => history.pushState(null, "", path), `${new URL(fromUrl).pathname}${new URL(fromUrl).search}`)
    await page.waitForFunction(() => !document.querySelector(".eyeguard-pill, .eyeguard-notice"))
    await page.type(fixture.editor, " after leave")
    await wait(320)
    assert.equal(await page.$(".eyeguard-pill"), null, `${label}: deactivates after leaving the chat route`)
    await page.close()
    console.log(`${label}: route gating, SPA activation and deactivation passed`)
  }
  const duplicate = await openSynthetic(browser, "https://www.google.com/search?udm=50&udm=50", pageHtml(fixtures[10]), errors, external)
  await duplicate.type(fixtures[10].editor, original)
  await wait(320)
  assert.equal(await duplicate.$(".eyeguard-pill"), null, "Repeated udm=50 must not activate AI Mode")
  await duplicate.close()
  assert.deepEqual(errors, [])
  assert.deepEqual(external, [])
  console.log("Counts-only export, route gating and zero observed external extension requests passed")
} finally {
  await browser.close()
}
