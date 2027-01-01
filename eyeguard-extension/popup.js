const {defaults, labels, normalize, token} = EyeGuard
const byId = id => document.getElementById(id)
const controls = [...document.querySelectorAll("[data-setting]")]
let settings = normalize()
let version = 0
let previewTimer
let linkedTab
const viewId = crypto.randomUUID()
const report = text => { byId("status").textContent = text }
const number = n => Number.isSafeInteger(n) && n >= 0 ? n : 0
const params = new URLSearchParams(location.search)
const source = params.get("chat")
let sourceTab = source !== null && /^\d+$/.test(source) && Number.isSafeInteger(Number(source)) ? Number(source) : null
const dashboard = sourceTab !== null || params.has("dashboard")
const restorePanel = byId("restore-status")
const placement = byId("badge-side")
let connectionCheck = 0

if (/Mac/.test(navigator.platform)) byId("shortcut").textContent = "Option + M"

if (dashboard) {
  document.body.classList.add("dashboard")
  byId("expand").hidden = true
  document.querySelector(".product-promo").hidden = false
  document.querySelector(".preferences-panel").open = innerHeight >= 1050 && innerWidth >= 850
  document.title = "EyeGuard · Chat protection"
}

function showCounts(counts) {
  const groups = [
    ["Keys & tokens", number(counts?.API_KEY), "#6ae4bd"],
    ["Contact details", number(counts?.EMAIL) + number(counts?.PHONE) + number(counts?.IP), "#89b4ff"],
    ["Cards & IDs", number(counts?.CARD) + number(counts?.SSN), "#ffbf7e"],
    ["Custom terms", number(counts?.CLIENT), "#c6a4ff"],
  ]
  byId("counts").replaceChildren()
  byId("distribution").replaceChildren()
  for (const [category, n, color] of groups) {
    const row = document.createElement("li")
    const value = document.createElement("b")
    const bar = document.createElement("span")
    value.textContent = n.toLocaleString()
    row.append(category, value)
    row.style.setProperty("--tone", color)
    bar.style.setProperty("--tone", color)
    bar.style.flexGrow = String(n)
    byId("counts").append(row)
    byId("distribution").append(bar)
  }
}

function reportRestore(text, state = "idle") {
  restorePanel.textContent = text
  restorePanel.dataset.state = state
}

function restoreBusy(busy) {
  byId("mask").disabled = busy
  byId("preview").disabled = busy
  byId("draft-preview").disabled = busy
  byId("clear").disabled = busy
  byId("confirm-clear").disabled = busy
}

function hidePreview() {
  clearTimeout(previewTimer)
  byId("preview-title").hidden = true
  byId("hide").hidden = true
  byId("restored").replaceChildren()
}

function dismiss() {
  version++
  hidePreview()
  restoreBusy(false)
  reportRestore("Preview hidden. Your chat stays masked.")
}
byId("hide").addEventListener("click", dismiss)
document.addEventListener("keydown", event => {
  if (event.key !== "Escape") return
  if (!byId("clear-confirm").hidden) byId("cancel-clear").click()
  else if (!byId("chat-picker").hidden) byId("choose-chat").click()
  else if (!byId("hide").hidden) dismiss()
})

function confirmClear(open) {
  byId("clear").setAttribute("aria-expanded", String(open))
  byId("clear-confirm").hidden = !open
}

const noChat = "Open EyeGuard from a supported AI tab or select Choose chat."

function requestChat() {
  reportRestore(noChat, "error")
  if (byId("chat-picker").hidden) byId("choose-chat").click()
}

function supportedChat(tab) {
  return Number.isInteger(tab?.id) && Boolean(EyeGuardSites.get(tab.url))
}

function showConnection(tab, retained) {
  const connected = tab && Number.isInteger(retained)
  byId("connection-status").textContent = connected
    ? `${new URL(tab.url).hostname} · ${retained} saved`
    : "No AI chat connected"
  document.querySelector(".connection-bar").dataset.connected = String(Boolean(connected))
  byId("return-chat").hidden = !dashboard || !connected
}

async function checkConnection() {
  const check = ++connectionCheck
  try {
    const id = sourceTab ?? await activeTabId()
    const tab = await chrome.tabs.get(id)
    if (supportedChat(tab)) {
      const {retained} = await chrome.tabs.sendMessage(id, {type: "eyeGuardStatus"}, {frameId: 0})
      if (check === connectionCheck) showConnection(tab, retained)
      return
    }
  } catch { /* A tab can close or reload while the popup is open. */ }
  if (check === connectionCheck) showConnection()
}

if (dashboard) {
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden) void checkConnection()
    else if (!byId("hide").hidden) dismiss()
  })
  function disconnected(id) {
    if (sourceTab !== id) return
    connectionCheck++
    version++
    hidePreview()
    confirmClear(false)
    restoreBusy(false)
    showConnection()
    reportRestore(noChat)
  }
  chrome.tabs.onRemoved.addListener(disconnected)
  chrome.tabs.onUpdated.addListener((id, change) => {
    if (id !== sourceTab) return
    if (change.status === "loading") disconnected(id)
    if (change.status === "complete") void checkConnection()
  })
}

function showTerms() {
  byId("terms").replaceChildren(...settings.terms.map(term => {
    const item = document.createElement("li")
    const remove = document.createElement("button")
    remove.type = "button"
    remove.textContent = `${term} ×`
    remove.setAttribute("aria-label", `Remove ${term}`)
    remove.addEventListener("click", () => void saveTerms(settings.terms.filter(value => value !== term)))
    item.append(remove)
    return item
  }))
}

async function saveTerms(terms) {
  try {
    await chrome.storage.local.set({terms})
    settings.terms = terms
    showTerms()
    report("Blocklist updated.")
    return true
  } catch { report("Could not save changes."); return false }
}

async function activeTabId() {
  // Querying the active tab ID does not require the tabs permission.
  const [tab] = await chrome.tabs.query({active: true, currentWindow: true})
  if (!Number.isInteger(tab?.id)) throw new Error("No active tab")
  return tab.id
}

async function tabMessage(type) {
  if (dashboard && sourceTab === null) throw new Error("Choose a chat")
  linkedTab = sourceTab ?? await activeTabId()
  return chrome.tabs.sendMessage(linkedTab, {type, initiator: viewId}, {frameId: 0})
}

async function preview(manual = false, draft = false) {
  const request = ++version
  if (manual) {
    restoreBusy(true)
    reportRestore(draft ? "Checking the current draft…" : "Checking the latest replies…")
  }
  try {
    const {values, previews, retained} = await tabMessage(draft ? "eyeGuardRevealDraft" : "eyeGuardRestore")
    if (request !== version) return
    const mapping = new Map(values)
    const nodes = previews.map(text => {
      const pre = document.createElement("pre")
      let start = 0
      for (const m of text.matchAll(token)) {
        if (!mapping.has(m[0])) continue
        const mark = document.createElement("mark")
        mark.className = "eyeguard-restored"
        mark.title = "Restored locally by EyeGuard"
        mark.textContent = mapping.get(m[0])
        pre.append(text.slice(start, m.index), mark)
        start = m.index + m[0].length
      }
      pre.append(text.slice(start))
      return pre
    })
    hidePreview()
    byId("restored").replaceChildren(...nodes)
    const title = byId("preview-title")
    title.hidden = !nodes.length
    byId("hide").hidden = !nodes.length
    title.textContent = draft ? "Unmasked draft · visible only here" : "Unmasked reply · visible only here"
    if (nodes.length) previewTimer = setTimeout(() => {
      hidePreview()
      reportRestore("Preview hidden after 60 seconds. Use Reveal draft or Restore reply to view it again.")
    }, 60_000)
    if (nodes.length) reportRestore("Only visible here. Preview hides after 60 seconds.", "success")
    else if (draft && retained) reportRestore("No matching placeholder in the current draft. If you already sent it, try Restore reply after the AI responds.")
    else if (retained) reportRestore("No matching placeholder in recent replies. Try Reveal draft before sending.")
    else reportRestore("No saved values in this tab. Mask a draft to preview it here.")
  } catch {
    if (request === version) {
      hidePreview()
      if (manual) requestChat()
      else reportRestore(noChat)
    }
  } finally {
    if (request === version) restoreBusy(false)
    void checkConnection()
  }
}

byId("choose-chat").addEventListener("click", async () => {
  const picker = byId("chat-picker")
  picker.hidden = !picker.hidden
  byId("choose-chat").setAttribute("aria-expanded", String(!picker.hidden))
  if (picker.hidden) return
  const list = byId("chat-choice")
  const connect = byId("connect-chat")
  connect.disabled = true
  byId("picker-status").textContent = "Looking for open AI tabs…"
  try {
    const tabs = (await chrome.tabs.query({})).filter(supportedChat)
    list.replaceChildren(...tabs.map((tab, index) =>
      new Option(`${new URL(tab.url).hostname} · Tab ${index + 1}`, String(tab.id))))
    byId("picker-status").textContent = tabs.length ? "Choose the tab where you masked the draft." : "No supported AI tabs are open."
    connect.disabled = !tabs.length
    if (tabs.length) list.focus()
  } catch { byId("picker-status").textContent = "Could not list open tabs." }
})
byId("connect-chat").addEventListener("click", async () => {
  const id = Number(byId("chat-choice").value)
  byId("connect-chat").disabled = true
  try {
    const tab = await chrome.tabs.get(id)
    if (!supportedChat(tab)) throw new Error("Unsupported chat")
    const {retained} = await chrome.tabs.sendMessage(id, {type: "eyeGuardStatus"}, {frameId: 0})
    version++
    hidePreview()
    confirmClear(false)
    restoreBusy(false)
    sourceTab = id
    linkedTab = id
    connectionCheck++
    if (dashboard) {
      params.set("chat", String(id))
      history.replaceState(null, "", `?${params}`)
    }
    showConnection(tab, retained)
    byId("chat-picker").hidden = true
    byId("choose-chat").setAttribute("aria-expanded", "false")
    reportRestore(retained ? "Chat connected. Choose Reveal draft or Restore reply." : "Chat connected. Mask fresh text in that tab to create a private preview.")
    byId("mask").focus()
  } catch { byId("picker-status").textContent = "Couldn’t connect. Reload that AI tab and try again." }
  finally { byId("connect-chat").disabled = false }
})

byId("expand").addEventListener("click", async () => {
  try {
    const url = new URL(chrome.runtime.getURL("popup.html"))
    url.searchParams.set("dashboard", "1")
    const tab = await chrome.tabs.get(sourceTab ?? await activeTabId()).catch(() => null)
    if (supportedChat(tab)) url.searchParams.set("chat", String(tab.id))
    await chrome.tabs.create({url: url.href})
  } catch { reportRestore("Could not open the full-size dashboard.", "error") }
})
byId("return-chat").addEventListener("click", async () => {
  try {
    if (!supportedChat(await chrome.tabs.get(sourceTab))) throw new Error("Chat closed")
    const tab = await chrome.tabs.update(sourceTab, {active: true})
    await chrome.windows.update(tab.windowId, {focused: true})
  } catch { reportRestore(noChat, "error") }
})
byId("mask").addEventListener("click", async () => {
  const request = ++version
  restoreBusy(true)
  confirmClear(false)
  hidePreview()
  reportRestore("Checking draft…")
  try {
    const {result} = await tabMessage("eyeGuardMask")
    if (request === version) reportRestore(result, result.startsWith("Masked ") ? "success" : "idle")
  } catch {
    if (request === version) requestChat()
  } finally {
    if (request === version) restoreBusy(false)
    void checkConnection()
  }
})
byId("preview").addEventListener("click", () => void preview(true))
byId("draft-preview").addEventListener("click", () => void preview(true, true))
byId("clear").addEventListener("click", () => {
  confirmClear(byId("clear-confirm").hidden)
  if (!byId("clear-confirm").hidden) byId("cancel-clear").focus()
})
byId("cancel-clear").addEventListener("click", () => {
  confirmClear(false)
  byId("clear").focus()
})
byId("confirm-clear").addEventListener("click", async () => {
  version++
  confirmClear(false)
  restoreBusy(true)
  reportRestore("Clearing restore memory…")
  hidePreview()
  try {
    const {cleared} = await tabMessage("eyeGuardClear")
    reportRestore(cleared ? `Cleared ${cleared} saved ${cleared === 1 ? "value" : "values"}. The chat stays masked.` : "Restore memory is already empty for this chat tab.", "success")
  } catch { reportRestore(noChat, "error") }
  finally { restoreBusy(false); byId("clear").focus(); void checkConnection() }
})
chrome.runtime.onMessage.addListener((message, sender) => {
  if (message?.type !== "eyeGuardMemoryCleared" || sender.id !== chrome.runtime.id ||
      sender.frameId !== 0 || sender.tab?.id !== linkedTab || message.initiator === viewId) return
  version++
  hidePreview()
  confirmClear(false)
  restoreBusy(false)
  reportRestore("The saved originals for this chat tab were cleared.")
  void checkConnection()
})
byId("add-term").addEventListener("submit", async event => {
  event.preventDefault()
  const field = byId("term")
  const term = field.value.trim()
  if (!term) return
  if (settings.terms.length >= 100) { report("The blocklist can hold 100 terms."); return }
  if (settings.terms.some(value => value.toLowerCase() === term.toLowerCase())) { report("That term is already saved."); return }
  const button = event.currentTarget.querySelector("button")
  button.disabled = true
  if (await saveTerms([...settings.terms, term])) field.value = ""
  button.disabled = false
})
byId("export").addEventListener("click", async () => {
  try {
    const {leaksPreventedCount, counts} = await chrome.storage.local.get(["leaksPreventedCount", "counts"])
    const time = new Date().toISOString()
    const text = ["EyeGuard — aggregate masking summary", `Generated UTC: ${time}`,
      `Total items masked: ${number(leaksPreventedCount)}`,
      ...Object.entries(labels).map(([kind, title]) => `${title}: ${number(counts?.[kind])}`),
      "", "Contains counts only. These are draft replacements, not proof that a disclosure was prevented.", ""].join("\n")
    const url = URL.createObjectURL(new Blob([text], {type: "text/plain"}))
    const link = document.createElement("a")
    link.href = url
    link.download = `eyeguard-audit-${time.slice(0, 10)}.txt`
    link.click()
    byId("audit-status").textContent = "Counts-only audit sent to your downloads."
    setTimeout(() => URL.revokeObjectURL(url), 10_000)
  } catch { byId("audit-status").textContent = "Could not export the summary." }
})

for (const input of controls) {
  input.disabled = true
  input.addEventListener("change", async () => {
    const key = input.dataset.setting
    try {
      await chrome.storage.local.set({[key]: input.checked})
      settings[key] = input.checked
      if (key === "autoRestoreReplies") {
        if (input.checked) {
          if (!byId("clear").disabled) void preview()
        } else {
          version++
          hidePreview()
          restoreBusy(false)
          reportRestore("Automatic previews are off. Use Restore reply after the AI replies.")
        }
      }
    } catch { input.checked = settings[key]; report("Could not save your setting.") }
  })
}
placement.addEventListener("change", async () => {
  try { await chrome.storage.local.set({badgeSide: placement.value}) }
  catch { placement.value = settings.badgeSide; report("Could not save badge placement.") }
})
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return
  if (changes.leaksPreventedCount) byId("total").value = number(changes.leaksPreventedCount.newValue)
  if (changes.counts) showCounts(changes.counts.newValue)
  const updated = Object.fromEntries(Object.entries(changes).map(([key, change]) => [key, change.newValue]))
  settings = normalize({...settings, ...updated})
  if (changes.terms) showTerms()
  placement.value = settings.badgeSide
  for (const input of controls) input.checked = settings[input.dataset.setting]
  if (changes.autoRestoreReplies && !settings.autoRestoreReplies && !byId("hide").hidden) dismiss()
})
chrome.storage.local.get([...Object.keys(defaults), "leaksPreventedCount", "counts"]).then(saved => {
  settings = normalize(saved)
  placement.value = settings.badgeSide
  showCounts(saved.counts)
  byId("total").value = number(saved.leaksPreventedCount)
  controls.forEach(input => { input.checked = settings[input.dataset.setting]; input.disabled = false })
  showTerms()
  if (settings.autoRestoreReplies && !byId("clear").disabled) void preview()
  else void checkConnection()
}).catch(() => report("Local settings could not be loaded."))
