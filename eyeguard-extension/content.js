(() => {
  // On unrelated routes, only watch for navigation. No editor, message or
  // storage listeners, page observers or badges until a chat route is active.
  let stop
  function route() {
    const site = EyeGuardSites.get(location.href)
    if (site && !stop) stop = enable(site)
    else if (!site && stop) {
      stop()
      stop = undefined
    }
  }
  window.navigation?.addEventListener("currententrychange", route)
  window.addEventListener("popstate", route)
  window.addEventListener("pageshow", route)
  route()
})()

function enable([promptSelector, replySelector]) {
  const {normalize, scan, token, limit} = EyeGuard
  const listeners = new AbortController()
  const {signal} = listeners
  const values = new Map()
  const sequence = Object.create(null)
  const salt = Array.from(crypto.getRandomValues(new Uint8Array(8)), n => n.toString(16).padStart(2, "0")).join("")
  const cap = 1000
  const lifetime = 30 * 60 * 1000
  let settings
  let editor
  let timer
  let replyTimer
  let hits = []

  const badge = document.createElement("button")
  badge.type = "button"
  badge.className = "eyeguard-pill"
  badge.hidden = true
  badge.setAttribute("aria-keyshortcuts", "Alt+M")
  const label = document.createElement("span")
  badge.append(label)
  const notice = document.createElement("div")
  notice.className = "eyeguard-notice"
  notice.setAttribute("role", "status")
  document.body.append(badge, notice)
  let toastTimer

  function announce(text, short = "Review") {
    notice.textContent = text
    badge.title = text
    badge.dataset.feedback = short
    queuePosition()
    clearTimeout(toastTimer)
    toastTimer = setTimeout(() => {
      notice.textContent = ""
      delete badge.dataset.feedback
      refresh()
    }, 3200)
    return text
  }
  const excluded = '[data-message-author-role], dialog, [role="dialog"], [aria-disabled="true"], [aria-readonly="true"], [role="search"], [role="searchbox"], header, ms-system-instructions, ms-chat-turn, ms-run-settings, .cm-editor, .monaco-editor, [data-testid="system-prompt"], .system-prompt, .note-editor, [data-testid="note-editor"]'
  function prompt(node) {
    if (!(node instanceof Element) || !EyeGuardSites.get(location.href)) return
    const candidate = node.closest(promptSelector)
    if (!(candidate instanceof HTMLElement)) return
    const google = location.hostname === "www.google.com"
    if (google && candidate.matches('[name="q"], #APjFqb, .gLFyf, input[type="search"], [role="searchbox"]')) return
    // AI Mode's composer may sit inside a search-styled wrapper. Its verified
    // textarea stays eligible while ordinary Search fields above are excluded.
    const aiMode = google && candidate.matches("textarea.ITIRGe")
    if (!aiMode && candidate.closest(excluded)) return
    if (candidate instanceof HTMLTextAreaElement) return candidate.disabled || candidate.readOnly ? undefined : candidate
    if (candidate.isContentEditable && candidate.hasAttribute("contenteditable")) return candidate
  }
  const read = el => el instanceof HTMLTextAreaElement ? el.value : el.innerText
  // Reserve the entire form. Check the host's own controls and text before
  // placing the badge, including fixed controls that appear after navigation.
  const occupied = 'button, a, input, textarea, select, [contenteditable], [role="button"], [role="menu"], [role="dialog"], [tabindex="0"], img, video, canvas, svg, iframe, nav, aside, pre, p, [data-message-author-role]'
  function available(x, y, width, height, form, checked) {
    if (x < form.right + 6 && x + width > form.left - 6 &&
        y < form.bottom + 12 && y + height > form.top - 12) return false
    for (const top of [y + 1, y + height / 2, y + height - 1]) {
      const steps = Math.ceil(width / 12)
      for (let i = 0; i <= steps; i++) {
        const left = x + 1 + (width - 2) * i / steps
        const el = document.elementsFromPoint(left, top).find(item => !badge.contains(item))
        if (!el) return false
        if (!checked.has(el)) {
          const busy = el.closest(occupied) || getComputedStyle(el).cursor === "pointer" ||
            Array.from(el.childNodes).some(child => child.nodeType === Node.TEXT_NODE && child.data.trim())
          checked.set(el, Boolean(busy))
        }
        if (checked.get(el)) return false
      }
    }
    return true
  }
  let frame
  function queuePosition() {
    if (!frame && editor) frame = requestAnimationFrame(position)
  }
  function position() {
    frame = undefined
    if (!settings || settings.badgeSide === "off" || !editor?.isConnected || prompt(editor) !== editor) {
      badge.hidden = true
      return
    }
    const rect = editor.getBoundingClientRect()
    if (!rect.width || !rect.height || rect.bottom < 0 || rect.top > innerHeight) { badge.hidden = true; return }
    const form = (editor.closest("form") ?? editor).getBoundingClientRect()
    const view = document.documentElement.clientWidth
    const height = 38
    const checked = new Map()
    for (const width of [116, 44]) {
      const x = settings.badgeSide === "left" ? 12 : view - 12 - width
      for (const fraction of [.5, .4, .6, .3, .7, .2, .8]) {
        const y = Math.round(innerHeight * fraction - height / 2)
        if (y < 48 || y + height > innerHeight - 48 || !available(x, y, width, height, form, checked)) continue
        badge.dataset.compact = String(width === 44)
        badge.style.left = `${x}px`
        badge.style.top = `${y}px`
        badge.hidden = false
        return
      }
    }
    badge.hidden = true
  }
  function refresh() {
    clearTimeout(timer)
    if (!editor?.isConnected || !settings) { badge.hidden = true; return }
    hits = scan(read(editor), settings)
    badge.dataset.alert = String(hits === null || hits.length > 0)
    label.textContent = hits === null ? "Split draft" : hits.length ? "Mask Now" : "EyeGuard"
    badge.dataset.count = hits?.length ? String(Math.min(hits.length, 99)) : ""
    const description = hits === null ? "Draft too long. Split it before masking." :
      hits.length ? `${hits.length} found · Mask Now` : "EyeGuard · Check draft"
    badge.setAttribute("aria-label", description)
    badge.title = notice.textContent || `${description} · Alt+M`
    queuePosition()
  }
  function schedule(el) {
    if (!el) return
    delete badge.dataset.feedback
    notice.textContent = ""
    editor = el
    clearTimeout(timer)
    timer = setTimeout(refresh, 200)
  }
  function expire() {
    const now = Date.now()
    for (const [key, entry] of values) if (entry.expires <= now) values.delete(key)
  }
  function replace(el, text) {
    el.focus({preventScroll: true})
    if (el instanceof HTMLTextAreaElement) {
      if (el.maxLength >= 0 && text.length > el.maxLength) return false
      Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(el, text)
      el.setSelectionRange(text.length, text.length)
      el.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertReplacementText", data: null}))
      el.dispatchEvent(new Event("change", {bubbles: true}))
      return el.value === text
    }
    // Use Chromium's editing transaction so rich editors receive native input and keep undo.
    // Refuse rich embeds rather than silently deleting attachments, mentions or images.
    if (el.querySelector('img, video, audio, iframe, [contenteditable="false"], [data-type="mention"]')) return false
    const selection = getSelection()
    if (!selection) return false
    const range = document.createRange()
    range.selectNodeContents(el)
    selection.removeAllRanges()
    selection.addRange(range)
    const edited = document.execCommand("insertText", false, text)
    if (selection.rangeCount) selection.collapseToEnd()
    return edited && read(el).replace(/\n+$/, "") === text.replace(/\n+$/, "")
  }
  function mask() {
    if (!editor?.isConnected || !settings || prompt(editor) !== editor || !editor.getClientRects().length)
      return "Focus the chat’s message box first, then try again."
    const source = read(editor)
    const matches = scan(source, settings)
    if (matches === null) return announce(`Draft exceeds ${limit.toLocaleString()} characters. Split it before masking.`, "Split draft")
    if (!matches.length) return announce("No matches in the enabled rules. Review before sending.", "No matches")
    expire()
    const pending = new Map()
    const reused = new Map()
    const counts = {}
    const parts = []
    let end = 0
    for (const match of matches) {
      const value = source.slice(match.start, match.end)
      const key = `${match.kind}:${value}`
      let placeholder = reused.get(key)
      if (!placeholder) {
        sequence[match.kind] = (sequence[match.kind] ?? 0) + 1
        placeholder = `[${match.kind}_${sequence[match.kind]}_${salt}]`
        reused.set(key, placeholder)
        pending.set(placeholder, {value, expires: Date.now() + lifetime})
        counts[match.kind] = (counts[match.kind] ?? 0) + 1
      }
      parts.push(source.slice(end, match.start), placeholder)
      end = match.end
    }
    if (values.size + pending.size > cap) return announce("Restore memory is full. Clear it in the EyeGuard popup, then retry.", "Memory full")
    parts.push(source.slice(end))
    let applied = false
    const masked = parts.join("")
    if (editor instanceof HTMLTextAreaElement && editor.maxLength >= 0 && masked.length > editor.maxLength)
      return announce("Placeholders would exceed this chat’s character limit. Split the draft and try again.", "Split draft")
    try { applied = replace(editor, masked) } catch { /* The site's editor can change during the edit. */ }
    if (!applied) { refresh(); return announce("Could not verify the masked draft. Review it and undo if needed.") }
    for (const [key, item] of pending) values.set(key, item)
    void chrome.runtime.sendMessage({type: "eyeGuardCount", counts}).catch(() => {})
    refresh()
    return announce(`Masked ${pending.size} locally. Review before sending.`, "Masked")
  }
  function replies() {
    expire()
    const found = new Map()
    if (!values.size || !EyeGuardSites.get(location.href)) return found
    const candidates = Array.from(document.querySelectorAll(replySelector)).slice(-12)
    for (const el of candidates) {
      for (const [key] of (el.textContent ?? "").slice(-limit).matchAll(token)) {
        if (values.has(key)) found.set(key, values.get(key).value)
      }
    }
    return found
  }
  let lastNotice = 0
  function refreshReplies() {
    if (!settings?.autoRestoreReplies || !values.size) return
    const count = replies().size
    if (count > lastNotice && !hits?.length) announce(`${count} masked value(s) in replies. Open EyeGuard to view privately.`, "Reply ready")
    lastNotice = count
  }

  // Only the extension popup can request these values. Never insert them into site DOM.
  function onMessage(message, sender, respond) {
    if (sender.id !== chrome.runtime.id || sender.url?.split("?")[0] !== chrome.runtime.getURL("popup.html")) return
    if (!EyeGuardSites.get(location.href)) return
    if (message?.type === "eyeGuardStatus") {
      expire()
      respond({retained: values.size})
    }
    if (message?.type === "eyeGuardMask") respond({result: mask()})
    if (message?.type === "eyeGuardRestore" || message?.type === "eyeGuardRevealDraft") {
      const draft = message.type === "eyeGuardRevealDraft"
      const found = draft ? new Map() : replies()
      const previews = []
      if (draft && editor?.isConnected && prompt(editor) === editor) {
        expire()
        const text = read(editor)
        if (text.length <= limit) for (const [key] of text.matchAll(token)) {
          if (values.has(key)) found.set(key, values.get(key).value)
        }
        if (found.size) previews.push(text)
      }
      if (!draft && found.size) for (const el of Array.from(document.querySelectorAll(replySelector)).slice(-12)) {
        const text = (el.innerText ?? el.textContent ?? "").slice(-limit)
        if ([...text.matchAll(token)].some(([key]) => found.has(key)) && !previews.includes(text)) previews.push(text)
      }
      respond({values: [...found], previews: previews.slice(-3), retained: values.size})
    }
    if (message?.type === "eyeGuardClear") {
      expire()
      const cleared = values.size
      values.clear()
      lastNotice = 0
      respond({cleared})
      void chrome.runtime.sendMessage({type: "eyeGuardMemoryCleared", initiator: message.initiator}).catch(() => {})
    }
  }
  chrome.runtime.onMessage.addListener(onMessage)
  chrome.storage.local.get(Object.keys(EyeGuard.defaults)).then(saved => {
    if (signal.aborted) return
    settings = normalize(saved)
    refresh()
  }).catch(() => {})
  function onSettings(changes, area) {
    if (area !== "local" || !settings) return
    const updates = Object.fromEntries(Object.keys(settings).filter(key => Object.hasOwn(changes, key))
      .map(key => [key, changes[key].newValue]))
    settings = normalize({...settings, ...updates})
    refresh()
  }
  chrome.storage.onChanged.addListener(onSettings)

  editor = prompt(document.activeElement)
  document.addEventListener("focusin", event => schedule(prompt(event.target)), {capture: true, signal})
  document.addEventListener("input", event => schedule(prompt(event.target)), {capture: true, signal})
  document.addEventListener("keydown", event => {
    const target = prompt(event.target)
    if (!target || !event.isTrusted || event.isComposing || !event.altKey || event.ctrlKey || event.metaKey ||
        event.shiftKey || event.code !== "KeyM") return
    event.preventDefault()
    if (!event.repeat) { editor = target; mask() }
  }, {capture: true, signal})
  badge.addEventListener("pointerdown", event => event.preventDefault())
  badge.addEventListener("click", event => { if (event.isTrusted) mask() })
  window.addEventListener("scroll", queuePosition, {capture: true, signal})
  window.addEventListener("resize", queuePosition, {signal})
  window.addEventListener("pagehide", () => { values.clear(); lastNotice = 0 }, {signal})
  const expiryTimer = setInterval(expire, 30_000)
  const observer = new MutationObserver(records => {
    if (records.every(({target}) => badge.contains(target) || notice.contains(target))) return
    if (editor && !editor.isConnected) {
      editor = prompt(document.activeElement)
      refresh()
    }
    queuePosition()
    if (values.size && settings?.autoRestoreReplies && !replyTimer) {
      replyTimer = setTimeout(() => { replyTimer = undefined; refreshReplies() }, 600)
    }
  })
  observer.observe(document.body, {childList: true, subtree: true, characterData: true})
  return () => {
    listeners.abort()
    observer.disconnect()
    chrome.runtime.onMessage.removeListener(onMessage)
    chrome.storage.onChanged.removeListener(onSettings)
    clearInterval(expiryTimer)
    clearTimeout(timer)
    clearTimeout(toastTimer)
    clearTimeout(replyTimer)
    cancelAnimationFrame(frame)
    values.clear()
    badge.remove()
    notice.remove()
    void chrome.runtime.sendMessage({type: "eyeGuardMemoryCleared"}).catch(() => {})
  }
}
