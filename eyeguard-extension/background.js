importScripts("rules.js")

const {defaults, labels} = EyeGuard
let queue = Promise.resolve()
const count = value => Number.isSafeInteger(value) && value > 0 ? value : 0

async function badge(total) {
  await chrome.action.setBadgeBackgroundColor({color: "#087857"})
  await chrome.action.setBadgeText({text: total > 999 ? "999+" : total ? String(total) : ""})
}

chrome.runtime.onInstalled.addListener(async () => {
  const saved = await chrome.storage.local.get([...Object.keys(defaults), "leaksPreventedCount", "counts"])
  const missing = Object.fromEntries(Object.entries({...defaults, leaksPreventedCount: 0, counts: {}})
    .filter(([key]) => !Object.hasOwn(saved, key)))
  await chrome.storage.local.set(missing)
  await badge(count(saved.leaksPreventedCount))
})
chrome.runtime.onStartup.addListener(async () => {
  await badge(count((await chrome.storage.local.get("leaksPreventedCount")).leaksPreventedCount))
})
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.leaksPreventedCount) void badge(count(changes.leaksPreventedCount.newValue))
})

chrome.runtime.onMessage.addListener((message, sender, respond) => {
  if (message?.type !== "eyeGuardCount" || sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) return
  const additions = Object.fromEntries(Object.keys(labels).map(kind => [kind, Math.min(5000, count(message.counts?.[kind]))]))
  queue = queue.catch(() => {}).then(async () => {
    const saved = await chrome.storage.local.get(["leaksPreventedCount", "counts"])
    const counts = Object.fromEntries(Object.keys(labels).map(kind =>
      [kind, Math.min(Number.MAX_SAFE_INTEGER, count(saved.counts?.[kind]) + additions[kind])]))
    const total = Object.values(additions).reduce((sum, n) => sum + n, 0)
    await chrome.storage.local.set({counts, leaksPreventedCount: Math.min(Number.MAX_SAFE_INTEGER, count(saved.leaksPreventedCount) + total)})
  })
  queue.then(() => respond(true), () => respond(false))
  return true
})
