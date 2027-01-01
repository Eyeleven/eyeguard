/* Shared by the extension's isolated content script, worker and popup. */
globalThis.EyeGuard = (() => {
  const defaults = {secrets: true, contact: true, finance: true, autoRestoreReplies: true, terms: [], badgeSide: "right"}
  const labels = {API_KEY: "API keys & tokens", EMAIL: "Emails", PHONE: "Phone numbers", IP: "IPv4 addresses", CARD: "Payment cards", SSN: "US SSNs", CLIENT: "Custom terms"}
  const limit = 50_000
  const token = /\[(?:API_KEY|EMAIL|PHONE|IP|CARD|SSN|CLIENT)_\d+_[a-f0-9]{16}\]/g
  const rules = [
    ["secrets", "API_KEY", /\b(?:sk|rk)[-_][\w-]{16,256}|\b(?:gh[pousr]_|github_pat_)[\w]{20,255}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bAIza[\w-]{35}\b/g],
    ["secrets", "API_KEY", /\bBearer[ \t]{1,64}([A-Za-z0-9._~+/=-]{8,2048})/gi, true],
    ["secrets", "API_KEY", /\b(?:api[ _-]?key|secret|password|passwd|passphrase|pwd|access[ _-]?token)["']?[ \t]{0,64}[:=][ \t]{0,64}("[^"\r\n]{1,2048}"|'[^'\r\n]{1,2048}'|[^\s\["']{1,2048})/gi, true],
    ["contact", "EMAIL", /(?<![\w.%+'-])[\w.%+'-]{1,64}@[\p{L}\p{N}-]{1,63}(?:\.[\p{L}\p{N}-]{1,63}){1,8}(?![\p{L}\p{N}-])/gu],
    ["contact", "IP", /(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g, false, s => s.split(".").every(n => Number(n) < 256)],
    ["finance", "SSN", /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g],
    ["finance", "CARD", /(?<![\d-])\d(?:[ -]?\d){12,18}(?![ -]?\d)/g, false, luhn],
    ["contact", "PHONE", /(?<![\w.+-])\+[1-9]\d{0,3}(?:(?:[ .-]\(?\d{1,4}\)?){1,6}|\d{4,14})(?![ .-]?\d)|(?<![\w.+-])(?:\(\d{3}\)[ .-]?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![ .-]?\d)|(?<![\w.+-])\d{10}(?![\w.-])/g,
      false, s => { const n = s.replace(/\D/g, "").length; return n >= 8 && n <= 15 }],
  ]
  function luhn(s) {
    const digits = s.replace(/\D/g, "")
    if (digits.length < 13 || digits.length > 19 || /^(\d)\1+$/.test(digits)) return false
    return [...digits].reverse().reduce((sum, digit, i) => {
      const n = Number(digit) * (i % 2 ? 2 : 1)
      return sum + (n > 9 ? n - 9 : n)
    }, 0) % 10 === 0
  }
  function normalize(values = {}) {
    const settings = {...defaults}
    if (["left", "off"].includes(values.badgeSide)) settings.badgeSide = values.badgeSide
    for (const key of ["secrets", "contact", "finance", "autoRestoreReplies"]) {
      if (typeof values[key] === "boolean") settings[key] = values[key]
    }
    settings.terms = Array.isArray(values.terms)
      ? values.terms.filter(term => typeof term === "string" && term.trim() && term.length <= 100).slice(0, 100)
      : []
    return settings
  }
  function scan(text, settings) {
    if (text.length > limit) return null
    const matches = []
    const placeholders = Array.from(text.matchAll(token), m => [m.index, m.index + m[0].length])
    function add(start, end, kind) { matches.push({start, end, kind}) }
    for (const [category, kind, rule, capture, valid] of rules) {
      if (!settings[category]) continue
      for (const m of text.matchAll(rule)) {
        const value = capture ? m[1] : m[0]
        if (!valid || valid(value)) {
          const quoted = Boolean(capture && /^["']/.test(value))
          add(m.index + m[0].length - value.length + Number(quoted), m.index + m[0].length - Number(quoted), kind)
        }
      }
    }
    for (const term of settings.terms) {
      const literal = term.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
      const rule = new RegExp(`(?<![\\p{L}\\p{M}\\p{N}_])${literal}(?![\\p{L}\\p{M}\\p{N}_])`, "giu")
      for (const m of text.matchAll(rule)) add(m.index, m.index + m[0].length, "CLIENT")
    }
    matches.sort((a, b) => a.start - b.start || b.end - a.end)
    const priority = {API_KEY: 7, EMAIL: 6, CARD: 5, SSN: 4, IP: 3, CLIENT: 2, PHONE: 1}
    const merged = []
    let index = 0
    for (const match of matches) {
      while (placeholders[index]?.[1] <= match.start) index++
      if (placeholders[index]?.[0] < match.end) continue
      const previous = merged.at(-1)
      if (previous && previous.end > match.start) {
        previous.end = Math.max(previous.end, match.end)
        if (priority[match.kind] > priority[previous.kind]) previous.kind = match.kind
      } else merged.push(match)
    }
    return merged
  }
  return {defaults, labels, normalize, scan, token, limit}
})()
