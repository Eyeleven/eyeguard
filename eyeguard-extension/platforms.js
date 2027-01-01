// The popup and the isolated page script must agree on which tabs are chats.
globalThis.EyeGuardSites = (() => {
  const input = ':is(textarea, [contenteditable="true"], [contenteditable="plaintext-only"], [contenteditable=""])'
  const workspace = '.eye-workspace textarea#chat-input'
  const answer = '.eye-workspace .chat-stream [role="log"] > .items-start > .text-left'
  const labels = ["ask anything", "ask a follow", "ask ai", "ask google", "pregunta", "haz una pregunta",
    "consulta", "demandez", "stelle eine frage", "nachfrage", "chiedi", "fai una domanda", "pergunt"]
  const aiLabels = labels.flatMap(label => ["aria-label", "placeholder", "data-placeholder"]
    .map(attr => `${input}[${attr}*="${label}" i]`)).join(", ")
  const notebookRoute = path => /^\/(?:u\/\d+\/)?notebook\/[^/]+/.test(path)
  const notebookPrompt = [
    "textarea.query-box-input", `query-box ${input}`,
    `:is(chat-panel, notebook-chat-panel, .chat-panel, [data-testid="chat-input"]) ${input}`,
    'textarea[aria-label*="query" i]', 'textarea[placeholder*="ask" i]',
  ].join(", ")
  const notebookReply = [
    "chat-message-pair .to-user-container", "chat-message .to-user-container", ".to-user-container",
    ".response-container", ".model-response", '[data-testid="assistant-message"]',
  ].join(", ")

  const sites = {
    "chatgpt.com": ['#prompt-textarea, form .ProseMirror[role="textbox"][contenteditable="true"]', '[data-message-author-role="assistant"]'],
    "claude.ai": ['.ProseMirror[contenteditable="true"]', '[data-testid="assistant-message"], .font-claude-response'],
    "gemini.google.com": ['rich-textarea .ql-editor, .ql-editor[contenteditable="true"][role="textbox"]', "model-response"],
    "www.perplexity.ai": ['#ask-input, [contenteditable="true"][data-placeholder][role="textbox"]', '[data-testid="answer"], .prose'],
    "chat.deepseek.com": ['#chat-input, textarea[placeholder]', ".ds-markdown"],
    "grok.com": ['textarea[placeholder], .tiptap[contenteditable="true"]', '[data-message-author-role="assistant"], .response-content-markdown'],
    "chat.mistral.ai": ['textarea[placeholder], .tiptap[contenteditable="true"]', '[data-message-author-role="assistant"], [data-testid="assistant-message"]'],
    "copilot.microsoft.com": ['#userInput, textarea[data-testid="composer-input"]', '[data-content="ai-message"], [data-testid="assistant-message"]'],
    "aistudio.google.com": [
      [
        'textarea.textarea[aria-label="Enter a prompt" i]',
        'textarea.textarea[placeholder^="Start typing a prompt" i]',
        ".prompt-box-container textarea.textarea",
        'textarea.textarea[placeholder^="Type something" i]',
        'textarea.textarea[aria-label^="Type something" i]',
        'textarea[placeholder^="Ask follow" i]',
        `:is(ms-prompt-input-wrapper, ms-prompt-input, ms-chat-input, ms-prompt-input-container, [data-testid="chat-input"]) ${input}`,
        `${input}[data-testid="chat-input"]`,
      ].join(", "),
      [
        "ms-chat-turn :is(.model-prompt-container, .model-turn)",
        'ms-chat-turn[data-role="model"]', 'ms-chat-turn[data-role="assistant"]',
        'ms-chat-turn [data-turn-role]:not([data-turn-role="User" i])',
      ].join(", "),
      path => /^\/(?:u\/\d+\/)?(?:app\/)?prompts(?:\/|$)/.test(path),
    ],
    "www.google.com": [
      [
        "textarea.ITIRGe",
        `:is([data-ai-input], [data-aim-input], [data-testid="chat-input"]) ${input}`,
        `${input}:is([data-ai-input], [data-aim-input], [data-testid="chat-input"])`,
        aiLabels,
      ].join(", "),
      [
        '[data-scope-id="turn"] [data-container-id="main-col"]',
        '[data-scope-id="turn"] [data-container-id="model-response-placeholder"]',
        "[data-ai-response]", "[data-response-text]", "[data-answer-text]",
        '[data-turn-role="assistant"]', "model-response", ".Y3BBE",
      ].join(", "),
      (path, query) => /^\/aimode\/?$/.test(path) ||
        (/^\/search\/?$/.test(path) && query.getAll("udm").length === 1 && query.get("udm") === "50"),
    ],
    "notebooklm.google.com": [notebookPrompt, notebookReply, notebookRoute],
    "notebook.google.com": [notebookPrompt, notebookReply, notebookRoute],
    "chat.qwen.ai": [
      [
        "textarea.message-input-textarea", "textarea.chat-input", "textarea#chat-input",
        `.message-input-editor ${input}`, `${input}.message-input-editor`,
      ].join(", "),
      '.qwen-chat-message-assistant, .chat-message-assistant, [data-message-role="assistant"], .message-response .qwen-markdown',
      path => /^\/(?:c\/[^/]+\/?|chat(?:\/.*)?)?$/.test(path),
    ],
    "poe.com": [
      [
        `:is([class*="ChatMessageInputContainer"], [class*="ChatMessageInput"], [class*="ChatInput"], [data-testid="chat-input"]) ${input}`,
        'textarea[class*="ChatMessageInputContainer"], textarea[class*="ChatMessageInputView"], textarea[class*="ChatInput"]',
        'textarea[class*="GrowingTextArea"]',
        'textarea[placeholder*="Talk to" i]', 'textarea[placeholder*="Ask Poe" i]',
        'textarea[placeholder*="Type a message" i]',
      ].join(", "),
      [
        '[class*="ChatMessage_chatMessageLeft__"]',
        '[class*="ChatMessage_messageWrapper"]:not([class*="rightSideMessageWrapper"])',
        '[data-message-author-role="assistant"]',
      ].join(", "),
      path => !/^\/(?:login|signup|sign-up|register|reset|verify|settings|create|edit|search|explore|discover|apps|bots|creator|creators|pricing|manage|api_key|api-keys|account|profile|about|privacy|terms|terms-of-service|privacy-policy|guidelines|acceptable-use|blog|download|history|chats|subscription|billing|earnings|referrals|help|support|feedback|careers|docs|developers|enterprise|business|education|points|canvas|previews|mobile|desktop|features|upgrade|logout)(?:\/|$)/i.test(path),
    ],
    "openrouter.ai": [
      [
        'textarea[data-testid="composer-input"]',
        'textarea[placeholder^="Ask anything" i]',
        'textarea[placeholder^="Start a new message" i]',
        'textarea[placeholder^="Type a message" i]',
        'textarea[placeholder^="Send a message" i]',
        `:is([data-testid="chat-input"], [data-testid="composer-input"]) ${input}`,
        'form .tiptap[contenteditable="true"]',
      ].join(", "),
      '[data-testid="assistant-message"], [data-message-author-role="assistant"], [data-message-role="assistant"], [data-role="assistant"], [data-role="model"]',
      path => /^\/chat(?:\/|$)/.test(path),
    ],
    "app.eyenigma.app": [
      workspace,
      answer,
      path => /^\/(?:app|workspace)?\/?$/.test(path),
    ],
    "eyenigma.app": [
      `.orbit-demo textarea[aria-describedby~="draft-hint"], .orbit-demo ${input}[aria-describedby~="draft-hint"], .eye-workspace textarea#chat-input`,
      `${answer}, .orbit-demo .orbit-reply`,
      path => /^\/(?:(?:es|fr|it|pt-BR|de-CH)\/?)?$/.test(path),
    ],
  }
  function get(address) {
    if (!address || !URL.canParse(address)) return
    const url = new URL(address)
    if (url.protocol !== "https:" || url.port || !Object.hasOwn(sites, url.hostname)) return
    const site = sites[url.hostname]
    if (!site[2] || site[2](url.pathname, url.searchParams)) return site
  }
  return {get}
})()
