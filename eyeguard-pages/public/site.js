const $ = selector => document.querySelector(selector);
const sdk = document.body.classList.contains('sdk');
const menu = $('.mobile');
const dropdown = $('.switch');
const mobileLayout = matchMedia('(max-width: 800px)');
const nav = $('#nav');
function closeMenus() {
  dropdown.open = false;
  menu.setAttribute('aria-expanded','false');
  nav.classList.remove('open');
}
// Keep the mobile panel immediately after its trigger in the tab order.
function arrangeNav() {
  closeMenus();
  const actions = $('.bar-actions');
  if (mobileLayout.matches) actions.after(nav);
  else actions.before(nav);
}
arrangeNav();
mobileLayout.addEventListener('change',arrangeNav);
document.addEventListener('click', event => {
  if (menu.contains(event.target)) {
    dropdown.open = false;
    menu.setAttribute('aria-expanded',String(nav.classList.toggle('open')));
  } else if (!dropdown.contains(event.target)||event.target.closest('a')) closeMenus();
});
document.addEventListener('keydown', event => {
  if (event.key !== 'Escape') return;
  if (dropdown.open) {
    dropdown.open=false;
    $('.switch summary').focus();
    return;
  }
  if (nav.classList.contains('open')) menu.focus();
  closeMenus();
});
document.addEventListener('focusin', event => {
  if (!nav.contains(event.target) && event.target!==menu) closeMenus();
  else if (!dropdown.contains(event.target)) dropdown.open = false;
});

const maskSwitch=$('.privacy-switch');
if(maskSwitch) {
  let drag=null,ignoreClick=false;
  const isMasked=()=>maskSwitch.getAttribute('aria-checked')==='true';
  function showSample(masked) {
    maskSwitch.setAttribute('aria-checked',String(masked));
    $('#sample-caption samp').textContent=masked?'[EMAIL_1]':'sam@example.com';
  }
  maskSwitch.addEventListener('click',event=>{
    if(!ignoreClick||event.detail===0)showSample(!isMasked());
    ignoreClick=false;
  });
  maskSwitch.addEventListener('pointerdown',event=>{
    if(!event.isPrimary||event.button!==0)return;
    ignoreClick=false;
    // The projected track spans 184 of the 640 artwork pixels.
    drag={pointer:event.pointerId,x:event.clientX,travel:maskSwitch.clientWidth*184/640,start:isMasked()?1:0};
    maskSwitch.setPointerCapture(event.pointerId);
  });
  maskSwitch.addEventListener('pointermove',event=>{
    if(drag?.pointer!==event.pointerId)return;
    const delta=event.clientX-drag.x;
    if(!ignoreClick&&Math.abs(delta)<6)return;
    ignoreClick=true;
    drag.position=Math.min(1,Math.max(0,drag.start+delta/drag.travel));
    maskSwitch.classList.add('dragging');
    maskSwitch.style.setProperty('--offset',drag.position*2-1);
  });
  maskSwitch.addEventListener('lostpointercapture',event=>{
    if(drag?.pointer!==event.pointerId)return;
    maskSwitch.classList.remove('dragging');
    maskSwitch.style.removeProperty('--offset');
    drag=null;
  });
  maskSwitch.addEventListener('pointerup',event=>{
    if(drag?.pointer===event.pointerId&&ignoreClick)showSample(drag.position>=.5);
  });
}

const motionOn = () => document.documentElement.dataset.motion === 'on';
function setupMotion() {
  const art = $('.art');
  const toggle = $('.motion');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  const pointer = matchMedia('(hover: hover) and (pointer: fine)');
  let paused = false;
  try { paused = sessionStorage.getItem('eyeguard-pause') === '1'; } catch {}

  function center() {
    art.style.removeProperty('--pitch');
    art.style.removeProperty('--yaw');
  }
  function updateMotion() {
    document.documentElement.dataset.motion = paused || reduced.matches ? 'paused' : 'on';
    toggle.hidden = reduced.matches;
    toggle.title = paused ? 'Resume animations' : 'Pause animations';
    toggle.setAttribute('aria-label',toggle.title);
    if (!motionOn()) {
      center();
      stopFlow();
    }
  }
  updateMotion();
  reduced.addEventListener('change',updateMotion);
  toggle.addEventListener('click', () => {
    paused = !paused;
    try { sessionStorage.setItem('eyeguard-pause',paused ? '1' : '0'); } catch {}
    updateMotion();
  });

  let visible = false;
  function syncVisibility() {
    art.classList.toggle('visible',visible && !document.hidden);
  }
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    syncVisibility();
  }).observe(art);
  document.addEventListener('visibilitychange',syncVisibility);
  art.addEventListener('pointermove', event => {
    if (!motionOn() || !pointer.matches || event.pointerType === 'touch' || event.buttons) return;
    const box = art.getBoundingClientRect();
    art.style.setProperty('--pitch', (0.5 - (event.clientY-box.top)/box.height)*7+'deg');
    art.style.setProperty('--yaw', ((event.clientX-box.left)/box.width - 0.5)*10+'deg');
  });
  art.addEventListener('pointerleave',center);
}
setupMotion();

function bindChoice(selector, onChange) {
  const buttons = document.querySelectorAll(selector + ' button');
  buttons.forEach((button,index) => button.addEventListener('click', () => {
    buttons.forEach(item => item.setAttribute('aria-pressed',String(item === button)));
    onChange(index);
  }));
}

function stopFlow() {
  $('.comparison')?.getAnimations({subtree:true}).forEach(animation => animation.cancel());
}
// Results update immediately. Only the visual explanation takes time.
function playFlow() {
  stopFlow();
  if (!motionOn() || document.hidden) return;
  const packet = [{transform:'translateX(-100%)'},{transform:'translateX(100%)'}];
  $('.channel i').animate(packet,{duration:350,easing:'ease-in'});
  $('.gate').animate({transform:['scale(1)','scale(1.12)','scale(1)']},{duration:350,delay:230});
  if ($('.flow').classList.contains('through')) {
    $('.outbound i').animate(packet,{duration:400,delay:430,easing:'ease-out'});
    const marks = document.querySelectorAll('#output mark:not(.dim)');
    for (let i = 0; i < Math.min(marks.length,6); i++) {
      marks[i].animate([{offset:.35,backgroundColor:'color-mix(in srgb,var(--signal) 42%,transparent)'}],
        {duration:420,delay:650+i*70});
    }
  }
}
const firstView = new IntersectionObserver(entries => {
  for (const entry of entries) {
    if (entry.intersectionRatio >= .6 && entry.target.isConnected) {
      firstView.unobserve(entry.target);
      playFlow();
    }
  }
},{threshold:.6});

// Offsets come from the scanner or SDK, never by parsing edited text as HTML.
function markText(node, text, ranges) {
  const content = document.createDocumentFragment();
  let cursor = 0;
  for (const {start,end,kind} of ranges) {
    const mark = document.createElement('mark');
    mark.dataset.kind = kind;
    mark.textContent = text.slice(start,end);
    content.append(text.slice(cursor,start),mark);
    cursor = end;
  }
  content.append(text.slice(cursor));
  node.replaceChildren(content);
}
function maskedRanges(matches) {
  let shift = 0;
  return matches.map(({start,end,kind,placeholder}) => {
    const position = start + shift;
    shift += placeholder.length - (end-start);
    return {kind,start:position,end:position+placeholder.length};
  });
}
const categories = {API_KEY:'Key',EMAIL:'Email',PHONE:'Phone',IP:'IP address',CARD:'Card',SSN:'SSN',
  CLIENT:'Custom term',PATH:'File path',INJECTION:'Instruction'};
function highlight(kind) {
  document.querySelectorAll('.matches button').forEach(button => {
    button.setAttribute('aria-pressed',String(button.dataset.kind === kind));
  });
  document.querySelectorAll('.comparison mark').forEach(mark => {
    mark.classList.toggle('dim',Boolean(kind) && mark.dataset.kind !== kind);
    mark.classList.toggle('selected',mark.dataset.kind === kind);
  });
}
function showCategories(matches) {
  const group = $('.matches');
  const active = group.querySelector('[aria-pressed=true]')?.dataset.kind;
  const counts = new Map();
  for (const {kind} of matches) counts.set(kind,(counts.get(kind) || 0) + 1);
  group.replaceChildren();
  if (counts.size) {
    const label = document.createElement('span');
    label.textContent = 'Highlight';
    group.append(label);
  }
  for (const [kind,count] of counts) {
    const button = document.createElement('button');
    button.type = 'button';
    button.dataset.kind = kind;
    button.textContent = categories[kind] + (count > 1 ? ` ×${count}` : '');
    button.addEventListener('click', () => {
      highlight(button.getAttribute('aria-pressed') === 'true' ? null : kind);
      playFlow();
    });
    group.append(button);
  }
  highlight(counts.has(active) ? active : null);
}
function showPreview(matches, result, resultMarks, state, replay = true) {
  const input = $('#input');
  const layer = $('#highlights');
  if (layer) {
    // Preserve the final blank line in a scrolled textarea.
    markText(layer,input.value+'\u200b',matches);
    layer.scrollTop = input.scrollTop;
  } else markText(input,input.textContent,matches);
  markText($('#output'),result,resultMarks);
  $('.comparison').dataset.state = state;
  $('.verdict').textContent = state;
  $('.flow').classList.toggle('through',['Masked','Restored','Filtered','Warn only'].includes(state)
    || (state === 'No match' && !$('#mask')));
  showCategories(matches);
  if (replay) playFlow();
  else stopFlow();
}

function bindReset(input,render) {
  const original = input.defaultValue;
  $('#reset').addEventListener('click', () => {
    input.value = original;
    highlight(null);
    render();
    input.focus();
  });
}
function extensionDemo(input) {
  const settings = EyeGuard.normalize({terms:['Project Cedar']});
  function scanDraft(replay = false) {
    const matches = EyeGuard.scan(input.value, settings);
    const count = matches.length;
    $('#note').textContent = `${count} possible ${count === 1 ? 'match' : 'matches'}`;
    showPreview(matches,count ? 'Select Mask Now to preview the result.' : 'No matches found. Review your draft carefully.',
      [],count ? 'Detected' : 'No match',replay);
    $('#mask').disabled = count === 0;
  }
  function maskDraft() {
    const text = input.value;
    const matches = EyeGuard.scan(text, settings);
    if (!matches.length) return;
    const salt = crypto.randomUUID().replaceAll('-','').slice(0,16);
    const counters = {};
    const placeholders = new Map();
    let draft = '';
    let cursor = 0;
    for (const match of matches) {
      const {kind,start,end} = match;
      const key = kind + ':' + text.slice(start,end);
      if (!placeholders.has(key)) {
        counters[kind] = (counters[kind] || 0) + 1;
        placeholders.set(key, `[${kind}_${counters[kind]}_${salt}]`);
      }
      match.placeholder = placeholders.get(key);
      draft += text.slice(cursor,start) + match.placeholder;
      cursor = end;
    }
    showPreview(matches,draft + text.slice(cursor),maskedRanges(matches),'Masked');
    $('#note').textContent = `${matches.length} masked · Review before sending`;
  }
  input.addEventListener('input', () => scanDraft());
  input.addEventListener('keydown', event => {
    if (event.altKey && event.code === 'KeyM') {
      event.preventDefault();
      maskDraft();
    }
  });
  $('#mask').addEventListener('click', maskDraft);
  bindReset(input,() => scanDraft(true));
  scanDraft();
}
function sdkDemo(input) {
  const guard = EyeGuardSDK.createGuard({customTerms:['Project Cedar']});
  let restored = false;
  function renderPrompt(replay = false) {
    const {maskedText, vault, detections} = guard.mask(input.value);
    const matches = detections.map(({type,start,end,placeholder}) => ({kind:type,start,end,placeholder}));
    $('#result-label').textContent = restored ? 'Restored prompt' : 'Masked prompt';
    const reply = guard.restore(maskedText,vault);
    vault.clear();
    if (reply !== input.value) {
      showPreview(matches,'This example contains a conflicting placeholder. Remove existing labels such as [EMAIL_1] and try again.',[],'Conflict',replay);
      $('#note').textContent = 'Placeholder conflict';
      return;
    }
    showPreview(matches,restored ? reply : maskedText,restored ? matches : maskedRanges(matches),
      matches.length ? (restored ? 'Restored' : 'Masked') : 'No match',replay);
    $('#note').textContent = `${detections.length} ${detections.length === 1 ? 'match' : 'matches'} · Runs locally`;
  }
  input.addEventListener('input', () => renderPrompt());
  bindChoice('.demo-foot .choices', index => { restored = index === 1; renderPrompt(true); });
  bindReset(input,() => $('.demo-foot button').click());
  renderPrompt();
}
function mcpDemo(input) {
  let selected = 0;
  let mode = 0;
  function showExample(replay = true) {
    const example = examples[selected];
    const result = example[['mask','block','warn'][mode]];
    const state = [['Blocked','Masked','Filtered'][selected],'Blocked','Warn only'][mode];
    function annotations(text,masked) {
      return example.marks.map(([kind,value,placeholder]) => {
        const term = masked ? placeholder : value;
        const start = text.indexOf(term);
        return {kind,start,end:start+term.length};
      });
    }
    $('#input-label').textContent = selected ? 'Tool response' : 'Tool request';
    input.textContent = example.input;
    showPreview(annotations(example.input,false),result,state === 'Blocked' ? [] : annotations(result,mode === 0),state,replay);
    $('#note').textContent = [
      ['Request stopped before execution.', 'Detected values replaced.', 'Suspicious comment removed.'][selected],
      'Policy violation returned as a JSON-RPC error.',
      'Warning only. The original data passes through.'
    ][mode];
  }
  bindChoice('.demo > .choices', index => { selected = index; showExample(); });
  bindChoice('.demo-foot .choices', index => { mode = index; showExample(); });
  showExample(false);
}

const demos = {extension:extensionDemo,mcp:mcpDemo,sdk:sdkDemo};
function startDemo(product) {
  const target = $('#example');
  if (target) {
    firstView.disconnect();
    target.replaceChildren($('#demo-'+product).content.cloneNode(true));
    $('#demo').className = product;
  }
  const input = $('#input');
  const layer = $('#highlights');
  if (layer) input.addEventListener('scroll', () => { layer.scrollTop = input.scrollTop; });
  demos[product](input);
  firstView.observe($('.flow'));
}
if ($('#example')) {
  const choices = [...document.querySelectorAll('#demo > .wrap > .choices button')];
  bindChoice('#demo > .wrap > .choices', index => startDemo(choices[index].textContent.toLowerCase()));
  startDemo('extension');
} else {
  startDemo(document.body.className);
}

const commands = sdk ? [
  [`cd packages/js
npm ci
npm run build
node --input-type=module <<'JS'
import { createGuard } from '@eyelevenhq/eyeguard';
const guard = createGuard();
const result = guard.mask('Email sam@example.com');
console.log(result.maskedText);
result.vault.clear();
JS`, 'Expected output: Email [EMAIL_1]'],
  [`cd packages/python
python -m pip install .
python - <<'PY'
from eyeleven_eyeguard import EyeGuard
result = EyeGuard().mask("Email sam@example.com")
print(result.masked_text)
result.vault.clear()
PY`, 'Expected output: Email [EMAIL_1]']
] : [
  [`npm ci
npm run build
node_modules/.bin/tsc -p tsconfig.test.json
node dist/cli.js -- node dist-test/tests/mock-mcp-server.js <<'JSON'
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":".env"}}}
JSON`, 'The mock request should be blocked before the server can read the file.'],
  [`npm ci
npm run build
mkdir -p ./sample-files
node dist/cli.js -- npx -y \\
  @modelcontextprotocol/server-filesystem ./sample-files`, 'npx fetches the filesystem server. The proxy waits for MCP messages on stdin. Press Ctrl+C to exit.']
];
let clearFeedback;
function showCommands(index) {
  $('#commands').textContent = commands[index][0];
  $('#setup-note').textContent = commands[index][1];
  $('#copy span').textContent = 'Copy';
}
if ($('#commands')) {
  bindChoice('.toolbar .choices', showCommands);
  showCommands(0);
}
$('#copy')?.addEventListener('click', async () => {
  clearTimeout(clearFeedback);
  try {
    await navigator.clipboard.writeText($('#commands').textContent);
    $('#copy span').textContent = 'Copied!';
  } catch {
    const selection = window.getSelection();
    selection.selectAllChildren($('#commands'));
    $('#copy span').textContent = 'Selected';
  }
  clearFeedback = setTimeout(() => { $('#copy span').textContent = 'Copy'; },2200);
});
