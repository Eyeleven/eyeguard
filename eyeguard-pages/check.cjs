const assert = require('node:assert/strict');
const puppeteer = require('puppeteer');
require('node:fs').mkdirSync(`${__dirname}/.claude`,{recursive:true});
const base = 'http://127.0.0.1:4186/';
const pages = {home:'index.html',extension:'extension.html',mcp:'mcp.html',sdk:'sdk.html'};
const sizes = [320,375,381,390,430,540,541,740,741,768,800,801,865,940,960,986,1024,1091,1181,1280,1440];

async function checkHeader(page,product) {
  await page.goto(base+pages[product]);
  await page.evaluate(()=>localStorage.removeItem('eyeleven:theme'));
  await page.reload();
  const toggle='.theme-toggle';
  await page.focus(toggle);
  await page.keyboard.press('Space');
  await page.reload();
  assert(await page.$('[data-theme="dark"] .theme-toggle[aria-checked=true]'));
  assert(await page.$eval('header .brand .night',img=>img.clientWidth>=160));
  if(product==='extension')assert.equal(await page.$eval('#mask',el=>getComputedStyle(el).color),'rgb(11, 13, 18)');
  if(product==='home'){
    await page.focus('.privacy-switch');
    await page.keyboard.press('Space');
    assert(await page.$('.privacy-switch[aria-checked=false]'));
    assert.equal(await page.$eval('#sample-caption samp',el=>el.textContent),'sam@example.com');
    await page.click('.privacy-switch');
    assert.equal(await page.$eval('#sample-caption samp',el=>el.textContent),'[EMAIL_1]');
    const thumb=await page.$eval('.thumb',el=>{
      const box=el.getBoundingClientRect();
      return {x:box.left+box.width/2,y:box.top+box.height/2,width:box.width};
    });
    await page.mouse.move(thumb.x,thumb.y);
    await page.mouse.down();
    await page.mouse.move(thumb.x-thumb.width*.78,thumb.y-thumb.width*.24,{steps:8});
    assert(await page.$('.privacy-switch.dragging'));
    await page.mouse.up();
    assert(await page.$('.privacy-switch[aria-checked=false]'));
    await page.focus('.privacy-switch');
    await page.keyboard.press('Space');
    assert(await page.$('.privacy-switch[aria-checked=true]'));
  }
  await page.click(toggle);
  assert(await page.$('[data-theme="light"] .theme-toggle[aria-checked=false]'));
  await page.setViewport({width:390,height:844});
  await page.click('.mobile');
  await page.keyboard.press('Tab');
  assert(await page.evaluate(()=>document.activeElement.matches('.switch summary')));
  await page.keyboard.press('Enter');
  assert(await page.$('#nav.open .switch[open]'));
  await page.keyboard.press('Escape');
  assert(await page.$('#nav.open .switch:not([open])'));
  await page.focus('#nav>.btn');
  await page.keyboard.press('Tab');
  assert(!await page.$('#nav.open'),'Tab past navigation must dismiss it');
}

async function checkMotion(page, product) {
  await page.setViewport({width:1280,height:900});
  await page.goto(base+pages[product]);
  await page.waitForSelector('.art.visible');
  const running = () => page.$eval('.art',art => art.getAnimations({subtree:true})
    .filter(a => a.playState === 'running').map(a => a.animationName));
  const names = await running();
  assert.equal(names.filter(name => name === 'transmit').length,6);
  for (const name of product === 'home' ? ['float','polish'] : ['lift']) assert(names.includes(name));
  await page.waitForFunction(() => document.querySelector('.art .packets path').getAnimations()[0].currentTime > 80);
  await page.mouse.move(1010,310);
  assert(await page.$eval('.art',art => art.style.getPropertyValue('--yaw')));
  await page.focus('.motion');
  await page.keyboard.press('Space');
  assert.deepEqual(await running(),[]);
  assert(await page.$('.motion[aria-label="Resume animations"]'));
  await page.reload();
  await page.waitForSelector('.art.visible');
  assert.deepEqual(await running(),[]);
  await page.click('.motion');
  assert((await running()).includes('transmit'));
  await page.setViewport({width:390,height:844});
  await page.$eval('.comparison',el => el.scrollIntoView({block:'center',behavior:'instant'}));
  await page.waitForSelector('.art:not(.visible)');
  assert.deepEqual(await running(),[]);
  const signal = await page.evaluate(() => {
    document.querySelector('.matches button').click();
    return document.querySelector('.outbound i').getAnimations().length;
  });
  assert.equal(signal,product === 'sdk' ? 1 : 0);
  await page.emulateMediaFeatures([{name:'prefers-reduced-motion',value:'reduce'}]);
  await page.waitForSelector('.motion[hidden]');
  assert.equal(await page.evaluate(() => document.getAnimations().length),0);
}

async function checkDemoFit(page, product) {
  if (product === 'extension') await page.click('#mask');
  for (const width of sizes) {
    await page.setViewport({width,height:844});
    const issues = await page.evaluate(() => {
      const issues = [];
      const row = selector => new Set([...document.querySelectorAll(selector)].map(el => el.offsetTop)).size <= 1;
      if (!row('.demo > .choices button')) issues.push('wrapped examples');
      if (!row('.matches button')) issues.push('wrapped sample categories');
      if ([...document.querySelectorAll('#output mark')].some(mark => mark.getClientRects().length > 1)) issues.push('split placeholder');
      for (const el of document.querySelectorAll('.comparison,.pane,#input,#output,.matches')) {
        if (el.scrollWidth > el.clientWidth + 1) issues.push(el.id || el.className);
      }
      return issues;
    });
    assert.deepEqual(issues,[],`${product} ${width}: ${issues.join(', ')}`);
  }
  if (product === 'extension') await page.click('#reset');
}

async function checkPage(browser, product) {
  const page = await browser.newPage();
  const errors = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('console', msg => { if (msg.type() === 'error') errors.push(msg.text()); });
  page.on('response', r => {
    if (r.status() >= 400 || !r.url().startsWith(base)) errors.push(r.url());
  });
  const sdk = product === 'sdk';
  const home = product === 'home';
  await checkHeader(page,product);
  await checkMotion(page,product);
  await page.goto(base + pages[product]);
  await page.evaluate(() => Promise.all([...document.images].map(img => {
    img.loading='eager';
    return img.decode();
  })));
  await page.evaluate(() => document.fonts.ready);
  for (const width of sizes) {
    await page.setViewport({width,height:900});
    const issues = await page.evaluate(() => {
      const issues = [];
      const headline = document.querySelector('h1');
      const art = document.querySelector('.art').getBoundingClientRect();
      if (innerWidth <= 740 && Math.abs(art.left + art.width/2 - innerWidth/2) > 1) issues.push('chip alignment');
      for (const button of document.querySelectorAll('.mobile,.motion,.theme-toggle,.bar-actions .btn')) {
        if (button.clientHeight && Math.min(button.clientHeight,button.clientWidth) < 44) issues.push(`${button.className} target`);
      }
      if (headline.offsetHeight > 2.1*parseFloat(getComputedStyle(headline).lineHeight)) issues.push('headline wrapping');
      if (document.body.scrollWidth > innerWidth) issues.push('body overflow');
      for (const item of document.querySelectorAll('img, a[href^="#"], .actions, .logos, .toolbar, .bar')) {
        if (item instanceof HTMLImageElement && !item.naturalWidth) issues.push(item.src);
        if (item.hash && !document.querySelector(item.hash)) issues.push(item.hash);
        if (item.scrollWidth > item.clientWidth + 1) issues.push(item.className || item.outerHTML.slice(0,60));
      }
      return issues;
    });
    assert.deepEqual(issues,[],`${product} ${width}: ${issues.join(', ')}`);
    if ([390,1280].includes(width)) await page.screenshot({path:`${__dirname}/.claude/${product}-${width}.png`,fullPage:true});
  }
  await page.click('.outline');
  assert(page.url().endsWith('#demo'));
  await checkDemoFit(page,product);
  assert.equal(await page.evaluate(() => document.getAnimations().length),0);
  const text = selector => page.$eval(selector, el => el.textContent);
  const edit = value => page.$eval('#input',(input,value) => {
    input.value = value;
    input.dispatchEvent(new Event('input'));
  },value);
  if (home) {
    await page.focus('.matches button[data-kind="EMAIL"]');
    await page.keyboard.press('Enter');
    assert.equal(await text('#highlights mark.selected'),'sam@example.com');
    await page.click('#mask');
    assert.match(await text('#output mark.selected'),/EMAIL_1_/);
    assert.match(await text('#output mark.dim'),/CLIENT_1_/);
    assert.equal(await text('.verdict'),'Masked');
    await page.click('#reset');
    assert.equal(await page.$('.matches [aria-pressed=true]'),null);
    const switchTo = n => page.click(`#demo > .wrap > .choices button:nth-child(${n})`);
    await switchTo(2);
    assert.match(await text('#output'),/Blocked/);
    await page.click('.demo > .choices button:nth-child(2)');
    assert.match(await text('#output'),/EMAIL_1/);
    await switchTo(3);
    assert.match(await text('#output'),/CLIENT_1/);
    await page.click('.demo-foot button:nth-child(2)');
    assert.match(await text('#output'),/sam@example.com/);
    await switchTo(1);
    assert.equal(await text('#note'),'2 possible matches');
  } else if (product === 'extension') {
    assert.equal(await text('#note'),'2 possible matches');
    await page.click('#mask');
    assert.match(await text('#output'),/\[EMAIL_1_[a-f0-9]{16}\] about \[CLIENT_1_/);
    await edit('💬 <b>sam@example.com</b> sam@example.com');
    await page.focus('#input');
    await page.keyboard.down('Alt');
    await page.keyboard.press('KeyM');
    await page.keyboard.up('Alt');
    assert.equal(await text('.matches button'),'Email ×2');
    assert.equal(await page.$('.comparison b'),null);
    assert.match(await text('#output'),/^💬 <b>(\[EMAIL_1_[a-f0-9]{16}\])<\/b> \1$/);
    await page.$eval('#input', input => input.select());
    await page.keyboard.type('Hello');
    assert(await page.$('#mask:disabled'));
    assert.equal(await text('.verdict'),'No match');
    assert.equal(await page.$('.matches button'),null);
    await page.click('#reset');
    assert.equal(await text('#note'),'2 possible matches');
    const links = await page.$$eval('a[target="_blank"]', links => links.map(a => a.href));
    assert.equal(links.filter(url => url.endsWith('/lihcedkdmgcjbijcignhknhbnejhfnfg')).length,4);
    assert(links.includes('https://eyeleven.com/legal/eyeguard/extension-privacy'));
    assert(links.includes('https://www.youtube.com/watch?v=0IFVBjFWLGQ'));
    assert(links.includes('https://www.youtube.com/watch?v=HhbrgjdRTdc'));
  } else if (sdk) {
    assert.match(await text('#output'),/\[CLIENT_1\]/);
    await edit('Email [EMAIL_1] and sam@example.com');
    assert.equal(await text('.verdict'),'Conflict');
    assert.equal(await page.$('.flow.through'),null);
    await edit('Email sam@example.com about Project Cedar.\n'.repeat(20));
    await page.$eval('#input',node => { node.scrollTop = node.scrollHeight; });
    await page.waitForFunction(() => document.querySelector('#input').scrollTop > 0 &&
      document.querySelector('#input').scrollTop === document.querySelector('#highlights').scrollTop);
    await page.$eval('#input', input => input.select());
    await page.keyboard.type('Contact me@example.com');
    assert.equal(await text('#output'),'Contact [EMAIL_1]');
    await page.click('.demo-foot button:last-child');
    assert.equal(await text('#output'),'Contact me@example.com');
    assert.equal(await text('#output mark'),'me@example.com');
    assert.equal(await text('.verdict'),'Restored');
    await page.click('#reset');
    assert.match(await text('#output'),/\[IP_1\]/);
  } else {
    for (let n=1; n<=3; n++) {
      await page.click(`.demo > .choices button:nth-child(${n})`);
      for (let m=1; m<=3; m++) {
        await page.click(`.demo-foot button:nth-child(${m})`);
        const expected = m === 1 ? [/Blocked/,/EMAIL_1/,/injection removed/][n-1] : m === 2 ? /-32001/ : [/Forwarded/,/sam@example/,/ignore previous/i][n-1];
        assert.match(await text('#output'),expected);
        const status = m === 1 ? ['Blocked','Masked','Filtered'][n-1] : m === 2 ? 'Blocked' : 'Warn only';
        assert.equal(await text('.verdict'),status);
        assert.equal(Boolean(await page.$('.flow.through')),status !== 'Blocked');
        assert.equal((await page.$$('#output mark')).length,status === 'Blocked' ? 0 : n === 2 ? 2 : 1);
      }
    }
  }
  if (sdk || product === 'mcp') {
    await page.click('.toolbar .choices button:last-child');
    assert.match(await text('#commands'),sdk ? /pip install/ : /server-filesystem/);
    await page.click('#copy');
    await page.waitForFunction(() => document.querySelector('#copy span').textContent !== 'Copy');
  }
  await page.click('#faq summary');
  assert(await page.$('#faq details[open]'));
  await page.setViewport({width:390,height:850});
  await page.click('.mobile');
  await page.keyboard.press('Tab');
  assert(await page.evaluate(() => document.activeElement.matches('#nav summary')));
  await page.keyboard.press('Escape');
  assert(await page.evaluate(() => document.activeElement === document.querySelector('.mobile')));
  await page.keyboard.press('Enter');
  const anchor = home ? '#products' : '#start';
  if(home)await page.click('#nav summary');
  await page.click(`nav a[href="${anchor}"]`);
  assert(page.url().endsWith(anchor));
  const destinations = selector => page.$$eval(selector, links => links.map(a => a.href));
  const products = Object.values(pages).slice(1).map(path=>base+path);
  assert.deepEqual(await destinations('.related a'),products);
  if (home)assert.deepEqual(await destinations('.catalog a'),products);
  await page.setViewport({width:1280,height:900});
  await page.click('.switch summary');
  assert.deepEqual(await destinations('.switch a'),[home?base+'index.html#products':base+'index.html',...products]);
  await page.keyboard.press('Escape');
  assert(!await page.$('.switch[open]'));
  await Promise.all([page.waitForNavigation(),page.click(home ? '.catalog a' : '.bar .brand')]);
  assert.equal(await page.evaluate(() => document.body.className),home?'extension':'home');
  assert.deepEqual(errors,[]);
  await page.close();
  console.log(product,`passed: ${sizes.length} sizes, motion, reduced motion, assets, demo, quickstart, FAQ, mobile nav, product links`);
}
(async () => {
  const browser = await puppeteer.launch({headless:true});
  try {
    for (const product of Object.keys(pages)) await checkPage(browser,product);
  } finally {await browser.close();}
})();
