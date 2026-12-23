import http from 'node:http';
import https from 'node:https';
import { chromium } from 'playwright-core';
import { finding, plural } from '../finding.js';
import { scrub } from '../scrub.js';

const MAX_PAGES = 30;
const PAGE_TIMEOUT = 20_000;
const TOTAL = 4 * 60_000;
const READS = new Set(['GET', 'HEAD', 'OPTIONS']);
// Some apps do things when a plain link is opened, so links with these words are not followed.
const RISKY = /log-?out|sign-?out|delete|remove|unsubscribe|cancel|reset|revoke|disconnect/i;

/** Accepts only addresses on this PC. Returns a URL or throws a message for the user. */
export function localUrl(text) {
  let url;
  try {
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(text) ? text : `http://${text}`);
  } catch {
    throw new Error('That is not a web address.');
  }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname) || url.hostname.endsWith('.localhost');
  if (!['http:', 'https:'].includes(url.protocol) || !local || url.username) {
    throw new Error('Only apps running on this PC can be tested, for example http://localhost:3000.');
  }
  return url;
}

function get(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = (url.protocol === 'https:' ? https : http).get(url, { headers, timeout: 10_000, rejectUnauthorized: false }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { body += c; if (body.length > 200_000) res.destroy(); });
      res.on('close', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('timeout', () => req.destroy(new Error('no answer within 10 seconds')));
    req.on('error', reject);
  });
}

/** True only when the content is the private file itself. Many apps answer every address with their home page. */
export function isExposed(path, { status, body }) {
  if (status !== 200 || /^\s*</.test(body)) return false;
  if (path.startsWith('/.env')) return /^\s*(export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S/m.test(body);
  if (path === '/.git/config') return body.includes('[core]');
  return false;
}

async function checkServer(base, add, notes) {
  const home = await get(base);
  const h = home.headers;
  const devServer = /\/@vite\/client|webpack-hmr|__next_hmr|\/_expo\/|@react-refresh|\.bundle\?platform=/.test(home.body);
  if (devServer) notes.push('This is a development server, so its missing browser protections were not counted. Check the published version\'s settings too.');
  else {
    const csp = h['content-security-policy'] ?? '';
    if (!csp) add({ severity: 'low', rule: 'no-csp', title: 'No rule limits which scripts may run', meaning: 'If someone manages to inject a script, nothing stops it (Content-Security-Policy is missing).', fix: 'Send a Content-Security-Policy header. In Express, the helmet package sets a good start.' });
    if (!h['x-frame-options'] && !/frame-ancestors/.test(csp)) add({ severity: 'medium', rule: 'framing', title: 'Other sites can show this app inside theirs', meaning: 'A fake site could place your app under its own buttons and trick people into clicking (clickjacking).', fix: 'Send the header "X-Frame-Options: DENY", or "frame-ancestors" in the Content-Security-Policy.' });
    if (h['x-content-type-options'] !== 'nosniff') add({ severity: 'low', rule: 'nosniff', title: 'Browsers may guess file types', meaning: 'An uploaded file could be treated as a script.', fix: 'Send the header "X-Content-Type-Options: nosniff".' });
  }
  const evil = 'https://checkup-test.example';
  const cross = await get(base, { origin: evil });
  if (cross.headers['access-control-allow-origin'] === evil) {
    const withLogin = cross.headers['access-control-allow-credentials'] === 'true';
    add({ severity: withLogin ? 'high' : 'low', rule: 'cors', title: 'Any website can read this app\'s answers', meaning: withLogin ? 'Another site can use a signed-in visitor\'s login to read their private data.' : 'Every site is allowed to read responses. That is only fine for public data.', fix: 'List the exact sites that may call this app in its CORS settings.' });
  }
  for (const path of ['/.env', '/.env.local', '/.env.production', '/.git/config']) {
    const res = await get(new URL(path, base)).catch(() => null);
    if (res && isExposed(path, res)) add({ severity: 'critical', rule: 'exposed-file', key: path, title: `Anyone can download ${path}`, meaning: 'This private file holds passwords, keys or your source code.', fix: 'Serve only a public folder, never the project folder. Then replace every key in that file.' });
  }
}

export default {
  id: 'live', area: 'live', label: 'Running app', tools: [], after: true,
  async run({ options, signal, progress }) {
    if (!options.liveUrl) return { status: 'skipped', reason: 'No address was given. Start your app and enter its address to include this check.' };
    const base = localUrl(options.liveUrl);
    const findings = [];
    const notes = [];
    const add = (f) => findings.push(finding({ area: 'live', file: '', ...f }));
    try {
      await checkServer(base, add, notes);
    } catch (e) {
      return { status: 'failed', reason: `Could not reach ${base.origin}. Is the app running? (${e.message || e.code})` };
    }

    const browser = await chromium.launch({ channel: 'chrome', headless: true });
    const stop = () => browser.close().catch(() => {});
    signal?.addEventListener('abort', stop, { once: true });
    let blocked = 0;
    let pagesRead = 0;
    try {
      const context = await browser.newContext({ serviceWorkers: 'block', ignoreHTTPSErrors: true, acceptDownloads: false });
      await context.route('**/*', (route) => {
        const req = route.request();
        const leaving = req.isNavigationRequest() && req.frame().parentFrame() === null && new URL(req.url()).origin !== base.origin;
        if (READS.has(req.method()) && !leaving) return route.continue();
        blocked++;
        return route.abort('blockedbyclient');
      });
      // An unanswered fake socket: the page believes it is connected, but nothing is sent to the app.
      await context.routeWebSocket(/.*/, () => { blocked++; });

      const queue = [{ url: base.href, from: '' }];
      const seen = new Set(queue.map((q) => q.url));
      const deadline = Date.now() + TOTAL;
      while (queue.length && pagesRead < MAX_PAGES && Date.now() < deadline && !signal?.aborted) {
        const { url, from } = queue.shift();
        const where = new URL(url).pathname + new URL(url).search;
        progress(`Opening ${where}`);
        const page = await context.newPage();
        const blockedBefore = blocked;
        const errors = [];
        const badFiles = new Map();
        page.on('pageerror', (e) => errors.push(e.message));
        page.on('console', (m) => { if (m.type() === 'error' && !/^Failed to load resource/.test(m.text())) errors.push(m.text()); });
        page.on('response', (r) => {
          if (r.status() >= 400 && new URL(r.url()).origin === base.origin && !r.request().isNavigationRequest() && !/favicon/.test(r.url())) badFiles.set(new URL(r.url()).pathname, r.status());
        });
        try {
          const res = await page.goto(url, { waitUntil: 'load', timeout: PAGE_TIMEOUT });
          await page.waitForLoadState('networkidle', { timeout: 4_000 }).catch(() => {});
          pagesRead++;
          const status = res?.status() ?? 200;
          if (status >= 500) add({ severity: 'high', rule: 'page-crash', key: where, title: `The page ${where} crashes on the server`, meaning: `The server answered with error ${status}.`, fix: 'Open the page and read the server\'s log for the error.', details: from && `Linked from ${from}` });
          else if (status >= 400) {
            add(from
              ? { severity: 'medium', rule: 'broken-link', key: where, title: `A link leads nowhere: ${where}`, meaning: `People who click it get error ${status}.`, fix: 'Correct the link or create the page.', details: `Linked from ${from}` }
              : { severity: 'high', rule: 'broken-start', title: 'The start page does not open', meaning: `It answers with error ${status}.`, fix: 'Check the address and the server\'s log.' });
          } else {
            const blank = await page.evaluate(() => !document.body?.innerText.trim() && !document.querySelector('img,canvas,svg,video,input'));
            if (blank && blocked === blockedBefore) add({ severity: 'high', rule: 'blank-page', key: where, title: `The page ${where} is empty`, meaning: 'Visitors see nothing, which usually means the app crashed while starting.', fix: 'Fix the script errors listed for this page.' });
            for (const href of await page.$$eval('a[href]', (links) => links.map((a) => a.href))) {
              const next = URL.parse(href);
              if (!next || next.origin !== base.origin || RISKY.test(next.pathname + next.search)) continue;
              if (!next.hash.startsWith('#/')) next.hash = '';
              if (seen.has(next.href)) continue;
              seen.add(next.href);
              queue.push({ url: next.href, from: where });
            }
          }
          // Blocking a request can itself cause "failed to fetch" errors. Those are ours, not the app's.
          const theirs = [...new Set(errors)].filter((e) => !(blocked > blockedBefore && /fetch|network|ERR_BLOCKED|ERR_FAILED|timeout|offline/i.test(e)));
          for (const e of theirs.slice(0, 10)) add({ severity: 'medium', rule: 'script-error', key: `${where} ${e.slice(0, 200)}`, title: `A script error happens on ${where}`, meaning: 'Something on this page does not work for visitors.', fix: 'Open the page, press F12 and look at the Console for the exact line.', details: scrub(e).slice(0, 1000) });
          for (const [file, code] of badFiles) add({ severity: code >= 500 ? 'high' : 'medium', rule: 'failed-request', key: file, title: `${where} asks for something that fails: ${file}`, meaning: `The app answered with error ${code}, so part of the page is missing.`, fix: code >= 500 ? 'Read the server\'s log for the error.' : 'Correct the address or add the missing file.' });
        } catch (e) {
          if (signal?.aborted) break;
          add({ severity: 'medium', rule: 'page-timeout', key: where, title: `The page ${where} did not finish loading`, meaning: 'It took longer than 20 seconds or failed to open.', fix: 'Open it yourself and see what it waits for.', details: e.message.split('\n')[0] });
        } finally {
          await page.close().catch(() => {});
        }
      }
      for (const c of await context.cookies(base.href).catch(() => [])) {
        if (/sess|sid|token|auth|jwt/i.test(c.name) && !/csrf|xsrf/i.test(c.name) && !c.httpOnly) add({ severity: 'medium', rule: 'cookie-httponly', key: c.name, title: `Page scripts can read the login cookie "${c.name}"`, meaning: 'If a script is ever injected, it can steal the login.', fix: 'Set the cookie with httpOnly, secure and sameSite.' });
      }
      notes.unshift(`${plural(pagesRead, 'page')} opened.`);
      if (queue.length) notes.push(`${plural(queue.length, 'more page')} found but not opened.`);
      if (blocked) notes.push(`${plural(blocked, 'request')} that could change data ${blocked === 1 ? 'was' : 'were'} blocked, so parts that need ${blocked === 1 ? 'it' : 'them'} were not tested. Pages behind a login were not tested either.`);
      else notes.push('Buttons, forms and pages behind a login were not tested.');
      if (!pagesRead) return { status: 'failed', reason: 'No page could be opened.', findings, notes };
      return { status: 'done', findings, notes };
    } finally {
      signal?.removeEventListener('abort', stop);
      await stop();
    }
  },
};
