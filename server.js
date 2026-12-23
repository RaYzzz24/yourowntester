import { createReadStream } from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { localUrl } from './lib/checks/live.js';
import { deepReview, findClaude } from './lib/deep-review.js';
import { checkRepo, repoLink } from './lib/repo.js';
import { run } from './lib/run.js';
import { scan } from './lib/scan.js';
import { ID, projectId as idOf, RUN, Store } from './lib/store.js';
import { HOME_DIR, missingTools, TOOLS } from './lib/tools.js';

const PUBLIC = path.join(import.meta.dirname, 'public');
const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
};
const HEADERS = {
  'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store',
};

class UserError extends Error {}

export function createApp({ dataDir, scanner = scan, repoChecker = checkRepo, reviewer = deepReview } = {}) {
  const store = new Store(dataDir);
  const listeners = new Set();
  let job = null; // one scan or review at a time, so results are not skewed by a busy PC

  const tell = () => {
    const text = `data: ${JSON.stringify(job?.view ?? null)}\n\n`;
    for (const res of listeners) res.write(text);
  };
  const start = (view, work) => {
    if (job && !job.view.result) throw new UserError('Another check is still running. Wait for it or stop it first.');
    const control = new AbortController();
    const current = job = { view: { ...view, startedAt: Date.now(), result: null }, control };
    tell();
    work(control.signal, (change) => { Object.assign(current.view, change); tell(); })
      .then((saved) => ({ ok: true, projectId: saved.projectId, runId: saved.runId }), (e) => ({ ok: false, error: e.message }))
      .then((result) => { current.view.result = result; tell(); });
  };

  const showProgress = (change) => (e) => {
    if (e.type === 'step') change({ step: e.text });
    if (e.type === 'project') change({ name: e.name, files: e.files, languages: e.languages, checks: e.checks.map((c) => ({ ...c })), step: '' });
    if (e.type === 'check') change({ checks: job.view.checks.map((c) => (c.id === e.check.id ? e.check : c)) });
  };

  const api = {
    'GET /api/projects': async () => ({ projects: await store.projects(), download: missingTools().reduce((mb, t) => mb + TOOLS[t].mb, 0), claude: !!findClaude() }),
    'POST /api/pick': async () => {
      // The browser cannot tell a page where a folder is, so Windows shows its own folder window.
      const script = "Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding=[Text.Encoding]::UTF8; $o=New-Object System.Windows.Forms.Form -Property @{TopMost=$true;ShowInTaskbar=$false}; $d=New-Object System.Windows.Forms.FolderBrowserDialog -Property @{Description='Choose the project folder to test';ShowNewFolderButton=$false}; if($d.ShowDialog($o) -eq 'OK'){[Console]::Write($d.SelectedPath)}";
      const res = await run('powershell.exe', ['-NoProfile', '-STA', '-Command', script], { timeoutMs: 10 * 60_000 });
      return { folder: res.stdout.trim() };
    },
    'POST /api/scan': async ({ folder, runScripts, build, liveUrl }) => {
      if (typeof folder !== 'string' || !path.isAbsolute(folder.trim())) throw new UserError('Enter the full path of the project folder, for example D:\\Games\\MyGame.');
      const options = { runScripts: runScripts === true, build: build === true && runScripts === true, liveUrl: '' };
      if (typeof liveUrl === 'string' && liveUrl.trim()) {
        try { options.liveUrl = localUrl(liveUrl.trim()).href; } catch (e) { throw new UserError(e.message); }
      }
      const target = path.resolve(folder.trim());
      start({ kind: 'scan', folder: target, name: path.basename(target), step: 'Starting', checks: [] }, async (signal, change) => {
        const previous = await store.latest(idOf(target));
        return store.save(await scanner({ folder: target, options, previous, signal, emit: showProgress(change) }));
      });
      return {};
    },
    'POST /api/repo': async ({ link }) => {
      const repo = repoLink(link);
      if (!repo) throw new UserError('Paste the address of the repo\'s main page, for example https://github.com/expressjs/express.');
      start({ kind: 'scan', folder: repo.url, name: repo.name, step: 'Starting', checks: [] }, async (signal, change) => store.save(
        await repoChecker({ link: repo.url, previous: await store.latest(idOf(repo.url)), signal, emit: showProgress(change) })));
      return {};
    },
    'POST /api/review': async ({ projectId, runId }) => {
      const report = ID.test(projectId) && RUN.test(runId) ? await store.run(projectId, runId) : null;
      if (!report) throw new UserError('That report no longer exists.');
      if (report.repo) throw new UserError('Deep review only works on folders on this PC.');
      start({ kind: 'review', folder: report.folder, name: report.name, projectId, runId }, async (signal) => {
        const review = await reviewer({ folder: report.folder, signal });
        return store.save({ ...(await store.run(projectId, runId)), review });
      });
      return {};
    },
    'POST /api/ignore': async ({ projectId, runId, ids, on }) => {
      const report = ID.test(projectId) && RUN.test(runId) ? await store.run(projectId, runId) : null;
      if (!report || !Array.isArray(ids)) throw new UserError('That report no longer exists.');
      if (job && !job.view.result) throw new UserError('Wait until the running check is finished.');
      await store.ignore(projectId, runId, ids, on === true);
      return {};
    },
    'POST /api/stop': async () => { job?.control.abort(); return {}; },
  };

  const json = (res, code, value) => res.writeHead(code, { ...HEADERS, 'Content-Type': 'application/json' }).end(JSON.stringify(value));

  return http.createServer(async (req, res) => {
    try {
      // This server can start programs, so it only answers its own page. The Host check stops a website that
      // points its own name at 127.0.0.1; the Origin check stops other pages from sending requests here.
      const port = req.socket.localPort;
      const hosts = [`127.0.0.1:${port}`, `localhost:${port}`];
      const site = req.headers['sec-fetch-site'];
      if (!hosts.includes(req.headers.host)) return json(res, 403, { error: 'Not allowed.' });
      const { pathname } = new URL(req.url, `http://${req.headers.host}`);
      const isApi = pathname.startsWith('/api/');
      if (isApi && site && site !== 'same-origin' && site !== 'none') return json(res, 403, { error: 'Not allowed.' });

      if (req.method === 'GET' && FILES[pathname]) {
        const [file, type] = FILES[pathname];
        res.writeHead(200, { ...HEADERS, 'Content-Type': type });
        return createReadStream(path.join(PUBLIC, file)).pipe(res);
      }
      if (req.method === 'GET' && pathname === '/api/events') {
        res.writeHead(200, { ...HEADERS, 'Content-Type': 'text/event-stream' });
        res.write(`data: ${JSON.stringify(job?.view ?? null)}\n\n`);
        listeners.add(res);
        return req.on('close', () => listeners.delete(res));
      }
      const wanted = /^\/api\/runs\/([^/]+)\/([^/]+)$/.exec(pathname);
      if (req.method === 'GET' && wanted) {
        const [, id, runId] = wanted;
        const report = ID.test(id) && (runId === 'latest' ? await store.latest(id) : RUN.test(runId) && await store.run(id, runId));
        return report ? json(res, 200, { report, project: await store.project(id) }) : json(res, 404, { error: 'That report does not exist.' });
      }

      const handler = api[`${req.method} ${pathname}`];
      if (!handler) return json(res, 404, { error: 'Not found.' });
      let body = {};
      if (req.method === 'POST') {
        if (!hosts.some((h) => req.headers.origin === `http://${h}`) || !req.headers['content-type']?.startsWith('application/json')) return json(res, 403, { error: 'Not allowed.' });
        let text = '';
        for await (const chunk of req) {
          text += chunk;
          if (text.length > 500_000) return json(res, 413, { error: 'Too much data.' });
        }
        try { body = JSON.parse(text || '{}') ?? {}; } catch { return json(res, 400, { error: 'Unreadable request.' }); }
      }
      return json(res, 200, await handler(body));
    } catch (e) {
      if (!(e instanceof UserError)) console.error(e);
      if (!res.headersSent) json(res, e instanceof UserError ? 400 : 500, { error: e instanceof UserError ? e.message : 'Something went wrong inside Checkup. The black window shows the details.' });
      else res.end();
    }
  });
}

if (process.argv[1] === import.meta.filename) {
  const port = Number(process.env.PORT) || 4870;
  const url = `http://localhost:${port}`;
  const open = () => { if (!process.env.NO_OPEN) run('cmd.exe', ['/c', 'start', '', url]); };
  createApp({ dataDir: path.join(HOME_DIR, 'data') })
    .on('error', (e) => {
      if (e.code !== 'EADDRINUSE') throw e;
      console.log('Checkup is already open. Showing it in your browser.');
      open();
    })
    .listen(port, '127.0.0.1', () => {
      console.log(`Checkup is running at ${url}\nKeep this window open while you use it. Close it to stop.`);
      open();
    });
}
