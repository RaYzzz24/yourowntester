// What the page can ask the server to do, with stand-ins for the scanners so it runs in a second.
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createApp } from '../server.js';

const report = (folder) => ({ folder, name: 'x', findings: [], checks: [], options: {}, finishedAt: new Date().toISOString() });

async function start(t, stubs) {
  const dataDir = mkdtempSync(path.join(tmpdir(), 'checkup-server-'));
  const app = createApp({ dataDir, ...stubs });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  t.after(() => { app.closeAllConnections(); app.close(); rmSync(dataDir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${app.address().port}`;
  const get = async (url) => { const res = await fetch(base + url); return { status: res.status, headers: res.headers, text: await res.text() }; };
  const post = async (url, body) => {
    const res = await fetch(base + url, { method: 'POST', headers: { origin: base, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    return { status: res.status, body: await res.json() };
  };
  /** The running or last job, as the page receives it. */
  const job = async () => {
    const reader = (await fetch(`${base}/api/events`)).body.getReader();
    const { value } = await reader.read();
    await reader.cancel();
    // Two messages can arrive together; the last one is the newest.
    return JSON.parse(new TextDecoder().decode(value).trim().split('\n\n').at(-1).slice('data: '.length));
  };
  const finished = async () => {
    for (let i = 0; i < 100; i++) {
      const now = await job();
      if (now?.result) return now.result;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error('the job never finished');
  };
  return { dataDir, get, post, finished };
}

test('the page and its files are served, and nothing else from the folder', async (t) => {
  const { get } = await start(t);
  for (const [url, type] of [['/', 'text/html'], ['/app.js', 'text/javascript'], ['/style.css', 'text/css'], ['/icon.svg', 'image/svg+xml']]) {
    const res = await get(url);
    assert.equal(res.status, 200, url);
    assert.ok(res.headers.get('content-type').startsWith(type), url);
    assert.match(res.headers.get('content-security-policy'), /default-src 'none'/);
  }
  for (const url of ['/server.js', '/package.json', '/..%2fserver.js', '/public/app.js']) assert.equal((await get(url)).status, 404, url);
});

test('one check runs at a time and Stop ends it', async (t) => {
  const { dataDir, post, finished } = await start(t, {
    scanner: ({ signal }) => new Promise((_, fail) => signal.addEventListener('abort', () => fail(new Error('Stopped by you.')))),
  });
  assert.equal((await post('/api/scan', { folder: dataDir })).status, 200);
  const second = await post('/api/scan', { folder: dataDir });
  assert.equal(second.status, 400);
  assert.match(second.body.error, /still running/);
  assert.equal((await post('/api/stop', {})).status, 200);
  assert.deepEqual(await finished(), { ok: false, error: 'Stopped by you.' });
  assert.equal((await post('/api/scan', { folder: dataDir })).status, 200); // free again
  await post('/api/stop', {});
});

test('build is never allowed without running the project\'s own scripts', async (t) => {
  let options;
  const { dataDir, post, finished } = await start(t, { scanner: async (asked) => { options = asked.options; return report(asked.folder); } });
  await post('/api/scan', { folder: dataDir, build: true, runScripts: 'yes' });
  await finished();
  assert.deepEqual(options, { runScripts: false, build: false, liveUrl: '' });
});

test('a pasted repo link is checked and kept; other addresses are refused', async (t) => {
  const links = [];
  const { get, post, finished } = await start(t, { repoChecker: async ({ link }) => { links.push(link); return report(link); } });
  for (const link of ['file:///c:/x', 'https://evil.example/a/b', '--upload-pack=x']) assert.equal((await post('/api/repo', { link })).status, 400, link);
  assert.equal((await post('/api/repo', { link: 'github.com/a/b.git' })).status, 200);
  const { ok, projectId, runId } = await finished();
  assert.equal(ok, true);
  assert.deepEqual(links, ['https://github.com/a/b']);
  assert.equal(JSON.parse((await get(`/api/runs/${projectId}/${runId}`)).text).report.folder, 'https://github.com/a/b');
});

test('a Deep review is saved with its report, and repos get none', async (t) => {
  const { dataDir, get, post, finished } = await start(t, {
    scanner: async ({ folder }) => report(folder),
    repoChecker: async ({ link }) => ({ ...report(link), repo: { facts: { add: { kind: 'app' }, stars: 1 } } }),
    reviewer: async () => ({ summary: 'looked', findings: [], notRead: '' }),
  });
  await post('/api/scan', { folder: dataDir });
  const { projectId, runId } = await finished();
  assert.equal((await post('/api/review', { projectId, runId: '20000101-000000000' })).status, 400);
  assert.equal((await post('/api/review', { projectId: '../..', runId })).status, 400);
  assert.equal((await post('/api/review', { projectId, runId })).status, 200);
  await finished();
  assert.equal(JSON.parse((await get(`/api/runs/${projectId}/${runId}`)).text).report.review.summary, 'looked');

  await post('/api/repo', { link: 'github.com/a/b' });
  const repo = await finished();
  assert.match((await post('/api/review', repo)).body.error, /only works on folders/);
});
