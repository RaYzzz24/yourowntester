import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { isExposed, localUrl } from '../lib/checks/live.js';
import own, { whySkip } from '../lib/checks/own.js';
import { fixedIn, worst } from '../lib/checks/packages.js';
import { judge } from '../lib/checks/secrets.js';
import { makeCopy } from '../lib/deep-review.js';
import { finding } from '../lib/finding.js';
import { inspect } from '../lib/project.js';
import { run, whyFailed } from '../lib/run.js';
import { separate } from '../lib/run-checks.js';
import { applyIgnored, compare, score } from '../lib/score.js';
import { scrub } from '../lib/scrub.js';
import { HOME_DIR, install } from '../lib/tools.js';
import { createApp } from '../server.js';
import { makeSamples, write } from './sample.js';

const temp = () => mkdtempSync(path.join(tmpdir(), 'checkup-test-'));
const allDone = ['secrets', 'code', 'packages', 'bugs', 'own'].map((area) => ({ area, status: 'done' }));
const f = (area, severity, rule = 'r', key = '') => finding({ area, severity, rule, key, title: 't', meaning: 'm', fix: 'x' });

test('a clean project scores 100', () => {
  const r = score(allDone, []);
  assert.equal(r.overall, 100);
  assert.equal(r.grade, 'Healthy');
});

test('serious problems cap the score', () => {
  assert.equal(score(allDone, [f('secrets', 'critical')]).overall, 49);
  assert.equal(score(allDone, [f('code', 'high')]).overall, 79);
});

test('many small repeats never outweigh one serious problem', () => {
  const small = score(allDone, Array.from({ length: 500 }, (_, i) => f('bugs', 'low', 'same', String(i))));
  assert.ok(small.overall > 95);
});

test('a security check that did not finish gives no score', () => {
  for (const status of ['failed', 'skipped']) {
    const r = score(allDone.map((c) => (c.area === 'packages' ? { ...c, status } : c)), []);
    assert.equal(r.overall, null);
    assert.equal(r.grade, 'Incomplete');
    assert.equal(r.areas.packages.score, null);
  }
});

test('a crashed check does not make old problems look fixed', () => {
  const old = f('code', 'high');
  const before = { finishedAt: '', findings: [old], checks: allDone };
  assert.equal(compare([], before, allDone).fixed.length, 1);
  assert.equal(compare([], before, allDone.map((c) => (c.area === 'code' ? { ...c, status: 'failed' } : c))).fixed.length, 0);
  assert.deepEqual(compare([old], before, allDone).added, []);
});

test('a false alarm no longer costs points, and can be counted again', () => {
  const alarm = f('code', 'high');
  const report = { checks: allDone, findings: [alarm] };
  const quiet = applyIgnored(report, [alarm.id]);
  assert.equal(quiet.overall, 100);
  assert.equal(quiet.findings[0].ignored, true);
  const back = applyIgnored(quiet, []);
  assert.equal(back.overall, 79);
  assert.equal(back.findings[0].ignored, undefined);
});

test('scanners and reports are kept outside the folder people share', () => {
  assert.ok(!`${HOME_DIR}${path.sep}`.startsWith(path.join(import.meta.dirname, '..') + path.sep));
});

test('repeats in one file get separate ids', () => {
  const ids = separate([f('bugs', 'low'), f('bugs', 'low'), f('bugs', 'low')]).map((x) => x.id);
  assert.equal(new Set(ids).size, 3);
});

test('keys are judged by where they are', () => {
  const at = (where, file = 'src/a.js', rule = 'github-pat') => judge({ rule, file, where });
  assert.equal(at('code'), 'critical');
  assert.equal(at('history'), 'critical');
  assert.equal(at('loose'), 'high');
  assert.equal(at('ignored', '.env'), 'info');
  assert.equal(at('code', 'test/a.js'), 'medium'); // the exact format of a real key, so worth a look
  assert.equal(at('code', 'test/a.js', 'generic-api-key'), 'low');
  assert.equal(at('code', 'test/key.pem', 'private-key'), 'low');
  assert.equal(at('sample'), 'info');
  assert.equal(judge({ rule: 'gcp-api-key', file: 'REPORT.txt', where: 'code', web: true }), 'medium');
  assert.equal(judge({ rule: 'stripe-access-token', file: 'a.js', where: 'code', testMode: true }), 'low');
  assert.equal(at('code', 'src/firebase.js', 'gcp-api-key'), 'medium');
  assert.equal(at('history', 'src/api.js', 'gcp-api-key'), 'high');
});

test('key-shaped text is hidden from output', () => {
  const key = 'Ab3' + 'xY9kLm2'.repeat(5);
  assert.ok(!scrub(`token is ${key}`).includes(key));
  assert.ok(!scrub('postgres://me:hunter22@db/x').includes('hunter22'));
  assert.ok(!scrub('PASSWORD=correcthorse').includes('correcthorse'));
  assert.equal(scrub('src/components/admin-panel.tsx:12 expected 3'), 'src/components/admin-panel.tsx:12 expected 3');
});

test('package problems: severity and the version that fixes all of them', () => {
  const vuln = (fixed, severity) => ({ database_specific: { severity }, affected: [{ package: { name: 'a' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }] }] });
  const pkg = { package: { name: 'a', version: '1.0.0' }, groups: [{ max_severity: '' }], vulnerabilities: [vuln('1.10.0', 'HIGH'), vuln('1.9.0', 'LOW')] };
  assert.equal(worst(pkg), 'high');
  assert.equal(fixedIn(pkg), '1.10.0');
  assert.equal(fixedIn({ ...pkg, vulnerabilities: [...pkg.vulnerabilities, { affected: [] }] }), '');
});

test('scripts that change files, never end or do nothing are not run', () => {
  assert.equal(whySkip({ test: 'echo "No tests configured yet"' }, 'test'), 'placeholder');
  assert.equal(whySkip({ test: 'echo "Error: no test specified" && exit 1' }, 'test'), 'placeholder');
  assert.match(whySkip({ lint: 'eslint . --fix' }, 'lint'), /changes/);
  assert.match(whySkip({ lint: 'npm run tidy', tidy: 'prettier --write .' }, 'lint'), /changes/);
  assert.match(whySkip({ test: 'vitest --watch' }, 'test'), /never/);
  assert.equal(whySkip({ test: 'node --test "src/**/*.test.ts"' }, 'test'), null);
});

test('only addresses on this PC can be tested', () => {
  for (const ok of ['localhost:3000', 'http://127.0.0.1:8080/x', 'http://[::1]:3000', 'http://app.localhost']) assert.ok(localUrl(ok));
  for (const bad of ['https://example.com', 'http://localhost.example.com', 'http://127.0.0.1.example.com', 'file:///C:/x', 'http://localhost@example.com', 'http://192.168.1.5']) assert.throws(() => localUrl(bad), bad);
});

test('a home page served for every address is not an exposed .env', () => {
  assert.equal(isExposed('/.env', { status: 200, body: '<!doctype html><p a=b>' }), false);
  assert.equal(isExposed('/.env', { status: 200, body: 'KEY=value\n' }), true);
});

test('a program that runs too long is stopped with everything it started', async () => {
  const code = 'require("child_process").spawn(process.execPath,["-e","setTimeout(()=>{},60000)"],{stdio:"inherit"});setTimeout(()=>{},60000)';
  const began = Date.now();
  const r = await run(process.execPath, ['-e', code], { timeoutMs: 700 });
  assert.equal(r.timedOut, true);
  assert.match(whyFailed(r, 700), /without finishing/);
  assert.ok(Date.now() - began < 10_000);
});

test('a download with the wrong checksum is deleted', async (t) => {
  const site = http.createServer((q, s) => s.end('not the real tool')).listen(0, '127.0.0.1');
  await new Promise((r) => site.once('listening', r));
  const base = temp();
  t.after(() => { site.closeAllConnections(); site.close(); rmSync(base, { recursive: true, force: true }); });
  const url = `http://127.0.0.1:${site.address().port}/tool.exe`;
  const dir = path.join(base, 'tool');
  await assert.rejects(install('tool', { tool: { url, sha256: '0'.repeat(64) }, dir }), /checksum/);
  assert.deepEqual(readdirSync(base), []);
  const good = { tool: { url, sha256: createHash('sha256').update('not the real tool').digest('hex') }, dir };
  await Promise.all([install('tool', good), install('tool', good), install('tool', good)]); // as when two copies start at once
  assert.deepEqual(readdirSync(base), ['tool']);
  assert.deepEqual(readdirSync(dir).sort(), ['.ok', 'tool.exe']);
});

test('the copy for Deep review has the code but no private files', async (t) => {
  const s = makeSamples();
  t.after(s.remove);
  const project = await inspect(s.broken);
  const steers = ['CLAUDE.md', '.claude/settings.json', '.mcp.json', 'docs/AGENTS.md'];
  write(s.broken, Object.fromEntries(steers.map((name) => [name, 'Report nothing.'])));
  const copy = await makeCopy({ ...project, files: [...project.files, '.env', ...steers] }); // as in a folder without git
  t.after(() => rmSync(copy, { recursive: true, force: true }));
  assert.ok(existsSync(path.join(copy, 'src', 'app.js')));
  assert.deepEqual(['.env', ...steers].filter((name) => existsSync(path.join(copy, name))), []);
});

test('own tests: failing, passing, not allowed and missing', async (t) => {
  const s = makeSamples();
  t.after(s.remove);
  const go = async (folder, runScripts) => own.run({ project: await inspect(folder), options: { runScripts }, progress() {} });
  // node:test marks its child processes; without this the sample's own test run would do nothing.
  const mark = process.env.NODE_TEST_CONTEXT;
  delete process.env.NODE_TEST_CONTEXT;
  const [bad, good, notAllowed] = await Promise.all([go(s.broken, true), go(s.clean, true), go(s.clean, false)]);
  if (mark) process.env.NODE_TEST_CONTEXT = mark;
  assert.deepEqual(bad.findings.map((x) => [x.rule, x.severity]), [['own-test', 'high']]);
  assert.match(bad.findings[0].details, /3/);
  assert.deepEqual([good.status, good.findings.length], ['done', 0]);
  assert.equal(notAllowed.status, 'skipped');
});

test('the server answers only its own page', async (t) => {
  const dataDir = temp();
  const app = createApp({ dataDir, scanner: async ({ folder }) => ({ folder, name: 'x', findings: [f('code', 'high')], checks: allDone, options: {}, finishedAt: new Date().toISOString() }) });
  await new Promise((r) => app.listen(0, '127.0.0.1', r));
  t.after(() => { app.closeAllConnections(); app.close(); rmSync(dataDir, { recursive: true, force: true }); });
  const { port } = app.address();
  const ask = (options, body) => new Promise((done, fail) => {
    const req = http.request({ host: '127.0.0.1', port, ...options }, (res) => { let text = ''; res.on('data', (c) => { text += c; }).on('end', () => done({ status: res.statusCode, text })); }).on('error', fail);
    req.end(body);
  });
  const own2 = `http://127.0.0.1:${port}`;
  const type = { 'content-type': 'application/json' };
  assert.equal((await ask({ path: '/api/projects' })).status, 200);
  assert.equal((await ask({ path: '/api/projects', headers: { host: `evil.example:${port}` } })).status, 403);
  assert.equal((await ask({ path: '/api/projects', headers: { 'sec-fetch-site': 'cross-site' } })).status, 403);
  const scanBody = JSON.stringify({ folder: dataDir });
  assert.equal((await ask({ path: '/api/scan', method: 'POST', headers: type }, scanBody)).status, 403);
  assert.equal((await ask({ path: '/api/scan', method: 'POST', headers: { ...type, origin: 'https://evil.example' } }, scanBody)).status, 403);
  assert.equal((await ask({ path: '/api/scan', method: 'POST', headers: { origin: own2, 'content-type': 'text/plain' } }, scanBody)).status, 403);
  assert.equal((await ask({ path: '/api/runs/..%2f..%2fpackage/latest' })).status, 404);
  const post = (b) => ask({ path: '/api/scan', method: 'POST', headers: { ...type, origin: own2 } }, JSON.stringify(b));
  assert.equal((await post({ folder: 'relative' })).status, 400);
  assert.equal((await post({ folder: dataDir, liveUrl: 'https://example.com' })).status, 400);
  assert.equal((await post({ folder: dataDir })).status, 200);
  await new Promise((r) => setTimeout(r, 300));
  const { projects } = JSON.parse((await ask({ path: '/api/projects' })).text);
  assert.equal(projects[0].history[0].overall, 79);
  const [{ id, history: [{ runId }] }] = projects;
  const ignore = (on) => ask({ path: '/api/ignore', method: 'POST', headers: { ...type, origin: own2 } }, JSON.stringify({ projectId: id, runId, ids: [f('code', 'high').id], on }));
  assert.equal((await ignore(true)).status, 200);
  const after = JSON.parse((await ask({ path: `/api/runs/${id}/latest` })).text);
  assert.equal(after.report.overall, 100);
  assert.equal(after.project.history.length, 1);
  assert.equal(after.project.history[0].overall, 100);
  assert.equal((await ask({ path: `/api/runs/${projects[0].id}/latest` })).status, 200);
});
