// Runs the real scanners on the sample projects. Needs the internet for the package check.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { cpSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import live from '../lib/checks/live.js';
import { scan } from '../lib/scan.js';
import { startSite } from './sample-site.js';
import { makeSamples } from './sample.js';

delete process.env.NODE_TEST_CONTEXT; // so the samples' own "node --test" really runs
const s = makeSamples();
test.after(s.remove);
const gitStatus = (dir) => execFileSync('git', ['-C', dir, 'status', '--porcelain'], { encoding: 'utf8' });

test('scanners', { concurrency: true }, async (t) => {
  await Promise.all([
    t.test('every planted problem is found, and no key reaches the report', async () => {
      const r = await scan({ folder: s.broken, options: { runScripts: true } });
      assert.deepEqual(r.checks.filter((c) => c.id !== 'live' && c.status !== 'done'), []);
      const has = (severity, file, rule) => assert.ok(r.findings.some((f) => f.severity === severity && f.file === file && rule.test(f.rule)), `${severity} ${file} ${rule}`);
      has('critical', 'src/config.js', /github-pat/);
      has('critical', 'src/old.js', /github-pat/);
      has('info', '.env', /github-pat/);
      has('critical', 'package-lock.json', /lodash/);
      has('high', 'src/app.js', /sql/);
      has('medium', 'src/app.js', /child-process/);
      has('high', 'src/notes.js', /route-without-sign-in/);
      assert.deepEqual(r.findings.filter((f) => /route-without-sign-in/.test(f.rule)).map((f) => f.line), [2]);
      has('high', 'src/crash.js', /no-const-assign/);
      has('high', 'tools/report.py', /F821/);
      has('high', '', /own-test/);
      assert.equal(r.grade, 'At risk');
      for (const key of Object.values(s.secrets)) assert.ok(!JSON.stringify(r).includes(key));
      assert.equal(gitStatus(s.broken), '');
    }),
    t.test('without git, what .gitignore lists is skipped and nothing else is', async () => {
      const dir = mkdtempSync(path.join(tmpdir(), 'checkup loose '));
      try {
        for (const to of ['downloads', 'src/downloads']) {
          for (const from of ['src', 'tools', 'package.json', 'package-lock.json']) cpSync(path.join(s.broken, from), path.join(dir, to, from), { recursive: true });
        }
        cpSync(path.join(s.broken, '.env'), path.join(dir, 'private.txt'));
        writeFileSync(path.join(dir, '.gitignore'), '/downloads/\nprivate.txt\n');
        const before = readdirSync(dir);
        const r = await scan({ folder: dir });
        assert.deepEqual(r.checks.filter((c) => c.status === 'failed'), []);
        assert.deepEqual(r.findings.filter((f) => f.file.startsWith('downloads/')), []);
        for (const [file, rule] of [['src/config.js', /github-pat/], ['src/app.js', /sql/], ['src/crash.js', /no-const-assign/], ['tools/report.py', /F821/], ['package-lock.json', /lodash/]]) {
          assert.ok(r.findings.some((f) => f.file === `src/downloads/${file}` && rule.test(f.rule)), file);
        }
        assert.equal(r.findings.find((f) => f.file === 'private.txt')?.severity, 'info');
        assert.ok(r.checks.find((c) => c.id === 'secrets').notes.some((n) => n.includes('downloads')));
        assert.deepEqual(readdirSync(dir), before);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }),
    t.test('a clean project is healthy', async () => {
      const r = await scan({ folder: s.clean, options: { runScripts: true } });
      assert.deepEqual(r.findings, []);
      assert.equal(r.overall, 100);
      assert.equal(gitStatus(s.clean), '');
    }),
    t.test('the live check finds planted problems and changes nothing', async () => {
      const site = await startSite();
      try {
        const r = await live.run({ options: { liveUrl: site.url }, progress() {} });
        assert.equal(r.status, 'done');
        const rules = new Set(r.findings.map((f) => f.rule));
        for (const rule of ['exposed-file', 'cors', 'broken-link', 'page-crash', 'script-error', 'framing', 'cookie-httponly']) assert.ok(rules.has(rule), rule);
        assert.deepEqual(site.writes, []);
      } finally { site.close(); }
    }),
  ]);
});
