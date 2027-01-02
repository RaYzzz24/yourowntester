// A folder being checked is someone else's data: nothing in it may start a program. Uses the real scanners.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { appendFileSync, existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { scan } from '../lib/scan.js';

test('a checked folder cannot run programs through its git settings', async (t) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'checkup-evil-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args) => execFileSync('git', ['-C', dir, '-c', 'user.email=a@b', '-c', 'user.name=a', '-c', 'core.autocrlf=false', ...args], { stdio: 'pipe' });
  git('init', '-q');
  writeFileSync(path.join(dir, 'a.js'), 'export const a = 1;\n');
  writeFileSync(path.join(dir, 'notes.bin'), 'one\n');
  writeFileSync(path.join(dir, '.gitattributes'), '*.bin diff=evil\n*.js filter=evil\n');
  git('add', '-A');
  git('commit', '-qm', 'first');
  appendFileSync(path.join(dir, 'a.js'), 'export const b = 2;\n'); // a changed file is what a clean filter reads
  for (const [key, name] of [['core.fsmonitor', 'fsmonitor'], ['diff.evil.textconv', 'textconv'], ['filter.evil.clean', 'filter']]) {
    git('config', key, `echo ran > ran-${name}.txt; false`);
  }
  await scan({ folder: dir });
  assert.deepEqual(['fsmonitor', 'textconv', 'filter'].filter((n) => existsSync(path.join(dir, `ran-${n}.txt`))), []);
});
