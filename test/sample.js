// Writes two small projects to a temp folder: one with planted problems, one clean.
// Fake keys are made up at run time so no key-shaped text is ever stored in this repo.
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const fakeToken = () =>
  'ghp_' + randomBytes(64).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, 36);

export function write(root, files) {
  for (const [name, text] of Object.entries(files)) {
    const file = path.join(root, name);
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, text);
  }
}

export function commit(root, message) {
  const git = (...args) => execFileSync('git', ['-C', root, ...args], { stdio: 'ignore' });
  git('init', '-q');
  git('add', '-A');
  git('-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', 'commit', '-qm', message);
}

export const lock = (name, version) => JSON.stringify({
  name: 'sample', version: '1.0.0', lockfileVersion: 3, requires: true,
  packages: {
    '': { name: 'sample', version: '1.0.0', dependencies: { [name]: version } },
    [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz` },
  },
}, null, 2);

export function makeSamples() {
  const base = mkdtempSync(path.join(tmpdir(), 'checkup sample ')); // the space is deliberate
  const broken = path.join(base, 'broken');
  const clean = path.join(base, 'clean');
  const secrets = { committed: fakeToken(), removed: fakeToken(), ignored: fakeToken() };

  write(broken, {
    'src/old.js': `export const token = "${secrets.removed}";\n`,
    '.gitignore': '.env\nnode_modules/\n',
  });
  commit(broken, 'first');
  write(broken, {
    'src/old.js': 'export const token = process.env.TOKEN;\n',
    '.env': `GITHUB_TOKEN=${secrets.ignored}\n`,
    'package.json': JSON.stringify({
      name: 'sample', version: '1.0.0', type: 'module',
      dependencies: { lodash: '4.17.4' },
      scripts: { test: 'node --test', lint: 'eslint . --fix', build: 'node -e "require(\'fs\').writeFileSync(\'built.txt\',\'x\')"' },
    }, null, 2),
    'package-lock.json': lock('lodash', '4.17.4'),
    'node_modules/lodash/package.json': '{"name":"lodash","version":"4.17.4"}',
    'src/config.js': `export const githubToken = "${secrets.committed}";\n`,
    'src/app.js': `import express from 'express';
import mysql from 'mysql';
import { exec } from 'child_process';
const app = express();
const db = mysql.createConnection({});

app.get('/user', (req, res) => {
  db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'", (err, rows) => res.send(rows));
});

app.get('/ping', (req, res) => {
  exec('ping ' + req.query.host, (err, out) => res.send(out));
});

// Players send how far they walked and are paid points for it.
app.post('/steps', async (req, res) => {
  const player = await db.players.find(req.body.playerId);
  player.points += req.body.steps * 10;
  await player.save();
  res.json({ points: player.points });
});

app.listen(3000);
`,
    'src/notes.js': `const router = require('express').Router();
router.delete('/open/:id', async (req, res) => { res.json(await Note.findByIdAndDelete(req.params.id)); });
router.delete('/safe/:id', signedIn, async (req, res) => { res.json(await Note.findByIdAndDelete(req.params.id)); });
router.get('/safe/:id', async (req, res) => { const me = req.user; res.json(await Note.findById(req.params.id)); });
`,
    'src/crash.js': `const limit = 5;
export function raise(level) {
  limit = level;
  if (level === level) return { a: 1, a: 2 };
}
`,
    'tools/report.py': 'def report():\n    return totl + 1\n',
    'test/sum.test.js': `import test from 'node:test';
import assert from 'node:assert';
test('adds', () => assert.equal(1 + 1, 3));
`,
  });
  commit(broken, 'second');

  write(clean, {
    '.gitignore': 'node_modules/\n',
    'package.json': JSON.stringify({ name: 'clean', version: '1.0.0', type: 'module', scripts: { test: 'node --test' } }, null, 2),
    'package-lock.json': JSON.stringify({ name: 'clean', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'clean', version: '1.0.0' } } }, null, 2),
    'src/sum.js': 'export const sum = (a, b) => a + b;\n',
    'test/sum.test.js': `import test from 'node:test';
import assert from 'node:assert';
import { sum } from '../src/sum.js';
test('adds', () => assert.equal(sum(1, 1), 2));
`,
  });
  commit(clean, 'first');

  return { base, broken, clean, secrets, remove: () => rmSync(base, { recursive: true, force: true, maxRetries: 5 }) };
}

if (process.argv[2] === 'make') console.log(JSON.stringify(makeSamples()));
