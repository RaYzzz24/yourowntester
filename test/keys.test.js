// Runs the real key scanner on made-up keys. Real-looking ones are worked out while it runs, and sample ones are split up, so none is stored here.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import secrets from '../lib/checks/secrets.js';
import { inspect } from '../lib/project.js';
import { install, isInstalled } from '../lib/tools.js';
import { commit, write } from './sample.js';

const base = mkdtempSync(path.join(tmpdir(), 'checkup keys '));
test.after(() => rmSync(base, { recursive: true, force: true, maxRetries: 5 }));
if (!isInstalled('gitleaks')) await install('gitleaks');

// The same keys every time. Gitleaks itself skips 1 to 4 in 100 random keys (letters that repeat a lot, or a common word inside),
// so new random keys made these tests fail now and then.
let made = 0;
test.beforeEach(() => { made = 0; });
const randomBytes = (size) => createHash('shake256', { outputLength: size }).update(`checkup test key ${made++}`).digest();
const text = (n) => randomBytes(n * 3).toString('base64').replace(/[^A-Za-z0-9]/g, '').slice(0, n);
const hex = (n) => randomBytes(n / 2).toString('hex');
const capitals = (n) => Array.from(randomBytes(n), (b) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[b % 32]).join('');
const check = async (name, files, later, options = {}) => {
  const dir = path.join(base, name);
  write(dir, files);
  commit(dir, 'first');
  if (later) { write(dir, later); commit(dir, 'second'); }
  const r = await secrets.run({ project: await inspect(dir), options });
  assert.equal(r.status, 'done');
  return r.findings;
};
const files = (lines) => Object.fromEntries(Object.entries(lines).map(([name, line]) => [`src/${name}.js`, `${line}\n`]));

test('made-up keys, fingerprints and ids never cost points', async () => {
  const found = await check('fake', files({
    words: `token = "ghp_${'yourGithubTokenGoesHere'}1234567890abc"`,
    pattern: `token = "ghp_${'1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R'}"`,
    test: `apiKey: "${'test-api-key'}-8d72hs"`,
    google: `const k = "AIza${'SyDummyKey1234567890abcdefghijklmnopq'.slice(0, 35)}"`,
    stripe: `stripe = "sk_live_${'51ExampleKeyDoNotUse1234567'}"`,
    aws: `aws_access_key_id = "AKIA${'IOSFODNN7ABCDEFG'}"`,
    slack: `slack = "xoxb-${'123456789012-1234567890123-abcdefghijklmnopqrstuvwx'}"`,
    cache: `"cache_key": "${hex(64)}"`,
    digest: `"token_digest": "${hex(40)}"`,
    uuid: `"projectKey": "${'3f2b8c1e-7d4a-4e9b'}-9c61-2a5f8e0d7b34"`,
    local: `DB = "postgres://postgres:${text(18)}@localhost:5432/app"`,
  }));
  assert.deepEqual(found.filter((f) => f.severity !== 'info').map((f) => `${f.severity} ${f.file}`), []);
  assert.ok(found.length >= 8, 'they are still listed as a note');
});

test('"password" in a guide is a sample, but in code it is a weak real one', async () => {
  const line = `DB = "mongodb+srv://admin:${'password'}@cluster0.ab1cd.mongodb.net/app"\n`;
  const found = await check('plain', { 'SETUP.md': line, '.env.example': line, 'src/db.js': line });
  assert.deepEqual(Object.fromEntries(found.map((f) => [f.file, f.severity])), { 'SETUP.md': 'info', '.env.example': 'info', 'src/db.js': 'critical' });
});

test('real-looking keys are all found, and no key or fingerprint of it reaches the report', async () => {
  const keys = { github: `ghp_${text(36)}`, aws: `AKIA${capitals(16)}`, google: `AIza${text(35)}`, stripe: `sk_live_${text(99)}`, generic: text(40), hex: hex(40), jwt: text(48), database: text(18), weak: 'admin123456', stripeTest: `sk_test_${text(99)}` };
  const found = await check('real', files({
    github: `token = "${keys.github}"`, aws: `aws_access_key_id = "${keys.aws}"`, google: `const k = "${keys.google}"`, stripe: `stripe = "${keys.stripe}"`,
    generic: `api_key = "${keys.generic}"`, hex: `client_secret = "${keys.hex}"`, jwt: `JWT_SECRET = "${keys.jwt}"`,
    database: `DB = "postgres://admin:${keys.database}@db.myshop.in:5432/app"`, weak: `DB = "mongodb+srv://admin:${keys.weak}@cluster0.ab1cd.mongodb.net/app"`,
    stripeTest: `stripe = "${keys.stripeTest}"`,
  }));
  assert.deepEqual(Object.fromEntries(found.map((f) => [path.basename(f.file, '.js'), f.severity])), {
    github: 'critical', aws: 'critical', google: 'high', stripe: 'critical', generic: 'high', hex: 'high', jwt: 'high', database: 'critical', weak: 'critical', stripeTest: 'low',
  });
  const report = JSON.stringify(found);
  for (const key of Object.values(keys)) assert.ok(!report.includes(key));
  assert.ok(!/[0-9a-f]{64}/.test(report));
});

test('a Firebase web key copied into another file is judged the same', async () => {
  const [web, other] = [`AIza${text(35)}`, `AIza${text(35)}`];
  const found = await check('firebase', { 'src/firebase.js': `apiKey: "${web}"\n`, 'REPORT.txt': `API Key: ${web}\n`, 'src/maps.js': `const k = "${other}";\n` });
  assert.deepEqual(Object.fromEntries(found.map((f) => [f.file, f.severity])), { 'src/firebase.js': 'medium', 'REPORT.txt': 'medium', 'src/maps.js': 'high' });
});

test('a sample cannot hide a real key in the same file', async () => {
  const found = await check('mixed', { 'src/a.js': `const a = "ghp_${'yourGithubTokenGoesHere'}1234567890abc";\nconst b = "ghp_${text(36)}";\n` });
  assert.deepEqual(found.map((f) => f.severity).sort(), ['critical', 'info']);
});

test('replacing a key in a file does not hide the old one in git history', async () => {
  const found = await check('history', { 'src/a.js': `const a = "ghp_${text(36)}";\n` }, { 'src/a.js': `const a = "ghp_${text(36)}";\n` });
  assert.deepEqual(found.map((f) => f.title.replace(/.* is /, '')).sort(), ['saved in git', 'still in git history']);
});

test('someone else\'s repo cannot tell the scanner to look away', async () => {
  const line = { 'src/a.js': `const a = "ghp_${text(36)}"; // ${'gitleaks'}:allow\n` };
  assert.equal((await check('allow', line)).length, 0);
  assert.equal((await check('allow-repo', line, null, { repo: true })).length, 1);
});
