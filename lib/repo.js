import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import bugs from './checks/bugs.js';
import code from './checks/code.js';
import packages from './checks/packages.js';
import secrets from './checks/secrets.js';
import trust, { REGISTRY } from './checks/trust.js';
import { git } from './project.js';
import { run } from './run.js';
import { scan } from './scan.js';

const LINK = /^(?:https?:\/\/)?(?:www\.)?github\.com\/([a-z\d](?:[a-z\d-]*[a-z\d])?)\/([\w.-]+?)(?:\.git)?\/?(?:[?#].*)?$/i;
const NPM = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
const MAX_KB = 1024 * 1024;
// Files that tell a scanner what to skip. In someone else's repo they could hide exactly what matters.
const HIDES = /(^|\/)(\.semgrepignore|\.gitleaksignore|\.?gitleaks\.toml|osv-scanner\.toml|\.npmrc)$/i;

/** 'https://github.com/owner/name', or null when it is not the main page of a GitHub repo. */
export function repoLink(text) {
  const [, owner, name] = LINK.exec(String(text).trim()) ?? [];
  return name && !/^\.+$/.test(name) ? { url: `https://github.com/${owner}/${name}`, name: `${owner}/${name}` } : null;
}

async function ask(url, signal) {
  const res = await fetch(url, { headers: { 'User-Agent': 'checkup' }, signal: AbortSignal.any([AbortSignal.timeout(20_000), ...(signal ? [signal] : [])]) }).catch(() => null);
  return { status: res?.status ?? 0, body: res?.ok ? await res.json().catch(() => null) : null };
}

/** What GitHub says about the repo. Null when GitHub did not answer, for example after too many questions in one hour. */
async function github(name, signal) {
  const { status, body } = await ask(`https://api.github.com/repos/${name}`, signal);
  if (status === 404) throw new Error('GitHub has no public repo at that address. Private repos cannot be checked by link. Download the repo and check its folder instead.');
  if (!body) return null;
  if (body.size > MAX_KB) throw new Error('That repo is larger than 1 GB, which is too big to check by link.');
  return { licence: body.license?.spdx_id ?? null, archived: body.archived, created: body.created_at, changed: body.pushed_at, stars: body.stargazers_count };
}

/** Copies the newest version. Git runs nothing from it: no hooks, no submodules, no links, and never with your login. */
async function download(from, dir, signal) {
  const res = await run('git', [
    '-c', 'credential.helper=', '-c', 'core.symlinks=false', '-c', 'core.longpaths=true', '-c', 'core.autocrlf=false', '-c', 'core.hooksPath=',
    'clone', '--quiet', '--depth', '1', '--single-branch', '--no-tags', '--no-recurse-submodules', '--template=', '--', from, dir,
  ], { timeoutMs: 5 * 60_000, signal, env: { GIT_TERMINAL_PROMPT: '0', GCM_INTERACTIVE: 'never', GIT_ASKPASS: '', SSH_ASKPASS: '', GIT_LFS_SKIP_SMUDGE: '1' } });
  if (res.cancelled) throw new Error('Stopped by you.');
  if (res.timedOut) throw new Error('The download took longer than 5 minutes, so it was stopped.');
  if (res.code !== 0) throw new Error(`The repo could not be downloaded: ${(res.stderr || res.error?.message || '').trim().split('\n').at(-1)}`);
  const [head, list] = [await git(dir, ['rev-parse', 'HEAD']), await git(dir, ['ls-files', '-z'])];
  if (head.code !== 0 || list.code !== 0) throw new Error('The downloaded repo could not be read.');
  await Promise.all(list.stdout.split('\0').filter((f) => HIDES.test(f)).map((f) => rm(path.join(dir, f), { force: true })));
  return head.stdout.trim();
}

/**
 * A library has no lock file, so npm is asked which versions you would get today. It only gets the names from npm's
 * own registry, in an empty folder, and may not run scripts.
 */
async function lockFile(dir, json, signal) {
  const dependencies = Object.fromEntries(Object.entries(json.dependencies ?? {}).filter(([, v]) => REGISTRY.test(v)));
  if (!Object.keys(dependencies).length) return false;
  const temp = await mkdtemp(path.join(tmpdir(), 'checkup-lock-'));
  try {
    await writeFile(path.join(temp, 'package.json'), JSON.stringify({ name: 'checkup-lock', version: '1.0.0', dependencies }));
    const res = await run(process.execPath, [NPM, 'install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund'], { cwd: temp, timeoutMs: 90_000, signal });
    if (res.code !== 0) return false;
    await writeFile(path.join(dir, 'package-lock.json'), await readFile(path.join(temp, 'package-lock.json')));
    return true;
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

const read = (dir, file) => readFile(path.join(dir, file), 'utf8').catch(() => '');

/** How this repo is meant to be added to a project. */
async function howToImport(dir, name, json, signal) {
  if (json?.name && !json.private) {
    const known = /^(@[\w.-]+\/)?[\w.-]+$/.test(json.name) ? await ask(`https://registry.npmjs.org/${json.name.replace('/', '%2F')}/latest`, signal) : { status: 404 };
    const from = known.body?.repository?.url ?? known.body?.repository ?? '';
    const same = new RegExp(`github(?:\\.com)?[/:]${name.replace(/[.]/g, '\\.')}(\\.git)?(?:[/#]|$)`, 'i').test(from) || (typeof from === 'string' && from.toLowerCase() === name.toLowerCase());
    return { kind: 'npm', package: json.name, npm: known.body ? (same ? 'same' : 'other') : known.status === 404 ? 'none' : 'unknown' };
  }
  if (json?.workspaces || await read(dir, 'pnpm-workspace.yaml')) return { kind: 'several' };
  if (/^\s*\[(project|tool\.poetry)\]/m.test(await read(dir, 'pyproject.toml')) || await read(dir, 'setup.py')) return { kind: 'Python' };
  if (await read(dir, 'go.mod')) return { kind: 'Go' };
  if (/^\s*\[package\]/m.test(await read(dir, 'Cargo.toml'))) return { kind: 'Rust' };
  return { kind: 'app' };
}

/** Downloads a GitHub repo to a temporary folder, checks it and deletes it again. */
export async function checkRepo({ link, previous, signal, emit = () => {}, source, facts }) {
  const { url, name } = repoLink(link);
  const dir = await mkdtemp(path.join(tmpdir(), 'checkup-repo-'));
  try {
    emit({ type: 'step', text: 'Asking GitHub about this repo' });
    const about = facts ?? await github(name, signal);
    emit({ type: 'step', text: 'Downloading the newest version. Nothing in it is started.' });
    const commit = await download(source ?? url, dir, signal);
    let json = null;
    try { json = JSON.parse(await read(dir, 'package.json')); } catch { /* not a JavaScript project */ }
    const locked = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock'];
    const hasLock = (await Promise.all(locked.map((f) => read(dir, f)))).some(Boolean);
    emit({ type: 'step', text: 'Looking up the packages it brings' });
    const madeLock = !!json && !hasLock && await lockFile(dir, json, signal);
    const add = await howToImport(dir, name, json, signal);
    const needs = Object.keys(json?.dependencies ?? {}).length;
    const report = await scan({ folder: dir, previous, signal, emit: (e) => emit(e.type === 'project' ? { ...e, name } : e), options: { repo: true, madeLock }, checks: [trust, packages, secrets, bugs, code] });
    return {
      ...report, folder: url, name, options: {},
      repo: { url, commit, facts: { ...about, asked: !!about, licence: about?.licence ?? (typeof json?.license === 'string' ? json.license : null), add, needs } },
    };
  } finally {
    // Windows can hold a scanned file for a moment longer.
    await rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 });
  }
}
