import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, existsSync } from 'node:fs';
import { mkdir, mkdtemp, rename, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { run } from './run.js';

// Outside this folder on purpose: the downloaded rules contain fake keys, and the reports list real holes in private projects.
export const HOME_DIR = path.join(homedir(), '.checkup');

const RULES_COMMIT = 'bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3';
const gh = (repo, tag, file) => `https://github.com/${repo}/releases/download/${tag}/${file}`;

// Pinned on purpose: a new release is only used after someone changes the version and checksum here.
export const TOOLS = {
  opengrep: {
    version: '2.2.0', mb: 44,
    url: gh('opengrep/opengrep', 'v2.2.0', 'opengrep_windows_x86.zip'),
    sha256: '2e48572b683226f2ee4aa76dfc00e58118499e133a595c8bd2dd86c7aeac940c',
  },
  gitleaks: {
    version: '8.30.1', mb: 8,
    url: gh('gitleaks/gitleaks', 'v8.30.1', 'gitleaks_8.30.1_windows_x64.zip'),
    sha256: 'd29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e',
  },
  'osv-scanner': {
    version: '2.8.1', mb: 64,
    url: gh('google/osv-scanner', 'v2.8.1', 'osv-scanner_windows_amd64.exe'),
    sha256: 'aa70d283726977941ff7a0f227601f763b359b68d81f24e8514e7fe7b90809af',
  },
  oxlint: {
    version: '1.99.0', mb: 7,
    url: gh('oxc-project/oxc', 'oxlint_v1.99.0', 'oxlint-x86_64-pc-windows-msvc.zip'),
    sha256: 'e9f3e7cfce2f6c24231726549949a09cb0f8e9612c2e66e94d087da932fdc6ee',
  },
  ruff: {
    version: '0.17.8', mb: 10,
    url: gh('astral-sh/ruff', '0.17.8', 'ruff-x86_64-pc-windows-msvc.zip'),
    sha256: 'ed862f3aa59beac013c20006dc283b2b8db9ffe2eae04d2fbe36e2ada9c2bed0',
  },
  rules: {
    version: RULES_COMMIT.slice(0, 8), mb: 4,
    url: `https://codeload.github.com/semgrep/semgrep-rules/zip/${RULES_COMMIT}`,
    sha256: '4a4b3bb57c77a14303a6554559890fc51b80728c7cd59b4debbeba5fcd49d8d3',
    zip: true,
  },
};

const dirOf = (name) => path.join(HOME_DIR, 'tools', `${name}-${TOOLS[name].version}`);
export const isInstalled = (name) => existsSync(path.join(dirOf(name), '.ok'));
export const missingTools = () => Object.keys(TOOLS).filter((name) => !isInstalled(name));
export const toolDir = dirOf;

export async function sha256(file) {
  const hash = createHash('sha256');
  await pipeline(createReadStream(file), hash);
  return hash.digest('hex');
}

/** Downloads one tool. A file whose checksum is wrong is deleted before anything can run it. */
export async function install(name, { tool = TOOLS[name], dir = dirOf(name) } = {}) {
  const installed = () => existsSync(path.join(dir, '.ok'));
  await mkdir(path.dirname(dir), { recursive: true });
  // A folder of its own, because two copies of Checkup can download the same tool at once.
  const part = await mkdtemp(`${dir}.part-`);
  try {
    const res = await fetch(tool.url, { signal: AbortSignal.timeout(10 * 60_000) });
    if (!res.ok) throw new Error(`Download of ${name} failed: HTTP ${res.status}`);
    const isZip = tool.zip || tool.url.endsWith('.zip');
    const file = path.join(part, isZip ? 'download.zip' : `${name}.exe`);
    await pipeline(Readable.fromWeb(res.body), createWriteStream(file));
    const actual = await sha256(file);
    if (actual !== tool.sha256) {
      throw new Error(`${name} did not match its known checksum, so it was deleted and not used.`);
    }
    if (isZip) {
      // Windows ships bsdtar, which reads zip files. The full path avoids Git's tar, which does not.
      const tar = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'tar.exe');
      const res2 = await run(tar, ['-xf', file, '-C', part]);
      if (res2.code !== 0) throw new Error(`Could not unpack ${name}: ${res2.stderr || res2.error}`);
      await rm(file);
    }
    await writeFile(path.join(part, '.ok'), tool.sha256);
    if (installed()) return;
    await rm(dir, { recursive: true, force: true });
    await rename(part, dir);
  } catch (e) {
    if (!installed()) throw e; // otherwise the other copy finished first
  } finally {
    await rm(part, { recursive: true, force: true });
  }
}
