import { mkdtemp, open, readdir, readFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { run } from './run.js';

export const SKIP_DIRS = new Set([
  'node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.expo', '.svelte-kit', 'coverage', 'vendor',
  'venv', '.venv', '__pycache__', 'bin', 'obj', 'target', '.gradle', '.idea', '.vs', '.cache', '.turbo',
  'Library', 'Temp', 'Intermediate', 'DerivedDataCache', 'Saved', '.godot', 'graphify-out',
]);
const MANIFESTS = new Set([
  'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'requirements.txt', 'pyproject.toml',
  'poetry.lock', 'uv.lock', 'Pipfile.lock', 'go.mod', 'Cargo.toml', 'Cargo.lock', 'pom.xml', 'build.gradle', 'build.gradle.kts',
  'composer.json', 'composer.lock', 'Gemfile', 'Gemfile.lock', 'packages.lock.json', 'packages.config', 'pubspec.yaml', 'pubspec.lock',
]);
/** Tests, documentation and build files: people who import a project never get or run these. */
export const isSideFile = (file) => /(^|\/)(tests?|__tests__|spec|fixtures?|examples?|docs?|website|benchmarks?|\.github)\/|\.(test|spec)\.|(^|\/)(Makefile|Dockerfile[^/]*|requirements[-_.](dev|tests?|docs?|lint)[^/]*)$/i.test(file);
const posix = (p) => p.replaceAll('\\', '/');

export const git = (root, args, extra = {}) => run('git', ['-C', root, ...args], { timeoutMs: 60_000, ...extra });

async function walk(root) {
  const files = [];
  const queue = [''];
  while (queue.length) {
    const dir = queue.pop();
    let entries;
    try {
      entries = await readdir(path.join(root, dir), { withFileTypes: true });
    } catch {
      continue; // no permission to read this folder
    }
    for (const e of entries) {
      const rel = dir ? `${dir}/${e.name}` : e.name;
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name)) queue.push(rel);
      } else if (e.isFile()) files.push(rel);
    }
  }
  return files;
}

/**
 * What .gitignore leaves out of a folder that is not in git, folders ending in "/". The scanners only do this inside git.
 * Git reads the rules from an empty temporary repository, so nothing is written to the project.
 */
async function listIgnored(root, files) {
  if (!files.some((f) => path.posix.basename(f) === '.gitignore')) return [];
  const temp = await mkdtemp(path.join(tmpdir(), 'checkup-git-'));
  try {
    await run('git', ['init', '-q', temp]);
    const list = await git(root, ['--git-dir', path.join(temp, '.git'), '--work-tree', root, 'ls-files', '-oi', '--exclude-standard', '--directory', '-z']);
    // Without an answer from git everything is checked, which is noisy but hides nothing.
    return list.code === 0 ? list.stdout.split('\0').filter((f) => f && !f.split('/').some((d) => SKIP_DIRS.has(d))) : [];
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}
const within = (ignored, file) => ignored.some((i) => (i.endsWith('/') ? file.startsWith(i) : file === i));
export const isIgnored = (project, file) => within(project.ignored, file);

/** Bundled or minified code is someone else's work squeezed onto long lines. Checking it is slow and only makes noise. */
async function isMinified(file) {
  const handle = await open(file).catch(() => null);
  if (!handle) return false;
  try {
    const { buffer, bytesRead } = await handle.read(Buffer.alloc(65_536), 0, 65_536, 0);
    if (bytesRead < 5_000) return false;
    let breaks = 1;
    for (let i = 0; i < bytesRead; i++) if (buffer[i] === 10) breaks++;
    return bytesRead / breaks > 400;
  } finally {
    await handle.close();
  }
}

/** Looks at a folder once so that every check can decide what applies to it. */
export async function inspect(folder) {
  const root = path.resolve(folder);
  if (!(await stat(root).catch(() => null))?.isDirectory()) throw new Error('That folder does not exist.');
  if (path.parse(root).root === root) throw new Error('Choose a project folder, not a whole drive.');

  const inside = await git(root, ['rev-parse', '--show-prefix']);
  const isGit = inside.code === 0;
  let files;
  let ignored = [];
  if (isGit) {
    const list = await git(root, ['ls-files', '-co', '--exclude-standard', '-z']);
    if (list.code !== 0) throw new Error(`Git could not list this project's files: ${list.stderr.trim()}`);
    files = [...new Set(list.stdout.split('\0').filter(Boolean))].filter((f) => !f.split('/').some((d) => SKIP_DIRS.has(d)));
  } else {
    files = await walk(root);
    ignored = await listIgnored(root, files);
    files = files.filter((f) => !within(ignored, f));
  }
  if (!files.length) throw new Error('That folder has no project files in it.');

  const extensions = {};
  const manifests = [];
  for (const f of files) {
    const ext = path.posix.extname(f).toLowerCase();
    if (ext) extensions[ext] = (extensions[ext] ?? 0) + 1;
    const name = path.posix.basename(f);
    if (MANIFESTS.has(name) || ext === '.csproj' || ext === '.sln') manifests.push(f);
  }

  const minified = [];
  for (const f of files) {
    if (/\.(js|mjs|cjs|css)$/i.test(f) && (/\.min\./i.test(f) || await isMinified(path.join(root, f)))) minified.push(f);
  }

  const packages = [];
  for (const m of manifests.filter((f) => path.posix.basename(f) === 'package.json')) {
    try {
      const json = JSON.parse(await readFile(path.join(root, m), 'utf8'));
      const dir = path.posix.dirname(m);
      packages.push({ dir: dir === '.' ? '' : dir, name: json.name ?? dir, json });
    } catch { /* a broken package.json is reported by the project's own scripts */ }
  }
  const ignoredDirs = ignored.filter((i) => i.endsWith('/')).map((i) => i.slice(0, -1));
  const notes = ignoredDirs.length ? [`Skipped because .gitignore lists ${ignoredDirs.length === 1 ? 'it' : 'them'}: ${ignoredDirs.slice(0, 5).join(', ')}${ignoredDirs.length > 5 ? ` and ${ignoredDirs.length - 5} more` : ''}.`] : [];
  return { root, name: path.basename(root), ignored, ignoredDirs, notes, isGit, gitPrefix: isGit ? inside.stdout.trim() : '', files, extensions, manifests, packages, minified };
}

/** Path relative to the project with forward slashes, whichever way a scanner printed it. */
export function relative(root, file) {
  const abs = path.isAbsolute(file) ? file : path.join(root, file);
  return posix(path.relative(root, abs));
}

const count = (p, ...exts) => exts.reduce((n, e) => n + (p.extensions[e] ?? 0), 0);
export const has = (p, ...exts) => count(p, ...exts) > 0;

export function languages(p) {
  const all = {
    'JavaScript / TypeScript': count(p, '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.vue', '.svelte'),
    Python: count(p, '.py'), 'C#': count(p, '.cs'), Java: count(p, '.java'), Kotlin: count(p, '.kt'), Go: count(p, '.go'),
    Rust: count(p, '.rs'), PHP: count(p, '.php'), Ruby: count(p, '.rb'), 'C / C++': count(p, '.c', '.cpp', '.cc', '.h', '.hpp'),
    Swift: count(p, '.swift'), Dart: count(p, '.dart'), GDScript: count(p, '.gd'), HTML: count(p, '.html'),
  };
  return Object.entries(all).filter(([, n]) => n).sort((a, b) => b[1] - a[1]).map(([name, files]) => ({ name, files }));
}
