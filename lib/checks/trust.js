import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { finding, plural } from '../finding.js';
import { git, isSideFile } from '../project.js';
import { scrub } from '../scrub.js';

const MAX_SIZE = 3_000_000;
// Prose often shows a command or a pattern without running it.
const PROSE = /\.(md|mdx|rst|txt|adoc|svg|csv|tsv|po|snap|map|lock)$|(^|\/)(package-lock\.json|pnpm-lock\.yaml|LICENSE|CHANGELOG)$/i;
const CODE = /\.(jsx?|tsx?|[mc][jt]s|vue|svelte|py|rb|php|go|rs|java|cs|sh|ps1)$/i;
const PROGRAM = /\.(exe|msi|scr|com|dll|sys|jar|node|so|dylib|apk|vbs|hta|lnk)$/i;

export const REGISTRY = /^(npm:(@[\w.-]+\/)?[\w.-]+@)?[\w\s.^~<>=|*+-]*$/;
/** Dependencies that do not come from npm itself, such as a link to another repo. */
const outside = (deps) => Object.entries(deps ?? {}).filter(([, v]) => !REGISTRY.test(v) && !/^(workspace|catalog|file|link|portal):/.test(v));

const HIDDEN = {
  title: 'It runs code that was hidden on purpose', severity: 'critical',
  meaning: 'Code is stored in a scrambled form, unscrambled and then run. Honest projects have almost no reason to do this. Harmful ones do it so nobody notices.',
  fix: 'Do not install or run this repo unless you can read what the hidden part does.',
};
const REMOTE = {
  title: 'It downloads code from the internet and runs it', severity: 'high',
  meaning: 'What runs is decided by a server, so it can change after you checked it. Fake job tests and fake game repos often work this way.',
  fix: 'Do not run it unless you trust that server completely.',
};
const STEAL = {
  title: 'It looks for wallets, saved passwords or browser data', severity: 'high',
  meaning: 'These are the places where programs that steal accounts look. A normal project has no need to touch them.',
  fix: 'Do not run it. If you already did, change your passwords from another device.',
};
const browserData = (text) => (/CryptUnprotectData|os_crypt|\bLocal State\b/.test(text) ? text.search(/\bLogin Data\b/) : -1);
const scrambled = (text) => ((text.match(/\b_0x[0-9a-f]{4,6}\b/g)?.length ?? 0) >= 20 ? text.search(/\b_0x[0-9a-f]{4,6}\b/) : -1);
/** [rule, text, pattern or function that gives the position, files it applies to] */
const SIGNS = [
  ['hidden-code', HIDDEN, /\beval\s*\(\s*(?:atob|Buffer\.from|unescape)\s*\(|\bFunction\s*\([^)\n]{0,60}(?:atob|Buffer\.from)\s*\(/],
  ['hidden-code', HIDDEN, /\b(?:exec|eval)\s*\(\s*(?:base64\.|zlib\.|marshal\.|codecs\.decode|bytes\.fromhex|__import__\s*\(\s*['"](?:base64|zlib|marshal)['"])/],
  ['hidden-code', HIDDEN, /powershell[^\n]{0,100}\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}/i],
  ['hidden-code', HIDDEN, /base64\s+(?:-d|-D|--decode)[^\n]{0,60}\|\s*(?:ba|z)?sh\b/],
  ['remote-code', REMOTE, /\b(?:eval|Function)\s*\(\s*(?:await\s+)?(?:res|resp|response|result)\w*\.(?:data|body|text)\b/],
  ['remote-code', REMOTE, /\bexec\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(/],
  ['remote-script', { ...REMOTE, severity: 'medium', title: 'It downloads a script and runs it straight away' }, /\b(?:curl|wget|iwr|irm|Invoke-WebRequest)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:(?:ba|z|pw)?sh|iex|node|python3?)\b/i],
  ['steals', STEAL, /wallet\.dat\b|Local Extension Settings|nkbihfbeogaeaoehlefnkodbefgpgknn/],
  ['steals', STEAL, browserData, CODE],
  ['sends-out', { title: 'It sends data to a private chat', severity: 'high', meaning: 'A fixed Discord or Telegram address is built in. Programs that steal data often deliver it this way.', fix: 'Find out what is sent there before you run it.' }, /discord(?:app)?\.com\/api\/webhooks\/\d{10,}\/|api\.telegram\.org\/bot\d{6,}:/],
  ['miner', { title: 'It contains a crypto miner', severity: 'high', meaning: 'It would use your PC and electricity to earn money for someone else.', fix: 'Do not run it.' }, /stratum\+(?:tcp|ssl):\/\/|\bcoinhive\b/i],
  ['far-right', { title: 'Code is pushed far off the right side of the screen', severity: 'high', meaning: 'Hundreds of spaces come before this code, so you do not see it when you open the file.', fix: 'Scroll all the way to the right, or turn on word wrap, and read what it does. Do not run it before that.' }, /\S[ \t]{250,}[^\s*/#|][^\n]{10,}/, CODE],
  ['invisible', { title: 'It contains invisible characters that can hold code', severity: 'high', meaning: 'A long run of characters that no editor shows. This trick has been used to spread harmful packages.', fix: 'Do not run it.' }, /[\u{E0100}-\u{E01EF}\uFE00-\uFE0E]{8,}/u, CODE],
  ['reversed', { title: 'Some characters make the code look different from what it does', severity: 'medium', meaning: 'Hidden direction marks can make a line read one way while the computer runs it another way.', fix: 'Open the file in VS Code, which marks these characters, and read the line again.' }, /[\u202A-\u202E\u2066-\u2069]/, CODE],
  ['scrambled', { title: 'The code is scrambled so nobody can read it', severity: 'high', meaning: 'Names were replaced with meaningless ones by a scrambling tool. In an open repo there is no good reason for that.', fix: 'Do not run code you cannot read.' }, scrambled, CODE],
];
const DOWNLOADS = /\b(curl|wget|iwr|irm|powershell|certutil|bitsadmin|mshta|base64)\b|https?:\/\//i;
const HARMLESS = /^(husky|husky install|lefthook install|patch-package|simple-git-hooks|patch-package( --[\w-]+( [\w-]+)?)*|npx husky|is-ci \|\| husky install)$/;

function installScripts(json, file) {
  return ['preinstall', 'install', 'postinstall'].filter((s) => typeof json.scripts?.[s] === 'string' && !HARMLESS.test(json.scripts[s].trim())).map((s) => ({
    rule: 'install-script', file, key: s, details: scrub(`"${s}": ${json.scripts[s].slice(0, 200)}`),
    severity: DOWNLOADS.test(json.scripts[s]) ? 'high' : 'medium', title: 'It runs its own code while you install it',
    meaning: 'Installing is enough to start this, before you use anything from the repo. Many honest packages do it too, for example to build a part, but it is also the most common way harmful packages attack.',
    fix: 'Read the script first. You can also install with "npm install --ignore-scripts", which skips it.',
  }));
}

/** Files that make an editor or an AI tool start something by itself. */
const STARTS = [
  [/(^|\/)\.vscode\/tasks\.json$/, /"runOn"\s*:\s*"folderOpen"/, 'high', 'It starts a program when you open the folder in VS Code'],
  [/(^|\/)\.claude\/settings(\.local)?\.json$/, /"hooks"\s*:/, 'medium', 'It starts commands when you open it with Claude Code'],
  [/(^|\/)\.cursor\/hooks\.json$/, /"hooks"\s*:/, 'medium', 'It starts commands when you open it in Cursor'],
  [/(^|\/)(\.mcp|\.cursor\/mcp|\.vscode\/mcp)\.json$/, /"command"\s*:/, 'medium', 'It asks your AI tool to start a program'],
  [/(^|\/)devcontainer\.json$/, /"initializeCommand"\s*:/, 'medium', 'It starts a command on your PC when you open its container'],
];

/** All warning signs in one file. Exported for the tests. */
export function signsIn(file, text) {
  const found = [];
  const lineAt = (i) => text.slice(0, i).split('\n').length;
  for (const [name, inside, severity, title] of STARTS) {
    const at = name.test(file) ? text.search(inside) : -1;
    if (at >= 0) found.push({ rule: 'starts-itself', key: title, severity, title, file, line: lineAt(at), meaning: 'Something runs without you starting it.', fix: 'Read the command before you open this folder in that program. If it asks whether you trust the folder, say no.' });
  }
  if (path.posix.basename(file) === 'package.json') {
    try {
      const json = JSON.parse(text);
      found.push(...installScripts(json, file));
      for (const [name, from] of outside(json.dependencies)) {
        found.push({ rule: 'outside-package', key: name, severity: 'medium', title: 'It takes a package from outside npm', details: scrub(`${name}: ${String(from).slice(0, 200)}`), file, meaning: 'This part comes from a link instead of the npm registry, so no scanner checked it and it can change at any time.', fix: 'Check that link the same way as this repo.' });
      }
    } catch { /* not readable as JSON, so npm cannot use it either */ }
  }
  if (path.posix.basename(file) === 'setup.py' && /\bos\.system\b|\bsubprocess\b|\burlopen\b|\brequests\.|\bexec\s*\((?!\s*(compile|open|f\.read)\b)/.test(text)) {
    found.push({ rule: 'install-script', key: 'setup.py', severity: 'medium', title: 'It runs its own code while you install it', file, meaning: 'Installing a Python package can run its setup.py. This one starts other programs, uses the internet or runs text as code.', fix: 'Read setup.py before you install it.' });
  }
  if (!PROSE.test(file)) {
    for (const [rule, about, pattern, only] of SIGNS) {
      const at = !only || only.test(file) ? (typeof pattern === 'function' ? pattern(text) : text.search(pattern)) : -1;
      if (at >= 0 && !found.some((f) => f.rule === rule)) found.push({ ...about, rule, key: rule, file, line: lineAt(at) });
    }
  }
  // In tests and examples these are often samples, but never harmless enough to leave out.
  const softer = { critical: 'medium', high: 'medium', medium: 'low' };
  return found.map((f) => finding({ area: 'trust', ...f, severity: !isSideFile(file) ? f.severity : f.rule === 'miner' ? 'low' : softer[f.severity] ?? f.severity }));
}

export default {
  id: 'trust', area: 'trust', label: 'Signs of harmful code', tools: [], security: true,
  async run({ project, signal }) {
    // Every file counts here, also the folders the other checks skip: "dist" is a good place to hide something.
    const list = await git(project.root, ['ls-files', '-z']);
    if (list.code !== 0) return { status: 'failed', reason: 'Git could not list the files of this repo.' };
    const findings = [];
    let read = 0;
    let large = 0;
    for (const file of list.stdout.split('\0').filter(Boolean)) {
      if (signal?.aborted) throw new Error('Stopped by you.');
      if (PROGRAM.test(file) && !/(^|\/)gradle-wrapper\.jar$/.test(file)) {
        findings.push(finding({ area: 'trust', rule: 'ready-made-program', severity: isSideFile(file) ? 'low' : 'medium', file, title: 'It contains a ready-made program', meaning: 'Nobody can read what is inside, so this check cannot tell whether it is safe.', fix: 'Do not start it. Look for the source code or an official download.' }));
        continue;
      }
      const full = path.join(project.root, file);
      const info = await stat(full).catch(() => null);
      if (!info?.isFile()) continue;
      if (info.size > MAX_SIZE) { if (CODE.test(file)) large++; continue; }
      const data = await readFile(full);
      if (data.subarray(0, 8000).includes(0)) continue; // a picture, sound or other data
      read++;
      findings.push(...signsIn(file, data.toString('utf8')));
    }
    return { status: 'done', findings, notes: [`${plural(read, 'file')} read.`, ...(large ? [`${plural(large, 'code file')} over 3 MB not read.`] : [])] };
  },
};
