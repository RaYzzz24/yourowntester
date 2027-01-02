import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { finding, lower, plural, SEVERITIES } from '../finding.js';
import { CWE } from '../plain.js';
import { has, relative, SKIP_DIRS } from '../project.js';
import { run, whyFailed } from '../run.js';
import { TOOLS, toolDir } from '../tools.js';

const TIMEOUT = 15 * 60_000;
const OWN_RULES = path.join(import.meta.dirname, '..', 'rules');
const JS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.vue', '.svelte'];
// Loading every rule takes longer than most scans, so only folders for languages in the project are used.
const RULES = [
  ['javascript', JS], ['typescript', ['.ts', '.tsx', '.mts']], ['problem-based-packs', [...JS, '.py', '.java', '.go', '.rb', '.cs', '.php']],
  ['python', ['.py']], ['csharp', ['.cs']], ['java', ['.java']], ['kotlin', ['.kt', '.kts']], ['go', ['.go']], ['rust', ['.rs']],
  ['php', ['.php']], ['ruby', ['.rb']], ['c', ['.c', '.cpp', '.cc', '.h']], ['swift', ['.swift']], ['scala', ['.scala']],
  ['bash', ['.sh']], ['solidity', ['.sol']], ['elixir', ['.ex', '.exs']], ['ocaml', ['.ml']], ['clojure', ['.clj']],
  ['terraform', ['.tf']], ['yaml', ['.yml', '.yaml']], ['html', ['.html']],
];
// Pictures, sound and other media hold no code, but rules for "any text" would still read every one of them.
const MEDIA = ['png', 'jpg', 'jpeg', 'gif', 'webp', 'avif', 'bmp', 'ico', 'tif', 'tiff', 'psd', 'mp3', 'mp4', 'wav', 'ogg', 'webm', 'mov', 'avi', 'ttf', 'otf', 'woff', 'woff2', 'pdf', 'zip', 'glb', 'fbx', 'blend'];
// Rules that were wrong nearly every time on real projects.
const NOISY = /\.(missing-template-string-indicator|no-stringify-keys|useless-ternary|prohibit-jquery-html|html-in-template-string|unsafe-formatstring)$/;
const BASE = { ERROR: 'high', WARNING: 'medium', INFO: 'low' };

function toFinding(result, root, lineText = '') {
  const meta = result.extra.metadata ?? {};
  const cwes = [meta.cwe ?? []].flat().map((c) => Number(/CWE-(\d+)/.exec(c)?.[1])).filter(Boolean);
  if (/bypass-tls|disabled-cert|verify-disabled/.test(result.check_id)) cwes.unshift(295);
  const plain = cwes.map((n) => CWE[n]).find(Boolean);
  const rule = result.check_id.replace(/^.*(semgrep-rules-[0-9a-f]+|lib\.rules)\./, '');
  const security = meta.category === 'security';
  // "audit" rules point at places worth a look, not at proven holes.
  let severity = BASE[result.extra.severity] ?? 'medium';
  if (!security) severity = 'low';
  else if ([meta.subcategory].flat().includes('audit')) severity = lower(severity);
  const message = result.extra.message.replace(/\s+/g, ' ').trim();
  return finding({
    area: security ? 'code' : 'bugs',
    severity,
    title: plain?.[0] ?? message.split(/(?<=[.!?]) /)[0].slice(0, 140),
    meaning: plain?.[1] ?? message,
    fix: message,
    file: relative(root, result.path),
    line: result.start.line,
    rule,
    key: lineText.trim(),
    link: [meta.references ?? []].flat()[0] ?? '',
  });
}

export default {
  id: 'code', area: 'code', label: 'Unsafe code', tools: ['opengrep', 'rules'], security: true,
  async run({ project, options, signal }) {
    const rulesRoot = path.join(toolDir('rules'), `semgrep-rules-${/zip\/(\w+)$/.exec(TOOLS.rules.url)[1]}`);
    const dirs = RULES.filter(([, exts]) => has(project, ...exts)).map(([dir]) => dir);
    if (project.files.some((f) => /(^|\/)Dockerfile/i.test(f))) dirs.push('dockerfile');
    if (!dirs.length) return { status: 'na', reason: 'No code in a language this check knows.' };

    const configs = dirs.map((d) => path.join(rulesRoot, d)).filter(existsSync).flatMap((d) => ['--config', d]);
    configs.push('--config', OWN_RULES);
    const excludes = [...SKIP_DIRS, ...[...project.minified, ...project.ignoredDirs].map((f) => `/${f}`)].flatMap((d) => ['--exclude', d]);
    excludes.push(...MEDIA.flatMap((e) => ['--exclude', `*.${e}`]));
    const res = await run(path.join(toolDir('opengrep'), 'opengrep.exe'),
      ['scan', '--json', '--quiet', '--no-autofix', ...(options?.repo ? ['--disable-nosem'] : []), '--timeout', '10', ...configs, ...excludes, '.'],
      { cwd: project.root, timeoutMs: TIMEOUT, signal });
    const failed = whyFailed(res, TIMEOUT);
    if (failed) return { status: 'failed', reason: failed };
    let report;
    try {
      report = JSON.parse(res.stdout);
    } catch {
      return { status: 'failed', reason: `The scanner stopped early (code ${res.code}).` };
    }
    if (res.code > 1) return { status: 'failed', reason: `The scanner reported an error (code ${res.code}).` };

    // A rule file that cannot be read would otherwise look exactly like "no problems found".
    const badRules = (report.errors ?? []).filter((e) => e.level === 'error' && (/^Invalid/.test(e.type) || path.relative(project.root, path.resolve(project.root, e.path ?? '.')).startsWith('..')));
    if (badRules.length) return { status: 'failed', reason: `Some rules could not be loaded: ${badRules[0].message.slice(0, 160)}` };

    const lines = new Map();
    const lineOf = async (file, n) => {
      if (!lines.has(file)) lines.set(file, (await readFile(path.join(project.root, file), 'utf8').catch(() => '')).split('\n'));
      return lines.get(file)[n - 1] ?? '';
    };
    const seen = new Map();
    for (const r of report.results) {
      // Style, translation and speed advice would bury the real problems.
      if (!['security', 'correctness'].includes(r.extra.metadata?.category) || NOISY.test(r.check_id)) continue;
      const f = toFinding(r, project.root, await lineOf(r.path, r.start.line));
      // Several rules often describe the same hole on the same line. Keep the most serious one.
      const spot = `${f.file}:${f.line}:${f.title}`;
      const old = seen.get(spot);
      if (!old || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(old.severity)) seen.set(spot, f);
    }
    const unread = new Set((report.errors ?? []).map((e) => e.path).filter(Boolean)).size;
    return {
      status: 'done',
      findings: [...seen.values()],
      notes: [`${plural(report.paths?.scanned?.length ?? 0, 'file')} read.`, ...project.notes, ...(project.minified.length ? [`${plural(project.minified.length, 'bundled file')} skipped.`] : []), ...(unread ? [`${plural(unread, 'file')} could only be read in part.`] : [])],
    };
  },
};
