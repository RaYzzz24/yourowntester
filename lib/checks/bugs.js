import path from 'node:path';
import { finding } from '../finding.js';
import { has, languages, relative, SKIP_DIRS } from '../project.js';
import { run, whyFailed } from '../run.js';
import { toolDir } from '../tools.js';

const TIMEOUT = 3 * 60_000;
const JS = ['.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.mts', '.vue', '.svelte'];
// These always crash or misbehave when the line runs.
const JS_BREAKS = new Set(['no-const-assign', 'no-obj-calls', 'no-this-before-super', 'constructor-super', 'no-import-assign', 'rules-of-hooks', 'no-new-native-nonconstructor']);
const JS_TIDY = new Set(['no-unused-vars', 'no-useless-escape', 'no-useless-catch', 'no-unused-expressions', 'no-empty-pattern', 'no-extra-boolean-cast', 'no-empty-file', 'no-useless-rename', 'no-useless-spread', 'no-useless-fallback-in-spread', 'no-unnecessary-await', 'prefer-string-starts-ends-with', 'no-control-regex', 'no-unused-private-class-members', 'triple-slash-reference',
  'exhaustive-deps', 'set-state-in-effect', 'purity', 'no-new-array']);
const UNUSED = new Set(['no-unused-vars', 'F401', 'F841', 'F811']);

async function javascript(project, signal) {
  const args = ['-f', 'json', '-D', 'correctness', '--disable-nested-config', '--no-error-on-unmatched-pattern',
    ...[...SKIP_DIRS].flatMap((d) => ['--ignore-pattern', `**/${d}/**`]), ...project.minified.flatMap((f) => ['--ignore-pattern', f]), ...project.ignoredDirs.flatMap((d) => ['--ignore-pattern', `/${d}/**`])];
  if (project.packages.some((p) => p.json.dependencies?.react)) args.push('--react-plugin', '-D', 'react/rules-of-hooks');
  const res = await run(path.join(toolDir('oxlint'), 'oxlint-x86_64-pc-windows-msvc.exe'), [...args, '.'], { cwd: project.root, timeoutMs: TIMEOUT, signal });
  const failed = whyFailed(res, TIMEOUT);
  if (failed) throw new Error(failed);
  let report;
  try {
    report = JSON.parse(res.stdout);
  } catch {
    throw new Error(`The JavaScript checker stopped: ${(res.stdout || res.stderr).trim().slice(0, 200)}`);
  }
  return report.diagnostics.map((d) => {
    const rule = /\((.+)\)$/.exec(d.code ?? '')?.[1] ?? 'syntax';
    const severity = rule === 'syntax' || JS_BREAKS.has(rule) ? 'high' : JS_TIDY.has(rule) ? 'low' : 'medium';
    return finding({
      area: 'bugs', severity,
      title: UNUSED.has(rule) ? 'Unused code left behind' : rule === 'syntax' ? `This file cannot run: ${d.message}` : d.message,
      details: UNUSED.has(rule) ? d.message : '',
      meaning: severity === 'high' ? (rule === 'syntax' ? 'The program stops here before it starts, because this is not valid code.' : 'This line fails when it runs.') : severity === 'low' ? 'It works, but it is leftover or confusing code.' : 'This code probably does not do what it was meant to do.',
      fix: d.help || 'Read the linked rule for an example of the fix.',
      file: relative(project.root, d.filename), line: d.labels?.at(-1)?.span?.line ?? 0, rule, key: d.message, link: d.url ?? '',
    });
  });
}

async function python(project, signal) {
  const res = await run(path.join(toolDir('ruff'), 'ruff.exe'),
    ['check', '--isolated', '--no-cache', '--select', 'E9,F,B', '--output-format', 'json', '--exit-zero', '--extend-exclude', [...SKIP_DIRS, ...project.ignoredDirs.map((d) => path.join(project.root, d))].join(','), '.'],
    { cwd: project.root, timeoutMs: TIMEOUT, signal });
  const failed = whyFailed(res, TIMEOUT) ?? (res.code !== 0 ? res.stderr.trim().slice(0, 200) : null);
  if (failed) throw new Error(failed);
  return JSON.parse(res.stdout).map((d) => {
    const rule = d.code ?? 'syntax';
    const breaks = /^(E9|F63|F7|F82|syntax|invalid-syntax)/.test(rule);
    return finding({
      area: 'bugs', severity: breaks ? 'high' : 'low',
      title: UNUSED.has(rule) ? 'Unused code left behind' : d.message, details: UNUSED.has(rule) ? d.message : '',
      meaning: breaks ? 'This line fails when it runs.' : 'It works, but it is leftover code or an easy place for a bug.',
      fix: d.fix?.message ?? 'Read the linked rule for an example of the fix.',
      file: relative(project.root, d.filename), line: d.location.row, rule, key: d.message, link: d.url ?? '',
    });
  });
}

export default {
  id: 'bugs', area: 'bugs', label: 'Likely bugs', tools: ['oxlint', 'ruff'],
  async run({ project, signal }) {
    const jobs = [];
    if (has(project, ...JS)) jobs.push(javascript(project, signal));
    if (has(project, '.py')) jobs.push(python(project, signal));
    const others = languages(project).map((l) => l.name).filter((n) => !/JavaScript|Python|HTML/.test(n));
    if (!jobs.length) {
      return others.length
        ? { status: 'skipped', reason: `There is no built-in bug checker for ${others.join(', ')} yet.` }
        : { status: 'na', reason: 'No code to check.' };
    }
    return { status: 'done', findings: (await Promise.all(jobs)).flat(), notes: others.length ? [`Not covered by this check: ${others.join(', ')}.`] : [] };
  },
};
