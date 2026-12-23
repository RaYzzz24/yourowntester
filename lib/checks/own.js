import { existsSync } from 'node:fs';
import path from 'node:path';
import { finding } from '../finding.js';
import { has } from '../project.js';
import { run, whyFailed } from '../run.js';
import { scrub } from '../scrub.js';

const TIMEOUT = 5 * 60_000;
const NPM = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');
const CHANGES_FILES = /--(fix|write|update)\b|\bfix\b|\s-[wu]\b/i;
const NEVER_ENDS = /--watch(?!=false|All=false)|\bnodemon\b/i;
const PLACEHOLDER = /no tests? (specified|configured|yet)|^\s*(echo\b[^&|]*|exit 0|true)\s*$/i;

// "npx eslint" would otherwise quietly download a missing tool.
const NO_DOWNLOADS = { npm_config_yes: 'false', npm_config_offline: 'true' };

const NOT_INSTALLED = /is not recognized as an internal or external command|ENOTCACHED|could not determine executable to run/;

const KINDS = {
  test: { severity: 'high', title: 'tests fail', meaning: 'The project\'s own tests say something is broken.' },
  typecheck: { severity: 'medium', title: 'type check fails', meaning: 'Values are used in ways that do not match their types, which often means a real bug.' },
  lint: { severity: 'low', title: 'lint check fails', meaning: 'The project breaks its own code rules.' },
  build: { severity: 'high', title: 'build fails', meaning: 'The project cannot be packaged for release right now.' },
};

/** Returns why a script must not be run, or null when it is safe to run. */
export function whySkip(scripts, name) {
  const all = [`pre${name}`, name, `post${name}`].map((n) => scripts[n]).filter(Boolean);
  if (PLACEHOLDER.test(scripts[name])) return 'placeholder';
  const nested = all.flatMap((s) => [...s.matchAll(/npm (?:run |run-script )?([\w:-]+)/g)].map((m) => scripts[m[1]]).filter(Boolean));
  if ([...all, ...nested].some((s) => CHANGES_FILES.test(s))) return 'it changes project files';
  if ([...all, ...nested].some((s) => NEVER_ENDS.test(s))) return 'it never finishes on its own';
  return null;
}

export default {
  id: 'own', area: 'own', label: 'The project\'s own tests', tools: [], after: true,
  async run({ project, options, signal, progress }) {
    const findings = [];
    const notes = [];
    let ran = 0;
    let hasTests = false;
    let blocked = '';

    const attempt = async (kind, where, file, args, cwd, script, okCodes = [0]) => {
      progress(`Running ${kind}${where ? ` in ${where}` : ''}`);
      const res = await run(file, args, { cwd, timeoutMs: TIMEOUT, signal, env: { CI: '1', NO_COLOR: '1', FORCE_COLOR: '0', PYTHONDONTWRITEBYTECODE: '1', ...NO_DOWNLOADS } });
      const failed = whyFailed(res, TIMEOUT);
      if (failed) {
        blocked = `${script}${where ? ` in ${where}` : ''}: ${failed}`;
        notes.push(blocked);
        return res;
      }
      if (res.code !== 0 && NOT_INSTALLED.test(res.stdout + res.stderr)) {
        blocked = `"${script}"${where ? ` in ${where}` : ''} was not run because the program it needs is not installed.`;
        notes.push(blocked);
        return res;
      }
      ran++;
      if (okCodes.includes(res.code)) return res;
      const k = KINDS[kind];
      findings.push(finding({
        area: 'own', severity: k.severity, title: `The ${k.title}${where ? ` in ${where}` : ''}`, meaning: k.meaning,
        fix: `Run "${script}"${where ? ` in ${where}` : ''} and fix what it reports. The end of its output is below.`,
        details: scrub(`${res.stdout}\n${res.stderr}`).trim().slice(-3000), file: where, rule: `own-${kind}`, key: script,
      }));
      return res;
    };

    for (const pkg of project.packages) {
      const scripts = pkg.json.scripts ?? {};
      const names = ['test', scripts.typecheck ? 'typecheck' : 'type-check', 'lint', ...(options.build ? ['build'] : [])].filter((n) => scripts[n]);
      for (const name of names) {
        const kind = name === 'type-check' ? 'typecheck' : name;
        const skip = whySkip(scripts, name);
        const where = pkg.dir;
        if (skip === 'placeholder') continue;
        if (name === 'test') hasTests = true;
        if (!options.runScripts) continue;
        if (skip) {
          notes.push(`"npm run ${name}"${where ? ` in ${where}` : ''} was not run because ${skip}.`);
          continue;
        }
        const needs = Object.keys({ ...pkg.json.dependencies, ...pkg.json.devDependencies }).length > 0;
        if (needs && !existsSync(path.join(project.root, where, 'node_modules')) && !existsSync(path.join(project.root, 'node_modules'))) {
          blocked = `"npm run ${name}"${where ? ` in ${where}` : ''} was not run because its packages are not installed.`;
          notes.push(blocked);
          continue;
        }
        await attempt(kind, where, process.execPath, [NPM, 'run', name], path.join(project.root, where), `npm run ${name}`);
      }
    }

    if (has(project, '.py') && project.files.some((f) => /(^|\/)(test_[^/]*|[^/]*_test)\.py$/.test(f))) {
      hasTests = true;
      if (options.runScripts) {
        const venv = ['.venv', 'venv'].map((d) => path.join(project.root, d, 'Scripts', 'python.exe')).find(existsSync) ?? 'python';
        const probe = await run(venv, ['-c', 'import pytest'], { cwd: project.root, timeoutMs: 30_000, signal });
        if (probe.code === 0) await attempt('test', '', venv, ['-m', 'pytest', '-q', '-p', 'no:cacheprovider'], project.root, 'python -m pytest', [0, 5]);
        else notes.push(blocked = 'The Python tests were not run because pytest is not installed.');
      }
    }

    const dotnetTests = project.manifests.filter((m) => /tests?\.csproj$/i.test(m));
    if (dotnetTests.length) {
      hasTests = true;
      if (options.runScripts && options.build) {
        for (const m of dotnetTests) await attempt('test', path.posix.dirname(m), 'dotnet', ['test', path.join(project.root, m), '--nologo'], project.root, 'dotnet test');
      } else notes.push(blocked = 'The .NET tests were not run. They need the "Also build" option, because testing builds the project.');
    }

    if (!hasTests) {
      findings.push(finding({
        area: 'own', severity: 'medium', title: 'This project has no automated tests',
        meaning: 'Nothing checks that features still work after a change, so bugs are found by users.',
        fix: 'Start with one test for the most important thing the project does, such as signing in or scoring.', rule: 'no-tests',
      }));
      return { status: 'done', findings, notes };
    }
    if (!options.runScripts) return { status: 'skipped', reason: 'You have not allowed this project\'s own scripts to run.', findings, notes };
    if (!ran) return { status: 'skipped', reason: blocked || notes[0] || 'None of the project\'s checks could be run.', findings, notes };
    return { status: 'done', findings, notes };
  },
};
