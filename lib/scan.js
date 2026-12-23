import code from './checks/code.js';
import secrets from './checks/secrets.js';
import packages from './checks/packages.js';
import bugs from './checks/bugs.js';
import own from './checks/own.js';
import live from './checks/live.js';
import { SEVERITIES } from './finding.js';
import { inspect, languages } from './project.js';
import { compare, score } from './score.js';
import { install, isInstalled } from './tools.js';

const AT_ONCE = 3;
export const CHECKS = [secrets, packages, bugs, code, own, live];

/** Gives same-looking findings in one file separate ids, in reading order. */
export function separate(findings) {
  const seen = new Map();
  return findings.map((f) => {
    const n = seen.get(f.id) ?? 0;
    seen.set(f.id, n + 1);
    return n ? { ...f, id: `${f.id}-${n}` } : f;
  });
}

/** Runs every check on a folder. `emit` gets progress; `previous` is the last finished run, if any. */
export async function scan({ folder, options = {}, checks = CHECKS, previous = null, emit = () => {}, signal }) {
  const startedAt = new Date().toISOString();
  emit({ type: 'step', text: 'Looking at the project' });
  const project = await inspect(folder);
  const state = checks.map((c) => ({ id: c.id, area: c.area, label: c.label, status: 'waiting', reason: '', notes: [], seconds: 0 }));
  emit({ type: 'project', name: project.name, languages: languages(project), files: project.files.length, checks: state });

  const findings = [];
  const runOne = async (check) => {
    const row = state.find((s) => s.id === check.id);
    const update = (change) => { Object.assign(row, change); emit({ type: 'check', check: { ...row } }); };
    const began = Date.now();
    try {
      if (signal?.aborted) throw new Error('Stopped by you.');
      for (const tool of check.tools.filter((t) => !isInstalled(t))) {
        update({ status: 'running', reason: `Downloading ${tool}` });
        await install(tool);
      }
      update({ status: 'running', reason: '' });
      const result = await check.run({ project, options, signal, progress: (reason) => update({ reason }) });
      for (const f of result.findings ?? []) findings.push(f);
      update({ status: result.status, reason: result.reason ?? '', notes: result.notes ?? [], seconds: Math.round((Date.now() - began) / 1000), found: result.findings?.length ?? 0 });
    } catch (e) {
      update({ status: 'failed', reason: e.message, seconds: Math.round((Date.now() - began) / 1000) });
    }
  };

  const queue = checks.filter((c) => !c.after);
  await Promise.all(Array.from({ length: AT_ONCE }, async () => { while (queue.length) await runOne(queue.shift()); }));
  // The project's own tests run alone, so a busy PC does not make them time out.
  for (const check of checks.filter((c) => c.after)) await runOne(check);
  if (signal?.aborted) throw new Error('Stopped by you.');

  const rank = (f) => SEVERITIES.indexOf(f.severity);
  const all = separate(findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)).sort((a, b) => rank(a) - rank(b));
  return {
    folder: project.root, name: project.name, startedAt, finishedAt: new Date().toISOString(),
    files: project.files.length, languages: languages(project),
    options: { build: !!options.build, runScripts: !!options.runScripts, liveUrl: options.liveUrl ?? '' },
    checks: state, findings: all, ...score(state, all), change: compare(all, previous, state),
  };
}
