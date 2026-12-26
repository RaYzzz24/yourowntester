import { SEVERITIES } from './finding.js';
import { install, isInstalled } from './tools.js';

const AT_ONCE = 3;

/** Gives same-looking findings in one file separate ids, in reading order. */
export function separate(findings) {
  const seen = new Map();
  return findings.map((f) => {
    const n = seen.get(f.id) ?? 0;
    seen.set(f.id, n + 1);
    return n ? { ...f, id: `${f.id}-${n}` } : f;
  });
}

export const waiting = (checks) => checks.map((c) => ({ id: c.id, area: c.area, label: c.label, status: 'waiting', reason: '', notes: [], seconds: 0 }));

/** Runs the checks, keeps `state` up to date and returns the findings, worst first. `input` is handed to each check. */
export async function runChecks({ checks, state, input, emit, signal }) {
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
      const result = await check.run({ ...input, signal, progress: (reason) => update({ reason }) });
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
  return separate(findings.sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line)).sort((a, b) => rank(a) - rank(b));
}
