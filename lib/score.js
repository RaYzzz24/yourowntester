import { answer } from './answer.js';
import { SEVERITIES } from './finding.js';

// How much each area matters to the overall score. Areas that were not checked are left out of the average.
export const AREAS = {
  trust: { label: 'Warning signs', weight: 25 }, // only for repos from the internet
  secrets: { label: 'Leaked keys', weight: 20 },
  code: { label: 'Unsafe code', weight: 25 },
  packages: { label: 'Vulnerable packages', weight: 20 },
  bugs: { label: 'Likely bugs', weight: 15 },
  own: { label: 'Own tests', weight: 10 },
  live: { label: 'Running app', weight: 10 },
  access: { label: 'Who can sign in', weight: 30 }, // this and the next three are only for AWS accounts
  ports: { label: 'Servers and ports', weight: 25 },
  storage: { label: 'Public data', weight: 25 },
  waste: { label: 'Paid for but unused', weight: 10 },
};
const COST = { critical: 40, high: 20, medium: 6, low: 1.5, info: 0 };
const CAP = { critical: 49, high: 79 };
const SECURITY = ['trust', 'secrets', 'code', 'packages', 'access', 'ports', 'storage'];

/** Points one area loses. Each repeat of a rule costs half the one before, so repeats never cost more than two. */
export function cost(findings) {
  const byRule = new Map();
  for (const f of findings) byRule.set(f.rule, [...(byRule.get(f.rule) ?? []), COST[f.severity]]);
  let total = 0;
  for (const costs of byRule.values()) costs.sort((a, b) => b - a).forEach((c, i) => { total += c / 2 ** i; });
  return total;
}

/** checks: [{ area, status: 'done' | 'failed' | 'skipped' | 'na' }] */
export function score(checks, findings) {
  const areas = {};
  for (const [area, { label, weight }] of Object.entries(AREAS)) {
    const check = checks.find((c) => c.area === area);
    const own = findings.filter((f) => f.area === area);
    const lost = cost(own);
    areas[area] = {
      label, weight, status: check?.status ?? 'na', reason: check?.reason ?? '',
      score: check?.status === 'done' ? Math.max(0, Math.round(100 - lost)) : null,
      lost: Math.round(lost * 10) / 10,
      counts: Object.fromEntries(SEVERITIES.map((s) => [s, own.filter((f) => f.severity === s).length])),
    };
  }
  const done = Object.values(areas).filter((a) => a.score !== null);
  const incomplete = SECURITY.filter((a) => ['failed', 'skipped'].includes(areas[a].status));
  const notChecked = Object.keys(areas).filter((a) => ['failed', 'skipped'].includes(areas[a].status));
  const weight = done.reduce((n, a) => n + a.weight, 0);
  if (!weight) return { areas, overall: null, grade: 'Incomplete', incomplete, notChecked, cappedBy: null };

  let overall = Math.round(done.reduce((n, a) => n + a.score * a.weight, 0) / weight);
  let cappedBy = null;
  for (const severity of ['high', 'critical']) {
    if (findings.some((f) => f.severity === severity) && overall > CAP[severity]) {
      overall = CAP[severity];
      cappedBy = severity;
    }
  }
  if (incomplete.length) return { areas, overall: null, partial: overall, grade: 'Incomplete', incomplete, notChecked, cappedBy };
  const grade = overall >= 90 ? 'Healthy' : overall >= 80 ? 'Mostly healthy' : overall >= 50 ? 'Needs work' : 'At risk';
  return { areas, overall, grade, incomplete, notChecked, cappedBy };
}

/** Marks what the user called a false alarm and scores the rest. */
export function applyIgnored(report, ignored) {
  const findings = report.findings.map(({ ignored: _, ...f }) => (ignored.includes(f.id) ? { ...f, ignored: true } : f));
  const counted = findings.filter((f) => !f.ignored);
  return { ...report, findings, ...score(report.checks, counted), ...(report.repo && { repo: { ...report.repo, ...answer(report.repo, report.checks, counted) } }) };
}

/**
 * Compares with the last run. A problem only counts as fixed when the check that found it finished this
 * time, otherwise a crashed scanner would look like progress.
 */
export function compare(now, before, checks) {
  if (!before) return null;
  const finished = new Set(checks.filter((c) => c.status === 'done' || c.status === 'na').map((c) => c.area));
  const finishedBefore = new Set(before.checks.filter((c) => c.status === 'done').map((c) => c.area));
  const old = new Map(before.findings.map((f) => [f.id, f]));
  const current = new Set(now.map((f) => f.id));
  return {
    since: before.finishedAt,
    added: now.filter((f) => !old.has(f.id) && f.severity !== 'info' && finishedBefore.has(f.area)).map((f) => f.id),
    fixed: before.findings.filter((f) => !f.ignored && !current.has(f.id) && f.severity !== 'info' && finished.has(f.area)),
  };
}
