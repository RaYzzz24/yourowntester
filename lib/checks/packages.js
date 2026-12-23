import path from 'node:path';
import { finding, lower, SEVERITIES } from '../finding.js';
import { isIgnored, isSideFile, relative, SKIP_DIRS } from '../project.js';
import { run, whyFailed } from '../run.js';
import { toolDir } from '../tools.js';

const TIMEOUT = 5 * 60_000;
const WORDS = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };
const fromScore = (n) => (n >= 9 ? 'critical' : n >= 7 ? 'high' : n >= 4 ? 'medium' : 'low');

// OSV gives reported malware an id that starts with MAL, but no severity.
const isMalware = (pkg) => pkg.vulnerabilities?.some((v) => [v.id, ...(v.aliases ?? [])].some((id) => /^MAL-/.test(id)));

export function worst(pkg) {
  if (isMalware(pkg)) return 'critical';
  const all = [
    ...(pkg.groups ?? []).map((g) => (g.max_severity ? fromScore(Number(g.max_severity)) : null)),
    ...(pkg.vulnerabilities ?? []).map((v) => WORDS[v.database_specific?.severity?.toUpperCase()]),
  ].filter(Boolean);
  // A known problem without a rating still counts as medium.
  return all.sort((a, b) => SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b))[0] ?? 'medium';
}

const parts = (v) => v.split(/[.+-]/).map((n) => Number.parseInt(n, 10) || 0);
const newer = (a, b) => {
  const [x, y] = [parts(a), parts(b)];
  for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) > (y[i] ?? 0);
  return false;
};

/** The lowest version that fixes every problem, or '' when at least one has no fix yet. */
export function fixedIn(pkg) {
  let best = '';
  for (const v of pkg.vulnerabilities ?? []) {
    const fixes = (v.affected ?? []).filter((a) => a.package?.name === pkg.package.name)
      .flatMap((a) => a.ranges ?? []).filter((r) => r.type !== 'GIT').flatMap((r) => r.events ?? [])
      .map((e) => e.fixed).filter((f) => f && newer(f, pkg.package.version));
    if (!fixes.length) return '';
    const lowest = fixes.reduce((a, b) => (newer(a, b) ? b : a));
    if (!best || newer(lowest, best)) best = lowest;
  }
  return best;
}

export default {
  id: 'packages', area: 'packages', label: 'Vulnerable packages', tools: ['osv-scanner'], security: true,
  async run({ project, options, signal }) {
    if (!project.manifests.length) return { status: 'na', reason: 'This project uses no packages.' };
    const res = await run(path.join(toolDir('osv-scanner'), 'osv-scanner.exe'),
      ['scan', 'source', '-r', ...(options?.repo ? ['--no-ignore'] : []), '--format', 'json', '--verbosity', 'error', '.'], { cwd: project.root, timeoutMs: TIMEOUT, signal });
    const failed = whyFailed(res, TIMEOUT);
    if (failed) return { status: 'failed', reason: failed };
    if (res.code === 128) {
      const wants = project.packages.some((p) => Object.keys({ ...p.json.dependencies, ...p.json.devDependencies }).length);
      return wants || project.packages.length === 0
        ? { status: 'skipped', reason: 'No lock file was found, so the exact package versions are unknown. Run "npm install" (or your package tool) once to create it.' }
        : { status: 'na', reason: 'This project uses no packages.' };
    }
    if (res.code !== 0 && res.code !== 1) return { status: 'failed', reason: `Could not check packages. Is the internet working? ${res.stderr.trim().slice(0, 200)}` };
    let report;
    try {
      report = JSON.parse(res.stdout);
    } catch {
      return { status: 'failed', reason: 'The package scanner gave an unreadable answer.' };
    }

    const findings = [];
    for (const source of report.results ?? []) {
      const file = relative(project.root, source.source.path);
      if (file.split('/').some((d) => SKIP_DIRS.has(d)) || isIgnored(project, file)) continue;
      for (const pkg of source.packages ?? []) {
        if (!pkg.vulnerabilities?.length) continue;
        const { name, version } = pkg.package;
        const dev = (options?.repo && isSideFile(file)) || (pkg.dependency_groups?.length > 0 && pkg.dependency_groups.every((g) => /dev|test/i.test(g)));
        // Packages for developing a repo are not installed when you import it.
        const severity = isMalware(pkg) || !dev ? worst(pkg) : options?.repo ? lower(lower(worst(pkg))) : lower(worst(pkg));
        const fix = fixedIn(pkg);
        const ids = (pkg.groups ?? []).map((g) => g.aliases?.find((a) => a.startsWith('CVE-')) ?? g.ids[0]);
        findings.push(finding({
          area: 'packages', severity,
          title: isMalware(pkg) ? `${name} ${version} is reported as a harmful package` : `${name} ${version} has ${ids.length} known security ${ids.length === 1 ? 'problem' : 'problems'}`,
          meaning: `${pkg.vulnerabilities[0].summary || 'A published security problem affects this version.'}${dev ? ' It is only used while developing, so the risk is lower.' : ''}`,
          fix: isMalware(pkg) ? `Remove ${name} and do not run the project before that. If it was already installed, change your passwords and keys from another PC.` : fix ? `Update ${name} to ${fix} or newer. If another package brings it in, update that one.` : `No single fixed version is listed for every problem. Update ${name} to the newest version, or replace it.`,
          details: ids.join(', '), file: options?.madeLock && file === 'package-lock.json' ? 'package.json' : file, rule: isMalware(pkg) ? `malicious:${name}` : name, key: version,
          link: `https://osv.dev/vulnerability/${pkg.vulnerabilities[0].id}`,
        }));
      }
    }
    const locked = new Set((report.results ?? []).map((r) => path.posix.dirname(relative(project.root, r.source.path))));
    const unlocked = project.packages.filter((p) => Object.keys(p.json.dependencies ?? {}).length
      && !project.manifests.some((m) => /lock/.test(path.posix.basename(m)) && (path.posix.dirname(m) === (p.dir || '.') || path.posix.dirname(m) === '.')) && !locked.has(p.dir || '.'));
    return { status: 'done', findings, notes: unlocked.map((p) => `No lock file in ${p.dir || 'the main folder'}, so its packages were not checked.`) };
  },
};
