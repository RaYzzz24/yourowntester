import path from 'node:path';
import { finding } from '../finding.js';
import { git, isIgnored, relative, SKIP_DIRS } from '../project.js';
import { run, whyFailed } from '../run.js';
import { toolDir } from '../tools.js';

const TIMEOUT = 10 * 60_000;
const nice = (rule) => rule.replaceAll('-', ' ').replace(/\b(api|aws|gcp|pat|jwt)\b/g, (w) => w.toUpperCase());
const isExample = (file) => /(^|\/)(tests?|__tests__|fixtures?|examples?|docs?)\/|\.(test|spec)\.|\.example$|\.md$/i.test(file);

async function gitleaks(args, project, signal) {
  // --redact=100: the key itself never enters this program, so it cannot end up in a report.
  const res = await run(path.join(toolDir('gitleaks'), 'gitleaks.exe'),
    [...args, '-f', 'json', '-r', '-', '--redact=100', '--no-banner', '--no-color', '-l', 'error', '--exit-code', '0', '--max-target-megabytes', '5'],
    { cwd: project.root, timeoutMs: TIMEOUT, signal });
  const failed = whyFailed(res, TIMEOUT) ?? (res.code !== 0 ? `The key scanner failed: ${res.stderr.trim().slice(0, 200)}` : null);
  if (failed) throw new Error(failed);
  return JSON.parse(res.stdout || '[]');
}

// Firebase web keys are meant to be public. The same kind of key for Gemini or Maps is not: others can run up its bill.
const FIREBASE = /firebase|google-?services/i;

/** Decides how serious a key is from where it was found. */
export function judge({ rule, file, where }) {
  if (where === 'ignored') return 'info';
  if (isExample(file)) return 'low';
  if (rule === 'gcp-api-key') return FIREBASE.test(file) ? 'medium' : 'high';
  if (where === 'loose') return 'high';
  return rule === 'generic-api-key' ? 'high' : 'critical';
}

const TEXT = {
  ignored: ['kept out of git', 'It sits in a file git ignores, which is the right place. This is only a reminder that the file is private.', 'Nothing to do. Do not send this file to anyone or upload it.'],
  loose: ['in a file that git does not ignore yet', 'It is not saved in git yet, but the next commit would include it.', 'Move it to a .env file and add that file to .gitignore.'],
  code: ['saved in git', 'Anyone who can see this code, now or later, can use the key.', 'Replace the key at the service it belongs to, since it has to be treated as leaked. Then load the new one from a .env file that git ignores.'],
  history: ['still in git history', 'It was removed from the code, but every older version is still stored in git and can be read.', 'Replace the key at the service it belongs to. Deleting the line does not undo the leak.'],
  plain: ['written in the code', 'Anyone who gets a copy of this folder can use the key.', 'Move it to a .env file and keep that file out of anything you share.'],
};

export default {
  id: 'secrets', area: 'secrets', label: 'Leaked keys and passwords', tools: ['gitleaks'], security: true,
  async run({ project, options, signal }) {
    const [inFolder, inGit] = await Promise.all([
      gitleaks(['dir', '.'], project, signal),
      project.isGit && !options?.repo ? gitleaks(['git', '.', '--log-opts=--no-textconv --no-ext-diff --full-history --all -- .'], project, signal) : [],
    ]);
    const inside = (f) => f.startsWith(project.gitPrefix);
    const past = inGit.filter((r) => inside(r.File)).map((r) => ({ ...r, File: r.File.slice(project.gitPrefix.length) }));
    const current = inFolder.map((r) => ({ ...r, File: relative(project.root, r.File) }))
      .filter((r) => !r.File.split('/').some((d) => SKIP_DIRS.has(d)) && !project.ignoredDirs.some((d) => r.File.startsWith(`${d}/`)));

    let tracked = new Set();
    let ignored = new Set();
    if (project.isGit) {
      const list = await git(project.root, ['ls-files', '-z']);
      if (list.code !== 0) return { status: 'failed', reason: 'Git could not list the files it stores.' };
      tracked = new Set(list.stdout.split('\0'));
      const names = [...new Set(current.map((r) => r.File))];
      if (names.length) {
        const res = await git(project.root, ['check-ignore', '-z', '--stdin'], { input: names.join('\0') });
        ignored = new Set(res.stdout.split('\0'));
      }
    }

    const findings = new Map();
    const add = (r, where) => {
      const severity = judge({ rule: r.RuleID, file: r.File, where });
      const [place, meaning, fix] = TEXT[where];
      const google = r.RuleID === 'gcp-api-key' && where !== 'ignored' && FIREBASE.test(r.File);
      const f = finding({
        area: 'secrets', severity,
        title: `A key or password (${nice(r.RuleID)}) is ${place}`,
        meaning: google ? 'A Firebase web key is visible to users by design. It is only safe when limited to your own site or app.' : r.RuleID === 'gcp-api-key' && where !== 'ignored' ? `${meaning} If it is a Gemini or Maps key, others can use it at your cost.` : meaning,
        fix: google ? 'In Google Cloud Console, limit this key to your site and to the services it needs. If it is used on a server, replace it and move it to .env.' : fix,
        details: where === 'history' ? `First seen in commit ${r.Commit.slice(0, 8)}.` : '',
        file: r.File, line: r.StartLine, rule: r.RuleID, key: where,
      });
      if (!findings.has(f.id)) findings.set(f.id, f);
    };
    const stillThere = new Set(current.map((r) => `${r.RuleID}|${r.File}`));
    for (const r of current) {
      if (!project.isGit) add(r, /(^|\/)\.env/.test(r.File) || isIgnored(project, r.File) ? 'ignored' : 'plain');
      else if (tracked.has(r.File)) add(r, 'code');
      else add(r, ignored.has(r.File) ? 'ignored' : 'loose');
    }
    for (const r of past) if (!(stillThere.has(`${r.RuleID}|${r.File}`) && tracked.has(r.File))) add(r, 'history');
    return {
      status: 'done', findings: [...findings.values()],
      notes: [options?.repo ? 'Read the newest version, not the older ones.' : project.isGit ? 'Read the files and the whole git history.' : 'Read the files. This folder has no git history.', ...project.notes],
    };
  },
};
