import path from 'node:path';
import { finding, SEVERITIES } from '../finding.js';
import { git, isIgnored, relative, SKIP_DIRS } from '../project.js';
import { run, whyFailed } from '../run.js';
import { toolDir } from '../tools.js';

const TIMEOUT = 10 * 60_000;
const RULES = path.join(import.meta.dirname, '..', 'rules');
const nice = (rule) => rule.replaceAll('-', ' ').replace(/\b(api|aws|gcp|pat|jwt)\b/g, (w) => w.toUpperCase());
const isExample = (file) => /(^|\/)(tests?|__tests__|fixtures?|examples?|docs?)\/|\.(test|spec)\.|\.example$|\.md$/i.test(file);

async function gitleaks(args, project, { signal, repo }) {
  // keys.tmpl makes the scanner itself describe each key. The key never enters this program, so it cannot end up in a report.
  const res = await run(path.join(toolDir('gitleaks'), 'gitleaks.exe'),
    [...args, '-f', 'template', '--report-template', path.join(RULES, 'keys.tmpl'), '-r', '-',
      // A project's own settings win. Someone else's repo may not tell the scanner to look away.
      ...(project.files.includes('.gitleaks.toml') && !repo ? [] : ['-c', path.join(RULES, 'keys.toml')]), ...(repo ? ['--ignore-gitleaks-allow'] : []),
       '--no-banner', '--no-color', '-l', 'error', '--exit-code', '0', '--max-target-megabytes', '5'],
    { cwd: project.root, timeoutMs: TIMEOUT, signal });
  const failed = whyFailed(res, TIMEOUT) ?? (res.code !== 0 ? `The key scanner failed: ${res.stderr.trim().slice(0, 200)}` : null);
  if (failed) throw new Error(failed);
  try { return JSON.parse(res.stdout || '[]'); } catch { throw new Error('The key scanner gave an answer that could not be read.'); }
}

// Firebase web keys are meant to be public. The same kind of key for Gemini or Maps is not: others can run up its bill.
const FIREBASE = /firebase|google-?services/i;

/** 'sample' for a made-up key, 'id' for a file fingerprint or id, or null when it may be real. `r` is one row of keys.tmpl. */
export function notAKey(r) {
  if (r.published) return 'sample';
  // Long random text can hold any short word by chance, and a simple database password is still a password.
  if (r.RuleID === 'private-key' || r.RuleID === 'jwt') return null;
  if (r.RuleID === 'database-url-password') return r.words || (r.plainWord && isExample(r.File)) ? 'sample' : null;
  if (r.words || r.kinds <= 5 || (r.sequence && !r.password)) return 'sample';
  if (r.RuleID !== 'generic-api-key') return null;
  if (r.testWord && !r.password) return 'sample';
  if ((r.hex && r.hashName && !r.password) || (r.uuid && !r.secretName)) return 'id';
  return null;
}

// These rules match by shape or by a name nearby. The others only match the exact format of one service's keys.
const LOOSE = new Set(['generic-api-key', 'private-key', 'jwt', 'curl-auth-header', 'curl-auth-user', 'kubernetes-secret-yaml', 'database-url-password']);

/** Decides how serious a key is from what it is and where it was found. `web`: it is the public key of a Firebase app. */
export function judge({ rule, file, where, web = FIREBASE.test(file), testMode = false }) {
  if (where === 'ignored' || where === 'sample' || where === 'id') return 'info';
  if (testMode) return 'low';
  const isWeb = rule === 'gcp-api-key' && web;
  if (isExample(file)) return LOOSE.has(rule) || isWeb ? 'low' : 'medium';
  if (rule === 'gcp-api-key') return isWeb ? 'medium' : 'high';
  if (where === 'loose') return 'high';
  return rule === 'generic-api-key' ? 'high' : 'critical';
}

const TEXT = {
  sample: ['made up', 'It has sample words or a simple pattern, so it is probably not a real key. It does not change the score.', 'Nothing to do if it is a sample. If something really uses it, replace it, because it is easy to guess.'],
  id: ['a file fingerprint or an id', 'It is long and random like a key, but its name says it is not one. It does not change the score.', 'Nothing to do, unless it does open something.'],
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
      gitleaks(['dir', '.'], project, { signal, repo: options?.repo }),
      project.isGit && !options?.repo ? gitleaks(['git', '.', '--log-opts=--no-textconv --no-ext-diff --full-history --all -- .'], project, { signal }) : [],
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

    // A Firebase web key is just as public when it is copied into another file.
    const webKeys = new Set([...current, ...past].filter((r) => r.RuleID === 'gcp-api-key' && FIREBASE.test(r.File)).map((r) => r.print));
    const findings = new Map();
    const add = (r, spot) => {
      const where = spot === 'ignored' ? spot : notAKey(r) ?? spot;
      const web = webKeys.has(r.print);
      const severity = judge({ rule: r.RuleID, file: r.File, where, web, testMode: r.testMode });
      const [place, meaning, fix] = TEXT[where];
      const google = r.RuleID === 'gcp-api-key' && where === spot && where !== 'ignored' && web;
      const f = finding({
        area: 'secrets', severity,
        title: where === 'sample' || where === 'id' ? `What looks like a key (${nice(r.RuleID)}) is probably ${place}` : `A ${r.testMode ? 'test-mode key' : 'key or password'} (${nice(r.RuleID)}) is ${place}`,
        meaning: google ? 'A Firebase web key is visible to users by design. It is only safe when limited to your own site or app.' : r.RuleID === 'gcp-api-key' && where === spot && where !== 'ignored' ? `${meaning} If it is a Gemini or Maps key, others can use it at your cost.` : meaning,
        fix: google ? 'In Google Cloud Console, limit this key to your site and to the services it needs. If it is used on a server, replace it and move it to .env.' : fix,
        details: where === 'history' ? `First seen in commit ${r.Commit.slice(0, 8)}.` : '',
        file: r.File, line: r.StartLine, rule: r.RuleID, key: where,
      });
      // Two keys of one kind in one file are one finding, and the serious one must not hide behind the other.
      const known = findings.get(f.id);
      if (!known || SEVERITIES.indexOf(f.severity) < SEVERITIES.indexOf(known.severity)) findings.set(f.id, f);
    };
    const stillThere = new Set(current.map((r) => `${r.print}|${r.File}`)); // a new key in the same file does not undo the old leak
    for (const r of current) {
      if (!project.isGit) add(r, /(^|\/)\.env/.test(r.File) || isIgnored(project, r.File) ? 'ignored' : 'plain');
      else if (tracked.has(r.File)) add(r, 'code');
      else add(r, ignored.has(r.File) ? 'ignored' : 'loose');
    }
    for (const r of past) if (!(stillThere.has(`${r.print}|${r.File}`) && tracked.has(r.File))) add(r, 'history');
    return {
      status: 'done', findings: [...findings.values()],
      notes: [options?.repo ? 'Read the newest version, not the older ones.' : project.isGit ? 'Read the files and the whole git history.' : 'Read the files. This folder has no git history.', ...project.notes],
    };
  },
};
