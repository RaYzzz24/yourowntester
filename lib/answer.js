const FREE = /^(MIT|MIT-0|ISC|0BSD|BSD-[\w-]+|Apache-2\.0|Unlicense|CC0-1\.0|Zlib|BSL-1\.0|WTFPL|BlueOak-1\.0\.0|PostgreSQL|Python-2\.0|Artistic-2\.0|NCSA)$/i;
const OWN_FILES = /^(LGPL|MPL|EPL|CDDL)-/i;
const SHARE = /^(A?GPL|EUPL|OSL)-/i;
const YEAR = 365 * 86_400_000;
const date = (iso) => new Date(iso).toLocaleDateString('en-GB', { month: 'long', year: 'numeric' });
const count = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function licence(id) {
  if (!id || id === 'UNLICENSED' || id === 'NONE') return ['care', 'No, there is no licence', 'Without one, the author keeps all rights. You can read the code, but you need their permission to use it.'];
  if (FREE.test(id)) return ['ok', 'Yes', `The ${id} licence lets you use it, also in something you sell. Keep the licence text with it.`];
  if (OWN_FILES.test(id)) return ['ok', 'Yes, with one rule', `Under ${id}, you must share your changes to its own files. Your other code stays yours.`];
  if (SHARE.test(id)) return ['care', 'Only if you share your code too', `Under ${id}, a project that includes this code must be shared under the same licence${/^AGPL/i.test(id) ? ', also when people only use it over the internet' : ' when you give it to others'}.`];
  return ['care', 'Read its licence first', id === 'NOASSERTION' ? 'It has a licence, but not a standard one, so this check cannot tell what it allows.' : `Its licence is "${String(id).slice(0, 60)}", which this check does not know.`];
}

function importing({ kind, package: name, npm }) {
  if (kind === 'npm') {
    if (npm === 'same') return ['ok', 'From npm', `It is on npm as "${name}". The npm copy can differ from the code checked here.`, `npm install ${name}`];
    if (npm === 'other') return ['care', 'Not by its npm name', `npm has a package called "${name}" that does not point to this repo, so it may be something else. Do not install it by name.`];
    if (npm === 'none') return ['ok', 'Only from GitHub', `It is set up as a package called "${name}", but it is not on npm.`];
    return ['unknown', 'Probably from npm', `It is set up as a package called "${name}", but npm did not answer.`];
  }
  if (kind === 'several') return ['ok', 'One part at a time', 'It holds several packages. Look in its README for the one you need.'];
  if (kind !== 'app') return ['ok', `As a ${kind} package`, `Its README has the exact name.`];
  return ['ok', 'Not as a package', 'It is a complete project, so you would run it or copy parts of it instead of installing it.'];
}

/** Answers "is it safe for me, and may I import it?" from the facts and the problems that still count. */
export function answer({ facts }, checks, findings, now = Date.now()) {
  const state = (id) => checks.find((c) => c.id === id)?.status;
  const has = (area, ...severities) => findings.filter((f) => f.area === area && severities.includes(f.severity));
  const known = findings.filter((f) => f.rule.startsWith('malicious:')).length;
  const bad = has('trust', 'critical', 'high').length;
  const odd = has('trust', 'medium').length;
  const holes = has('packages', 'critical', 'high').length - known;
  const rows = [];
  const add = (key, question, [level, short, detail, command = ''], area = '') => rows.push({ key, question, level, short, detail, command, area });

  add('harm', 'Does it look harmful?', state('trust') !== 'done' ? ['unknown', 'Could not check', 'The check for harmful code did not finish.']
    : !bad && known ? ['stop', 'Yes', 'It brings a package that is reported as harmful.']
    : bad ? ['stop', 'Yes', `${count(bad, 'strong warning sign')}. Read ${bad === 1 ? 'it' : 'them'} below before you run anything.`]
    : odd ? ['care', 'Maybe', `${count(odd, 'thing')} to look at first. Honest projects can have ${odd === 1 ? 'this' : 'these'} too.`]
    : ['ok', 'No signs of it', 'Nothing hidden, nothing that starts by itself, and no known harmful packages.'], 'trust');
  add('packages', 'Are the packages it brings safe?', state('packages') === 'failed' ? ['unknown', 'Could not check', 'The package check did not finish.']
    : known ? ['stop', 'No', `${count(known, 'package')} it brings ${known === 1 ? 'is' : 'are'} reported as harmful.`]
    : holes ? ['care', 'Not all of them', `${count(holes, 'package')} with serious known security problems. An update may fix ${holes === 1 ? 'it' : 'them'}.`]
    : state('packages') === 'done' ? ['ok', 'Yes', 'No serious known problems.']
    : state('packages') === 'skipped' && facts.needs !== 0 ? ['care', 'Not checked', 'It does not say which exact versions it uses.']
    : ['ok', 'It brings none', 'It works without other packages.'], 'packages');
  add('licence', 'Are you allowed to use it?', facts.asked || facts.licence ? licence(facts.licence) : ['unknown', 'Could not check', 'GitHub did not answer. Look for a file called LICENSE.']);
  add('import', 'How can you import it?', importing(facts.add));
  const [age, still] = [now - Date.parse(facts.created), now - Date.parse(facts.changed)];
  const stars = `${count(facts.stars, 'star')} on GitHub.`;
  add('care', 'Is someone looking after it?', !facts.asked ? ['unknown', 'Could not check', 'GitHub did not answer. Try again in an hour.']
    : facts.archived ? ['care', 'No', `Its owner closed it. New security problems will not be fixed. ${stars}`]
    : still > 2 * YEAR ? ['care', 'Probably not', `The last change was in ${date(facts.changed)}. ${stars}`]
    : age < 60 * 86_400_000 ? ['care', 'Too new to tell', `It was created in ${date(facts.created)}. ${stars}`]
    : ['ok', 'Yes', `The last change was in ${date(facts.changed)}. ${stars}`]);

  const level = (l) => rows.some((r) => r.level === l);
  const unfinished = ['trust', 'packages', 'code'].some((id) => state(id) === 'failed') || state('trust') !== 'done';
  const verdict = level('stop') ? 'stop' : unfinished ? 'unknown' : level('care') ? 'care' : 'ok';
  return { verdict, answers: rows };
}
