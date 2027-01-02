import { PublishCommand } from '@aws-sdk/client-sns';
import { plural } from '../lib/finding.js';
import { checkAndSave } from './web.js';

const MAX = 50;
const LIMIT = 170_000; // AWS stops this program after 180 seconds (template.yaml), and then it could not send anything

/** The report as a plain email. */
export function email(report) {
  const counted = report.findings.filter((f) => !f.ignored);
  const problems = counted.filter((f) => f.severity !== 'info');
  const notes = counted.filter((f) => f.severity === 'info');
  const gaps = report.checks.filter((c) => c.status !== 'done');
  const lines = (list) => list.slice(0, MAX).flatMap((f) => [`[${f.severity.toUpperCase()}] ${f.title}`, `  ${f.file}${f.details && `: ${f.details}`}`, `  ${f.fix}`, '']).concat(list.length > MAX ? [`And ${list.length - MAX} more.`, ''] : []);
  return {
    Subject: `Checkup for AWS: ${gaps.length ? 'not complete, ' : ''}${plural(problems.length, 'problem')}`,
    Message: [
      report.overall == null ? 'No score, because part of the check did not finish.' : `Score: ${report.overall} out of 100 (${report.grade}).`,
      ...(report.change ? [`Since the last check: ${report.change.added.length} new, ${report.change.fixed.length} fixed.`] : []),
      ...gaps.map((c) => `Not finished: ${c.label}. ${c.reason}`),
      ...report.checks.flatMap((c) => c.notes), '',
      ...(problems.length ? lines(problems) : ['These checks found no problems.', '']),
      ...(notes.length ? ['Good to know:', '', ...lines(notes)] : []),
    ].join('\n'),
  };
}

/** Checks the account, keeps the report and emails it. */
export async function daily({ store, sns, topic, check }) {
  const send = (message) => sns.send(new PublishCommand({ TopicArn: topic, ...message }));
  let report;
  let timer;
  try {
    const tooLong = new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('The check took too long. Part of AWS may not be answering.')), LIMIT); });
    report = await Promise.race([checkAndSave(store, check), tooLong]);
  } catch (e) {
    // Silence would look like "all fine", so a broken check also sends an email.
    await send({ Subject: 'Checkup for AWS could not run', Message: e.message });
    throw e;
  } finally {
    clearTimeout(timer);
  }
  await send(email(report));
}
