import { createHash } from 'node:crypto';

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
export const lower = (severity) => SEVERITIES[Math.min(SEVERITIES.indexOf(severity) + 1, SEVERITIES.length - 2)];

/**
 * One problem. `key` tells apart findings of the same rule in the same file. It must not contain a line
 * number, or every edit above a problem would make it look new. `cis` is the rule in the CIS AWS Foundations Benchmark 5.0.
 */
export function finding({ area, severity, title, meaning, fix, details = '', file = '', line = 0, rule, key = '', link = '', cis = '' }) {
  const id = createHash('sha256').update([area, rule, file, key].join('\0')).digest('hex').slice(0, 16);
  return { id, area, severity, title, meaning, fix, details, file, line, rule, link, ...(cis && { cis }) };
}
