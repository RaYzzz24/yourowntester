import code from './checks/code.js';
import secrets from './checks/secrets.js';
import packages from './checks/packages.js';
import bugs from './checks/bugs.js';
import own from './checks/own.js';
import live from './checks/live.js';
import { inspect, languages } from './project.js';
import { runChecks, waiting } from './run-checks.js';
import { compare, score } from './score.js';

export const CHECKS = [secrets, packages, bugs, code, own, live];

/** Runs every check on a folder. `emit` gets progress; `previous` is the last finished run, if any. */
export async function scan({ folder, options = {}, checks = CHECKS, previous = null, emit = () => {}, signal }) {
  const startedAt = new Date().toISOString();
  emit({ type: 'step', text: 'Looking at the project' });
  const project = await inspect(folder);
  const state = waiting(checks);
  emit({ type: 'project', name: project.name, languages: languages(project), files: project.files.length, checks: state });
  const all = await runChecks({ checks, state, input: { project, options }, emit, signal });
  return {
    folder: project.root, name: project.name, startedAt, finishedAt: new Date().toISOString(),
    files: project.files.length, languages: languages(project),
    options: { build: !!options.build, runScripts: !!options.runScripts, liveUrl: options.liveUrl ?? '' },
    checks: state, findings: all, ...score(state, all), change: compare(all, previous, state),
  };
}
