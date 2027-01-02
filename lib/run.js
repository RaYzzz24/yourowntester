import { spawn, execFile } from 'node:child_process';
import path from 'node:path';

const MAX_OUTPUT = 64 * 1024 * 1024;
// A checked folder's .git/config can name programs for git to start. These settings, passed to git and to every
// scanner that calls git, win over that file.
const NO_GIT_PROGRAMS = {
  GIT_CONFIG_COUNT: '2', GIT_CONFIG_KEY_0: 'core.fsmonitor', GIT_CONFIG_VALUE_0: 'false',
  GIT_CONFIG_KEY_1: 'log.showSignature', GIT_CONFIG_VALUE_1: 'false',
  GIT_NO_LAZY_FETCH: '1', // a partial clone would otherwise download, with whatever program its config names
};
// npm ships beside node.exe. Running its script with node needs no shell and no npm.cmd.
export const NPM = path.join(path.dirname(process.execPath), 'node_modules', 'npm', 'bin', 'npm-cli.js');

// Windows does not kill grandchildren (npm -> node -> tests), so the whole tree is stopped by pid.
function killTree(pid) {
  return new Promise((done) => execFile('taskkill', ['/pid', String(pid), '/T', '/F'], () => done()));
}

/**
 * Runs a program without a shell. Never throws: the caller reads code / timedOut / error.
 * Output past MAX_OUTPUT stops the program, because half a JSON report is not a result.
 */
export function run(file, args, { cwd, timeoutMs = 120_000, env, input, signal } = {}) {
  return new Promise((resolve) => {
    const child = spawn(file, args, {
      cwd,
      env: { ...process.env, ...NO_GIT_PROGRAMS, ...env },
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    const out = [];
    const err = [];
    let size = 0;
    let stopped = null;

    const stop = (why) => {
      if (stopped) return;
      stopped = why;
      if (child.pid) killTree(child.pid);
    };
    const collect = (list) => (chunk) => {
      size += chunk.length;
      if (size > MAX_OUTPUT) return stop('output');
      list.push(chunk);
    };
    const timer = setTimeout(() => stop('timeout'), timeoutMs);
    const onAbort = () => stop('cancelled');
    if (signal?.aborted) onAbort();
    signal?.addEventListener('abort', onAbort, { once: true });

    child.stdout.on('data', collect(out));
    child.stderr.on('data', collect(err));
    child.stdin.on('error', () => {}); // the program may exit before reading its input
    child.stdin.end(input);

    let finished = false;
    const finish = (code, error) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      resolve({
        code,
        error,
        timedOut: stopped === 'timeout',
        cancelled: stopped === 'cancelled',
        tooMuchOutput: stopped === 'output',
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: Buffer.concat(err).toString('utf8'),
      });
    };
    child.on('error', (e) => finish(null, e.message));
    child.on('close', (code) => finish(code, null));
  });
}

/** A short reason a program did not give a usable result, or null when it ran to the end. */
export function whyFailed(result, timeoutMs) {
  if (result.cancelled) return 'Stopped by you.';
  if (result.timedOut) return `Stopped after ${Math.round(timeoutMs / 1000)} seconds without finishing.`;
  if (result.tooMuchOutput) return 'Stopped because it printed too much output.';
  if (result.error) return `Could not start: ${result.error}`;
  return null;
}
