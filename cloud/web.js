import { readFileSync } from 'node:fs';
import path from 'node:path';
import { checkAws } from '../lib/aws.js';
import { ID, projectId as idOf, RUN, Store } from '../lib/store.js';
import { sampleAccount } from './sample-account.js';
import { SignInError } from './sign-in.js';

const file = (name) => readFileSync(path.join(import.meta.dirname, '..', 'public', name), 'utf8');
const FILES = {
  '/': [file('index.html').replace('<html ', '<html data-cloud '), 'text/html; charset=utf-8'],
  '/style.css': [file('style.css'), 'text/css; charset=utf-8'],
  '/app.js': [file('app.js'), 'text/javascript; charset=utf-8'],
  '/icon.svg': [file('icon.svg'), 'image/svg+xml'],
};
const HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer', 'cache-control': 'no-store',
};
const COOKIE = '__Host-checkup';
const reply = (statusCode, value, more) => ({ statusCode, headers: { ...HEADERS, 'content-type': 'application/json' }, body: JSON.stringify(value), ...more });
const cookie = (value, seconds) => [`${COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${seconds}`];
const isText = (...values) => values.every((v) => typeof v === 'string' && v.length > 0 && v.length < 3000);

class UserError extends Error {}

/** The made-up reports that visitors see at /demo: yesterday's, and today's with one problem fixed and one new. The dates are fixed, so links keep working on every copy of this program. */
async function makeDemo() {
  const kept = new Map();
  const store = new Store({ read: async (id, name) => kept.get(`${id}/${name}`) ?? null, write: async (id, name, value) => { kept.set(`${id}/${name}`, value); }, ids: async () => [...kept.keys()].filter((k) => k.endsWith('/project')).map((k) => k.split('/')[0]) });
  const yesterday = (name, region, input) => (name === 'ListMFADevices' && input.UserName === 'admin' ? { MFADevices: [] } : name === 'DescribeLoadBalancers' ? {} : undefined);
  for (const [finishedAt, change] of [['2026-12-25T03:17:00.000Z', yesterday], ['2026-12-26T03:17:00.000Z']]) {
    await store.save({ ...await checkAws({ connect: sampleAccount({ change }), name: 'Sample AWS account', latest: (folder) => store.latest(idOf(folder)) }), finishedAt });
  }
  return store;
}

/** Runs a check and keeps the report. */
export async function checkAndSave(store, check = checkAws) {
  return store.save(await check({ latest: (folder) => store.latest(idOf(folder)) }));
}

/** Answers requests to the function's web address. */
export function createWeb({ store, auth, check = checkAws }) {
  let demo;

  const reports = {
    'GET /api/projects': async (from) => ({ projects: await from.projects() }),
    async run(from, id, runId) {
      const report = ID.test(id) && (runId === 'latest' ? await from.latest(id) : RUN.test(runId) && await from.run(id, runId));
      return report ? reply(200, { report, project: await from.project(id) }) : reply(404, { error: 'That report does not exist.' });
    },
  };
  const actions = {
    'POST /api/aws': async () => { const { projectId, runId } = await checkAndSave(store, check).catch((e) => { throw e.cause ? new UserError(e.message) : e; }); return { projectId, runId }; },
    'POST /api/ignore': async ({ projectId, runId, ids, on }) => {
      if (!isText(projectId, runId) || !ID.test(projectId) || !RUN.test(runId) || !Array.isArray(ids) || !await store.run(projectId, runId)) throw new UserError('That report no longer exists.');
      await store.ignore(projectId, runId, ids, on === true);
      return {};
    },
  };

  async function answer(event) {
    const { http: { method }, domainName } = event.requestContext;
    const isDemo = /^\/demo(\/|$)/.test(event.rawPath);
    const pathname = isDemo ? event.rawPath.slice(5) || '/' : event.rawPath;
    if (method === 'GET' && FILES[pathname]) return { statusCode: 200, headers: { ...HEADERS, 'content-type': FILES[pathname][1] }, body: FILES[pathname][0] };

    const wanted = method === 'GET' && /^\/api\/runs\/([^/]+)\/([^/]+)$/.exec(pathname);
    const name = `${method} ${pathname}`;
    if (isDemo) {
      const from = await (demo ??= makeDemo());
      if (wanted) return reports.run(from, wanted[1], wanted[2]);
      if (name === 'GET /api/projects') return reply(200, await reports[name](from));
      return reply(400, { error: 'This is a demo with made-up data, so nothing can be changed here.' });
    }

    let body = {};
    if (method === 'POST') {
      // Together with the SameSite cookie, this stops other websites from acting for you.
      if (event.headers.origin !== `https://${domainName}` || !event.headers['content-type']?.startsWith('application/json')) return reply(403, { error: 'Not allowed.' });
      const text = event.isBase64Encoded ? Buffer.from(event.body ?? '', 'base64').toString() : event.body ?? '';
      if (text.length > 500_000) return reply(413, { error: 'Too much data.' });
      try { body = JSON.parse(text || '{}') ?? {}; } catch { return reply(400, { error: 'Unreadable request.' }); }
    }
    if (name === 'POST /api/sign-in') {
      const { email, password, session } = body;
      if (!isText(email, password) || (session !== undefined && !isText(session))) throw new UserError('Enter your email and password.');
      const r = session ? await auth.choosePassword(email, password, session) : await auth.signIn(email, password);
      return r.token ? reply(200, {}, { cookies: cookie(r.token, r.seconds) }) : reply(200, { session: r.session });
    }
    if (name === 'POST /api/sign-out') return reply(200, {}, { cookies: cookie('', 0) });

    const token = event.cookies?.find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
    if (!token || !await auth.isSignedIn(token)) return reply(401, { error: 'Sign in first.' });
    if (wanted) return reports.run(store, wanted[1], wanted[2]);
    if (name === 'GET /api/projects') return reply(200, await reports[name](store));
    return actions[name] ? reply(200, await actions[name](body)) : reply(404, { error: 'Not found.' });
  }

  return async (event) => {
    try {
      return await answer(event);
    } catch (e) {
      if (e instanceof UserError || e instanceof SignInError) return reply(400, { error: e.message });
      console.error(e);
      return reply(500, { error: 'Something went wrong. The function\'s log in CloudWatch shows the details.' });
    }
  };
}
