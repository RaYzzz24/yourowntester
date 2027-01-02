import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { SNSClient } from '@aws-sdk/client-sns';
import { STSClient } from '@aws-sdk/client-sts';
import { CognitoJwtVerifier } from 'aws-jwt-verify';
import { daily, email } from '../cloud/daily.js';
import { sampleAccount } from '../cloud/sample-account.js';
import { sampleTable } from '../cloud/sample-table.js';
import { cognito } from '../cloud/sign-in.js';
import { Table } from '../cloud/table.js';
import { createWeb } from '../cloud/web.js';
import { checkAws } from '../lib/aws.js';
import { judgeRule } from '../lib/checks/aws.js';
import { Store } from '../lib/store.js';

const error = (name) => Object.assign(new Error(name), { name });
const check = (options, more) => checkAws({ connect: sampleAccount(options), ...more });
const area = (r, name) => r.findings.filter((f) => f.area === name).map((f) => `${f.severity} ${f.rule} ${f.file}`).sort();
const template = readFileSync(path.join(import.meta.dirname, '..', 'cloud', 'template.yaml'), 'utf8');

test('firewall rules are judged by what they open to everyone', () => {
  const judge = (FromPort, ToPort = FromPort, more = {}) => judgeRule({ IpProtocol: 'tcp', FromPort, ToPort, IpRanges: [{ CidrIp: '0.0.0.0/0' }], ...more })?.severity ?? 'fine';
  assert.equal(judge(443), 'fine');
  assert.equal(judge(22), 'high');
  assert.equal(judge(3306), 'critical');
  assert.equal(judge(3000, 6000), 'critical'); // hides databases in the middle
  assert.equal(judge(80, 443), 'medium'); // looks like web, but opens 362 more ports
  assert.equal(judge(8080), 'medium');
  assert.equal(judge(0, 65535), 'critical');
  assert.equal(judge(undefined, undefined, { IpProtocol: '-1' }), 'critical');
  assert.equal(judge(22, 22, { IpRanges: [{ CidrIp: '10.0.0.0/8' }] }), 'fine');
  assert.equal(judge(22, 22, { IpRanges: [], Ipv6Ranges: [{ CidrIpv6: '::/0' }] }), 'high');
  assert.equal(judge(-1, -1, { IpProtocol: 'icmp' }), 'fine');
});

test('the sample account gives exactly these problems', async () => {
  const r = await check();
  assert.deepEqual(area(r, 'ports'), ['critical aws-open-database ap-south-1/sg-0b22', 'high aws-open-login ap-south-1/sg-0a11', 'low aws-open-all ap-south-1/sg-0c33', 'medium aws-imdsv1 ap-south-1/i-0running']);
  assert.deepEqual(area(r, 'access'), ['critical aws-root-mfa Account owner (root)', 'medium aws-old-key User deploy-bot', 'medium aws-unused-key User old-intern', 'medium aws-user-mfa User old-intern']);
  assert.deepEqual(area(r, 'storage'), ['critical aws-public-snapshot us-east-1/snap-0shared', 'high aws-public-bucket my-website', 'high aws-public-bucket old-uploads', 'high aws-public-database ap-south-1/student-records']);
  assert.deepEqual(area(r, 'waste'), ['info aws-nat-gateway ap-south-1/nat-0lab', 'info aws-running-database ap-south-1/student-records', 'info aws-running-server ap-south-1/i-0running', 'medium aws-idle-balancer us-east-1/workshop-balancer', 'medium aws-stopped-server ap-south-1/i-0stopped', 'medium aws-unused-address us-east-1/eipalloc-0idle', 'medium aws-unused-disk us-east-1/vol-0left']);
  assert.equal(r.overall, 34);
  assert.match(r.checks.find((c) => c.id === 'waste').notes[0], /\$24\.48/); // 30 GB x 0.08 + 20 GB x 0.10 + 3.65 + 16.425
});

test('it only sends requests that read, and the function may send exactly those', async () => {
  const sent = [];
  await check({ sent });
  for (const name of sent) assert.match(name, /^\w+:(Describe|Get|List)/);
  const allowed = [...template.matchAll(/^\s+- ((?:ec2|elasticloadbalancing|iam|rds|s3):\w+)$/gm)].map((m) => m[1]);
  const needs = { 's3:ListBuckets': 's3:ListAllMyBuckets', 's3:GetPublicAccessBlock': 's3:GetBucketPublicAccessBlock', 's3control:GetPublicAccessBlock': 's3:GetAccountPublicAccessBlock' };
  const wanted = new Set(sent.filter((n) => n !== 'sts:GetCallerIdentity').map((n) => needs[n] ?? n)); // AWS always allows that one
  assert.deepEqual([...wanted].sort(), [...allowed].sort());
});

test('the program may change nothing but its own table, its own email and the off switch', () => {
  const actions = [...new Set(template.matchAll(/\b([a-z0-9]+:(?:[A-Z]\w*\*?|\*))(?=['\],\s])/g).map((m) => m[1]))];
  assert.deepEqual(actions.filter((a) => !/:(Describe|Get|List)\w+$/.test(a)).sort(), ['dynamodb:PutItem', 'dynamodb:Query', 'lambda:InvokeFunction', 'lambda:PutFunctionConcurrency']);
});

test('the limits that keep it free are still there', () => {
  for (const limit of [/BillingMode: PROVISIONED/, /ReadCapacityUnits: 5\n/, /WriteCapacityUnits: 5\n/, /ReservedConcurrentExecutions: !If \[HasCap, !Ref Cap/, /RetentionInDays: 7\n/, /MaximumRetryAttempts: 0\n/, /Period: 3600\n/, /Threshold: 1000\n/, /AlarmActions: \[!GetAtt SwitchOff\.Arn/, /Amount: 1\n/, /AllowAdminCreateUserOnly: true/]) assert.match(template, limit);
});

test('each region is connected to once, so its connections are used again', async () => {
  const places = [];
  const connect = sampleAccount();
  await checkAws({ connect: (region) => { places.push(region); return connect(region); } });
  assert.deepEqual(places.sort(), ['ap-south-1', 'us-east-1']);
});

test('a block on the whole account closes every bucket', async () => {
  const block = { PublicAccessBlockConfiguration: { IgnorePublicAcls: true, RestrictPublicBuckets: true } };
  const r = await check({ change: (name, region, input) => (name === 'GetPublicAccessBlock' && input.AccountId ? block : undefined) });
  assert.deepEqual(area(r, 'storage').filter((x) => x.includes('bucket')), []);
});

test('a region or bucket that cannot be read never looks clean', async () => {
  const region = await check({ change: (name, where) => { if (name === 'DescribeSecurityGroups' && where === 'us-east-1') throw error('UnauthorizedOperation'); } });
  assert.equal(region.overall, null);
  assert.equal(region.grade, 'Incomplete');
  assert.match(region.checks.find((c) => c.id === 'ports').reason, /us-east-1.*template\.yaml/);
  assert.equal(area(region, 'ports').length, 4); // what was found still shows
  const bucket = await check({ change: (name) => { if (name === 'GetBucketAcl') throw error('AccessDenied'); } });
  assert.equal(bucket.overall, null);
});

test('sign-in problems: what counts, and what cannot be read never looks clean', async () => {
  const day = 86_400_000;
  const keys = async (created, used, Status = 'Active') => area(await check({
    change: (name, region, input) => ({
      ListUsers: { Users: [{ UserName: 'x' }] }, GetLoginProfile: { LoginProfile: {} }, ListMFADevices: { MFADevices: [{}] }, GetAccountSummary: { SummaryMap: { AccountMFAEnabled: 1, AccountAccessKeysPresent: 0 } },
      ListAccessKeys: { AccessKeyMetadata: [{ AccessKeyId: 'K1', Status, CreateDate: new Date(Date.now() - created * day) }] },
      GetAccessKeyLastUsed: { AccessKeyLastUsed: used == null ? {} : { LastUsedDate: new Date(Date.now() - used * day) } },
    }[name]),
  }), 'access');
  assert.deepEqual(await keys(89, 1), []);
  assert.deepEqual(await keys(91, 1), ['medium aws-old-key User x']);
  assert.deepEqual(await keys(91, 46), ['medium aws-unused-key User x']); // one problem per key, not two
  assert.deepEqual(await keys(44), []); // new and not used yet
  assert.deepEqual(await keys(46), ['medium aws-unused-key User x']);
  assert.deepEqual(await keys(400, 300, 'Inactive'), []);
  const root = await check({ change: (name) => (name === 'GetAccountSummary' ? { SummaryMap: { AccountMFAEnabled: 1, AccountAccessKeysPresent: 1 } } : undefined) });
  assert.ok(area(root, 'access').includes('critical aws-root-key Account owner (root)'));
  for (const request of ['GetAccountSummary', 'ListUsers', 'GetLoginProfile', 'ListAccessKeys', 'DescribeSnapshots', 'DescribeDBInstances']) {
    const r = await check({ change: (name) => { if (name === request) throw error('AccessDenied'); } });
    assert.equal(r.overall, null, request);
  }
});

test('every page of a long answer is read', async () => {
  const disk = (VolumeId) => ({ VolumeId, Size: 1, VolumeType: 'gp3', State: 'available' });
  const r = await check({ change: (name, region, input) => (name === 'DescribeVolumes' && region === 'us-east-1' ? (input.NextToken ? { Volumes: [disk('vol-2')] } : { Volumes: [disk('vol-1')], NextToken: 'more' }) : undefined) });
  assert.deepEqual(area(r, 'waste').filter((x) => x.includes('disk')), ['medium aws-unused-disk us-east-1/vol-1', 'medium aws-unused-disk us-east-1/vol-2']);
});

test('a missing login is explained in plain words', async () => {
  await assert.rejects(check({ change: () => { throw error('CredentialsProviderError'); } }), /no AWS login here/);
});

// ---------- the cloud website ----------
const POOL = 'ap-south-1_Mine12345';
const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const stranger = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
const b64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
function token(change = {}, key = privateKey, header = { alg: 'RS256', kid: 'k1' }) {
  const now = Math.floor(Date.now() / 1000);
  const text = `${b64(header)}.${b64({ iss: `https://cognito-idp.ap-south-1.amazonaws.com/${POOL}`, client_id: 'site', token_use: 'access', sub: 'me', iat: now, exp: now + 3600, ...change })}`;
  return `${text}.${header.alg === 'none' ? '' : sign('sha256', Buffer.from(text), key).toString('base64url')}`;
}
function site({ change, client } = {}) {
  const verifier = CognitoJwtVerifier.create({ userPoolId: POOL, tokenUse: 'access', clientId: 'site' });
  verifier.cacheJwks({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1', alg: 'RS256', use: 'sig' }] });
  const table = sampleTable();
  const store = new Store(new Table('t', table));
  let checks = 0;
  const web = createWeb({ store, auth: cognito({ clientId: 'site', verifier, client }), check: (o) => { checks += 1; return check({ change }, o); } });
  const ask = async (method, rawPath, { body, as = token(), headers = {} } = {}) => {
    const r = await web({ rawPath, headers: { origin: 'https://me.example', 'content-type': 'application/json', ...headers }, body: body && JSON.stringify(body), cookies: as ? [`__Host-checkup=${as}`] : undefined, requestContext: { domainName: 'me.example', http: { method } } });
    return { ...r, json: r.headers['content-type'] === 'application/json' ? JSON.parse(r.body) : null };
  };
  return { ask, store, table, checks: () => checks };
}

test('without a valid sign-in, nothing can be read, started or changed', async () => {
  const s = site();
  assert.equal((await s.ask('POST', '/api/aws')).statusCode, 200);
  const [{ id, history: [{ runId }] }] = await s.store.projects();
  const bad = {
    none: null, nonsense: 'x', expired: token({ exp: 1000 }), 'other pool': token({ iss: 'https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Other6789' }), 'other app': token({ client_id: 'other' }),
    'id token': token({ token_use: 'id' }), 'signed by someone else': token({}, stranger), unsigned: token({}, privateKey, { alg: 'none', kid: 'k1' }),
  };
  for (const [name, as] of Object.entries(bad)) {
    for (const [method, url, body] of [['GET', '/api/projects'], ['GET', `/api/runs/${id}/latest`], ['GET', `/api/runs/${id}/${runId}`], ['POST', '/api/aws'], ['POST', '/api/ignore', { projectId: id, runId, ids: [], on: true }]]) {
      const r = await s.ask(method, url, { as, body });
      assert.equal(r.statusCode, 401, `${name}: ${method} ${url}`);
      assert.deepEqual(Object.keys(r.json), ['error']);
    }
  }
  assert.equal(s.checks(), 1);
});

test('another website cannot act for you, and odd requests are refused', async () => {
  const s = site();
  assert.equal((await s.ask('POST', '/api/aws', { headers: { origin: 'https://evil.example' } })).statusCode, 403);
  assert.equal((await s.ask('POST', '/api/aws', { headers: { origin: undefined } })).statusCode, 403);
  assert.equal((await s.ask('POST', '/api/aws', { headers: { 'content-type': 'text/plain' } })).statusCode, 403);
  assert.equal((await s.ask('POST', '/api/ignore', { body: { projectId: '../x', runId: 'y', ids: [] } })).statusCode, 400);
  assert.equal((await s.ask('POST', '/api/ignore', { body: { projectId: { a: 1 }, runId: [], ids: 'x' } })).statusCode, 400);
  assert.equal((await s.ask('GET', '/api/runs/project/245b268f3104')).statusCode, 404);
  assert.equal((await s.ask('GET', '/api/toString')).statusCode, 404);
  assert.equal(s.checks(), 0);
});

test('a request that is too big or unreadable is refused before anything runs', async () => {
  const web = createWeb({ store: null, auth: { isSignedIn: async () => true } });
  const post = async (body, more) => (await web({ rawPath: '/api/ignore', headers: { origin: 'https://me.example', 'content-type': 'application/json' }, cookies: ['__Host-checkup=x'], body, requestContext: { domainName: 'me.example', http: { method: 'POST' } }, ...more })).statusCode;
  assert.equal(await post('x'.repeat(500_001)), 413);
  assert.equal(await post(Buffer.from('x'.repeat(500_001)).toString('base64'), { isBase64Encoded: true }), 413);
  assert.equal(await post('{'), 400);
  for (const body of ['null', '5', '[]', '"x"', undefined]) assert.equal(await post(body), 400, body);
});

test('reports are kept in the table, and the next one shows what changed', async () => {
  let fixed = false;
  const s = site({ change: (name, region) => (fixed && name === 'DescribeAddresses' && region === 'us-east-1' ? { Addresses: [] } : undefined) });
  const first = (await s.ask('POST', '/api/aws')).json;
  fixed = true;
  await new Promise((r) => setTimeout(r, 5));
  const second = (await s.ask('POST', '/api/aws')).json;
  assert.equal(first.projectId, second.projectId);
  const { report, project } = (await s.ask('GET', `/api/runs/${second.projectId}/latest`)).json;
  assert.equal(project.history.length, 2);
  assert.deepEqual(report.change.fixed.map((f) => f.rule), ['aws-unused-address']);
  assert.equal(s.table.items.size, 3); // two reports and one list
  const alarm = report.findings.find((f) => f.rule === 'aws-open-database').id;
  assert.equal((await s.ask('POST', '/api/ignore', { body: { ...second, ids: [alarm], on: true } })).statusCode, 200);
  assert.equal((await s.ask('GET', `/api/runs/${second.projectId}/latest`)).json.report.grade, 'At risk');
});

test('signing in: a safe cookie, the first password, and plain errors', async () => {
  let answer;
  const sent = [];
  const s = site({ client: { send: async (c) => { sent.push(c.input); if (answer instanceof Error) throw answer; return answer; } } });
  const go = (body) => s.ask('POST', '/api/sign-in', { as: null, body });
  answer = { ChallengeName: 'NEW_PASSWORD_REQUIRED', Session: 'abc' };
  assert.deepEqual((await go({ email: 'me@example.com', password: 'first' })).json, { session: 'abc' });
  answer = { AuthenticationResult: { AccessToken: token(), ExpiresIn: 28800 } };
  const r = await go({ email: 'me@example.com', password: 'my-own-Password-1', session: 'abc' });
  assert.equal(sent[1].ChallengeResponses.NEW_PASSWORD, 'my-own-Password-1');
  assert.match(r.cookies[0], /^__Host-checkup=.+; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800$/);
  assert.deepEqual(r.json, {}); // the page itself never sees the token
  answer = error('NotAuthorizedException');
  const [wrong, unknown] = [await go({ email: 'me@example.com', password: 'x' }), (answer = error('UserNotFoundException'), await go({ email: 'you@example.com', password: 'x' }))];
  assert.equal(wrong.statusCode, 400);
  assert.equal(wrong.body, unknown.body); // does not tell which emails exist
  answer = error('InvalidParameterException');
  assert.equal((await go({ email: 'not an email', password: 'x' })).body, wrong.body);
  for (const body of [{}, { email: 'a@b.c' }, { email: ['a'], password: 'x' }, { email: 'a@b.c', password: 'x'.repeat(3000) }, { email: 'a@b.c', password: 'x', session: 5 }]) assert.match((await go(body)).json.error, /Enter your email/);
  assert.match((await s.ask('POST', '/api/sign-out', { as: null })).cookies[0], /Max-Age=0/);
});

test('anyone can see the demo, and it only holds made-up data', async () => {
  const s = site();
  await s.ask('POST', '/api/aws');
  const ask = (method, url, body) => s.ask(method, url, { as: null, body });
  assert.match((await ask('GET', '/demo')).body, /<html data-cloud /);
  const [p] = (await ask('GET', '/demo/api/projects')).json.projects;
  assert.equal(p.name, 'Sample AWS account');
  assert.equal(p.history.length, 2);
  const { runId } = p.history[1];
  const { change } = (await ask('GET', `/demo/api/runs/${p.id}/${runId}`)).json.report;
  assert.deepEqual([change.added.length, change.fixed.map((f) => f.rule)], [1, ['aws-user-mfa']]);
  assert.equal((await ask('GET', `/demo/api/runs/${p.id}/${runId}`)).json.report.overall, 34);
  const again = (await site().ask('GET', '/demo/api/projects', { as: null })).json.projects[0];
  assert.equal(again.history[1].runId, runId); // links work on every copy of the function
  for (const url of ['/demo/api/aws', '/demo/api/ignore', '/demo/api/sign-in']) assert.equal((await ask('POST', url, {})).statusCode, 400);
  assert.equal(s.checks(), 1);
});

test('errors inside do not leak to the page', async (t) => {
  t.mock.method(console, 'error', () => {});
  const s = site();
  s.table.send = async () => { throw new Error('arn:aws:dynamodb:secret-detail'); };
  const r = await s.ask('GET', '/api/projects');
  assert.equal(r.statusCode, 500);
  assert.ok(!r.body.includes('secret-detail'));
});

test('the off switch leaves the website no room to run', async () => {
  const code = /InlineCode: \|\n([\s\S]*?)\n {6}\w/.exec(template)[1];
  const sent = [];
  const sdk = { LambdaClient: class { send = async (c) => sent.push(c); }, PutFunctionConcurrencyCommand: class { constructor(input) { Object.assign(this, input); } } };
  const exports = {};
  new Function('require', 'exports', 'process', code)(() => sdk, exports, { env: { SITE: 'site' } });
  await exports.handler();
  assert.deepEqual({ ...sent[0] }, { FunctionName: 'site', ReservedConcurrentExecutions: 0 });
});

test('the daily job keeps the report and emails it, and also emails when it breaks', async () => {
  const mails = [];
  const sns = { send: async (c) => mails.push(c.input) };
  const store = new Store(new Table('t', sampleTable()));
  await daily({ store, sns, topic: 't', check: (o) => check({}, o) });
  assert.equal(mails[0].Subject, 'Checkup for AWS: 16 problems');
  assert.match(mails[0].Message, /Score: 34[\s\S]*\[CRITICAL\] A database port[\s\S]*Good to know/);
  assert.equal((await store.projects()).length, 1);
  await assert.rejects(daily({ store, sns, topic: 't', check: async () => { throw new Error('no access'); } }), /no access/);
  assert.match(mails[1].Subject, /could not run/);
  const gap = email(await check({ change: (name) => { if (name === 'ListBuckets') throw error('AccessDenied'); } }));
  assert.match(gap.Subject, /not complete/);
});

test('a check that hangs still sends an email before AWS stops the program', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const mails = [];
  const job = daily({ store: new Store(new Table('t', sampleTable())), sns: { send: async (c) => mails.push(c.input) }, topic: 't', check: () => new Promise(() => {}) });
  const failed = assert.rejects(job, /took too long/);
  t.mock.timers.tick(Number(/Timeout: (\d{3})\n/.exec(template)[1]) * 1000 - 5000);
  await failed;
  assert.match(mails[0].Subject, /could not run/);
});

test('a long email says how much it leaves out', () => {
  const many = (severity) => Array.from({ length: 60 }, (_, i) => ({ severity, title: `${severity} ${i}`, file: 'f', details: '', fix: 'x' }));
  const { Message } = email({ overall: 1, grade: 'At risk', checks: [], findings: [...many('high'), ...many('info')] });
  assert.equal(Message.match(/And 10 more\./g).length, 2);
});

test('the real program sends visitors to the website and the scheduler to the daily job', async (t) => {
  Object.assign(process.env, { TABLE: 't', TOPIC: 'topic', POOL, CLIENT: 'site', AWS_REGION: 'ap-south-1' });
  const mails = [];
  t.mock.method(SNSClient.prototype, 'send', async (c) => { mails.push(c.input); });
  t.mock.method(STSClient.prototype, 'send', async () => { throw error('CredentialsProviderError'); });
  t.mock.method(DynamoDBClient.prototype, 'send', async () => { throw new Error('not expected'); });
  const { handler } = await import('../cloud/handler.js');
  const visit = async (rawPath) => (await handler({ rawPath, headers: {}, requestContext: { domainName: 'x', http: { method: 'GET' } } })).statusCode;
  assert.equal(await visit('/'), 200);
  assert.equal(await visit('/api/projects'), 401);
  assert.equal(mails.length, 0);
  await assert.rejects(handler({}), /no AWS login/);
  assert.deepEqual([mails[0].TopicArn, mails[0].Subject], ['topic', 'Checkup for AWS could not run']);
});
