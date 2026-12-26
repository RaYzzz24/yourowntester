// Shows the cloud website on this PC with made-up data. Any email and password work. Nothing is saved, and AWS is not used.
import http from 'node:http';
import { checkAws } from '../lib/aws.js';
import { Store } from '../lib/store.js';
import { sampleAccount } from './sample-account.js';
import { Table } from './table.js';
import { sampleTable } from './sample-table.js';
import { createWeb } from './web.js';

const port = Number(process.env.PORT) || 4871;
const web = createWeb({
  store: new Store(new Table('demo', sampleTable())),
  auth: { signIn: async () => ({ token: 'demo', seconds: 3600 }), isSignedIn: async (token) => token === 'demo' },
  check: (options) => checkAws({ ...options, connect: sampleAccount(), name: 'Sample AWS account' }),
});
http.createServer(async (req, res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const { statusCode, headers, body: answer, cookies } = await web({
    rawPath: new URL(req.url, 'http://x').pathname, body, cookies: req.headers.cookie?.split('; '),
    headers: { ...req.headers, origin: req.headers.origin?.replace('http:', 'https:') }, requestContext: { domainName: req.headers.host, http: { method: req.method } },
  });
  res.writeHead(statusCode, { ...headers, ...(cookies && { 'set-cookie': cookies }) }).end(answer);
}).listen(port, '127.0.0.1', () => console.log(`Checkup with made-up data: http://localhost:${port} (or /demo to skip signing in)`));
