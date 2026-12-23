// A small running app with planted problems, for the live check.
import http from 'node:http';

export function startSite() {
  const writes = [];
  const pages = {
    '/': '<h1>Home</h1><a href="/about">About</a> <a href="/missing">Old page</a> <a href="/logout">Log out</a> <a href="/crash">Crash</a><script>fetch("/api/visit",{method:"POST"}).catch(()=>{})</script>',
    '/about': '<h1>About</h1><script>nothing.here()</script>',
    '/logout': '<h1>Bye</h1>',
  };
  const server = http.createServer((req, res) => {
    if (req.method !== 'GET' || req.url === '/logout') writes.push(`${req.method} ${req.url}`);
    if (req.url === '/.env') return res.end('SECRET=abc\n');
    if (req.url === '/crash') return res.writeHead(500).end('oops');
    if (req.headers.origin) { res.setHeader('Access-Control-Allow-Origin', req.headers.origin); res.setHeader('Access-Control-Allow-Credentials', 'true'); }
    if (!pages[req.url]) return res.writeHead(404).end('not found');
    res.setHeader('Set-Cookie', 'session=1');
    res.writeHead(200, { 'Content-Type': 'text/html' }).end(pages[req.url]);
  });
  return new Promise((done) => server.listen(0, '127.0.0.1', () => done({ url: `http://127.0.0.1:${server.address().port}`, writes, close: () => { server.closeAllConnections(); server.close(); } })));
}
