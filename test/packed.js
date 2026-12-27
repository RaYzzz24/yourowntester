// Starts the program from the folder that "sam build" made: node test/packed.js .aws-sam/build/Checkup
import assert from 'node:assert/strict';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const { handler } = await import(pathToFileURL(path.resolve(process.argv[2], 'cloud', 'handler.js')));
const status = async (rawPath) => (await handler({ rawPath, headers: {}, requestContext: { domainName: 'x', http: { method: 'GET' } } })).statusCode;
assert.equal(await status('/demo'), 200);
assert.equal(await status('/demo/api/projects'), 200);
assert.equal(await status('/api/projects'), 401);
console.log('The packed program works.');
