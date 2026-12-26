import { SNSClient } from '@aws-sdk/client-sns';
import { Store } from '../lib/store.js';
import { daily } from './daily.js';
import { cognito } from './sign-in.js';
import { Table } from './table.js';
import { createWeb } from './web.js';

const { TABLE, TOPIC, POOL, CLIENT } = process.env;
const store = new Store(new Table(TABLE));
const web = createWeb({ store, auth: cognito({ poolId: POOL, clientId: CLIENT }) });
const sns = new SNSClient({});

/** One function does both jobs: it is the website, and the scheduler starts it once a day. */
export const handler = (event) => (event.requestContext?.http ? web(event) : daily({ store, sns, topic: TOPIC }));
