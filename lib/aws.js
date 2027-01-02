import { DescribeRegionsCommand, EC2Client } from '@aws-sdk/client-ec2';
import { ElasticLoadBalancingV2Client } from '@aws-sdk/client-elastic-load-balancing-v2';
import { IAMClient } from '@aws-sdk/client-iam';
import { RDSClient } from '@aws-sdk/client-rds';
import { S3Client } from '@aws-sdk/client-s3';
import { S3ControlClient } from '@aws-sdk/client-s3-control';
import { GetCallerIdentityCommand, STSClient } from '@aws-sdk/client-sts';
import { ports, storage, waste, whyAws } from './checks/aws.js';
import { access } from './checks/aws-access.js';
import { runChecks, waiting } from './run-checks.js';
import { compare, score } from './score.js';

const CHECKS = [access, ports, storage, waste];
const HOME = 'us-east-1'; // any region can answer questions about the whole account

/** The AWS programs for one region. They find the login the same way the AWS command line does. */
function connectAws(region) {
  return {
    ec2: new EC2Client({ region }), rds: new RDSClient({ region }), elb: new ElasticLoadBalancingV2Client({ region }), iam: new IAMClient({ region }), sts: new STSClient({ region }), s3control: new S3ControlClient({ region }),
    s3: new S3Client({ region, followRegionRedirects: true }),
  };
}

/** Checks one AWS account in every region it uses. It only sends read requests. `latest` finds the last report by its folder name. */
export async function checkAws({ latest = async () => null, signal, emit = () => {}, connect = connectAws, name = 'AWS account' }) {
  const startedAt = new Date().toISOString();
  const places = new Map();
  // One set of programs per region, so the four checks share its open connections.
  const connectOnce = (region) => places.get(region) ?? places.set(region, connect(region)).get(region);
  const home = connectOnce(HOME);
  let account;
  let regions;
  try {
    account = (await home.sts.send(new GetCallerIdentityCommand({}))).Account;
    regions = (await home.ec2.send(new DescribeRegionsCommand({}))).Regions.map((r) => r.RegionName).sort();
  } catch (e) {
    throw new Error(whyAws(e), { cause: e });
  }
  const state = waiting(CHECKS);
  emit({ type: 'project', name, languages: [], files: 0, checks: state });
  emit({ type: 'step', text: `Reading ${regions.length} regions. Nothing is changed.` });
  const findings = await runChecks({ checks: CHECKS, state, input: { account, regions, connect: connectOnce, home }, emit, signal });
  const folder = `aws:${account}`;
  return {
    folder, name, startedAt, finishedAt: new Date().toISOString(), files: 0, languages: [], options: {},
    aws: { account, regions: regions.length },
    checks: state, findings, ...score(state, findings), change: compare(findings, await latest(folder), state),
  };
}
