// A made-up AWS account. The demo page and the tests use it. The real AWS programs are used, but `send` answers from here, so nothing reaches the internet.
import { EC2Client } from '@aws-sdk/client-ec2';
import { ElasticLoadBalancingV2Client } from '@aws-sdk/client-elastic-load-balancing-v2';
import { IAMClient } from '@aws-sdk/client-iam';
import { RDSClient } from '@aws-sdk/client-rds';

const world = [{ CidrIp: '0.0.0.0/0' }];
const tag = (Value) => [{ Key: 'Name', Value }];
const refuse = (name) => { throw Object.assign(new Error(name), { name }); };
const PUBLIC = { Grantee: { URI: 'http://acs.amazonaws.com/groups/global/AllUsers' }, Permission: 'READ' };
const BLOCKED = { BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true };

const REGIONS = {
  'ap-south-1': {
    DescribeSecurityGroups: { SecurityGroups: [
      { GroupId: 'sg-0a11', GroupName: 'launch-wizard-1', IpPermissions: [{ IpProtocol: 'tcp', FromPort: 22, ToPort: 22, IpRanges: world }, { IpProtocol: 'tcp', FromPort: 443, ToPort: 443, IpRanges: world }] },
      { GroupId: 'sg-0b22', GroupName: 'student-db', IpPermissions: [{ IpProtocol: 'tcp', FromPort: 3306, ToPort: 3306, IpRanges: world }] },
      { GroupId: 'sg-0c33', GroupName: 'old-test', IpPermissions: [{ IpProtocol: '-1', IpRanges: world }] },
    ] },
    DescribeNetworkInterfaces: { NetworkInterfaces: [{ Groups: [{ GroupId: 'sg-0a11' }] }, { Groups: [{ GroupId: 'sg-0b22' }] }] },
    DescribeInstances: { Reservations: [{ Instances: [
      { InstanceId: 'i-0stopped', InstanceType: 't2.micro', State: { Name: 'stopped' }, MetadataOptions: { HttpEndpoint: 'enabled', HttpTokens: 'required' }, Tags: tag('college-demo') },
      { InstanceId: 'i-0running', InstanceType: 't3.micro', State: { Name: 'running' }, LaunchTime: new Date('2026-03-02T00:00:00Z'), MetadataOptions: { HttpEndpoint: 'enabled', HttpTokens: 'optional' }, Tags: tag('api') },
    ] }] },
    DescribeVolumes: { Volumes: [
      { VolumeId: 'vol-0boot', Size: 30, VolumeType: 'gp3', State: 'in-use', Attachments: [{ InstanceId: 'i-0stopped' }] },
      { VolumeId: 'vol-0live', Size: 8, VolumeType: 'gp3', State: 'in-use', Attachments: [{ InstanceId: 'i-0running' }] },
    ] },
    DescribeAddresses: { Addresses: [{ PublicIp: '203.0.113.10', AllocationId: 'eipalloc-0used', AssociationId: 'x', InstanceId: 'i-0running' }] },
    DescribeDBInstances: { DBInstances: [{ DBInstanceIdentifier: 'student-records', DBInstanceStatus: 'available', Engine: 'mysql', DBInstanceClass: 'db.t3.micro', AllocatedStorage: 20, PubliclyAccessible: true }] },
    DescribeNatGateways: { NatGateways: [{ NatGatewayId: 'nat-0lab', State: 'available' }] },
    DescribeLoadBalancers: { LoadBalancers: [{ LoadBalancerArn: 'arn:busy', LoadBalancerName: 'api-balancer' }] },
    DescribeTargetGroups: { TargetGroups: [{ TargetGroupArn: 'arn:api', LoadBalancerArns: ['arn:busy'] }] },
    DescribeTargetHealth: { TargetHealthDescriptions: [{ Target: { Id: 'i-0running' } }] },
  },
  'us-east-1': {
    DescribeVolumes: { Volumes: [{ VolumeId: 'vol-0left', Size: 20, VolumeType: 'gp2', State: 'available', Attachments: [] }] },
    DescribeAddresses: { Addresses: [{ PublicIp: '203.0.113.20', AllocationId: 'eipalloc-0idle' }] },
    DescribeSnapshots: { Snapshots: [{ SnapshotId: 'snap-0shared', VolumeSize: 20, StartTime: new Date('2025-11-14T00:00:00Z') }] },
    DescribeLoadBalancers: { LoadBalancers: [{ LoadBalancerArn: 'arn:idle', LoadBalancerName: 'workshop-balancer' }] },
  },
};
const ago = (days) => new Date(Date.now() - days * 86_400_000);
// Each user: may sign in to the console, has MFA, and their key.
const USERS = {
  admin: { login: true, mfa: true },
  'old-intern': { login: true, mfa: false, key: { AccessKeyId: 'SAMPLEKEYINTERN', CreateDate: new Date('2025-06-02T00:00:00Z') } },
  'deploy-bot': { key: { AccessKeyId: 'SAMPLEKEYDEPLOY', CreateDate: new Date('2025-08-20T00:00:00Z'), used: ago(1) } },
};
const BUCKETS = {
  'my-website': { PolicyStatus: { IsPublic: true }, Grants: [] },
  'old-uploads': { Grants: [PUBLIC] },
  'private-notes': { Grants: [PUBLIC], block: BLOCKED },
};

/** `sent` collects every request as "service:name". `change(name, region, input)` can return another answer or throw. */
export function sampleAccount({ sent = [], change = () => undefined } = {}) {
  const answers = {
    GetCallerIdentity: () => ({ Account: '123456789012' }),
    DescribeRegions: () => ({ Regions: Object.keys(REGIONS).map((RegionName) => ({ RegionName })) }),
    GetAccountSummary: () => ({ SummaryMap: { AccountMFAEnabled: 0, AccountAccessKeysPresent: 0 } }),
    ListUsers: () => ({ Users: Object.keys(USERS).map((UserName) => ({ UserName })) }),
    GetLoginProfile: ({ UserName }) => (USERS[UserName].login ? { LoginProfile: { UserName } } : refuse('NoSuchEntityException')),
    ListMFADevices: ({ UserName }) => ({ MFADevices: USERS[UserName].mfa ? [{ UserName }] : [] }),
    ListAccessKeys: ({ UserName }) => ({ AccessKeyMetadata: USERS[UserName].key ? [{ Status: 'Active', ...USERS[UserName].key }] : [] }),
    GetAccessKeyLastUsed: ({ AccessKeyId }) => ({ AccessKeyLastUsed: { LastUsedDate: Object.values(USERS).find((u) => u.key?.AccessKeyId === AccessKeyId).key.used } }),
    ListBuckets: () => ({ Buckets: Object.keys(BUCKETS).map((Name) => ({ Name })) }),
    GetPublicAccessBlock: ({ Bucket }) => (BUCKETS[Bucket]?.block ? { PublicAccessBlockConfiguration: BUCKETS[Bucket].block } : refuse('NoSuchPublicAccessBlockConfiguration')),
    GetBucketPolicyStatus: ({ Bucket }) => (BUCKETS[Bucket].PolicyStatus ? { PolicyStatus: BUCKETS[Bucket].PolicyStatus } : refuse('NoSuchBucketPolicy')),
    GetBucketAcl: ({ Bucket }) => ({ Grants: BUCKETS[Bucket].Grants }),
  };
  return (region) => {
    const answering = (service) => async (command) => {
      const name = command.constructor.name.replace(/Command$/, '');
      sent.push(`${service}:${name}`);
      return change(name, region, command.input) ?? answers[name]?.(command.input) ?? REGIONS[region][name] ?? {};
    };
    // AWS's page helpers only accept their own client.
    const real = (Client, service) => Object.assign(new Client({ region }), { send: answering(service) });
    return {
      ec2: real(EC2Client, 'ec2'), rds: real(RDSClient, 'rds'), elb: real(ElasticLoadBalancingV2Client, 'elasticloadbalancing'), iam: real(IAMClient, 'iam'),
      sts: { send: answering('sts') }, s3: { send: answering('s3') }, s3control: { send: answering('s3control') },
    };
  };
}
