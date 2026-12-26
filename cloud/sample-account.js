// A made-up AWS account. The demo page and the tests use it. The real AWS programs are used, but `send` answers from here, so nothing reaches the internet.
import { EC2Client } from '@aws-sdk/client-ec2';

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
      { InstanceId: 'i-0stopped', InstanceType: 't2.micro', State: { Name: 'stopped' }, Tags: tag('college-demo') },
      { InstanceId: 'i-0running', InstanceType: 't3.micro', State: { Name: 'running' }, LaunchTime: new Date('2026-03-02T00:00:00Z'), Tags: tag('api') },
    ] }] },
    DescribeVolumes: { Volumes: [
      { VolumeId: 'vol-0boot', Size: 30, VolumeType: 'gp3', State: 'in-use', Attachments: [{ InstanceId: 'i-0stopped' }] },
      { VolumeId: 'vol-0live', Size: 8, VolumeType: 'gp3', State: 'in-use', Attachments: [{ InstanceId: 'i-0running' }] },
    ] },
    DescribeAddresses: { Addresses: [{ PublicIp: '203.0.113.10', AllocationId: 'eipalloc-0used', AssociationId: 'x', InstanceId: 'i-0running' }] },
  },
  'us-east-1': {
    DescribeVolumes: { Volumes: [{ VolumeId: 'vol-0left', Size: 20, VolumeType: 'gp2', State: 'available', Attachments: [] }] },
    DescribeAddresses: { Addresses: [{ PublicIp: '203.0.113.20', AllocationId: 'eipalloc-0idle' }] },
  },
};
const BUCKETS = {
  'my-website': { PolicyStatus: { IsPublic: true }, Grants: [] },
  'old-uploads': { Grants: [PUBLIC] },
  'private-notes': { Grants: [PUBLIC], block: BLOCKED },
};

/** `sent` collects the name of every request. `change(name, region, input)` can return another answer or throw. */
export function sampleAccount({ sent = [], change = () => undefined } = {}) {
  const answers = {
    GetCallerIdentity: () => ({ Account: '123456789012' }),
    DescribeRegions: () => ({ Regions: Object.keys(REGIONS).map((RegionName) => ({ RegionName })) }),
    ListBuckets: () => ({ Buckets: Object.keys(BUCKETS).map((Name) => ({ Name })) }),
    GetPublicAccessBlock: ({ Bucket }) => (BUCKETS[Bucket]?.block ? { PublicAccessBlockConfiguration: BUCKETS[Bucket].block } : refuse('NoSuchPublicAccessBlockConfiguration')),
    GetBucketPolicyStatus: ({ Bucket }) => (BUCKETS[Bucket].PolicyStatus ? { PolicyStatus: BUCKETS[Bucket].PolicyStatus } : refuse('NoSuchBucketPolicy')),
    GetBucketAcl: ({ Bucket }) => ({ Grants: BUCKETS[Bucket].Grants }),
  };
  return (region) => {
    const send = async (command) => {
      const name = command.constructor.name.replace(/Command$/, '');
      sent.push(name);
      return change(name, region, command.input) ?? answers[name]?.(command.input) ?? REGIONS[region][name] ?? {};
    };
    const ec2 = new EC2Client({ region }); // AWS's page helpers only accept their own client
    ec2.send = send;
    return { ec2, sts: { send }, s3: { send }, s3control: { send } };
  };
}
