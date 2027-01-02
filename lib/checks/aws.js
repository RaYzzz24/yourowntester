import { DescribeAddressesCommand, paginateDescribeInstances, paginateDescribeNatGateways, paginateDescribeNetworkInterfaces, paginateDescribeSecurityGroups, paginateDescribeSnapshots, paginateDescribeVolumes } from '@aws-sdk/client-ec2';
import { DescribeTargetHealthCommand, paginateDescribeLoadBalancers, paginateDescribeTargetGroups } from '@aws-sdk/client-elastic-load-balancing-v2';
import { paginateDescribeDBInstances } from '@aws-sdk/client-rds';
import { GetBucketAclCommand, GetBucketPolicyStatusCommand, GetPublicAccessBlockCommand, ListBucketsCommand } from '@aws-sdk/client-s3';
import { GetPublicAccessBlockCommand as GetAccountBlockCommand } from '@aws-sdk/client-s3-control';
import { finding } from '../finding.js';

const REFUSED = /AccessDenied|UnauthorizedOperation|AllAccessDisabled/;

/** An AWS error in plain words. */
export function whyAws(e) {
  if (e.name === 'CredentialsProviderError') return 'There is no AWS login here. This check is meant to run inside AWS.';
  if (/Expired/.test(e.name)) return 'The AWS login has expired. Sign in again.';
  if (/InvalidClientTokenId|SignatureDoesNotMatch|AuthFailure|InvalidAccessKeyId/.test(e.name)) return 'AWS did not accept this login. Check the access key.';
  if (REFUSED.test(e.name)) return 'This login may not read that. Compare the function\'s role with cloud/template.yaml.';
  return e.message;
}

export async function all(pages, field) {
  const items = [];
  for await (const page of pages) items.push(...(page[field] ?? []));
  return items;
}

/** Does the same work for many places. One that cannot be read makes the check "failed", so a gap never looks like a clean result. */
export async function each(places, work) {
  const results = await Promise.allSettled(places.map(work));
  const failed = results.flatMap((r, i) => (r.status === 'rejected' ? [[places[i], r.reason]] : []));
  return {
    findings: results.flatMap((r) => r.value ?? []),
    ...(failed.length
      ? { status: 'failed', reason: `Could not read ${failed.slice(0, 3).map(([p]) => p).join(', ')}${failed.length > 3 ? ` and ${failed.length - 3} more` : ''}. ${whyAws(failed[0][1])}` }
      : { status: 'done' }),
  };
}

const nameOf = (x) => x.Tags?.find((t) => t.Key === 'Name')?.Value ?? '';
const serversIn = async (ec2) => (await all(paginateDescribeInstances({ client: ec2 }, {}), 'Reservations')).flatMap((r) => r.Instances ?? []);
const rdsPage = (region, d) => `https://${region}.console.aws.amazon.com/rds/home?region=${region}#database:id=${d.DBInstanceIdentifier}`;
const ec2Page = (region, page) => `https://${region}.console.aws.amazon.com/ec2/home?region=${region}#${page}`;

// ---------- open ports ----------
const DATABASES = { 1433: 'SQL Server', 1521: 'Oracle', 3306: 'MySQL', 5432: 'PostgreSQL', 5984: 'CouchDB', 6379: 'Redis', 9200: 'Elasticsearch', 11211: 'Memcached', 27017: 'MongoDB' };
const LOGINS = { 22: 'SSH', 3389: 'Remote Desktop' };
const WEB = [80, 443]; // meant to be open
const PING = ['icmp', 'icmpv6', '1', '58'];
const within = (names, from, to) => Object.entries(names).filter(([port]) => port >= from && port <= to).map(([, name]) => name);

/** What one firewall rule opens to the whole internet: { rule, severity, what }, or null when that is fine. */
export function judgeRule({ IpProtocol, FromPort, ToPort, IpRanges = [], Ipv6Ranges = [] }) {
  if (!IpRanges.some((r) => r.CidrIp === '0.0.0.0/0') && !Ipv6Ranges.some((r) => r.CidrIpv6 === '::/0')) return null;
  if (PING.includes(IpProtocol)) return null;
  if (IpProtocol === '-1' || FromPort == null || (FromPort <= 1 && ToPort === 65535)) return { rule: 'aws-open-all', severity: 'critical', what: 'every port' };
  const ports = FromPort === ToPort ? `port ${FromPort}` : `ports ${FromPort} to ${ToPort}`;
  const [databases, logins] = [within(DATABASES, FromPort, ToPort), within(LOGINS, FromPort, ToPort)];
  if (databases.length) return { rule: 'aws-open-database', severity: 'critical', what: `${ports} (${databases.join(', ')})` };
  if (logins.length) return { rule: 'aws-open-login', severity: 'high', what: `${ports} (${logins.join(', ')})` };
  if (FromPort === ToPort && WEB.includes(FromPort)) return null;
  return { rule: 'aws-open-port', severity: 'medium', what: ports };
}

const PORT_TEXT = {
  'aws-open-all': ['Every port is open to the internet', 'Anyone can try to reach every program on the servers behind this firewall.', 'Remove this rule. Then allow only the ports you need, for example 443 for a website.'],
  'aws-open-database': ['A database port is open to the internet', 'Bots search for open databases all day. One weak password is enough to lose the data.', 'Allow only your own server\'s security group to reach this port, not 0.0.0.0/0.'],
  'aws-open-login': ['Server login is open to the internet', 'Anyone can try to log in to this server, and bots do so all day.', 'Change the source from 0.0.0.0/0 to "My IP", or use EC2 Instance Connect or Session Manager.'],
  'aws-open-port': ['A port is open to the internet', 'Anyone can reach the program that listens here. That is fine only if it is meant for everyone.', 'If it is not meant for everyone, change the source from 0.0.0.0/0 to the addresses that need it.'],
};

export const ports = {
  id: 'ports', area: 'ports', label: 'Servers and open ports', tools: [],
  run: ({ regions, connect }) => each(regions, async (region) => {
    const { ec2 } = connect(region);
    const [groups, cards, servers] = await Promise.all([
      all(paginateDescribeSecurityGroups({ client: ec2 }, {}), 'SecurityGroups'),
      all(paginateDescribeNetworkInterfaces({ client: ec2 }, {}), 'NetworkInterfaces'),
      serversIn(ec2),
    ]);
    const used = new Set(cards.flatMap((c) => (c.Groups ?? []).map((g) => g.GroupId)));
    const oldLogin = servers.filter((s) => ['running', 'stopped'].includes(s.State?.Name) && s.MetadataOptions?.HttpEndpoint === 'enabled' && s.MetadataOptions.HttpTokens !== 'required').map((s) => finding({
      area: 'ports', severity: 'medium', rule: 'aws-imdsv1', cis: '5.7', file: `${region}/${s.InstanceId}`, title: 'A server can be tricked into giving away its AWS login',
      meaning: 'It still allows the old way of reading its own settings (IMDSv1). A small hole in a website on it could then leak the server\'s AWS login.',
      fix: 'Select the server, then Actions, Instance settings, Modify instance metadata options, and set IMDSv2 to Required. Very old programs on it may need an update first.',
      details: `${[nameOf(s), s.InstanceType].filter(Boolean).join(', ')}.`,
      link: ec2Page(region, `InstanceDetails:instanceId=${s.InstanceId}`),
    }));
    return oldLogin.concat(groups.flatMap((g) => (g.IpPermissions ?? []).flatMap((permission) => {
      const bad = judgeRule(permission);
      if (!bad) return [];
      const [title, meaning, fix] = PORT_TEXT[bad.rule];
      const inUse = used.has(g.GroupId);
      return finding({
        area: 'ports', severity: inUse ? bad.severity : 'low', title, meaning, fix, rule: bad.rule, cis: bad.rule === 'aws-open-login' ? '5.3 and 5.4' : '',
        file: `${region}/${g.GroupId}`, key: `${permission.IpProtocol}:${permission.FromPort}-${permission.ToPort}`,
        details: `"${g.GroupName}" opens ${bad.what}.${inUse ? '' : ' Nothing uses this firewall now, so it is only a risk later.'}`,
        link: ec2Page(region, `SecurityGroup:groupId=${g.GroupId}`),
      });
    })));
  }),
};

// ---------- public data ----------
const NOBODY = { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false };
const EVERYONE = /\/groups\/(global\/AllUsers|global\/AuthenticatedUsers)$/;
/** AWS answers "there is none" with an error. Any other error is a real one. */
export const orNone = (promise, code, none) => promise.catch((e) => { if (e.name === code) return none; throw e; });

async function publicBuckets(account, { s3, s3control }) {
  let buckets;
  let whole;
  try {
    const none = { PublicAccessBlockConfiguration: NOBODY };
    [buckets, whole] = await Promise.all([
      s3.send(new ListBucketsCommand({})).then((r) => (r.Buckets ?? []).map((b) => b.Name)),
      orNone(s3control.send(new GetAccountBlockCommand({ AccountId: account })), 'NoSuchPublicAccessBlockConfiguration', none).then((r) => r.PublicAccessBlockConfiguration),
    ]);
  } catch (e) {
    return { status: 'failed', reason: whyAws(e) };
  }
  const result = await each(buckets, async (Bucket) => {
    const [block, policy, acl] = await Promise.all([
      orNone(s3.send(new GetPublicAccessBlockCommand({ Bucket })), 'NoSuchPublicAccessBlockConfiguration', {}),
      orNone(s3.send(new GetBucketPolicyStatusCommand({ Bucket })), 'NoSuchBucketPolicy', {}),
      s3.send(new GetBucketAclCommand({ Bucket })),
    ]);
    const own = block.PublicAccessBlockConfiguration ?? NOBODY;
    const byPolicy = policy.PolicyStatus?.IsPublic && !own.RestrictPublicBuckets && !whole.RestrictPublicBuckets;
    const byAcl = acl.Grants?.some((g) => EVERYONE.test(g.Grantee?.URI ?? '')) && !own.IgnorePublicAcls && !whole.IgnorePublicAcls;
    if (!byPolicy && !byAcl) return [];
    return [finding({
      area: 'storage', severity: 'high', rule: 'aws-public-bucket', cis: '2.1.4', file: Bucket,
      title: 'A storage bucket is open to everyone',
      meaning: 'People without an AWS login can reach this bucket. That is fine only for files meant for the public, such as a website.',
      fix: 'If its files are private, open the bucket\'s Permissions page and turn on "Block all public access".',
      details: byPolicy ? 'Its bucket policy allows it.' : 'Its access list allows it.',
      link: `https://s3.console.aws.amazon.com/s3/buckets/${Bucket}?tab=permissions`,
    })];
  });
  return { ...result, notes: [`Read ${buckets.length} ${buckets.length === 1 ? 'bucket' : 'buckets'}.`] };
}

const publicCopies = (regions, connect) => each(regions, async (region) => {
  const { ec2, rds } = connect(region);
  const [snapshots, databases] = await Promise.all([
    all(paginateDescribeSnapshots({ client: ec2 }, { OwnerIds: ['self'], RestorableByUserIds: ['all'] }), 'Snapshots'),
    all(paginateDescribeDBInstances({ client: rds }, {}), 'DBInstances'),
  ]);
  return [
    ...snapshots.map((s) => finding({
      area: 'storage', severity: 'critical', rule: 'aws-public-snapshot', file: `${region}/${s.SnapshotId}`, title: 'A copy of a disk is shared with everyone',
      meaning: 'Anyone with an AWS account can copy this disk and read every file on it, including passwords.',
      fix: 'Open the snapshot, choose Modify permissions and make it private. Change any password that was on the disk.',
      details: `${s.VolumeSize} GB, made ${new Date(s.StartTime).toISOString().slice(0, 10)}.`, link: ec2Page(region, `SnapshotDetails:snapshotId=${s.SnapshotId}`),
    })),
    ...databases.filter((d) => d.PubliclyAccessible).map((d) => finding({
      area: 'storage', severity: 'high', rule: 'aws-public-database', cis: '2.2.3', file: `${region}/${d.DBInstanceIdentifier}`, title: 'A database has a public address',
      meaning: 'It can be reached from the internet as soon as its firewall lets someone in.',
      fix: 'Modify the database and set Public access to No. First make sure your own programs reach it from inside AWS.',
      details: `${d.Engine}, ${d.DBInstanceClass}.`, link: rdsPage(region, d),
    })),
  ];
});

export const storage = {
  id: 'storage', area: 'storage', label: 'Data open to the internet', tools: [],
  async run({ account, home, regions, connect }) {
    const parts = await Promise.all([publicBuckets(account, home), publicCopies(regions, connect)]);
    return {
      status: parts.some((p) => p.status === 'failed') ? 'failed' : 'done', reason: parts.map((p) => p.reason).filter(Boolean).join(' '),
      findings: parts.flatMap((p) => p.findings ?? []), notes: parts.flatMap((p) => p.notes ?? []),
    };
  },
};

// ---------- paid for but unused ----------
// shortcut: US East list prices in dollars, other regions differ, use the AWS Price List API when exact amounts matter.
const GB_MONTH = { gp3: 0.08, gp2: 0.1, io1: 0.125, io2: 0.125, st1: 0.045, sc1: 0.015, standard: 0.05 };
const HOURS = 730;
const ADDRESS_MONTH = 0.005 * HOURS;
const BALANCER_MONTH = 0.0225 * HOURS;
const NAT_MONTH = 0.045 * HOURS;
const DATABASE_GB_MONTH = 0.115;
const diskCost = (v) => v.Size * (GB_MONTH[v.VolumeType] ?? 0.1);
const money = (n) => `about $${n.toFixed(2)} a month`;

/** Load balancers with nothing behind them. */
async function idleBalancers(client) {
  const [balancers, groups] = await Promise.all([all(paginateDescribeLoadBalancers({ client }, {}), 'LoadBalancers'), all(paginateDescribeTargetGroups({ client }, {}), 'TargetGroups')]);
  const busy = new Set();
  await Promise.all(groups.filter((g) => g.LoadBalancerArns?.length).map(async (g) => {
    const { TargetHealthDescriptions: targets = [] } = await client.send(new DescribeTargetHealthCommand({ TargetGroupArn: g.TargetGroupArn }));
    if (targets.length) g.LoadBalancerArns.forEach((arn) => busy.add(arn));
  }));
  return balancers.filter((b) => !busy.has(b.LoadBalancerArn));
}

export const waste = {
  id: 'waste', area: 'waste', label: 'Paid for but not used', tools: [],
  async run({ regions, connect }) {
    let total = 0;
    const result = await each(regions, async (region) => {
      const { ec2, rds, elb } = connect(region);
      const [servers, volumes, { Addresses: addresses = [] }, databases, gateways, balancers] = await Promise.all([
        serversIn(ec2),
        all(paginateDescribeVolumes({ client: ec2 }, {}), 'Volumes'),
        ec2.send(new DescribeAddressesCommand({})),
        all(paginateDescribeDBInstances({ client: rds }, {}), 'DBInstances'),
        all(paginateDescribeNatGateways({ client: ec2 }, {}), 'NatGateways'),
        idleBalancers(elb),
      ]);
      const stopped = servers.filter((s) => s.State?.Name === 'stopped');
      const found = [];
      const add = (cost, f) => { total += cost; found.push(finding({ area: 'waste', severity: 'medium', ...f })); };

      for (const s of stopped) {
        const disks = volumes.filter((v) => v.Attachments?.some((a) => a.InstanceId === s.InstanceId));
        const cost = disks.reduce((n, v) => n + diskCost(v), 0);
        if (!cost) continue;
        add(cost, {
          rule: 'aws-stopped-server', file: `${region}/${s.InstanceId}`, title: 'A stopped server still costs money',
          meaning: 'AWS does not charge for a stopped server, but it does charge for its disks.',
          fix: 'Look at what it was for. If you no longer need it, copy anything you want to keep, then terminate it. That usually deletes its main disk for good.',
          details: `${[nameOf(s), s.InstanceType].filter(Boolean).join(', ')}: ${disks.reduce((n, v) => n + v.Size, 0)} GB of disk, ${money(cost)}.`,
          link: ec2Page(region, `InstanceDetails:instanceId=${s.InstanceId}`),
        });
      }
      for (const v of volumes.filter((x) => x.State === 'available')) {
        add(diskCost(v), {
          rule: 'aws-unused-disk', file: `${region}/${v.VolumeId}`, title: 'A disk is not connected to any server',
          meaning: 'It is often left behind after a server was deleted, and you pay for it every month.',
          fix: 'If you may need the data, make a snapshot first. Then delete the disk. Deleting cannot be undone.',
          details: `${nameOf(v) ? `${nameOf(v)}: ` : ''}${v.Size} GB, ${money(diskCost(v))}.`,
          link: ec2Page(region, `VolumeDetails:volumeId=${v.VolumeId}`),
        });
      }
      const off = new Set(stopped.map((s) => s.InstanceId));
      for (const a of addresses.filter((x) => !x.AssociationId || off.has(x.InstanceId))) {
        add(ADDRESS_MONTH, {
          rule: 'aws-unused-address', file: `${region}/${a.AllocationId ?? a.PublicIp}`, title: 'A reserved IP address is not in use',
          meaning: 'AWS charges for every public IP address you keep, also when no running server uses it.',
          fix: 'Release it if you do not need this exact address. You cannot count on getting the same one back.',
          details: `${a.PublicIp}, ${money(ADDRESS_MONTH)}.`,
          link: ec2Page(region, `ElasticIpDetails:AllocationId=${a.AllocationId}`),
        });
      }
      for (const b of balancers) {
        add(BALANCER_MONTH, {
          rule: 'aws-idle-balancer', file: `${region}/${b.LoadBalancerName}`, title: 'A load balancer has nothing behind it',
          meaning: 'It is meant to pass visitors on to servers, but it has none. You pay for every hour it exists.',
          fix: 'Delete it, unless you use it only to redirect visitors to another address.',
          details: `${money(BALANCER_MONTH)}.`, link: ec2Page(region, `LoadBalancer:loadBalancerArn=${b.LoadBalancerArn}`),
        });
      }
      for (const d of databases.filter((x) => x.DBInstanceStatus === 'stopped')) {
        add(d.AllocatedStorage * DATABASE_GB_MONTH, {
          rule: 'aws-stopped-database', file: `${region}/${d.DBInstanceIdentifier}`, title: 'A stopped database still costs money',
          meaning: 'You pay for its storage, and AWS starts it again by itself after 7 days. Then you pay the full price.',
          fix: 'If you no longer need it, delete it and let AWS make a final snapshot first.',
          details: `${d.DBInstanceClass}, ${d.AllocatedStorage} GB, ${money(d.AllocatedStorage * DATABASE_GB_MONTH)} while it is stopped.`, link: rdsPage(region, d),
        });
      }
      const remind = (f) => found.push(finding({ area: 'waste', severity: 'info', ...f }));
      for (const g of gateways.filter((x) => x.State === 'available')) {
        remind({
          rule: 'aws-nat-gateway', file: `${region}/${g.NatGatewayId}`, title: 'A NAT gateway is running',
          meaning: 'This is a common surprise on a bill, because it costs money every hour even when nothing uses it. This is only a reminder, and does not change the score.',
          fix: 'If no private server needs the internet, delete it and then release its IP address.',
          details: `${money(NAT_MONTH)}, plus the data that goes through it.`, link: `https://${region}.console.aws.amazon.com/vpcconsole/home?region=${region}#NatGatewayDetails:natGatewayId=${g.NatGatewayId}`,
        });
      }
      for (const d of databases.filter((x) => x.DBInstanceStatus === 'available')) {
        remind({
          rule: 'aws-running-database', file: `${region}/${d.DBInstanceIdentifier}`, title: 'A database is running',
          meaning: 'You pay for every hour it runs. This is only a reminder, and does not change the score.',
          fix: 'Nothing to do if you use it. If you forgot about it, make a snapshot and delete it.',
          details: `${d.Engine}, ${d.DBInstanceClass}.`, link: rdsPage(region, d),
        });
      }
      for (const s of servers.filter((x) => x.State?.Name === 'running')) {
        remind({
          rule: 'aws-running-server', file: `${region}/${s.InstanceId}`, title: 'A server is running',
          meaning: 'You pay for every hour it runs. This is only a reminder, and does not change the score.',
          fix: 'Nothing to do if you use it. If you forgot about it, stop it first and see whether anything breaks.',
          details: `${[nameOf(s), s.InstanceType].filter(Boolean).join(', ')}, started ${new Date(s.LaunchTime).toISOString().slice(0, 10)}.`,
          link: ec2Page(region, `InstanceDetails:instanceId=${s.InstanceId}`),
        });
      }
      return found;
    });
    return { ...result, notes: total ? [`Together ${money(total)} at US prices. Your region may differ.`] : [] };
  },
};
