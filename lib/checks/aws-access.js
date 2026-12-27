import { GetAccessKeyLastUsedCommand, GetAccountSummaryCommand, GetLoginProfileCommand, ListAccessKeysCommand, ListMFADevicesCommand, paginateListUsers } from '@aws-sdk/client-iam';
import { finding } from '../finding.js';
import { all, each, orNone } from './aws.js';

const DAY = 86_400_000;
const [OLD, UNUSED] = [90, 45]; // days, as the CIS rules say
const day = (date) => new Date(date).toISOString().slice(0, 10);
const olderThan = (date, days) => Date.now() - new Date(date) > days * DAY;
const console_ = (page) => `https://us-east-1.console.aws.amazon.com/iam/home#/${page}`;
const problem = (f) => finding({ area: 'access', severity: 'medium', ...f });

async function owner(iam) {
  const { SummaryMap: has } = await iam.send(new GetAccountSummaryCommand({}));
  const common = { severity: 'critical', file: 'Account owner (root)', link: console_('security_credentials') };
  return [
    has.AccountMFAEnabled !== 1 && problem({
      ...common, rule: 'aws-root-mfa', cis: '1.4', title: 'The account owner signs in with only a password',
      meaning: 'The owner login can do everything, including running up a bill. Anyone who learns the password has all of it.',
      fix: 'Sign in as the owner, open Security credentials and add an MFA device, for example an app on your phone.',
    }),
    has.AccountAccessKeysPresent > 0 && problem({
      ...common, rule: 'aws-root-key', cis: '1.3', title: 'The account owner has an access key',
      meaning: 'A program with this key can do everything in the account, and nothing can limit it.',
      fix: 'Find out what uses it and give that its own limited login. Then deactivate the key, and delete it when nothing breaks.',
    }),
  ].filter(Boolean);
}

async function user(iam, UserName) {
  const [login, { MFADevices: devices = [] }, { AccessKeyMetadata: keys = [] }] = await Promise.all([
    orNone(iam.send(new GetLoginProfileCommand({ UserName })), 'NoSuchEntityException', null),
    iam.send(new ListMFADevicesCommand({ UserName })),
    iam.send(new ListAccessKeysCommand({ UserName })),
  ]);
  const common = { file: `User ${UserName}`, link: console_(`users/details/${encodeURIComponent(UserName)}?section=security_credentials`) };
  const found = [];
  if (login && !devices.length) {
    found.push(problem({
      ...common, rule: 'aws-user-mfa', cis: '1.9', title: 'A user signs in with only a password',
      meaning: 'One stolen or guessed password is enough to get in as this user.',
      fix: 'Add an MFA device for this user, or remove their console sign-in if they do not need it.',
    }));
  }
  for (const { AccessKeyId, CreateDate } of keys.filter((k) => k.Status === 'Active')) {
    const { AccessKeyLastUsed: { LastUsedDate: used } = {} } = await iam.send(new GetAccessKeyLastUsedCommand({ AccessKeyId }));
    const about = `Key ending in ${AccessKeyId.slice(-4)}, created ${day(CreateDate)}, ${used ? `last used ${day(used)}` : 'never used'}.`;
    if (olderThan(used ?? CreateDate, UNUSED)) {
      found.push(problem({
        ...common, rule: 'aws-unused-key', cis: '1.11', key: AccessKeyId, details: about, title: `An access key was not used for ${UNUSED} days`,
        meaning: 'A forgotten key still works. If it is in an old project or on an old laptop, whoever finds it can use it.',
        fix: 'Deactivate it. If nothing breaks after a week or two, delete it.',
      }));
    } else if (olderThan(CreateDate, OLD)) {
      found.push(problem({
        ...common, rule: 'aws-old-key', cis: '1.13', key: AccessKeyId, details: about, title: `An access key is older than ${OLD} days`,
        meaning: 'The longer a key exists, the more places it was copied to.',
        fix: 'Make a new key, put it where the old one is used, then delete the old one. A role that needs no key is better still.',
      }));
    }
  }
  return found;
}

export const access = {
  id: 'access', area: 'access', label: 'Who can sign in', tools: [],
  async run({ home: { iam } }) {
    let names;
    let failure;
    try { names = (await all(paginateListUsers({ client: iam }, {}), 'Users')).map((u) => u.UserName); } catch (e) { [names, failure] = [[], e]; }
    // shortcut: every user is read at once, which AWS may slow down in accounts with hundreds of users, read them in groups then.
    const result = await each(['the account owner', ...(failure ? ['the list of users'] : names)], (name, i) => {
      if (i === 0) return owner(iam);
      if (failure) throw failure;
      return user(iam, name);
    });
    return { ...result, notes: failure ? [] : [`Read ${names.length} ${names.length === 1 ? 'user' : 'users'}.`] };
  },
};
