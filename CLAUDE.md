# Checkup (YourOwnTester)

A local Windows tool that scores a project folder or a GitHub repo. Plain Node 24, no build step.
`server.js` serves `public/` on 127.0.0.1:4870; checks live in `lib/checks/`. The GitHub repo is public.
`cloud/` is "Checkup for AWS", a private website that checks an AWS account. Its checks are `lib/aws.js` and `lib/checks/aws*.js`.

## Commands

- `npm test` - real scanners, needs the internet, about 1 minute
- `node --test test/server.test.js` - fast, no scanners
- `node --test test/aws.test.js` - the AWS part, a few seconds, never calls AWS. `npm run demo` shows its page
- `npm start` - set `NO_OPEN=1` so it does not open a browser

## Rules

- A checked folder is someone else's data. Without the user's tick, nothing in it may start: run programs by full
  path, without a shell, through `run()` in `lib/run.js`. `test/safety.test.js` guards this.
- The page adds report text with `h()` in `public/app.js`, never as HTML.
- No key may reach a report: gitleaks runs with `--redact=100`, other program output goes through `scrub()`.
- A new scanner version needs its new checksum in `lib/tools.js`.
- Write for a reader who is not a security expert: short, plain sentences.

## Checkup for AWS: decided, do not change without asking

- It runs fully in AWS and saves no reports on the user's PC.
- It costs about zero: only always-free limits. Keep the limits in `cloud/template.yaml`; a test guards them.
- It is deployed by the user from AWS CloudShell (see README). Never put AWS keys on the PC or in chat.
- It may only read the account. A new request needs its permission in `cloud/template.yaml`; a test compares them.
- Packages only the PC version needs go in `devDependencies`, so they are not sent to AWS.

## Skills

- Any code change: `ponytail`. Server, input or scanner changes: `ecc:security-review`.
- The page (`public/`): `impeccable` or `ui-ux-pro-max`. Bug fixes: `ecc:tdd-workflow`.
