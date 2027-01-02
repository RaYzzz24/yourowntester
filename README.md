<h1><img src="public/icon.svg" alt="" width="36" height="36"> Checkup</h1>

**Find out how healthy your project is, and whether a GitHub repo looks safe before you use it.**

Checkup runs on your own Windows PC. Point it at a project folder, of any size, or paste a GitHub link. It runs several well-known security scanners, explains what they find in plain words, and gives you one clear answer. A second version checks an AWS account, and runs in the cloud.

**[Open the live AWS demo](https://sqoc3wpr2kp46qxdbvulg2d5pi0garjy.lambda-url.ap-south-1.on.aws/demo)**, which shows a report with made-up data.

![The report for a project: a score of 49 out of 100, the areas that were checked, and a list of problems](docs/report.png)

## What you can do with it

- **Score your own project out of 100.** See leaked keys, unsafe code, vulnerable packages and likely bugs, with what each one means and how to fix it.
- **Check a GitHub repo before you use it.** Find out whether it looks harmful, whether its licence lets you use it, and how to import it.
- **Check your AWS account.** A [separate private website](#checkup-for-aws), which runs in the cloud, finds ports and storage open to the whole internet, and things you pay for but do not use.
- **Track your progress.** Each report shows what is new and what was fixed since the last check.
- **Remove false alarms.** Mark one as "Not a real problem" and the score updates. You can undo it.
- **Get help fixing things.** Copy the list of problems, ready to paste into Claude.

## Start

You need Windows, [Node.js 24 or newer](https://nodejs.org) and [Git](https://git-scm.com). Checking a running app also needs Chrome.

```powershell
git clone https://github.com/RaYzzz24/yourowntester.git
```

Then double-click `start.cmd` in the new folder. Your browser opens at http://localhost:4870. Close the black window to stop Checkup.

![The start page: choose your own project or a GitHub repo, with earlier checks listed beside it](docs/start.png)

The first check downloads about 140 MB of scanners into `.checkup\tools` in your Windows user folder. Every download is compared with a known checksum, and deleted if it does not match.

Keep Checkup next to your projects, not inside one. Otherwise it is checked as part of that project.

## Check your own project

Choose **My project** and pick a folder.

| Area | Share of the score | Checked with |
|---|---|---|
| Unsafe code | 25 | [Opengrep](https://github.com/opengrep/opengrep) with [Semgrep's rules](https://github.com/semgrep/semgrep-rules), plus the rules in `lib/rules` |
| Leaked keys, in files and git history | 20 | [Gitleaks](https://github.com/gitleaks/gitleaks) |
| Vulnerable packages | 20 | [OSV-Scanner](https://github.com/google/osv-scanner) |
| Likely bugs in JavaScript, TypeScript and Python | 15 | [Oxlint](https://github.com/oxc-project/oxc) and [Ruff](https://github.com/astral-sh/ruff) |
| The project's own tests, type check and lint | 10 | The project's own scripts, only if you tick the box |
| The running app | 10 | Your Chrome, on localhost addresses only |

**Deep review** is a separate button. It asks [Claude Code](https://claude.com/claude-code) to look for logic loopholes, such as a player giving themselves points. It needs your own Claude account and never changes the score.

### Reading the score

- Any critical problem limits the score to 49. Any high problem limits it to 79.
- An area that was not checked is left out and marked "Not checked". If a security check fails, the result is "Incomplete" and there is no score.
- Made-up keys, file fingerprints and ids are listed under "Good to know" and cost no points. They are never hidden, in case one is real after all.
- Folders listed in `.gitignore` are skipped, because they usually hold downloads or build output.
- A high score means these checks found nothing. It does not prove the project has no bugs.

## Check a GitHub repo

Choose **A GitHub repo** and paste its address.

![The answer for a made-up harmful repo: do not use this repo, with five questions answered below](docs/repo.png)

You get a verdict and five answers: does it look harmful, are the packages it brings safe, are you allowed to use it, how can you import it, and is someone looking after it.

- Checkup downloads the newest version to a temporary folder, reads it and deletes it. Nothing in it is started or installed, and your GitHub login is not used.
- It looks for hidden code, code that steals passwords or wallets, crypto miners, and files that start something when you install or open the repo.
- Files that tell scanners to look away are ignored, so a repo cannot hide its code that way.
- "No warning signs found" is a good sign, not a promise. New or clever tricks can be missed, and the package on npm can differ from the code on GitHub.

It works for public GitHub repos up to 1 GB. **My project** does not look for signs of harmful code, so use the link for other people's repos.

## Checkup for AWS

This part runs completely in your own AWS account, as a private website. Nothing is installed or saved on your PC. It checks every region, scores the account out of 100, keeps the reports and emails you one each morning. [See the live demo](https://sqoc3wpr2kp46qxdbvulg2d5pi0garjy.lambda-url.ap-south-1.on.aws/demo).

| Area | Share of the score | What it looks for |
|---|---|---|
| Who can sign in | 30 | An owner login without MFA or with an access key, users without MFA, old and forgotten access keys |
| Servers and ports | 25 | Databases, server logins and other ports open to the whole internet, and servers that still allow IMDSv1 |
| Public data | 25 | S3 buckets, disk copies and databases that people outside can reach |
| Paid for but unused | 10 | Stopped servers and databases, disks without a server, idle load balancers, reserved IP addresses nobody uses |

Problems that match a rule in the [CIS AWS Foundations Benchmark 5.0](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html) show its number. It covers a small part of that standard, not all of it. It also lists running servers, databases and NAT gateways, as a reminder. Amounts are estimates at US prices.

```mermaid
flowchart LR
  You[Your browser] -->|HTTPS| L[Lambda: website and checks]
  S[EventBridge Scheduler] -->|every morning| L
  L -->|who is this?| C[Cognito]
  L -->|only reads| A[Sign-in, server, database and storage settings]
  L -->|keeps reports| D[DynamoDB]
  L --> N[SNS] --> E[Your email]
```

### Why it is built this way

- **Only you can sign in.** Cognito holds one user, and nobody can register. Every request except the page itself and the demo needs a valid sign-in.
- **It cannot change your account.** Its role may read the settings above, use its own table and send its own email. A test fails if the code asks for more than the role allows.
- **A gap never looks like a clean result.** If one region, bucket or user cannot be read, there is no score.
- **It is made to stay in the always-free limits.** The table has a fixed low capacity, logs are deleted after 7 days, and a budget emails you as soon as the account costs more than one cent in a month.
- **Strangers cannot run up a bill.** The website handles a few requests at a time. After more than 1,000 requests in an hour it switches itself off and emails you, and AWS does not charge for the requests it then refuses. Visitors to the demo cannot start a check.

### Put it in your account

It runs in the AWS account you are signed in to, and only that account pays if anything is ever charged. You need no programs and no access keys. Open [CloudShell](https://console.aws.amazon.com/cloudshell/home) in the AWS console, in the region you want, and paste this with your own email:

```bash
git clone https://github.com/RaYzzz24/yourowntester.git && cd yourowntester
sam build --template cloud/template.yaml
sam deploy --stack-name checkup --resolve-s3 --capabilities CAPABILITY_IAM --parameter-overrides Email=you@example.com
```

At the end it prints the address of your website and of its demo. You get two emails: one with your first password, and one with a link to confirm the daily report.

If `aws lambda get-account-settings --query AccountLimit.ConcurrentExecutions` prints 10, add `Cap=0` after your email. If the website ever switches itself off, the `SwitchOn` line from the end of the deployment starts it again.

To remove everything, reports included, run `sam delete --stack-name checkup` in the same place.

### See it without AWS

This opens the same website on your PC with made-up data. Any email and password work.

```powershell
npm run demo
```

## Your projects and your privacy

**Checkup does not edit your files, install packages or run fix scripts.** Two boxes, both off at first, start code from your project:

- "Run the project's own tests" runs its scripts. Only tick it for projects you trust.
- "Also build it" rewrites its build folder.

On a running app, Checkup opens pages, presses nothing, and blocks requests that could change data.

**Reports stay on your PC**, in `.checkup\data` in your Windows user folder, with keys hidden. This is what leaves your PC:

- Package names and versions go to [osv.dev](https://osv.dev) with each check.
- Checking a repo asks GitHub about it, and asks npm about its packages.
- Deep review sends your code to Anthropic, without `.env` and key files, and only when you press the button.
- The page loads its fonts from Google.

## Limits

- It only runs on Windows.
- Scanners raise false alarms and miss things. Treat a report as a starting point.
- Unity, Unreal and Godot projects get code, key and package checks. Nothing plays the game.
- Pages behind a login are not tested.
- Checkup for AWS looks at IAM users, EC2, load balancers, RDS and S3. It does not read what IAM policies allow, or check other services. It does not read your bill, so other services can still cost money.

## Changing it

It is plain Node.js, HTML, CSS and JavaScript, with Playwright and the AWS SDK as its only dependencies, and no build step.

```powershell
npm install
```

```powershell
npm test
```

The tests use the real scanners and need the internet. Scanner versions and checksums are in `lib/tools.js`. To update one, change both.

## Licence

Checkup is free to use, change and share, also in something you sell, under the [MIT licence](LICENSE). Keep the licence text with it.

The scanners are not part of this repo. They are downloaded from their own projects and keep their own licences. Semgrep's rules are free for your own use, but may not be bundled into a product you sell.
