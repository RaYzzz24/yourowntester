# Checkup (YourOwnTester)

A local Windows tool that scores a project folder or a GitHub repo. Plain Node 24, no build step, one dependency.
`server.js` serves `public/` on 127.0.0.1:4870; checks live in `lib/checks/`. The GitHub repo is public.

## Commands

- `npm test` - real scanners, needs the internet, about 1 minute
- `node --test test/server.test.js` - fast, no scanners
- `npm start` - set `NO_OPEN=1` so it does not open a browser

## Rules

- A checked folder is someone else's data. Without the user's tick, nothing in it may start: run programs by full
  path, without a shell, through `run()` in `lib/run.js`. `test/safety.test.js` guards this.
- The page adds report text with `h()` in `public/app.js`, never as HTML.
- No key may reach a report: gitleaks runs with `--redact=100`, other program output goes through `scrub()`.
- A new scanner version needs its new checksum in `lib/tools.js`.
- Write for a reader who is not a security expert: short, plain sentences.

## Skills

- Any code change: `ponytail`. Server, input or scanner changes: `ecc:security-review`.
- The page (`public/`): `impeccable` or `ui-ux-pro-max`. Bug fixes: `ecc:tdd-workflow`.
