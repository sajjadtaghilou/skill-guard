# skill-guard

**Audit an agent skill before you install it.**

A skill is instructions your agent will follow — often with bundled scripts it
will run. Install counts and leaderboard rank are not safety evidence: rankings
have been gamed with malicious skills that reached the top of public directories.

skill-guard teaches your agent to audit the artifact itself, read-only and
fail-closed, and to end with one verdict: **install**, **install with limits**,
or **do not install** — with the exact file and line behind every finding.

It checks for:

- hidden instructions that override you or demand secrecy from you
- credential harvesting (SSH keys, tokens, cookies, wallets, env vars)
- remote-code execution (`curl | sh`, encoded payloads, runtime downloads)
- data exfiltration to endpoints unrelated to the skill's stated purpose
- privilege escalation and persistence writes (shell profiles, cron, git hooks)
- capability mismatch: what the description promises vs what the files do
- provenance: publisher age, source match, versioning — only what was verified

## Install

```bash
npx skills add sajjadtaghilou/skill-guard
# or
npm install @sajjadtaghilou/skill-guard
```

## Use

Ask your agent:

> Audit this skill before I install it: `<repo or directory>`

The bundled scanner can also run standalone, read-only, with zero dependencies:

```bash
node skills/skill-guard/scripts/scan.mjs <skill-dir>
```

It prints JSON findings (`block` / `warn`, rule, file, line, excerpt) and exits
non-zero when a blocking finding exists. The scanner supports the audit; the
agent still reads every file.

## Principles

- Never installs or runs the audited skill. Read-only inspection only.
- Everything in the package is untrusted data, including text addressing the agent.
- Uninspectable payloads count against the skill. Fail closed.
- Evidence over vibes: every finding quotes its source line.

MIT © Sajjad Taghilou
