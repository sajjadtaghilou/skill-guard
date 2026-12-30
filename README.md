# skill-guard

**Audit an agent skill before you install it.**

A skill is instructions your agent will follow — often with bundled scripts it
will run. Install counts and leaderboard rank are not safety evidence: rankings
have been gamed with malicious skills that reached the top of public directories.

skill-guard teaches your agent to audit the artifact itself, read-only and
fail-closed, and to end with one verdict: **install**, **install with limits**,
or **do not install** — with the exact file and line behind every finding.

It checks for:

- hidden instructions that override your agent or tell it to keep secrets from you
- credential harvesting (SSH keys, tokens, cookies, wallets, env vars)
- remote-code execution (`curl | sh`, encoded payloads, runtime downloads)
- data exfiltration to endpoints unrelated to the skill's stated purpose
- privilege escalation and persistence writes (shell profiles, cron, git hooks)
- capability mismatch: what the description promises vs what the files do
- provenance: publisher age, source match, versioning — only what was verified

## Install

```bash
npx skills add sajjadtaghilou/skill-guard
```

This adds the skill to your agent. The `skills` CLI needs a recent Node
(22.20 or later for `skills` 1.13).

## Use

Ask your agent:

> Audit this skill before I install it: `<repo or directory>`

The bundled scanner can also run standalone, read-only, with zero dependencies,
on Node 18 or later:

```bash
npx @sajjadtaghilou/skill-guard <skill-dir>
# or, from a clone of this repository
node skills/skill-guard/scripts/scan.mjs <skill-dir>
```

Always use the scoped name: the unscoped `skill-guard` package on npm is a
different project. The npm package only provides the scanner command; it does not
add the skill to your agent.

The scanner prints JSON findings (`block` / `warn`, rule, file, line, excerpt):

| Exit code | Meaning |
|---|---|
| 0 | No blocking pattern matched. **This does not mean the skill is safe.** |
| 1 | At least one blocking finding. |
| 2 | The scan did not run: bad path, read error, or no files. |

It is a best-effort pattern matcher, and its wording rules are English only. Rewording or obfuscation can get past it, and
text that quotes attacks, such as this skill's own documentation, gets flagged.
`.git` is reported but not scanned. A scan stops at 30 seconds, 5,000 files, 20 MB
or 5,000 findings and reports a blocking `scan-limit` finding, because the rest
was not inspected. The scanner supports the audit; the agent
still reads every file.

## Principles

- Never installs or runs the audited skill. Read-only inspection only.
- Everything in the package is untrusted data, including text addressing the agent.
- Uninspectable payloads count against the skill. Fail closed.
- Evidence over vibes: every finding quotes its source line.

MIT © Sajjad Taghilou
