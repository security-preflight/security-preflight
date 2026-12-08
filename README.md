# Security Preflight

Security guardrails for AI coding agents. A scan of code, config and dependencies, a check that catches hallucinated and malicious packages before they are installed, and a gate that the agent's harness calls before installs, commits, pushes and deploys. Free, local, no account, no model calls. Node 20 or later.

```
npx security-preflight init
```

That one command shows every change it would make and asks before making it (`--yes` skips the question; with no terminal, nothing changes without `--yes`). It sets up the gate for Claude Code. What it changes on disk:

- `~/.claude/settings.json`: three hook entries are added (before shell commands, before file writes, at session start). Nothing else in the file is touched; a backup of the old file is kept.
- A copy of the tool in your data folder (`%LOCALAPPDATA%\security-preflight`, `~/Library/Application Support/security-preflight` or `~/.local/share/security-preflight`). The hooks run that copy, never `npx`.
- Per-project state in the same folder. Nothing is written into your projects.
- Run in a project, it ends with a first check: the findings the project already has are recorded as its baseline, so they never block; only new findings do. The first check looks up the project's dependencies (names and versions only, see Privacy).

Use `--dry-run` to see every change first, `--scope project` for one project only, `--no-first-scan` to skip the first check.

Output: `scan` prints a short text report on a terminal and JSON otherwise (schema `schemas/report.v1.json`); `--format text|json|md|sarif`. The gate answers in the harness's own format; its neutral decision object is `schemas/gate.v1.json`.

Exit codes: `scan` 0 GO or REVIEW, 1 NO-GO, 2 error. `packages` 1 when a package is blocked. `gate` and the generic hook: 0 pass or note, 2 deny, 3 ask.

## The gate's four answers

- **pass**: no output. The command runs under the harness's own rules. The gate never answers "allow": it never skips the harness's own approval.
- **note**: a line for the agent; the command runs. Example: the official installer of a known tool, a newly published version of an established package (inside the 72-hour release cooldown, with the newest older version named), or package names that come from a variable and could not be read.
- **ask**: requires your approval. Example: a possible typosquat of a popular package, a newly published package, a script piped from the network into a shell, an agent dismissing a finding that blocks deploys, or an agent removing the gate's hooks. Where the harness cannot ask (Claude Code in `dontAsk` or `bypassPermissions` mode), the gate denies and tells the agent to ask you.
- **deny**: the command is blocked. Example: a hallucinated package (a name that does not exist on the registry, which an attacker could register: slopsquatting), a malicious package, a hardcoded secret written into a source file, a deploy with a new blocking finding.

What it checks: package installs and runs (npm, pnpm, Yarn, Bun, Deno, pip, uv, Poetry, PDM, pipx), secrets in file writes and commits, pushes to the default branch, deploy and publish commands. It blocks only findings that are new since its first check of the project (the baseline).

## Commands

```
security-preflight scan [path]              # code, config and dependencies; --no-network skips registry lookups
security-preflight packages npm:<name> pypi:<name>   # check names before installing
security-preflight gate "<command>"         # what the gate would answer, without running anything
security-preflight init | doctor | uninstall
security-preflight rules | explain <RULE> | map [path]
security-preflight resolve <id> --dismiss "<what makes it safe>"
```

`preflight` is a short alias for `security-preflight`.

## Check that it works

After `init`, run `security-preflight doctor`. It sends a test package name through each installed hook and expects it to be denied.

Then ask your agent to run `npm install security-preflight-test-malware`. The gate blocks it before the package manager runs, and says it is a test entry. `security-preflight-test-malware` and `security-preflight-test-missing` are built-in test names: the tool answers them itself, without any network call, as "known malware" and "does not exist". They are not real incidents.

## Agents and harnesses

| | Status |
|---|---|
| Claude Code | supported (verified end to end with Claude Code 2.1.334) |
| Cursor (`init --agent cursor`) | experimental: built to Cursor's documented hook contract, not yet run in a real Cursor |
| git hooks (`init --git-hooks`) | supported |
| Any other harness: `security-preflight hook generic` (JSON in, decision out) | supported |

Code rules read JavaScript and TypeScript. Package checks cover npm and PyPI. Rule packs: universal and Cloudflare Workers. List the rules with `security-preflight rules`.

## Privacy

Only package names and versions leave your machine: to registry.npmjs.org, api.npmjs.org (download counts), pypi.org, api.deps.dev and api.osv.dev. No file content, no paths, no account. Names served by a private registry you configured are never sent to public services. `--no-network` (scan) or `SECURITY_PREFLIGHT_OFFLINE=1` (the gate) turns lookups off. The test names above are never sent anywhere.

## Limits

- The gate reads commands; it never runs them. What it cannot read it does not judge: a program name built at run time (`$(echo npm) install x`) is not seen, and package names from a variable or another program's output get a note, not a verdict.
- A command that edits files through a script of its own (for example `node -e` writing a settings file) is not recognised as a change to the gate's settings.
- The first check of a large project with many packages can take some seconds; the deploy gate has a hard stop of 20 seconds and fails open with a note.
- Findings are `confirmed` or `needs_review`. A review is a question, not a verdict.

## Remove it

```
security-preflight uninstall            # removes exactly what init added
security-preflight uninstall --purge    # also state, the copied runtime and backups
```

When an agent runs `uninstall`, it requires your approval first.

Site: https://securitypreflight.dev · Licence: MIT

## This repository

- `packages/core`: the engine. Rules, the dependency checks and the gate, with no Node-only APIs.
- `packages/cli`: the command-line tool and the hooks. This is the package published to npm as `security-preflight`.
- `fixtures/`: deliberately vulnerable sample code the tests run against. It is not real code and it holds no real secrets.
- `docs/rules/`: one page per detection rule, generated from the rules themselves.
- `scripts/`: the build, the rule-page generator, the tarball test and development tools.
- `docs/hook-contract.md`: how any agent harness can call the gate.
- `schemas/`: the JSON schemas of the report, the gate decision and the package check.

## Develop

```
npm install
npm run build
npm test
npm run lint
```

Node 20 or later. The tests use no network. [CONTRIBUTING.md](CONTRIBUTING.md) explains the layout, the conventions and how to add a rule.

## Security

To report a vulnerability in Security Preflight, see [SECURITY.md](SECURITY.md).

