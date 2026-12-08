# Changelog

## 0.1.1

Fixed:

- A folder reached through a symbolic link, a junction or a Windows short path was not always taken for the same folder. The commit check missed files that the same command adds (`git add <file> && git commit`); what one command recorded for a project (the baseline from `init`, a dismissal the gate saw, a push waiting for `ack`) could be missed by another that was given the folder in another spelling; and the home folder could be taken for a project. Every part of the tool now uses the real path, so the folder may be spelled any way.

Other changes (rules, messages, exit codes, schemas and options are the same as in 0.1.0):

- The descriptions inside the bundled data files no longer refer to files that are not part of the package.
- The package links to its source repository and issue tracker.
- The note on why INJ007 is experimental is reworded.

## 0.1.0 (first release)

The first published version.

- `scan`: code, config and dependency checks for JavaScript and TypeScript projects, with a universal rule pack, a Cloudflare Workers pack and npm and PyPI dependency rules. Text, JSON, Markdown and SARIF output; a verdict per deploy unit; a parse cache.
- `packages`: check npm and PyPI names before installing them (hallucinated packages, malicious packages, possible typosquats, newly published packages and versions, install scripts, known vulnerabilities).
- The gate: hooks for Claude Code (verified end to end with Claude Code 2.1.334) and Cursor (experimental, not yet run in a real Cursor), git hooks, and a generic JSON hook for other harnesses. Answers pass, note, ask or deny; never allow. Blocks only findings that are new since its first check of a project (the baseline).
- `init`, `doctor`, `uninstall`: set up, check and remove the hooks, each after showing the changes and asking; `init` copies its runtime to your data folder and, in a project, records the baseline.
- An agent cannot switch the gate off unseen: removing the hooks, approving dismissals, making a switch-off variable permanent, or deleting or rewriting the files that hold the hooks requires your approval.
- Built-in test names `security-preflight-test-missing` and `security-preflight-test-malware`, answered without any network call, to see the gate work.
