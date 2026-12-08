# Security Preflight: the hook contract

The gate is one small program that a harness, a git hook or any wrapper calls before a shell command runs, before a file is written, and when a session starts. It answers **pass**, **note**, **ask** or **deny**. It never grants permission: there is no "allow" answer, and `pass` means "say nothing".

```
node <runtime>/hook.mjs <adapter> [event] [args]        # what `security-preflight init` installs (absolute paths)
security-preflight hook <adapter> [event] [args]        # the same, through the CLI
security-preflight gate "<command>" [--cwd <dir>] [--json] [--record]   # preview, no side effects without --record
```

Adapters: `claude` (Claude Code), `cursor` (Cursor), `git` (git hooks), `generic` (anything else, documented below).

## Generic adapter

`security-preflight hook generic` (or `node <runtime>/hook.mjs generic`) reads one JSON object on stdin:

```json
{ "event": "before_shell", "command": "npm install left-pad", "cwd": "/abs/project", "dialect": "posix", "session": "optional id" }
{ "event": "before_write", "file": "src/config.ts", "texts": ["new text", "…"], "old_texts": ["replaced text"], "whole": false, "cwd": "/abs/project" }
{ "event": "session_start", "cwd": "/abs/project" }
```

- `dialect` is `posix` (default), `powershell` or `cmd`.
- `texts` holds only the new text of the write (for an edit, the replacement text). Optional: `old_texts`, the text an edit replaces, and `whole: true` when the write replaces the whole file. Both are used only to tell whether a write removes the gate's own hook entries; without them that check is skipped for edits and whole-file writes are not compared.
- `session` is optional; notes that a check did not run are given at most once per session and reason.

It prints the decision object (schema `schemas/gate.v1.json`) and exits **0** for `pass` and `note`, **2** for `deny`, **3** for `ask`. A wrapper that cannot ask a person should treat 3 as "stop and ask", never as "go ahead".

```json
{
  "schema": "security-preflight.gate/v1",
  "gate": "install | write | commit | push | ship | session | weaken | none",
  "decision": "pass | note | ask | deny",
  "ran": true,
  "incomplete": null,
  "ms": 412,
  "agent_message": "for the model: at most 25 lines and 2,000 characters",
  "user_message": "for the developer: at most 3 lines",
  "findings": ["f_…"],
  "packages": [{ "ecosystem": "npm", "name": "…", "version": null, "verdict": "block | caution | ok | unknown", "rules": ["DEP001"] }]
}
```

- `pass`: both messages are empty. Say nothing; let the action run under the harness's own rules.
- `note`: show `agent_message` to the model; the action runs.
- `ask`: show `user_message` to the developer and let them decide; `agent_message` says what requires the developer's approval. It does not claim the developer was asked: the Claude Code and Cursor adapters add "The developer was asked to approve." only where the harness really asks, and a wrapper may do the same.
- `deny`: stop the action; `agent_message` says why and what to do instead; `user_message` is a one-line summary.
- `incomplete` is `timeout`, `offline` or `error` when the gate failed open; the decision is then `pass` or `note`.

Messages never contain a secret value or a code excerpt: names, paths and commands are stripped of control characters, capped, quoted and redacted.

## What each event checks

| Event | Gate | Fires on | Hard stop |
|---|---|---|---|
| `before_shell` | install | `npm/pnpm/yarn/bun/deno` installs, `pip/uv/poetry/pdm/pipx` installs, `npx`/`dlx`/`bunx`/`uvx`/`uv run --with`/`pipx run`/`npm create`, manifest installs (`npm ci`, `pip install -r`, `uv sync` …), `curl … \| sh`. Package names from a variable, a substitution or another program's output (`npm i $PKG`, `xargs npm install`, a `for` loop) get a note: they could not be read. A script piped from an official installer address (`packages/core/src/gate/data/known-installers.json`) gets a note; any other piped script asks. An install with scripts switched off (`--ignore-scripts`, Yarn's `--mode=skip-build`) and Bun installs do not ask about install scripts. A newly published version of an established package, with no other signal, gets a note naming the newest version past the 72-hour release cooldown; a new package, a new version that adds an install script, or a new version with few downloads or a possible typosquat requires approval. `npx`, `npm exec`, `dlx` and `bunx` of a package the project already has (nearest `node_modules` or lockfile) run the installed copy: only malware in that version counts | 3 s |
| `before_shell` | commit | `git commit` (staged changes, `-a`, paths added earlier in the same command) | 5 s |
| `before_shell` | ship / push | deploy and publish commands (`packages/core/src/gate/data/ship-commands.json`), `git push` to the default or a production branch | 20 s |
| `before_shell` | weaken | requires the developer's approval: `security-preflight resolve … --dismiss` on a finding that blocks, `scan --baseline write`, `uninstall`, `ack` (any spelling of the CLI); a command that makes a switch-off variable permanent (`setx`, `[Environment]::SetEnvironmentVariable(…, 'User'/'Machine')`, `launchctl setenv`, a write into a shell or PowerShell profile) with `SECURITY_PREFLIGHT_GATE*`, `_DEADLINE_MS*`, `_DEP_BUDGET_MS`, `_OFFLINE`, `_HOME`, `_DATA_DIR` or `_CONFIG_DIR`; a command that deletes, moves or rewrites (`rm`, `del`, `Remove-Item`, `mv`, `sed -i`, `tee`, `>`, `Set-Content`, `Out-File`, `truncate`, a copy over it) a Claude Code or Cursor settings file or git hook that holds our entries, or our data or config folder. The rules are data: `packages/core/src/gate/data/weaken.json`. A variable set for one command or one shell (`X=1 cmd`, `export`, `$env:X = …`) stays silent | |
| `before_write` | write | a confirmed secret in the new text (allowed only into a git-ignored secrets file); edits to `security-preflight.config.json`, `.security-preflight/`, or new `security-preflight-ignore` markers ask; a write or edit that removes or changes our entries in a settings file or git hook, adds a switch-off variable to a Claude Code settings `env` block, or writes into our data or config folder asks | 2 s |
| `session_start` | session | reads state only; speaks once per project, then only about known high findings | 1 s |

The deadline counts from process start. When it fires, the network is closed, worker and git processes are terminated, and the fail-open answer is printed. The ship gate blocks only findings that are new since its first check of the project; the baseline is kept per user, outside the project.

## Test names

`security-preflight-test-missing` and `security-preflight-test-malware` (npm and PyPI) are answered by the tool itself, without any network call: "does not exist" (DEP001) and "known malware" (DEP002), labelled `TEST ENTRY, not a real incident` in every message. `doctor` uses the first for its self-test; ask an agent to install the second to watch the gate stop it.

## Limits

The classifier reads commands; it never runs or expands them. What it cannot read it does not judge:

- A program name built at run time is not seen: `$(echo npm) install foo`, `& $tool install foo`, `"${PM}" add foo`. No action, no note.
- Package names from a variable, a substitution, a file or another program (`npm i $PKG`, `npm i $(cat list)`, `xargs npm install`, `find … -exec npm install {} +`) are not judged; the gate gives a note instead.
- `eval`, `iex` and `Invoke-Expression` are read when their argument is a literal; `bash -c`, `powershell -Command`, `cmd /c` likewise. Nesting is read three levels deep.
- A change to the gate's settings made by a program of its own (`node -e "fs.writeFileSync(…)"`, a Python script, an editor) is not recognised; only the shell commands and harness tools listed above are.
- `git commit --no-verify` and `git push --no-verify` skip git hooks; the Claude Code and Cursor hooks still see those commands.

## Harness adapters

| | Claude Code (`hook.mjs claude`) | Cursor (`hook.mjs cursor <event>`) | git (`hook.mjs git pre-commit` / `pre-push <remote> <url>`) |
|---|---|---|---|
| Input | PreToolUse JSON (`tool_name`, `tool_input.command` / `file_path` + `content` / `new_string`), SessionStart JSON | `beforeShellExecution` `{ command, cwd }`, `sessionStart` | staged content; pre-push refs on stdin |
| pass | no output, exit 0 | no output, exit 0 | no output, exit 0 |
| note | `hookSpecificOutput.additionalContext` | not shown (no context-only answer; never `allow`) | stderr, exit 0 |
| ask | `permissionDecision: "ask"`, reason = person's text, `additionalContext` = agent's text | `permission: "ask"`, `user_message`, `agent_message` | printed notice; a weakening blocks pushes until `security-preflight ack` is run in a terminal |
| deny | `permissionDecision: "deny"`, reason = agent's text, `systemMessage` = person's line | `permission: "deny"`, both messages | stderr, exit 1 |
| ask when the harness cannot ask | `permission_mode` `bypassPermissions` or `dontAsk`: deny, telling the agent to ask the developer (never "the developer was asked") | | |

Claude Code facts are from https://code.claude.com/docs/en/hooks; Cursor facts from https://cursor.com/docs/hooks, which redirects to https://docs.grok.com/build/agents-window/hooks.

## Environment

| Variable | Effect |
|---|---|
| `SECURITY_PREFLIGHT_GATE=off` | every gate off (user level; a project config cannot do this). The weakening checks above stay on: an agent that makes one of these switches permanent is asked about it |
| `SECURITY_PREFLIGHT_GATE_<INSTALL\|WRITE\|COMMIT\|SHIP\|PUSH\|SESSION>=off` | one gate off |
| `SECURITY_PREFLIGHT_GATE_PUSH=always` | judge every push, not only the default branch |
| `SECURITY_PREFLIGHT_OFFLINE=1` | no registry lookups (the install gate fails open with a note) |
| `SECURITY_PREFLIGHT_DEADLINE_MS[_<GATE>]` | hard stop in ms (tests) |
| `SECURITY_PREFLIGHT_DEP_BUDGET_MS` | the ship gate's dependency lookup window (default 8 s) |
| `SECURITY_PREFLIGHT_DATA_DIR`, `_CACHE_DIR`, `_CONFIG_DIR`, `_HOME` | where state, caches, user config and the home folder are (tests, portable setups) |
| `SECURITY_PREFLIGHT_NET_ORIGIN` | tests only: every registry request goes to this origin as `/<host><path>` |

User config (`%APPDATA%\security-preflight\config.json`, `~/Library/Application Support/security-preflight/config.json`, `$XDG_CONFIG_HOME/security-preflight/config.json`):

```json
{ "gates": { "install": true, "write": true, "commit": true, "ship": true, "push": "default-branch", "session": true }, "failOn": "high", "productionBranches": ["production", "prod"] }
```

A project's `security-preflight.config.json` may suppress findings with reasons and tighten the gate (`"failOn": "medium"`, `"gate": { "push": "always" }`). Anything that would switch a gate off, loosen the threshold, raise budgets or turn the network off is ignored, with a one-time note.
