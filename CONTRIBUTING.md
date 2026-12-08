# Contributing to Security Preflight

Thank you for helping. This page explains how the repository is built and tested, where things live, how to add a rule, and the conventions the code follows. For security reports, see [SECURITY.md](SECURITY.md) instead of opening an issue.

## Build and test

You need Node 20 or later and git.

```
npm install          # development dependencies only; the published CLI has no runtime dependencies
npm run build        # typecheck, bundle packages/cli/dist/, regenerate docs/rules/
npm test             # the whole suite, without network access
npm run lint         # ESLint
npm run format:check # Prettier (npm run format rewrites the files)
```

Running the CLI from the repository:

```
node packages/cli/dist/security-preflight.mjs scan <path> --format text
node packages/cli/dist/security-preflight.mjs gate "npm i security-preflight-test-malware" --json
node scripts/dev.mjs <file.ts> [args]   # run a TypeScript script without building
```

When you run the tool on a real project during development, point `SECURITY_PREFLIGHT_CACHE_DIR` at a scratch folder. Never run `init`, `doctor` or `uninstall` against your own home folder while working on them: set `SECURITY_PREFLIGHT_HOME`, `SECURITY_PREFLIGHT_DATA_DIR`, `SECURITY_PREFLIGHT_CACHE_DIR` and `SECURITY_PREFLIGHT_CONFIG_DIR` to scratch folders, as the tests do.

### How the tests stay offline

- CLI tests set `SECURITY_PREFLIGHT_OFFLINE=1` and a cache folder of their own.
- Dependency tests use `tests/support/registry.ts`, a stand-in for npm, PyPI, deps.dev and OSV that answers from a small "world" per test, plus real response bodies recorded in `fixtures/deps/recorded.json` (`node scripts/record-deps.mjs` records them again).
- Hook tests build the bundle into a temporary folder (`buildBundle()`), serve the registry stand-in over local HTTP (`registryServer(world)`, reached through `SECURITY_PREFLIGHT_NET_ORIGIN`) and use silent servers to test deadlines. Spawn processes asynchronously (`runProc`), otherwise the in-process servers cannot answer.
- `init`, `doctor` and `uninstall` run only in temporary homes (`sandbox()` in `tests/support/hooks.ts`: own data, cache, config and home folders and an empty global git config).
- The tarball test (`tests/release.test.ts`, or `node scripts/release-check.mjs` by hand) packs a staging copy of the package, installs it offline into a scratch project and runs the installed commands. It runs after the other tests, because the deadline tests measure wall-clock time.
- `node scripts/devtools/test-path-spellings.mjs` runs the suite again with the temporary folder spelled another way than its real path (a Windows short name, and a junction or symbolic link), because the tool must treat every spelling of a folder as the same folder.

`node scripts/smoke-deps.mjs` is the one check against the live registries; run it by hand after `npm run build` when you change the dependency clients.

## Layout

- `packages/core/src/`: the engine. It uses no Node-only APIs; files reach it through a `FileSource`.
  - `project/`: projects, entry points and Wrangler configuration (including redirected deploy configs).
  - `code/`: a facade over the Babel parser that produces a `FileModel` per file; `codec.ts` packs models for the cache.
  - `surface/`: routes, guards in front of them, and what each route does (database writes, paid APIs, email).
  - `packs/`: the rules, one file per rule, in the `universal`, `cloudflare` and `deps` packs.
  - `deps/`: manifests and lockfiles, the registry and advisory clients (behind an injected `fetch` and cache), and `judge.ts`, which decides DEP001 to DEP011 for both `scan` and `packages`. `deps/data/` holds the vendored lists.
  - `gate/`: the gate, pure and harness-neutral. `shell.ts` tokenizes POSIX shell, PowerShell and cmd; `classify.ts` turns a command into actions and never executes or expands anything; `prefilter.ts` is the cheap first test the hook runs; `install.ts`, `write.ts`, `ship.ts` and `session.ts` judge; `messages.ts` caps and redacts every message. Its decision object is described by `schemas/gate.v1.json`.
  - `report/`: text, Markdown, SARIF and route-map output.
- `packages/cli/src/`: the command-line tool. `commands/` has one file per command; `disk.ts` reads projects from disk; `cache.ts` keeps the disk caches; `net.ts` is the HTTPS transport (one keep-alive agent that can be closed at any time; the CLI never calls `process.exit()`).
  - `gate/`: the gate's I/O: `run.ts` turns events into decisions under hard deadlines counted from process start, the ship gate scans in a worker (`ship-worker.ts`) that can be stopped, and `git.ts` calls git with fixed arguments.
  - `hook/`: the hook entry (`dist/hook.mjs`) and the adapters for Claude Code, Cursor, git hooks and the generic JSON contract (`docs/hook-contract.md`).
- `fixtures/`: deliberately vulnerable sample code. `fixtures/rules/<ID>/{bad,good}/` holds one small project per rule, `fixtures/surface/<style>/` one app per routing style with its `expected.json`, `fixtures/apps/` three sample apps, `fixtures/projects/` project layouts (a repository with several deploy units, a redirected Wrangler config).
- `schemas/`: JSON schemas of the report, the gate decision and the `packages` output.
- `scripts/`: the bundler, the rule-page generator, the tarball test, the data refresh scripts, and `scripts/devtools/` for profiling and inspecting the classifier and the route extractor.
- `release/holding/`: the two placeholder packages published under the built-in test names.

## Fixtures and fake secrets

- A fixture that has only `src/index.ts` gets a default `wrangler.jsonc` with `DB`, `KV`, `BUCKET` and `AI` bindings.
- Dot files are stored as `_dot_<name>` (`_dot_env` loads as `.env`), so that no tool treats them as real configuration.
- Secrets in fixtures are written as `{{FAKE:<type>}}` and generated at test time by `tests/support/fake.ts`. Never commit anything that looks like a real credential.
- A dependency fixture carries a `registry.json`: the registry world the tests serve for it. It is not part of the scanned files.
- Prettier does not touch `fixtures/`: the tests depend on their exact lines.

## Adding a rule

1. Create `packages/core/src/packs/<pack>/<ID>.ts` exporting a `Rule`: id, title, severity, category, pack, docs (why, fix, verify, bad, good, refs), an optional review question, and `run(ctx, project, env)` returning raw findings. Use the helpers in `packs/helpers.ts`; rules never touch parser nodes directly.
2. Register it in `packages/core/src/packs/index.ts`.
3. Add `fixtures/rules/<ID>/bad/` and `fixtures/rules/<ID>/good/`.
4. Say what the rule reports in `packages/core/src/packs/reports.ts` (`confirmed`, `review` or `both`). The rule test checks the bad fixture against it.
5. Run `npm test` (the rule test runs both fixtures automatically) and `npm run build` (writes the rule's page in `docs/rules/`).

Some rules need more:

- A rule that cannot yet be precise ships with `experimental: true` and a `note` that says why; it is off by default.
- A dependency rule puts its logic in `deps/judge.ts`, and its fixtures carry a `registry.json`. Never ask a public registry about a name that a configured private registry serves.
- A review that must be answered before a deploy sets `blocking: true` on the raw finding, only when the extractor is sure (guard status `none_found`, never `unknown`), and its question says what a valid dismissal names.

Precision comes before coverage. A finding is `confirmed` only when the tool is sure; otherwise it is `needs_review`, with a question that says what confirms it and what dismisses it. Evidence lines are redacted on output, but never put a secret value into a title or evidence on purpose.

## Conventions

- **The gate never grants permission.** It answers pass (no output), note, ask or deny, never allow. Adapters render a decision; they decide nothing.
- **The classifier reads, it never runs.** What it cannot read it does not judge. A new program name it reacts to must also be added to `prefilter.ts`, and every new positive in the classifier corpus (`tests/gate-classify.test.ts`) gets a negative next to it.
- **Vendor facts come with their source.** A ship command in `gate/data/ship-commands.json` and an installer in `gate/data/known-installers.json` each name the vendor documentation they were checked against. What cannot be verified stays out.
- **Switching the gate off is data.** `gate/data/weaken.json` lists the variables, shell profiles, programs and settings files involved; `gate/weaken.ts` and `classify.ts` read it.
- **Package names in tests, scripts and rule pages must not be registrable by a stranger.** Use the built-in test names `security-preflight-test-missing` and `security-preflight-test-malware` (answered locally, never sent anywhere), well-known real packages, or the registry stand-in. A test checks the rule pages.
- **Words.** Messages, rule pages, help and shipped documents use: hallucinated package, slopsquatting, possible typosquat, malicious package, hardcoded secret, finding, baseline, blocked, requires approval, the developer. Write real plurals with `util/plural.ts`, never "finding(s)". A test searches every string literal.
- **Every user-visible name** comes from `packages/core/src/product.ts`.
- **Comments** explain what the code does that is not obvious, or why: a constraint, or a platform fact with the page it comes from.
- **Tests** are named for the behaviour they check.

## Releases

The published package is `packages/cli`. The build copies `schemas/` into it; it ships `README.md`, `LICENSE`, `CHANGELOG.md`, `dist/` and `schemas/`, and has no dependencies and no install scripts. Its version must equal `PRODUCT.version` in `product.ts` (a test checks it), and every release has a changelog entry. `node scripts/release-check.mjs --from-package` runs the tarball test against the package folder as it is.
