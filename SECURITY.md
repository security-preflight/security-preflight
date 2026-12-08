# Security policy

## Reporting a vulnerability

Please report a vulnerability in Security Preflight privately, through GitHub: open the **Security** tab of this repository and choose **Report a vulnerability**. Do not open a public issue for it.

Include what you found, the version (`security-preflight --version`), and the smallest example that shows it. If the report contains code that looks like a real secret, replace the secret first.

You will get an answer in the same private thread. A fix is released as a new version on npm, and the changelog says what changed.

## Scope

In scope: the command-line tool, the hooks and the rules in this repository, and the website at https://securitypreflight.dev.

A rule that misses a vulnerability in your code, or reports a finding that is not real, is a bug in that rule and not a vulnerability in Security Preflight: please open a normal issue for it. `docs/hook-contract.md` lists the known limits of the gate.

## The test names

`security-preflight-test-missing` and `security-preflight-test-malware` are empty packages that we publish on purpose. The tool answers these two names itself, as a harmless way to check that the install check works. They are not malware.
