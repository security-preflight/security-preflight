// Every user-visible name lives here. A rename is one edit here plus a search.
export const PRODUCT = {
  name: 'security-preflight',
  displayName: 'Security Preflight',
  /** Main CLI command (same as the npm package name). */
  cliName: 'security-preflight',
  /** Short alias installed by the same package. */
  shortCliName: 'preflight',
  npmPackage: 'security-preflight',
  version: '0.1.1',
  configFile: 'security-preflight.config.json',
  /** Folder in the user's project for files we write on request (baseline) and cache. */
  projectDir: '.security-preflight',
  baselineFile: '.security-preflight/baseline.json',
  schemaId: 'security-preflight.report/v1',
  schemaUrl: 'https://securitypreflight.dev/schemas/report.v1.json',
  /** The product's site. */
  homepage: 'https://securitypreflight.dev',
  ignoreComment: 'security-preflight-ignore',
  docsBase: 'rules/',
} as const;
