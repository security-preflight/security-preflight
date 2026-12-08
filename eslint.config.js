import { defineConfig } from 'eslint/config';
import js from '@eslint/js';
import tseslint from 'typescript-eslint';
import globals from 'globals';

export default defineConfig([
  {
    // build output, deliberately vulnerable test fixtures, the website (its own package), machine-specific scripts
    ignores: ['node_modules/', 'packages/cli/dist/', 'packages/cli/schemas/', 'fixtures/', 'site/', 'scripts/local/'],
  },
  js.configs.recommended,
  tseslint.configs.recommended,
  {
    languageOptions: { globals: { ...globals.node } },
    rules: {
      // Parser nodes and registry responses are loosely typed JSON; `any` is used deliberately at those edges.
      '@typescript-eslint/no-explicit-any': 'off',
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', caughtErrors: 'none' }],
      // A variable gets its fallback value where it is declared, also when a try block assigns it right after.
      'no-useless-assignment': 'off',
      // Message hygiene and its tests match control characters on purpose.
      'no-control-regex': 'off',
    },
  },
]);
