import { defineConfig } from 'vitest/config';
// The tarball test (npm pack, npm install, a fresh bundle) loads the machine; it runs after the others so the deadline
// tests, which measure wall-clock time from process start, are not measured under that load.
export default defineConfig({
  test: {
    testTimeout: 60000,
    pool: 'threads',
    projects: [
      {
        extends: true,
        test: {
          name: 'main',
          include: ['tests/**/*.test.ts'],
          exclude: ['tests/release.test.ts'],
          sequence: { groupOrder: 0 },
        },
      },
      { extends: true, test: { name: 'release', include: ['tests/release.test.ts'], sequence: { groupOrder: 1 } } },
    ],
  },
});
