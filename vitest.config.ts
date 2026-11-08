import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // One file at a time, in a forked process.
    //
    // These are integration tests: they bind loopback ports, open SQLite files
    // in WAL mode, and boot a real daemon. Running files in parallel makes them
    // contend for ports and locks, which shows up as intermittent failures that
    // look like flaky product code but are actually a flaky harness. Slower and
    // trustworthy beats faster and ambiguous. Vitest 4 removed `poolOptions`;
    // `fileParallelism: false` forces a single worker.
    pool: 'forks',
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 40_000,
    include: ['tests/**/*.test.ts'],
  },
});
