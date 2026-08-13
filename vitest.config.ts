import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Single fork, no file-level parallelism.
    //
    // These are integration tests: they bind loopback ports, open SQLite files
    // in WAL mode, and boot a real daemon. Running files in parallel makes them
    // contend for ports and locks, which shows up as intermittent failures that
    // look like flaky product code but are actually a flaky harness. Slower and
    // trustworthy beats faster and ambiguous.
    pool: 'forks',
    poolOptions: { forks: { singleFork: true } },
    fileParallelism: false,
    testTimeout: 30_000,
    hookTimeout: 40_000,
    include: ['tests/**/*.test.ts'],
  },
});
