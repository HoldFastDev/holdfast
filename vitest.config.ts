import { defineConfig } from 'vitest/config';

// The integrations have their own packages and tests (integrations/*/test).
export default defineConfig({ test: { include: ['test/**/*.test.ts'] } });
