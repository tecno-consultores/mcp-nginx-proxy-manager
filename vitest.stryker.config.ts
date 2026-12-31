// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: [
      'tests/security/guardrailsAndSafeMode.test.ts',
      'tests/security/httpAuth.test.ts',
      'tests/security/oidcJwks.test.ts',
      'tests/security/redactor.test.ts',
      'tests/security/ssrfGuard.test.ts',
      'tests/unit/inventory.test.ts',
      'tests/unit/fileGuard.test.ts',
      'tests/unit/fleetBatch.test.ts',
      'tests/unit/validators.test.ts',
      'tests/unit/npmClient.test.ts',
      'tests/unit/diagnoseAndSecOps.test.ts',
      'tests/unit/envelopeAndProfiles.test.ts',
    ],
    pool: 'threads',
    poolOptions: {
      threads: {
        singleThread: true,
      },
    },
    isolate: false,
    fileParallelism: false,
    testTimeout: 15000,
    hookTimeout: 15000,
  },
});
