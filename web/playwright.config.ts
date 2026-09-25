import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { defineConfig } from '@playwright/test';

import { LIVE_API, LIVE_API_PORT, PREVIEW_PORT } from './e2e/env';

// `make test-e2e-live` sets E2E_API_PY to the repo venv's python. Without it
// the suite runs against the in-browser fake API only.
const livePython = process.env.E2E_API_PY;
const liveDb = join(tmpdir(), `securityscout-e2e-${process.pid}.db`);

export default defineConfig({
  testDir: 'e2e',
  // Live tests share one database and the kill switch touches every run.
  fullyParallel: !livePython,
  workers: livePython ? 1 : undefined,
  forbidOnly: Boolean(process.env.CI),
  reporter: [['list'], ['html', { open: 'never' }]],
  use: {
    baseURL: `http://127.0.0.1:${PREVIEW_PORT}`,
    channel: 'chrome',
    viewport: { width: 1440, height: 900 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  webServer: [
    {
      command: `npm run build && npx vite preview --host 127.0.0.1 --port ${PREVIEW_PORT} --strictPort`,
      url: `http://127.0.0.1:${PREVIEW_PORT}`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
    ...(livePython
      ? [
          {
            command: `"${livePython}" -m triage.db init --path "${liveDb}" && "${livePython}" -m api`,
            cwd: '..',
            env: {
              TRIAGE_DB_PATH: liveDb,
              TRIAGE_API_PORT: String(LIVE_API_PORT),
            },
            url: `${LIVE_API}/health`,
            reuseExistingServer: false,
            timeout: 60_000,
          },
        ]
      : []),
  ],
  projects: livePython
    ? [{ name: 'live', testMatch: /live\/.*\.spec\.ts/ }]
    : [{ name: 'mocked', testIgnore: /live\// }],
});
