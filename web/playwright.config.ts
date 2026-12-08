import { defineConfig, devices } from '@playwright/test';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = process.env.E2E_PORT || '18085';
const BASE_URL = `http://127.0.0.1:${PORT}`;
const DATA_DIR = path.join(os.tmpdir(), `pingwatch-pw-${process.pid}`);
const BIN_PATH = path.resolve(__dirname, '..', 'bin', 'pingwatch');

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: process.env.CI ? 1 : 0,
  timeout: 30_000,
  reporter: process.env.CI ? 'list' : 'line',
  use: {
    baseURL: BASE_URL,
    trace: 'on-first-retry',
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: {
    command: `"${BIN_PATH}"`,
    url: `${BASE_URL}/healthz`,
    reuseExistingServer: false,
    timeout: 20_000,
    env: {
      ...process.env,
      LISTEN_ADDR: `127.0.0.1:${PORT}`,
      DATA_DIR,
      TLS_ENABLED: 'false',
      BOOTSTRAP_ADMIN_USER: 'admin',
      BOOTSTRAP_ADMIN_PASSWORD: 'e2e-admin-password-123',
      APP_SECRET_KEY: 'e2e-playwright-session-secret-key-0123456789',
    },
  },
});
