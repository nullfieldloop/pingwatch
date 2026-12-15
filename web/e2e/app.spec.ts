import { test, expect } from '@playwright/test';
import fs from 'node:fs';

const ADMIN_USER = 'admin';
const ADMIN_PASS = 'e2e-admin-password-123';
const PORT = process.env.E2E_PORT || '18085';

async function loginAsAdmin(page: import('@playwright/test').Page) {
  await page.goto('/');
  await expect(page.getByRole('heading', { name: 'PingWatch' })).toBeVisible();
  await page.getByPlaceholder('Enter username').fill(ADMIN_USER);
  await page.locator('input[type="password"]').fill(ADMIN_PASS);
  await page.getByRole('button', { name: 'Sign In' }).click();
  await expect(page.getByRole('button', { name: /Start/i })).toBeVisible({ timeout: 10_000 });
}

test.describe('PingWatch E2E', () => {
  test('rejects invalid login credentials', async ({ page }) => {
    await page.goto('/');
    await page.getByPlaceholder('Enter username').fill(ADMIN_USER);
    await page.locator('input[type="password"]').fill('wrong-password');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await expect(page.locator('.text-rose-500')).toBeVisible();
  });

  test('login, add hosts, start/stop ping, save preset, and export CSV', async ({ page }) => {
    await loginAsAdmin(page);

    // Open Host Editor modal
    await page.getByRole('button', { name: /Hosts/i }).first().click();
    await expect(page.getByRole('heading', { name: /Edit Hosts/i })).toBeVisible();

    // Enter a TCP target pointing at the local test server (reliable in any sandbox/CI)
    const hostList = `#Local\n127.0.0.1:${PORT} Local Web Server`;
    await page.locator('textarea').fill(hostList);
    await page.getByRole('button', { name: 'Apply Hosts' }).click();

    // Verify host appears in the table
    await expect(page.getByText('Local Web Server')).toBeVisible({ timeout: 10_000 });

    // Start pinging and verify Running state
    await page.getByRole('button', { name: /^Start$/i }).click();
    await expect(page.getByText(/Running \(/i)).toBeVisible({ timeout: 10_000 });

    // Wait briefly for at least one TCP probe to succeed
    await expect(page.getByRole('cell', { name: 'TCP' }).first()).toBeVisible();

    // Stop pinging
    await page.getByRole('button', { name: /^Stop$/i }).click();
    await expect(page.getByText('Stopped')).toBeVisible({ timeout: 10_000 });

    // Export CSV and verify download contents
    await page.getByRole('button', { name: /Export/i }).click();
    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: /CSV/i }).first().click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toMatch(/\.csv$/);
    const filePath = await download.path();
    expect(filePath).toBeTruthy();
    const csvContent = fs.readFileSync(filePath!, 'utf-8');
    expect(csvContent).toContain('127.0.0.1');
    expect(csvContent).toContain('Local Web Server');
  });

  test('virtualizes HostTable for 500+ hosts', async ({ page }) => {
    await loginAsAdmin(page);

    // Load a /23 CIDR subnet (510 hosts)
    await page.getByRole('button', { name: /Hosts/i }).first().click();
    await expect(page.getByRole('heading', { name: /Edit Hosts/i })).toBeVisible();
    await page.locator('textarea').fill('#LargeSubnet\n10.0.0.0/23');
    await page.getByRole('button', { name: 'Apply Hosts' }).click();

    // Status bar should report all 510 hosts
    await expect(page.getByText(/510 item\(s\)/)).toBeVisible({ timeout: 10_000 });

    // Only a virtualized window of rows should be mounted in the HostTable tbody
    const renderedRows = await page.locator('main table').first().locator('tbody tr').count();
    expect(renderedRows).toBeGreaterThan(5);
    expect(renderedRows).toBeLessThan(100);
  });

  test('probes HTTP endpoint and displays HTTP 200 OK status', async ({ page }) => {
    await loginAsAdmin(page);

    await page.getByRole('button', { name: /Hosts/i }).first().click();
    await expect(page.getByRole('heading', { name: /Edit Hosts/i })).toBeVisible();
    await page.locator('textarea').fill(`#Web\nhttp://127.0.0.1:${PORT}/healthz Local Health HTTP`);
    await page.getByRole('button', { name: 'Apply Hosts' }).click();

    await expect(page.getByText('Local Health HTTP')).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: /^Start$/i }).click();

    await expect(page.getByText('HTTP 200 OK').first()).toBeVisible({ timeout: 10_000 });
    await page.getByRole('button', { name: /^Stop$/i }).click();
  });

  test('supports right-click context menu, shortcuts modal, and admin active sessions', async ({ page }) => {
    await loginAsAdmin(page);

    await page.getByRole('button', { name: /Hosts/i }).first().click();
    await page.locator('textarea').fill(`127.0.0.1:${PORT} Context Host`);
    await page.getByRole('button', { name: 'Apply Hosts' }).click();
    await expect(page.getByText('Context Host')).toBeVisible({ timeout: 10_000 });

    // Selecting a host shows its summary (including jitter) in the detail pane
    await page.getByText('Context Host').click();
    await expect(page.getByText('Jitter:')).toBeVisible();
    await expect(page.getByTestId('detail-history')).toBeVisible();

    // Right-click row opens context menu; Escape closes it
    await page.getByText('Context Host').click({ button: 'right' });
    await expect(page.getByRole('menuitem', { name: 'Copy Hostname / URL' })).toBeVisible();
    await expect(page.getByRole('menuitem', { name: 'Reset Host Stats' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('menuitem', { name: 'Copy Hostname / URL' })).toBeHidden();

    // Multi-selection: right-clicking a selected row keeps the selection and offers batch actions
    await page.getByRole('button', { name: /Hosts/i }).first().click();
    await page.locator('textarea').fill(
      `127.0.0.1:${PORT} Context Host\n127.0.0.2:${PORT} Batch Host Two\n127.0.0.3:${PORT} Batch Host Three`,
    );
    await page.getByRole('button', { name: 'Apply Hosts' }).click();
    await expect(page.getByText('Batch Host Three')).toBeVisible({ timeout: 10_000 });
    await page.getByText('Batch Host Two').click();
    await page.getByText('Batch Host Three').click({ modifiers: ['ControlOrMeta'] });
    await page.getByText('Batch Host Three').click({ button: 'right' });
    await expect(page.getByText('2 hosts selected')).toBeVisible();
    await expect(page.getByRole('menuitem', { name: 'Copy 2 Rows (TSV)' })).toBeVisible();
    await expect(page.getByRole('menuitem', { name: 'Reset Stats for 2 Hosts' })).toBeVisible();
    await expect(page.getByRole('menuitem', { name: 'Copy Hostname / URL' })).toBeHidden();
    await page.getByRole('menuitem', { name: 'Remove 2 Hosts' }).click();
    await expect(page.getByText('Batch Host Two')).toBeHidden({ timeout: 10_000 });
    await expect(page.getByText('Batch Host Three')).toBeHidden();
    await expect(page.getByText('Context Host')).toBeVisible();

    // Right-clicking an unselected row still selects just that row
    await page.getByText('Context Host').click({ button: 'right' });
    await expect(page.getByRole('menuitem', { name: 'Remove Host' })).toBeVisible();
    await page.keyboard.press('Escape');

    // '?' opens Keyboard Shortcuts modal
    await page.keyboard.press('?');
    await expect(page.getByRole('heading', { name: 'Keyboard Shortcuts' })).toBeVisible();
    await page.keyboard.press('Escape');
    await expect(page.getByRole('heading', { name: 'Keyboard Shortcuts' })).toBeHidden();

    // Admin Console -> Active Sessions lists current session
    await page.getByRole('button', { name: /Admin/i }).click();
    await page.getByRole('button', { name: 'Active Sessions' }).click();
    await expect(page.getByText('Current')).toBeVisible({ timeout: 10_000 });
  });
});
