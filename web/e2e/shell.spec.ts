import { expect, test } from './fixtures';

const RAIL = {
  Operate: ['Engagements', 'Runs', 'Findings', 'Graph'],
  Configure: ['Knowledge', 'Policies', 'Calibration'],
};

const DESTINATIONS = [
  { link: 'Engagements', heading: /^Engagements$/ },
  { link: 'Runs', heading: /^Run run_1$/ },
  { link: 'Findings', heading: /^Finding f1$/ },
  { link: 'Graph', heading: /^Graph eng_1$/ },
  { link: 'Knowledge', heading: /^Knowledge$/ },
  { link: 'Policies', heading: /^Policies$/ },
  { link: 'Calibration', heading: /^Calibration$/ },
];

test('rail groups the seven destinations and each one lands on its page', async ({ page }) => {
  await page.goto('/');
  const rail = page.getByRole('navigation', { name: 'Rail' });
  for (const [group, links] of Object.entries(RAIL)) {
    await expect(rail.getByText(group, { exact: true })).toBeVisible();
    for (const name of links) {
      await expect(rail.getByRole('link', { name, exact: true })).toBeVisible();
    }
  }

  for (const { link, heading } of DESTINATIONS) {
    await rail.getByRole('link', { name: link, exact: true }).click();
    await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible();
    await expect(rail.getByRole('link', { name: link, exact: true })).toHaveAttribute(
      'aria-current',
      'page',
    );
    await expect(page.getByRole('alert')).toHaveCount(0);
  }
});

test('command palette opens on the shortcut, filters, navigates, and restores focus', async ({
  page,
}) => {
  await page.goto('/');
  const trigger = page.getByRole('button', { name: 'Command palette' });

  await page.keyboard.press('ControlOrMeta+k');
  const dialog = page.getByRole('dialog', { name: /command/i });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole('textbox', { name: 'Search destinations' })).toBeFocused();

  await page.keyboard.type('pol');
  await expect(dialog.getByRole('link')).toHaveCount(1);
  await expect(dialog.getByRole('link', { name: 'Policies', exact: true })).toBeVisible();
  await page.keyboard.type('zzz');
  await expect(dialog).toContainText('No matching destinations.');

  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  await trigger.click();
  await dialog.getByRole('link', { name: 'Calibration' }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole('heading', { level: 1, name: 'Calibration' })).toBeVisible();
});

test('palette traps Tab inside the dialog', async ({ page }) => {
  await page.goto('/');
  await page.keyboard.press('ControlOrMeta+k');
  const dialog = page.getByRole('dialog', { name: /command/i });
  const input = dialog.getByRole('textbox');
  await expect(input).toBeFocused();

  await page.keyboard.press('Shift+Tab');
  await expect(dialog.getByRole('link').last()).toBeFocused();
  await page.keyboard.press('Tab');
  await expect(input).toBeFocused();
});

test('clicking the scrim closes the palette', async ({ page }) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Command palette' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.mouse.click(20, 800);
  await expect(page.getByRole('dialog')).toBeHidden();
});

test('kill switch cancels every queued or running run', async ({ page, api }) => {
  await page.goto('/');
  await page.getByRole('button', { name: 'Kill switch' }).click();
  await expect.poll(() => api.callsTo('POST', '/runs/run_1/cancel').length).toBe(1);
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('kill switch failures keep each error code next to its own detail', async ({
  page,
  api,
}) => {
  api.runs.push({ ...api.runs[0], id: 'run_2', status: 'running' });
  api.overrides.set('POST /runs/run_1/cancel', {
    status: 409,
    body: { error: 'conflict', detail: 'run_1 already done' },
  });
  api.overrides.set('POST /runs/run_2/cancel', {
    status: 503,
    body: { error: 'unavailable', detail: 'gateway down' },
  });
  await page.goto('/');
  await page.getByRole('button', { name: 'Kill switch' }).click();

  const alert = page.getByRole('alert');
  await expect(alert).toBeVisible();
  const lines = alert.locator(':scope > span');
  await expect(lines).toHaveCount(2);
  await expect(lines.nth(0)).toContainText('conflict run_1 already done');
  await expect(lines.nth(1)).toContainText('unavailable gateway down');
});

test('budget meter reports the monthly cap', async ({ page }) => {
  await page.goto('/');
  const meter = page.getByRole('meter', { name: 'Budget remaining' });
  await expect(meter).toHaveAttribute('aria-valuemax', '200');
  await expect(meter).toContainText('$200');
});
