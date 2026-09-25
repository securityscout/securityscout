import { expect, test } from './fixtures';

test('loads the five keys into their controls', async ({ page }) => {
  await page.goto('/policies');
  await expect(page.getByLabel('Blast radius')).toHaveValue('safe');
  await expect(page.getByLabel('Auto-publish')).not.toBeChecked();
  await expect(page.getByLabel('Scope')).toHaveValue(/"acme\/app"/);
  await expect(page.getByLabel('Budget', { exact: true })).toHaveValue(/"monthly_usd": 200/);
  await expect(page.getByLabel('Models')).toHaveValue('{}');
  await expect(page.getByLabel('Blast radius')).toHaveAccessibleDescription(
    'Most intrusive action a run may take.',
  );
});

test('save PUTs the edited policy and confirms until the next edit', async ({ page, api }) => {
  await page.goto('/policies');
  await page.getByLabel('Blast radius').selectOption('intrusive');
  await page.getByLabel('Auto-publish').check();
  await page.getByRole('button', { name: 'Save' }).click();

  const saved = page.getByText('Saved.');
  await expect(saved).toBeVisible();
  expect(api.callsTo('PUT', '/policies')[0].body).toMatchObject({
    blast_radius: 'intrusive',
    auto_publish: true,
    scope: { repos: ['acme/app'] },
  });

  await page.getByLabel('Blast radius').selectOption('destructive');
  await expect(saved).toBeHidden();
});

test('invalid JSON is rejected before any request', async ({ page, api }) => {
  await page.goto('/policies');
  await page.getByLabel('Budget', { exact: true }).fill('{ nope');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByRole('alert')).toContainText('Budget is not a JSON object');
  expect(api.callsTo('PUT', '/policies')).toHaveLength(0);
});

test('a load failure shows the error and no form', async ({ page, api }) => {
  api.overrides.set('GET /policies', {
    status: 503,
    body: { error: 'unavailable', detail: 'api starting' },
  });
  await page.goto('/policies');
  await expect(page.getByRole('alert')).toContainText('unavailable api starting');
  await expect(page.getByRole('button', { name: 'Save' })).toHaveCount(0);
});
