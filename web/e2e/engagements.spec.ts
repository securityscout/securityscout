import { expect, test } from './fixtures';

test('lists engagements and opens one', async ({ page }) => {
  await page.goto('/');
  const table = page.getByRole('table');
  await expect(table.getByRole('columnheader')).toHaveText(['ID', 'Name', 'Org', 'Last run', 'Findings']);
  await expect(table.getByRole('row', { name: /acme-web/ })).toBeVisible();

  await table.getByRole('link', { name: 'eng_1' }).click();
  await expect(page).toHaveURL(/\/engagements\/eng_1$/);
  await expect(page.getByRole('heading', { level: 1, name: 'Findings' })).toBeVisible();
});

test('adding a repo URL creates an engagement row', async ({ page, api }) => {
  await page.goto('/');
  await page.getByLabel('Repo URL').fill('https://github.com/acme/billing.git');
  await page.getByRole('button', { name: 'Add' }).click();

  await expect(page.getByRole('row', { name: /billing/ })).toBeVisible();
  expect(api.callsTo('POST', '/engagements')[0].body).toEqual({
    name: 'billing',
    org: 'acme',
    policy_json: {},
  });
  await expect(page.getByLabel('Repo URL')).toHaveValue('');
});

test('an org imports through the import endpoint', async ({ page, api }) => {
  await page.goto('/');
  await page.getByLabel('Org').fill('globex');
  await page.getByRole('button', { name: 'Add' }).click();

  await expect(page.getByRole('row', { name: /globex/ })).toBeVisible();
  expect(api.callsTo('POST', '/engagements/import')[0].body).toEqual({ org: 'globex' });
});

test('an unparseable repo URL shows a validation alert and no request', async ({
  page,
  api,
}) => {
  await page.goto('/');
  await page.getByLabel('Repo URL').fill('not a repo');
  await page.getByRole('button', { name: 'Add' }).click();

  await expect(page.getByRole('alert')).toContainText('invalid_url');
  expect(api.callsTo('POST', '/engagements')).toHaveLength(0);
});

test('a failing list keeps the table and surfaces the API error', async ({ page, api }) => {
  api.overrides.set('GET /engagements', {
    status: 500,
    body: { error: 'upstream', detail: 'db locked' },
  });
  await page.goto('/');
  await expect(page.getByRole('alert')).toContainText('upstream db locked');
  await expect(page.getByRole('row', { name: /acme-web/ })).toBeVisible();
});

test('an empty list explains how to connect GitHub', async ({ page, api }) => {
  api.engagements = [];
  await page.goto('/');
  await expect(page.getByRole('cell', { name: /No GitHub token/ })).toBeVisible();
});
