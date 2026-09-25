import { expect, test } from './fixtures';

test('sources list opens the cited page', async ({ page }) => {
  await page.goto('/knowledge');
  await expect(page.getByText('Chunks decay with a 365-day halflife.')).toBeVisible();

  await page
    .getByRole('region', { name: 'Sources' })
    .getByRole('link', { name: 'v1-idor-assessment.pdf' })
    .click();
  await expect(page).toHaveURL(/source=ks1/);
  const cited = page.getByRole('region', { name: 'Cited page' });
  await expect(cited.getByRole('heading', { name: 'v1-idor-assessment.pdf p.1' })).toBeVisible();
  await expect(cited).toContainText('page 1');
  await expect(cited).toContainText('orders IDOR on /v1');
});

test('indexing Jira appends the source and opens it', async ({ page, api }) => {
  await page.goto('/knowledge');
  await page.getByLabel('JQL').fill('project = ACME');
  await page.getByRole('button', { name: 'Index Jira' }).click();

  await expect(page).toHaveURL(/source=ks_jira/);
  await expect(page.getByRole('region', { name: 'Cited page' })).toContainText(
    'https://acme.atlassian.net/browse/ACME-12',
  );
  expect(api.callsTo('POST', '/knowledge/jira')[0].body).toEqual({ jql: 'project = ACME' });

  await page.getByLabel('Kind').selectOption('pdf');
  const sources = page.getByRole('region', { name: 'Sources' });
  await expect(sources.getByRole('link')).toHaveText(['v1-idor-assessment.pdf']);
});

test('an index failure surfaces its error', async ({ page, api }) => {
  api.overrides.set('POST /knowledge/jira', {
    status: 502,
    body: { error: 'upstream', detail: 'jira 401' },
  });
  await page.goto('/knowledge');
  await page.getByLabel('JQL').fill('project = ACME');
  await page.getByRole('button', { name: 'Index Jira' }).click();
  await expect(page.getByRole('alert')).toContainText('upstream jira 401');
});

test('ingest cards expose every connector', async ({ page }) => {
  await page.goto('/knowledge');
  for (const label of ['PDF', 'JQL', 'GitHub issues', 'Connect GitHub org', 'Advisory repo']) {
    await expect(page.getByLabel(label, { exact: true })).toBeVisible();
  }
  for (const name of ['Upload', 'Index Jira', 'Index GitHub issues', 'Index advisories']) {
    await expect(page.getByRole('button', { name })).toBeEnabled();
  }
});
