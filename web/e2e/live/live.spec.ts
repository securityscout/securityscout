import type { APIRequestContext } from '@playwright/test';

import { expect, test } from './fixtures';

async function createEngagement(
  backend: APIRequestContext,
  name: string,
): Promise<string> {
  const response = await backend.post('/engagements', { data: { name, org: 'acme' } });
  expect(response.status()).toBe(201);
  return (await response.json()).id;
}

async function createRun(
  backend: APIRequestContext,
  engId: string,
): Promise<string> {
  const response = await backend.post(`/engagements/${engId}/runs`, {
    data: { mode: 'triage', playbook: 'web-app.v1', repo: 'acme/app', sha: 'deadbeef' },
  });
  expect(response.status()).toBe(201);
  return (await response.json()).id;
}

test('an engagement added in the UI persists across reloads', async ({ page, backend }) => {
  await page.goto('/');
  await page.getByLabel('Repo URL').fill('acme/live-created');
  await page.getByRole('button', { name: 'Add' }).click();
  await expect(page.getByRole('row', { name: /live-created/ })).toBeVisible();

  await page.reload();
  await expect(page.getByRole('row', { name: /live-created/ })).toBeVisible();
  await expect(page.getByRole('alert')).toHaveCount(0);

  const { engagements } = await (await backend.get('/engagements')).json();
  expect(engagements.map((e: { name: string }) => e.name)).toContain('live-created');
});

test('a real run renders, and Kill run cancels it in the database', async ({
  page,
  backend,
}) => {
  const engId = await createEngagement(backend, 'live-run');
  const runId = await createRun(backend, engId);

  await page.goto(`/engagements/${engId}/runs/${runId}`);
  await expect(page.getByRole('status')).toHaveText('queued');
  await expect(page.getByRole('region', { name: 'Playbook steps' })).toContainText('web-app.v1');
  await expect(page.getByRole('alert')).toHaveCount(0);

  await page.getByRole('button', { name: 'Kill run' }).click();
  await expect(page.getByRole('status')).toHaveText('cancelled');
  expect((await (await backend.get(`/runs/${runId}`)).json()).status).toBe('cancelled');
});

test('the chrome kill switch cancels queued runs across engagements', async ({
  page,
  backend,
}) => {
  const runIds = [
    await createRun(backend, await createEngagement(backend, 'live-kill-a')),
    await createRun(backend, await createEngagement(backend, 'live-kill-b')),
  ];

  await page.goto('/');
  await page.getByRole('button', { name: 'Kill switch' }).click();
  for (const runId of runIds) {
    await expect
      .poll(async () => (await (await backend.get(`/runs/${runId}`)).json()).status)
      .toBe('cancelled');
  }
  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('policies round-trip through PUT /policies', async ({ page, backend }) => {
  await page.goto('/policies');
  await page.getByLabel('Blast radius').selectOption('intrusive');
  await page.getByRole('button', { name: 'Save' }).click();
  await expect(page.getByText('Saved.')).toBeVisible();

  await page.reload();
  await expect(page.getByLabel('Blast radius')).toHaveValue('intrusive');
  expect((await (await backend.get('/policies')).json()).blast_radius).toBe('intrusive');
});

test('findings, graph, and knowledge load for a fresh engagement without errors', async ({
  page,
  backend,
}) => {
  const engId = await createEngagement(backend, 'live-empty');

  await page.goto(`/engagements/${engId}`);
  await expect(page.getByText('0 findings across 0 rules')).toBeVisible();

  await page.goto(`/graph/${engId}`);
  await expect(page.getByText(/No chain hops yet/)).toBeVisible();

  await page.goto('/knowledge');
  await expect(page.getByRole('heading', { level: 1, name: 'Knowledge' })).toBeVisible();

  await expect(page.getByRole('alert')).toHaveCount(0);
});

test('an unknown run surfaces the API not_found envelope', async ({ page }) => {
  await page.goto('/engagements/eng_x/runs/run_missing');
  await expect(page.getByRole('alert')).toContainText('not_found run not found');
});
