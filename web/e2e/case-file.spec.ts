import { expect, test } from './fixtures';

test('banner carries the title, severity, class, status, and sha', async ({ page }) => {
  await page.goto('/findings/f1');
  const banner = page.getByRole('banner');
  await expect(banner.getByRole('heading', { level: 1, name: 'Finding f1' })).toBeVisible();
  for (const text of ['High', 'CWE-89', 'needs_review', 'deadbeefcafebabedeadbeefcafebabe']) {
    await expect(banner).toContainText(text);
  }
  await expect(page.getByRole('region', { name: 'Source' })).toContainText('src/a.py:1');
  await expect(page.getByRole('region', { name: 'Proof' })).toContainText('pytest poc/f1.py');
});

test('empty panes stay text-empty and show their message as CSS content', async ({ page }) => {
  await page.goto('/findings/f1');
  for (const [name, message] of [
    ['Knowledge', 'No sources cited for this finding.'],
    ['Ticket', 'No ticket published.'],
  ]) {
    const pane = page.getByRole('region', { name, exact: true });
    await expect(pane).toHaveText('');
    const shown = await pane.evaluate((el) => getComputedStyle(el, '::before').content);
    expect(shown).toBe(`"${message}"`);
  }
});

test('r replays and reports the queued status', async ({ page, api }) => {
  await page.goto('/findings/f1');
  await page.keyboard.press('r');
  await expect(page.getByRole('status')).toContainText('queued');
  expect(api.callsTo('POST', '/findings/f1/replay')).toHaveLength(1);
});

test('shift+r does not replay (the hint is lowercase r)', async ({ page, api }) => {
  await page.goto('/findings/f1');
  await page.keyboard.press('Shift+R');
  await page.waitForTimeout(200);
  expect(api.callsTo('POST', '/findings/f1/replay')).toHaveLength(0);
});

for (const [button, action, status] of [
  ['Accept', 'accept', 'published'],
  ['Reject', 'reject', 'rejected'],
  ['Accept risk', 'accept_risk', 'accepted_risk'],
] as const) {
  test(`${button} posts ${action} and updates the banner`, async ({ page, api }) => {
    await page.goto('/findings/f1');
    await page.getByRole('button', { name: button, exact: true }).click();
    await expect(page.getByRole('banner')).toContainText(status);
    expect(api.callsTo('POST', '/findings/f1/review')[0].body).toEqual({ action });
  });
}

test('accept with tickets lists their links', async ({ page, api }) => {
  api.overrides.set('POST /findings/f1/review', {
    status: 200,
    body: {
      id: 'f1',
      status: 'published',
      tickets: [
        {
          id: 't1',
          sink: 'github',
          external_id: '7',
          url: 'https://github.com/acme/app/issues/7',
          published_at: '2026-09-25T00:00:00Z',
        },
      ],
    },
  });
  await page.goto('/findings/f1');
  await page.getByRole('button', { name: 'Accept', exact: true }).click();
  await expect(
    page.getByRole('region', { name: 'Ticket' }).getByRole('link', {
      name: 'https://github.com/acme/app/issues/7',
    }),
  ).toBeVisible();
});

test('a review conflict shows the API error', async ({ page, api }) => {
  api.overrides.set('POST /findings/f1/review', {
    status: 409,
    body: { error: 'illegal_transition', detail: 'needs_review -> rejected' },
  });
  await page.goto('/findings/f1');
  await page.getByRole('button', { name: 'Reject', exact: true }).click();
  await expect(page.getByRole('alert')).toContainText('illegal_transition');
});

test('the chain links to the neighbouring finding', async ({ page }) => {
  await page.goto('/findings/f1');
  await page.getByRole('region', { name: 'Chain' }).getByRole('link', { name: 'f2' }).click();
  await expect(page.getByRole('heading', { level: 1, name: 'Finding f2' })).toBeVisible();
});
