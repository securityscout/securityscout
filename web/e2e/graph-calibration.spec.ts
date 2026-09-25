import { expect, test } from './fixtures';

test('graph lists nodes and links each hop to its findings', async ({ page }) => {
  await page.goto('/graph/eng_1');
  await expect(page.getByText('2 nodes · 1 chain hop', { exact: true })).toBeVisible();
  await expect(page.getByRole('list', { name: 'Nodes' }).getByRole('listitem')).toHaveText([
    'src/a.py:1',
    'src/b.py:2',
  ]);
  await expect(page.getByRole('heading')).toHaveCount(1);

  await page.getByRole('link', { name: 'src/b.py:2' }).click();
  await expect(page).toHaveURL(/\/findings\/f2$/);
});

test('graph without hops explains how hops appear', async ({ page }) => {
  await page.goto('/graph/eng_2');
  await expect(page.getByText(/No chain hops yet/)).toBeVisible();
});

test('calibration shows the suite metrics and expected rows', async ({ page }) => {
  await page.goto('/calibration');
  const region = page.getByRole('region', { name: 'Calibration' });
  for (const [term, value] of [
    ['Suite', 'baseline'],
    ['n', '2'],
    ['ok', '2'],
    ['pass_k', '1'],
    ['cost_usd', '0'],
  ]) {
    const dt = region.locator('dt', { hasText: new RegExp(`^${term}$`) });
    await expect(dt.locator('xpath=following-sibling::dd[1]')).toHaveText(value);
  }
  await expect(region.getByRole('cell')).toHaveText(['true_positive', 'false_positive']);
});
